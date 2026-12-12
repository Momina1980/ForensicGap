import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import combine_case1
import correlate_case2
import match_files
from load_evidence import ENDPOINT, load_evidence
from verdict_rules import endpoint_only_rows, evaluate_registry_write, network_keys, verified_sample_hash


def evidence(sha256="a" * 64):
    return {
        "schema_version": "1.0.0",
        "case_id": "FG_CUSTOM_001",
        "sample": {"name": "fixture.exe", "sha256": sha256},
        "analyses": [{
            "analysis_id": "analysis-1",
            "platform": "fixture",
            "operating_system": "Windows",
            "network_configuration": "unknown",
            "source_files": [],
            "limitations": [],
        }],
        "events": [{
            "event_id": "event-1",
            "analysis_id": "analysis-1",
            "evidence_source": "endpoint",
            "category": "filesystem",
            "action": "file_observed",
            "target": "fixture.txt",
            "observation_type": "artifact_metadata",
            "source_file": "fixture.txt",
            "source_locator": "file",
            "details": {},
            "feature_ids": [],
        }],
    }


class EvidenceValidationTests(unittest.TestCase):
    def load_fixture(self, document):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            return load_evidence(path)

    def test_valid_document(self):
        document = evidence()
        self.assertEqual(self.load_fixture(document), document)

    def test_invalid_nested_field(self):
        document = evidence()
        document["events"][0]["category"] = "invalid-category"
        with self.assertRaisesRegex(ValueError, r"events\[0\]\.category"):
            self.load_fixture(document)

    def test_duplicate_event_id(self):
        document = evidence()
        document["events"].append(document["events"][0].copy())
        with self.assertRaisesRegex(ValueError, "duplicate event_id"):
            self.load_fixture(document)

    def test_duplicate_analysis_id(self):
        document = evidence()
        document["analyses"].append(document["analyses"][0].copy())
        with self.assertRaisesRegex(ValueError, "duplicate analysis_id"):
            self.load_fixture(document)

    def test_missing_analysis_reference(self):
        document = evidence()
        document["events"][0]["analysis_id"] = "missing"
        with self.assertRaisesRegex(ValueError, "unknown analysis_id"):
            self.load_fixture(document)


class CorrelationTests(unittest.TestCase):
    def test_case1_rejects_hash_mismatch_before_writing(self):
        def mismatched_input(path):
            return evidence("b" * 64 if path == ENDPOINT else "a" * 64)

        for script in (match_files, combine_case1):
            with self.subTest(script=script.__name__):
                with patch.object(script, "load_evidence", side_effect=mismatched_input):
                    with patch.object(Path, "write_text") as write:
                        with self.assertRaisesRegex(ValueError, "SHA-256 values differ"):
                            script.main()
                        write.assert_not_called()

    def test_case2_groups_repeated_exports_and_keeps_references(self):
        event = {
            "event_id": "one",
            "target": r"C:\Downloads\SysInternals.exe",
            "source_file": "exports/registry/first.csv",
            "source_locator": "row 1",
            "details": {
                "description": "Bam",
                "raw_record": {"ValueData2": "fixture time", "PluginDetailFile": "first.csv"},
            },
        }
        repeated = {
            **event,
            "event_id": "two",
            "source_file": "exports/registry/second.csv",
            "details": {
                **event["details"],
                "raw_record": {**event["details"]["raw_record"], "PluginDetailFile": "second.csv"},
            },
        }

        candidates, groups = correlate_case2.collect_candidates([event, repeated])

        self.assertEqual(len(candidates), 2)
        self.assertEqual(len(groups), 1)
        self.assertEqual(
            [record["event_id"] for record in groups[0]["export_records"]],
            ["one", "two"],
        )


class VerdictRuleTests(unittest.TestCase):
    sample_hash = "a" * 64

    def registry_write(self, value, **details):
        return {
            "event_id": "write-1",
            "action": "registry_value_written",
            "observation_type": "direct_event",
            "details": {
                "process_sha256": self.sample_hash,
                "value_data": value,
                **details,
            },
        }

    def test_case1_accepts_verified_in_vm_hash(self):
        document = evidence()
        identity = {"status": "verified_in_vm_hash", "source": "VM inventory"}
        self.assertEqual(verified_sample_hash(document, document, identity), self.sample_hash)

    def test_case2_accepts_verified_in_image_hash(self):
        document = {**evidence(), "case_id": "FG_SYSINTERNALS_001"}
        identity = {"status": "verified_in_image_hash", "source": "image inventory"}
        self.assertEqual(verified_sample_hash(document, document, identity), self.sample_hash)

    def test_independent_identity_requires_provenance_and_same_sha256(self):
        sandbox = evidence()
        for status, source, endpoint in (
            ("verified_in_vm_hash", "VM inventory", evidence("b" * 64)),
            ("verified_in_vm_hash", None, evidence()),
            ("verified_in_vm_hash", "   ", evidence()),
            ("verified_in_image_hash", "image inventory", evidence()),
            ("approved_reference_hash", "reference inventory", evidence()),
            ("unverified_reference_hash", "reference inventory", evidence()),
        ):
            with self.subTest(status=status, source=source):
                identity = {"status": status, "source": source}
                self.assertIsNone(verified_sample_hash(sandbox, endpoint, identity))

    def test_verified_registry_write_requires_attribution_and_value_agreement(self):
        sandbox = {"details": {"value_data": "example"}}
        self.assertEqual(
            evaluate_registry_write(sandbox, [self.registry_write("example")], self.sample_hash)[0],
            "Verified",
        )
        self.assertEqual(
            evaluate_registry_write(sandbox, [self.registry_write("example")], None)[0],
            "Unverified",
        )

    def test_contradiction_requires_a_link_to_the_same_operation(self):
        sandbox = {"details": {"value_data": "expected", "correlation_id": "operation-1"}}
        linked = self.registry_write("different", correlation_id="operation-1")
        unrelated = self.registry_write("different", correlation_id="operation-2")
        self.assertEqual(
            evaluate_registry_write(sandbox, [linked], self.sample_hash)[0], "Contradicted"
        )
        self.assertEqual(
            evaluate_registry_write(sandbox, [unrelated], self.sample_hash)[0], "Unverified"
        )

    def test_registry_snapshot_and_missing_evidence_remain_unverified(self):
        sandbox = {"details": {"value_data": "example"}}
        snapshot = {**self.registry_write("example"), "observation_type": "artifact_metadata"}
        for rows in ([], [snapshot]):
            self.assertEqual(evaluate_registry_write(sandbox, rows, self.sample_hash)[0], "Unverified")

    def test_network_destinations_and_queries_are_compared_by_kind(self):
        dns = {"action": "dns_request", "target": "Example.ORG."}
        connection = {
            "action": "network_connection_observed",
            "details": {"destination_hostname": "example.org", "destination_ip": "192.0.2.2"},
        }
        self.assertEqual(network_keys(dns), {("dns_query", "example.org")})
        self.assertEqual(
            network_keys(connection),
            {("destination_hostname", "example.org"), ("destination_ip", "192.0.2.2")},
        )
        self.assertFalse(network_keys(dns) & network_keys(connection))

    def test_endpoint_only_requires_attribution_and_sandbox_coverage(self):
        sandbox = [{"action": "dns_request", "target": "first.example"}]
        endpoint = [{
            "event_id": "dns-1",
            "action": "dns_query_observed",
            "observation_type": "direct_event",
            "details": {"query_name": "second.example", "process_sha256": self.sample_hash},
        }]
        self.assertEqual(endpoint_only_rows(sandbox, endpoint, self.sample_hash)[0]["status"], "Endpoint-only")
        self.assertEqual(endpoint_only_rows([], endpoint, self.sample_hash), [])
        self.assertEqual(endpoint_only_rows(sandbox, endpoint, None), [])


if __name__ == "__main__":
    unittest.main()
