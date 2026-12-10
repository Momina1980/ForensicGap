import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import combine_case1
import correlate_case2
import match_files
from load_evidence import ENDPOINT, load_evidence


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


if __name__ == "__main__":
    unittest.main()
