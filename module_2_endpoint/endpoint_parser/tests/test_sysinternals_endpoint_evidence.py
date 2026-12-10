
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from jsonschema import (
    Draft202012Validator,
    FormatChecker
)

from endpoint_parser.parsers import common
from endpoint_parser.tests import support
from endpoint_parser.utils.evidence_utils import (
    read_json,
    verify_inventory
)


BASE = Path(__file__).resolve().parents[1]

SCHEMA = BASE / "schemas" / "sandbox_evidence.schema.json"


class TestSysinternalsEndpointEvidence(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.case_root = cls.root / "cases" / "sysinternals"
        cls.output_root = cls.root / "output"

        support.build_sysinternals_case(cls.case_root)

        cls.document = support.run_sys_builder(
            cls.case_root, cls.output_root
        )
        cls.events = cls.document["events"]
        cls.schema = read_json(SCHEMA)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def events_from(self, suffix):
        return [
            event
            for event in self.events
            if event["source_file"].endswith(suffix)
        ]

    def actions(self):
        return {
            event["action"] for event in self.events
        }

    def test_01_schema_validity(self):
        Draft202012Validator.check_schema(
            self.schema
        )

        validator = Draft202012Validator(
            self.schema,
            format_checker=FormatChecker()
        )

        validator.validate(self.document)

    def test_02_case_and_analysis_linkage(self):
        self.assertEqual(
            self.document["case_id"],
            "FG_SYSINTERNALS_001"
        )

        self.assertEqual(
            self.document["sample"]["sha256"],
            support.SYS_SHA256
        )

        self.assertEqual(
            len(self.document["analyses"]), 1
        )

        analysis = self.document["analyses"][0]

        self.assertEqual(
            analysis["analysis_id"],
            "SYS_ENDPOINT_001"
        )

        self.assertEqual(analysis["run_id"], None)

        for event in self.events:
            self.assertEqual(
                event["analysis_id"],
                "SYS_ENDPOINT_001"
            )

    def test_03_event_contract_and_source_preservation(self):
        expected_keys = set(common.EVENT_DEFAULTS)

        source_root = self.case_root.resolve()

        for event in self.events:
            self.assertEqual(
                set(event), expected_keys
            )

            self.assertEqual(
                event["evidence_source"], "endpoint"
            )

            self.assertTrue(event["source_file"])
            self.assertTrue(event["source_locator"])

            source = (
                source_root / event["source_file"]
            ).resolve()

            self.assertTrue(
                source.is_relative_to(source_root)
            )

            self.assertTrue(source.is_file(), str(source))

            self.assertIsInstance(event["details"], dict)

    def test_04_expected_artifact_actions(self):
        required = {
            "process_created",
            "file_record_observed",
            "prefetch_execution_observed",
            "amcache_entry_observed",
            "shimcache_entry_observed",
            "registry_value_observed",
            "browser_history_observed",
            "hosts_file_entry_observed",
            "sample_identity_metadata_observed",
            "scheduled_task_observed",
            "service_observed"
        }

        self.assertTrue(
            required.issubset(self.actions()),
            required - self.actions()
        )

        counts = {
            suffix: len(self.events_from(suffix))
            for suffix in [
                "raw/evtx/evtxecmd.csv",
                "raw/filesystem/mft.csv",
                "raw/filesystem/prefetch.csv",
                "raw/filesystem/amcache.csv",
                "raw/filesystem/shimcache.csv",
                "raw/registry/registry.csv",
                "raw/registry/run_key.reg",
                "raw/browser/history.csv",
                "raw/filesystem/hosts",
                "exports/sample_identity.csv",
                "exports/scheduled_tasks.csv",
                "exports/services.csv"
            ]
        }

        self.assertTrue(all(
            count > 0 for count in counts.values()
        ), counts)

    def test_05_sample_identity_verification(self):
        limitations = self.document["analyses"][0][
            "limitations"
        ]

        self.assertIn(
            "sample_identity_verification: "
            "verified_in_image_hash",
            limitations
        )

        for event in self.events:
            self.assertEqual(
                event["details"][
                    "sample_identity_verification"
                ],
                "verified_in_image_hash"
            )

        records = self.events_from(
            "exports/sample_identity.csv"
        )

        self.assertEqual(len(records), 1)

        details = records[0]["details"]

        self.assertEqual(
            details["sha256"], support.SYS_SHA256
        )
        self.assertTrue(details["sha256_matches_reference"])
        self.assertTrue(details["sha1_matches_reference"])
        self.assertTrue(details["md5_matches_reference"])
        self.assertTrue(details["verified"])

    def test_06_feature_exclusions(self):
        for event in self.events:
            self.assertEqual(event["feature_ids"], [])
            self.assertNotIn(
                "feature_mapping_type",
                event["details"]
            )

    def test_07_prefetch_amcache_and_shimcache(self):
        prefetch = self.events_from(
            "raw/filesystem/prefetch.csv"
        )

        self.assertEqual(len(prefetch), 1)

        prefetch_details = prefetch[0]["details"]

        self.assertEqual(prefetch_details["tool"], "PECmd")
        self.assertEqual(prefetch_details["run_count"], 1)
        self.assertFalse(prefetch_details["presence_only"])

        amcache = self.events_from(
            "raw/filesystem/amcache.csv"
        )

        self.assertEqual(len(amcache), 1)

        amcache_details = amcache[0]["details"]

        self.assertTrue(amcache_details["presence_only"])
        self.assertFalse(amcache_details["execution_proof"])
        self.assertEqual(
            amcache_details["sha256"], support.SYS_SHA256
        )

        shimcache = self.events_from(
            "raw/filesystem/shimcache.csv"
        )

        self.assertEqual(len(shimcache), 1)

        shim_details = shimcache[0]["details"]

        self.assertEqual(
            shim_details["source_format"], "shimcache"
        )
        self.assertTrue(shim_details["executed"])
        self.assertTrue(shim_details["presence_only"])
        self.assertFalse(shim_details["execution_proof"])

    def test_08_registry_exports(self):
        csv_events = self.events_from(
            "raw/registry/registry.csv"
        )

        self.assertEqual(len(csv_events), 1)

        csv_event = csv_events[0]

        self.assertEqual(
            csv_event["action"],
            "registry_value_observed"
        )
        self.assertEqual(
            csv_event["details"]["value_name"],
            "ImagePath"
        )
        self.assertRegex(
            csv_event["source_locator"], r"^row \d+$"
        )

        reg_events = self.events_from(
            "raw/registry/run_key.reg"
        )

        self.assertEqual(len(reg_events), 1)

        reg_event = reg_events[0]

        self.assertEqual(
            reg_event["action"],
            "registry_value_observed"
        )
        self.assertEqual(
            reg_event["details"]["source_format"], "reg"
        )
        self.assertEqual(
            reg_event["details"]["value_name"],
            "SysInternals"
        )
        self.assertEqual(
            reg_event["details"]["value_data"],
            r"C:\Users\test\Downloads\SysInternals.exe"
        )
        self.assertRegex(
            reg_event["source_locator"], r"^line \d+$"
        )

    def test_09_case2_normalization(self):
        for event in self.events:
            normalized = event["details"][
                "normalized_target"
            ]

            if event["category"] in {
                "filesystem", "registry"
            }:
                self.assertEqual(
                    normalized, normalized.casefold()
                )
                self.assertNotIn("/", normalized)

        registry_event = self.events_from(
            "raw/registry/run_key.reg"
        )[0]

        self.assertIn(
            "hkey_current_user\\software\\microsoft",
            registry_event["details"]["normalized_target"]
        )

        self.assertEqual(
            registry_event["details"][
                "sample_identity_verification"
            ],
            "verified_in_image_hash"
        )

    def test_10_source_locator_patterns(self):
        expected = {
            "raw/evtx/evtxecmd.csv": r"^row \d+$",
            "raw/filesystem/mft.csv": r"^row \d+$",
            "raw/filesystem/prefetch.csv": r"^row \d+$",
            "raw/filesystem/amcache.csv": r"^row \d+$",
            "raw/filesystem/shimcache.csv": r"^row \d+$",
            "raw/registry/registry.csv": r"^row \d+$",
            "raw/registry/run_key.reg": r"^line \d+$",
            "raw/browser/history.csv": r"^row \d+$",
            "raw/filesystem/hosts": r"^line \d+$",
            "exports/sample_identity.csv": r"^row \d+$",
            "exports/scheduled_tasks.csv": r"^row \d+$",
            "exports/services.csv": r"^row \d+$"
        }

        for suffix, pattern in expected.items():
            records = self.events_from(suffix)

            self.assertTrue(records, suffix)

            for event in records:
                self.assertRegex(
                    event["source_locator"], pattern
                )

    def test_11_analysis_source_files(self):
        source_files = set(
            self.document["analyses"][0]["source_files"]
        )

        for relative in [
            "collection_metadata.json",
            "raw/browser/history.csv",
            "raw/filesystem/hosts",
            "raw/filesystem/shimcache.csv",
            "raw/registry/registry.csv",
            "raw/registry/run_key.reg",
            "exports/sample_identity.csv",
            "exports/scheduled_tasks.csv",
            "exports/services.csv"
        ]:
            self.assertIn(relative, source_files)

    def test_12_no_unexpected_collection_gaps(self):
        limitations = self.document["analyses"][0][
            "limitations"
        ]

        gaps = [
            limitation
            for limitation in limitations
            if limitation.startswith(
                "No parsed "
            )
        ]

        self.assertEqual(gaps, [])

        self.assertIn(
            "Missing artifacts are reported as collection "
            "gaps, not as evidence of absence.",
            limitations
        )

    def test_13_timestamp_validity(self):
        for event in self.events:
            timestamp = event["timestamp_utc"]

            if timestamp is None:
                continue

            self.assertTrue(timestamp.endswith("Z"))

            parsed = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            self.assertIsNotNone(parsed.tzinfo)

    def test_14_inventory_integrity(self):
        results = verify_inventory(self.case_root)

        self.assertGreaterEqual(len(results), 13)

        self.assertTrue(all(
            result["status"] == "VERIFIED"
            for result in results
        ))

    def test_15_count_basis_and_amcache_sha1(self):
        analysis = self.document["analyses"][0]

        self.assertEqual(
            analysis["normalized_row_count"],
            len(self.events)
        )
        self.assertLessEqual(
            analysis["grouped_artifact_count"],
            analysis["normalized_row_count"]
        )
        self.assertEqual(
            analysis["time_basis"],
            "source-utc-assumed"
        )

        evidence = analysis["sample_identity_evidence"]

        self.assertTrue(evidence["sha1_matches_reference"])
        self.assertEqual(
            evidence["amcache_sha1"],
            support.SYS_SHA1
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
