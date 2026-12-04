import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from sandbox_parser.utils.evidence_utils import (
    read_json,
    verify_inventory
)


ROOT = Path(__file__).resolve().parents[2]

OUTPUT = ROOT / "sandbox_parser" / "output"

BASE = ROOT / "sandbox_reports" / "sysinternals"

SCHEMA = (
    ROOT / "sandbox_parser" / "schemas"
    / "sandbox_evidence.schema.json"
)

EXPECTED_SHA256 = (
    "72e6d1728a546c2f3ee32c063ed09fa6"
    "ba8c46ac33b0dd2e354087c1ad26ef48"
)


class TestSysInternalsEvidence(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.data = read_json(
            OUTPUT / "sysinternals_sandbox_evidence.json"
        )

        cls.events = cls.data["events"]

        cls.summary = read_json(
            OUTPUT / "sysinternals_evidence_summary.json"
        )

        cls.iocs = read_json(
            OUTPUT / "sysinternals_iocs.json"
        )

        cls.review = read_json(
            OUTPUT / "sysinternals_duplicate_review.json"
        )

    def test_01_integrity(self):

        results = verify_inventory(BASE)

        self.assertEqual(len(results), 11)

        self.assertTrue(all(
            item["status"] == "VERIFIED"
            for item in results
        ))

    def test_02_sample_identity(self):

        self.assertEqual(
            self.data["sample"]["sha256"],
            EXPECTED_SHA256
        )

    def test_03_schema_validation(self):

        Draft202012Validator(
            read_json(SCHEMA)
        ).validate(self.data)

    def test_04_case_identity(self):

        self.assertEqual(
            self.data["case_id"],
            "FG_SYSINTERNALS_001"
        )

    def test_05_sample_type(self):

        self.assertEqual(
            self.data["sample"]["sample_type"],
            "malware"
        )

    def test_06_unique_event_ids(self):

        ids = [
            event["event_id"]
            for event in self.events
        ]

        self.assertEqual(len(ids), len(set(ids)))

    def test_07_analysis_references(self):

        valid = {
            analysis["analysis_id"]
            for analysis in self.data["analyses"]
        }

        for event in self.events:

            self.assertIn(
                event["analysis_id"], valid
            )

    def test_08_source_files_exist(self):

        for event in self.events:

            self.assertTrue(
                (BASE / event["source_file"]).is_file()
            )

    def test_09_filesystem_records(self):

        records = read_json(
            OUTPUT /
            "sysinternals_filesystem_events.json"
        )

        self.assertEqual(len(records), 8)

    def test_10_registry_records(self):

        records = read_json(
            OUTPUT /
            "sysinternals_registry_events.json"
        )

        self.assertEqual(len(records), 3)

    def test_11_network_records(self):

        records = read_json(
            OUTPUT /
            "sysinternals_network_events.json"
        )

        self.assertEqual(len(records), 72)

    def test_12_ioc_records(self):

        self.assertEqual(len(self.iocs), 38)

    def test_13_process_behavior_records(self):

        records = read_json(
            OUTPUT /
            "sysinternals_process_events.json"
        )

        self.assertEqual(len(records), 13)

    def test_14_html_report_records(self):

        records = read_json(
            OUTPUT /
            "sysinternals_report_events.json"
        )

        self.assertEqual(len(records), 30)

    def test_15_no_custom_feature_mapping(self):

        for event in self.events:

            self.assertEqual(
                event["feature_ids"], []
            )

    def test_16_timestamp_validity(self):

        for event in self.events:

            timestamp = event.get(
                "relative_time_ms"
            )

            if timestamp is not None:

                self.assertGreaterEqual(
                    timestamp, 0
                )

    def test_17_duplicate_accounting(self):

        merged = self.review["merged_records"]

        self.assertEqual(len(merged), 13)

        self.assertEqual(
            self.summary["raw_observations"],
            len(self.events) + len(merged)
        )

    def test_18_relationship_references(self):

        valid_ids = {
            event["event_id"]
            for event in self.events
        }

        for event in self.events:

            for related in event["details"].get(
                "related_event_ids", []
            ):

                self.assertIn(
                    related, valid_ids
                )

        self.assertEqual(
            len(self.review["filesystem_relationships"]),
            8
        )

    def test_19_no_false_ground_truth(self):

        self.assertFalse(
            self.summary["ground_truth_available"]
        )

        self.assertEqual(
            self.summary["endpoint_verification"],
            "PENDING"
        )

    def test_20_summary_consistency(self):

        self.assertEqual(
            self.summary["retained_observations"],
            len(self.events)
        )

        self.assertEqual(
            self.summary["raw_observations"],
            126
        )

        self.assertEqual(len(self.events), 113)

        self.assertEqual(
            self.summary["schema_validation"],
            "PASSED"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)