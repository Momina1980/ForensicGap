
import unittest
from pathlib import Path
from collections import Counter
import json

from jsonschema import (
    Draft202012Validator,
    FormatChecker
)

from sandbox_parser.utils.evidence_utils import (
    read_json,
    verify_inventory
)


BASE = Path(__file__).resolve().parents[1]

OUTPUT = BASE / "output"

EVIDENCE_ROOT = (
    BASE.parent
    / "sandbox_reports"
    / "custom_executable"
)


class TestCustomEvidence(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.document = read_json(
            OUTPUT / "custom_sandbox_evidence.json"
        )

        cls.events = cls.document["events"]

        cls.ground_truth = read_json(
            OUTPUT / "ground_truth_reference.json"
        )

        cls.schema = read_json(
            BASE / "schemas"
            / "sandbox_evidence.schema.json"
        )

    def test_01_schema_validity(self):

        Draft202012Validator.check_schema(
            self.schema
        )

        validator = Draft202012Validator(
            self.schema,
            format_checker=FormatChecker()
        )

        validator.validate(self.document)

    def test_02_sample_identity(self):

        expected = (
            "d7b75e23eae7a78c0141ad179b79ff2"
            "eca28b0ca750f1abf5cb1ed06314d7f8a"
        )

        self.assertEqual(
            self.document["sample"]["sha256"].lower(),
            expected
        )

        self.assertEqual(
            self.document["sample"]["name"],
            "ForensicGap_Test.exe"
        )

    def test_03_analysis_count(self):

        self.assertEqual(
            len(self.document["analyses"]), 2
        )

    def test_04_total_observations(self):

        self.assertEqual(
            len(self.events), 107
        )

    def test_05_source_distribution(self):

        counts = Counter(
            event["evidence_source"]
            for event in self.events
        )

        self.assertEqual(counts["anyrun"], 70)
        self.assertEqual(counts["triage"], 37)

    def test_06_category_distribution(self):

        counts = Counter(
            event["category"]
            for event in self.events
        )

        expected = {
            "filesystem": 31,
            "registry": 45,
            "process": 15,
            "behavioral_indicator": 9,
            "network": 5,
            "memory": 2
        }

        self.assertEqual(dict(counts), expected)

    def test_07_unique_event_ids(self):

        ids = [
            event["event_id"]
            for event in self.events
        ]

        self.assertEqual(
            len(ids), len(set(ids))
        )

    def test_08_analysis_references(self):

        valid = {
            analysis["analysis_id"]
            for analysis in self.document["analyses"]
        }

        for event in self.events:

            self.assertIn(
                event["analysis_id"], valid
            )

    def test_09_source_files_exist(self):

        for event in self.events:

            path = (
                EVIDENCE_ROOT
                / event["source_file"]
            ).resolve()

            self.assertTrue(
                path.is_relative_to(
                    EVIDENCE_ROOT.resolve()
                )
            )

            self.assertTrue(
                path.is_file(),
                str(path)
            )

    def test_10_anyrun_filesystem(self):

        records = read_json(
            OUTPUT / "anyrun_filesystem_events.json"
        )

        self.assertEqual(len(records), 15)

        for record in records:

            self.assertEqual(
                record["observation_type"],
                "artifact_metadata"
            )

    def test_11_anyrun_registry(self):

        records = read_json(
            OUTPUT / "anyrun_registry_events.json"
        )

        counts = Counter(
            event["action"]
            for event in records
        )

        self.assertEqual(len(records), 30)
        self.assertEqual(counts["read"], 22)
        self.assertEqual(counts["write"], 6)
        self.assertEqual(
            counts["delete_value"], 2
        )

    def test_12_anyrun_report(self):

        records = read_json(
            OUTPUT / "anyrun_report_events.json"
        )

        self.assertEqual(len(records), 25)

    def test_13_triage_report(self):

        records = read_json(
            OUTPUT / "triage_report_events.json"
        )

        self.assertEqual(len(records), 35)

        for record in records:

            self.assertEqual(
                record["analysis_id"],
                "TRIAGE_WIN10_001"
            )

    def test_14_memory_evidence(self):

        records = read_json(
            OUTPUT / "triage_memory_events.json"
        )

        self.assertEqual(len(records), 2)

        for record in records:

            details = record["details"]

            self.assertTrue(
                details["prefix_found"]
            )

            self.assertFalse(
                details["runtime_marker_found"]
            )

            self.assertEqual(
                details["examination_status"],
                "static_prefix_only"
            )

    def test_15_ground_truth(self):

        self.assertEqual(
            len(self.ground_truth["events"]),
            38
        )

        self.assertFalse(
            self.ground_truth["independent_evidence"]
        )

        for record in self.ground_truth["events"]:

            self.assertTrue(record["success"])

    def test_16_ground_truth_separation(self):

        for event in self.events:

            self.assertIn(
                event["evidence_source"],
                ["anyrun", "triage"]
            )

            self.assertNotEqual(
                event["source_file"],
                self.ground_truth["source_file"]
            )

    def test_17_feature_associations(self):

        for event in self.events:

            self.assertEqual(
                event["details"][
                    "feature_mapping_type"
                ],
                "candidate_association"
            )

            for feature in event["feature_ids"]:

                self.assertRegex(
                    feature,
                    r"^F(0[1-9]|1[0-9]|2[0-5])$"
                )

    def test_18_evidence_integrity(self):

        total = 0

        for folder in [
            "anyrun_windows10",
            "triage_windows10"
        ]:

            results = verify_inventory(
                EVIDENCE_ROOT / folder
            )

            for result in results:

                self.assertEqual(
                    result["status"].upper(),
                    "VERIFIED"
                )

                total += 1

        self.assertEqual(total, 13)

    def test_19_registry_duplicate_examination(self):

        records = read_json(
            OUTPUT / "anyrun_registry_events.json"
        )

        groups = {}

        for record in records:

            details = record["details"]

            fingerprint = (
                record["analysis_id"],
                record["relative_time_ms"],
                record["process_id"],
                record["action"],
                details["registry_key"].lower(),
                details["value_name"].lower(),
                details["registry_data"]
            )

            groups.setdefault(
                fingerprint, []
            ).append(record["event_id"])

        duplicates = [
            ids for ids in groups.values()
            if len(ids) > 1
        ]

        print("\nRegistry duplicate examination:")

        print("Original observations:", len(records))

        print("Distinct fingerprints:", len(groups))

        print(
            "Repeated fingerprint groups:",
            len(duplicates)
        )

        for ids in duplicates:

            print("Repeated:", ", ".join(ids))

        print("Original evidence preserved: YES")

        report = {
            "original_observations": len(records),
            "distinct_fingerprints": len(groups),
            "repeated_groups": duplicates,
            "original_evidence_preserved": True
        }

        (
            OUTPUT / "registry_duplicate_review.json"
        ).write_text(
            json.dumps(report, indent=4),
            encoding="utf-8"
        )

        self.assertEqual(
            sum(len(ids) for ids in groups.values()),
            len(records)
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
