
import tempfile
import unittest
from collections import Counter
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


class TestCustomEndpointEvidence(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.case_root = cls.root / "cases" / "custom"
        cls.output_root = cls.root / "output"

        support.build_custom_case(cls.case_root)

        cls.document = support.run_custom_builder(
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
            "FG_CUSTOM_001"
        )

        self.assertEqual(
            self.document["sample"]["sha256"],
            support.CUSTOM_SHA256
        )

        self.assertEqual(
            len(self.document["analyses"]), 1
        )

        analysis_ids = {
            analysis["analysis_id"]
            for analysis in self.document["analyses"]
        }

        self.assertEqual(
            analysis_ids, {"CUSTOM_ENDPOINT_001"}
        )

        for event in self.events:
            self.assertEqual(
                event["analysis_id"],
                "CUSTOM_ENDPOINT_001"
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

            self.assertIsInstance(event["feature_ids"], list)

            for feature in event["feature_ids"]:
                self.assertRegex(
                    feature,
                    r"^F(0[1-9]|1[0-9]|2[0-5])$"
                )

    def test_04_procmon_utc_and_normalization(self):
        records = self.events_from(
            "raw/procmon/events.csv"
        )

        self.assertGreaterEqual(len(records), 6)

        for event in records:
            self.assertIsNotNone(event["timestamp_utc"])
            self.assertTrue(
                event["timestamp_utc"].endswith("Z")
            )
            self.assertEqual(
                event["details"]["timezone"],
                "source-utc-assumed"
            )
            self.assertEqual(
                event["details"]["tool_version"],
                "4.01"
            )
            self.assertRegex(
                event["source_locator"], r"^row \d+$"
            )

        write_events = [
            event
            for event in records
            if event["action"] == "file_written"
            and "Operation_BlueTrace.txt"
            in event["target"]
        ]

        self.assertTrue(write_events)

        normalized = write_events[0]["details"][
            "normalized_target"
        ]

        self.assertIn("fg_run_<run_id>", normalized)
        self.assertEqual(
            normalized, normalized.lower()
        )
        self.assertNotIn("\\", normalized)

    def test_05_expected_artifact_actions(self):
        required = {
            "process_created",
            "file_written",
            "file_record_observed",
            "prefetch_execution_observed",
            "amcache_entry_observed",
            "registry_value_written",
            "registry_value_observed",
            "network_connection_observed",
            "browser_history_observed",
            "scheduled_task_observed",
            "memory_marker_observed",
            "experiment_profile_recovered",
            "integrity_manifest_entry_observed",
            "mock_ai_artifact_recovered"
        }

        self.assertTrue(
            required.issubset(self.actions()),
            required - self.actions()
        )

        categories = Counter(
            event["category"] for event in self.events
        )

        for category in [
            "process", "filesystem", "registry",
            "network", "memory", "system",
            "integrity", "ai_simulation"
        ]:
            self.assertGreater(categories[category], 0)

    def test_06_registry_reg_parsing(self):
        records = self.events_from(
            "raw/registry/run_key.reg"
        )

        self.assertGreaterEqual(len(records), 3)

        for event in records:
            self.assertEqual(
                event["action"],
                "registry_value_observed"
            )
            self.assertEqual(
                event["details"]["source_format"], "reg"
            )
            self.assertRegex(
                event["source_locator"], r"^line \d+$"
            )

        by_name = {
            event["details"]["value_name"]: event
            for event in records
        }

        experiment = by_name["ExperimentStatus"]

        self.assertEqual(
            experiment["details"]["value_type"],
            "REG_SZ"
        )
        self.assertEqual(
            experiment["details"]["value_data"],
            "BlueTrace_Completed"
        )
        self.assertIn(
            "fg_run_123_1234",
            experiment["target"].casefold()
        )

        marker = by_name["TemporaryMarker"]

        self.assertEqual(
            marker["details"]["value_type"],
            "REG_DWORD"
        )
        self.assertEqual(
            marker["details"]["value_data"], "1"
        )

    def test_07_feature_mapping_and_relative_time(self):
        for event in self.events:
            self.assertEqual(
                event["details"]["feature_mapping_type"],
                "candidate_association"
            )

        supported = {
            feature
            for event in self.events
            for feature in event["feature_ids"]
        }

        for feature in [
            "F01", "F02", "F03", "F04", "F06",
            "F11", "F12", "F15", "F18", "F19",
            "F21", "F24", "F25"
        ]:
            self.assertIn(feature, supported)

        profile_events = [
            event
            for event in self.events
            if event["details"].get("source_type")
            == "experiment_profile"
        ]

        self.assertTrue(profile_events)

        self.assertEqual(
            profile_events[0]["relative_time_ms"], 7000
        )
        self.assertEqual(
            profile_events[0]["details"][
                "relative_time_basis"
            ],
            "endpoint_reported_time"
        )

    def test_08_source_locator_patterns(self):
        expected = {
            "raw/procmon/events.csv": r"^row \d+$",
            "raw/evtx/sysmon.csv": r"^row \d+$",
            "raw/filesystem/mft.csv": r"^row \d+$",
            "raw/filesystem/prefetch.csv": r"^row \d+$",
            "raw/filesystem/amcache.csv": r"^row \d+$",
            "raw/registry/run_key.reg": r"^line \d+$",
            "exports/browser_history.csv": r"^row \d+$",
            "exports/scheduled_tasks.csv": r"^row \d+$",
            "raw/memory/memory_markers.csv": r"^row \d+$"
        }

        for suffix, pattern in expected.items():
            records = self.events_from(suffix)

            self.assertTrue(records, suffix)

            for event in records:
                self.assertRegex(
                    event["source_locator"], pattern
                )

    def test_09_analysis_source_files(self):
        source_files = set(
            self.document["analyses"][0]["source_files"]
        )

        for relative in [
            "collection_metadata.json",
            "Evidence_SHA256_Inventory.csv",
            "raw/registry/run_key.reg",
            "exports/browser_history.csv",
            "exports/scheduled_tasks.csv",
            "raw/memory/memory_markers.csv"
        ]:
            self.assertIn(relative, source_files)

        self.assertNotIn(
            "raw/filesystem/experiments/FG_Run_123_1234"
            "/ground_truth.jsonl",
            {
                event["source_file"]
                for event in self.events
            }
        )

    def test_10_timestamp_validity(self):
        for event in self.events:
            timestamp = event["timestamp_utc"]

            if timestamp is None:
                continue

            self.assertTrue(timestamp.endswith("Z"))

            parsed = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            self.assertIsNotNone(parsed.tzinfo)

    def test_11_inventory_integrity(self):
        results = verify_inventory(self.case_root)

        self.assertGreaterEqual(len(results), 20)

        self.assertTrue(all(
            result["status"] == "VERIFIED"
            for result in results
        ))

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

    def test_13_recovered_case1_artifacts(self):
        recovered = [
            event for event in self.events
            if event["action"]
            == "recovered_file_artifact_observed"
        ]

        self.assertEqual(len(recovered), 4)

        names = {
            event["details"]["artifact_name"]
            for event in recovered
        }

        self.assertEqual(
            names,
            {
                "Operation_BlueTrace.txt",
                "BlueTrace_Archived.txt",
                "Project_Nebula_Report.txt",
                "Nebula_Evidence_Archive.txt.gz"
            }
        )

        for event in recovered:
            details = event["details"]

            self.assertTrue(details["file_sha256"])
            self.assertEqual(
                details["artifact_sha256"],
                details["file_sha256"]
            )
            self.assertEqual(
                details["operation_claim"],
                "presence_or_state_only"
            )
            self.assertTrue(details["artifact_path"])

    def test_14_manifest_labels_resolve_and_match(self):
        integrity_events = [
            event for event in self.events
            if event["action"]
            == "integrity_manifest_entry_observed"
        ]

        labels = {
            event["details"]["manifest_label"]
            for event in integrity_events
        }

        self.assertEqual(
            labels, {"before", "after", "archive"}
        )

        for event in integrity_events:
            details = event["details"]

            self.assertEqual(
                details["resolution_status"],
                "resolved_label"
            )
            self.assertTrue(details["path_exists"])
            self.assertTrue(details["hash_match"])
            self.assertTrue(details["resolved_path"])

    def test_15_summary_program_metadata(self):
        summaries = [
            event for event in self.events
            if event["action"]
            == "experiment_summary_recovered"
        ]

        self.assertEqual(len(summaries), 1)

        summary = summaries[0]

        self.assertEqual(summary["process_id"], 5551)
        self.assertEqual(
            summary["timestamp_utc"],
            "2026-01-02T15:04:08Z"
        )
        self.assertEqual(
            summary["details"][
                "program_reported_process_id"
            ],
            5551
        )
        self.assertEqual(
            summary["details"][
                "program_reported_summary_timestamp_utc"
            ],
            "2026-01-02T15:04:08Z"
        )

    def test_16_identity_basis(self):
        identity = self.document["analyses"][0][
            "identity_evidence"
        ]

        self.assertEqual(
            identity["status"], "approved_reference_hash"
        )
        self.assertEqual(
            identity["verification_basis"],
            "approved_reference"
        )
        self.assertEqual(
            identity["sha256"],
            support.CUSTOM_SHA256
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
