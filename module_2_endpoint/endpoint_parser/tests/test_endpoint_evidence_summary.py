
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from endpoint_parser.tests import support


class TestSummaryReadyForHandover(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)

        support.build_custom_case(
            cls.root / "cases" / "custom"
        )
        support.build_sysinternals_case(
            cls.root / "cases" / "sysinternals"
        )

        cls.custom, cls.sysinternals, cls.summary = (
            support.run_all_builders(cls.root)
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_01_top_level_shape(self):
        self.assertEqual(
            self.summary["module"],
            "module_2_endpoint"
        )

        self.assertEqual(
            self.summary["schema_version"], "1.0.0"
        )

        generated = self.summary["generated_utc"]

        self.assertTrue(generated.endswith("Z"))

        parsed = datetime.fromisoformat(
            generated.replace("Z", "+00:00")
        )

        self.assertIsNotNone(parsed.tzinfo)

        self.assertEqual(
            set(self.summary["cases"]),
            {"custom", "sysinternals"}
        )

    def test_02_overall_ready(self):
        overall = self.summary["overall"]

        self.assertEqual(
            overall["status"], "READY_FOR_HANDOVER"
        )

        self.assertEqual(
            overall["cases_built"],
            ["custom", "sysinternals"]
        )

        self.assertEqual(overall["cases_missing"], [])

        expected_total = (
            len(self.custom["events"])
            + len(self.sysinternals["events"])
        )

        self.assertGreater(expected_total, 0)

        self.assertEqual(
            overall["total_event_count"],
            expected_total
        )

        self.assertEqual(
            overall["total_analysis_count"], 2
        )

        self.assertEqual(
            overall["identity_verification_statuses"],
            {
                "custom": "approved_reference_hash",
                "sysinternals": "verified_in_image_hash"
            }
        )

        self.assertGreater(
            overall["limitation_count"], 0
        )

    def test_03_case_summaries(self):
        for name in ["custom", "sysinternals"]:
            case = self.summary["cases"][name]

            self.assertEqual(
                case["status"], "EVIDENCE_PRESENT"
            )

            self.assertEqual(case["analysis_count"], 1)

            self.assertGreater(case["event_count"], 0)

            self.assertEqual(
                case["count_basis"][
                    "normalized_observations"
                ],
                case["event_count"]
            )
            self.assertLessEqual(
                case["count_basis"][
                    "grouped_distinct_artifacts"
                ],
                case["event_count"]
            )

            self.assertTrue(case["source_files"])

            self.assertTrue(case["category_counts"])

            self.assertTrue(
                case["observation_type_counts"]
            )

            self.assertEqual(
                case["integrity"]["status"], "VERIFIED"
            )

            self.assertGreater(
                case["integrity"]["total_files"], 0
            )

            self.assertEqual(
                case["integrity"]["mismatch"], 0
            )

            self.assertEqual(
                case["integrity"]["missing"], 0
            )

            self.assertTrue(all(
                result["status"] == "VERIFIED"
                for result in case["integrity"]["files"]
            ))

    def test_04_collection_and_tool_inventory(self):
        custom = self.summary["cases"]["custom"]
        sysinternals = self.summary["cases"]["sysinternals"]

        self.assertEqual(
            custom["collection"]["raw/procmon"]["status"],
            "PRESENT"
        )
        self.assertEqual(
            custom["collection"]["exports"]["status"],
            "PRESENT"
        )
        self.assertEqual(
            sysinternals["collection"]["raw/browser"]["status"],
            "PRESENT"
        )
        self.assertEqual(
            sysinternals["collection"]["exports"]["status"],
            "PRESENT"
        )

        self.assertIn(
            "Process Monitor",
            self.summary["overall"]["tools"]
        )
        self.assertIn(
            "EvtxECmd",
            self.summary["overall"]["tools"]
        )

    def test_05_case_ids(self):
        self.assertEqual(
            self.summary["cases"]["custom"]["case_id"],
            "FG_CUSTOM_001"
        )
        self.assertEqual(
            self.summary["cases"][
                "sysinternals"
            ]["case_id"],
            "FG_SYSINTERNALS_001"
        )


class TestSummaryEmptyCases(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)

        support.build_empty_case(
            cls.root / "cases" / "custom", "custom"
        )
        support.build_empty_case(
            cls.root / "cases" / "sysinternals",
            "sysinternals"
        )

        cls.custom, cls.sysinternals, cls.summary = (
            support.run_all_builders(cls.root)
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_01_builders_emit_empty_documents(self):
        self.assertEqual(self.custom["events"], [])
        self.assertEqual(self.sysinternals["events"], [])

    def test_02_overall_without_observations(self):
        overall = self.summary["overall"]

        self.assertEqual(
            overall["status"],
            "EVIDENCE_BUILT_WITHOUT_OBSERVATIONS"
        )

        self.assertEqual(overall["total_event_count"], 0)

        self.assertEqual(overall["total_analysis_count"], 2)

        self.assertEqual(
            overall["cases_built"],
            ["custom", "sysinternals"]
        )

        self.assertEqual(
            overall["integrity_statuses"],
            {
                "custom": "INVENTORY_MISSING",
                "sysinternals": "INVENTORY_MISSING"
            }
        )

    def test_03_cases_and_collection_are_empty(self):
        for name in ["custom", "sysinternals"]:
            case = self.summary["cases"][name]

            self.assertEqual(
                case["status"], "EVIDENCE_PRESENT"
            )
            self.assertEqual(case["event_count"], 0)

            for directory in case["collection"].values():
                self.assertEqual(
                    directory["status"], "EMPTY"
                )
                self.assertEqual(
                    directory["file_count"], 0
                )

            self.assertTrue(case["limitations"])


class TestSummaryUnreadableEvidence(unittest.TestCase):

    def test_unreadable_evidence_status(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            support.build_empty_case(
                root / "cases" / "custom", "custom"
            )
            support.build_empty_case(
                root / "cases" / "sysinternals",
                "sysinternals"
            )

            output_root = root / "output"

            support.write_text(
                output_root
                / "custom_endpoint_evidence.json",
                "{not valid json"
            )

            summary = support.run_summary(
                root, output_root
            )

            custom = summary["cases"]["custom"]
            sysinternals = summary["cases"][
                "sysinternals"
            ]

            self.assertEqual(
                custom["status"], "EVIDENCE_UNREADABLE"
            )
            self.assertEqual(
                sysinternals["status"],
                "EVIDENCE_NOT_BUILT"
            )

            self.assertTrue(custom["limitations"])
            self.assertTrue(sysinternals["limitations"])

            self.assertEqual(
                summary["overall"]["status"],
                "INCOMPLETE"
            )
            self.assertEqual(
                summary["overall"]["cases_built"], []
            )
            self.assertEqual(
                summary["overall"]["cases_missing"],
                ["custom", "sysinternals"]
            )


class TestSummaryIntegrityIssues(unittest.TestCase):

    def test_partial_integrity_blocks_ready_status(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            support.build_custom_case(
                root / "cases" / "custom"
            )
            support.build_sysinternals_case(
                root / "cases" / "sysinternals"
            )

            support.run_all_builders(root)

            artifact = (
                root
                / "cases/custom/raw/filesystem/experiments"
                / "FG_Run_123_1234/Operation_BlueTrace.txt"
            )

            with artifact.open(
                "a", encoding="utf-8"
            ) as handle:
                handle.write("\ncorrupted")

            summary = support.run_summary(
                root, root / "output"
            )

            custom = summary["cases"]["custom"]

            self.assertEqual(
                custom["status"], "EVIDENCE_PRESENT"
            )
            self.assertEqual(
                custom["integrity"]["status"], "PARTIAL"
            )
            self.assertGreaterEqual(
                custom["integrity"]["mismatch"], 1
            )
            self.assertGreater(
                custom["integrity"]["verified"], 0
            )

            self.assertEqual(
                summary["cases"][
                    "sysinternals"
                ]["integrity"]["status"],
                "VERIFIED"
            )

            self.assertEqual(
                summary["overall"]["status"],
                "EVIDENCE_PRESENT_WITH_INTEGRITY_ISSUES"
            )
            self.assertEqual(
                summary["overall"]["integrity_statuses"],
                {
                    "custom": "PARTIAL",
                    "sysinternals": "VERIFIED"
                }
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
