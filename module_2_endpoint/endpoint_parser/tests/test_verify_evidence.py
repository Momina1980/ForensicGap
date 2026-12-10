import csv
import hashlib
import tempfile
import unittest
from pathlib import Path

from endpoint_parser.verify_evidence import verify_case
from endpoint_parser.utils.evidence_utils import calculate_sha256


class TestVerifyEvidence(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _write_inventory_and_file(self, entries):
        inventory = self.root / "Evidence_SHA256_Inventory.csv"

        with inventory.open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(
                file, fieldnames=["File", "SHA256", "SizeBytes"]
            )
            writer.writeheader()

            for relative, content in entries.items():
                path = self.root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")

                writer.writerow({
                    "File": relative,
                    "SHA256": calculate_sha256(path),
                    "SizeBytes": str(path.stat().st_size)
                })

        return inventory

    def test_all_verified_reports_verified(self):
        self._write_inventory_and_file({
            "evidence/a.txt": "verified content a\n",
            "evidence/b.txt": "verified content b\n"
        })

        result = verify_case("custom", self.root)

        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["total_files"], 2)
        self.assertEqual(result["verified_files"], 2)
        self.assertEqual(result["failed_files"], 0)
        self.assertTrue(all(
            file_result["status"] == "VERIFIED"
            for file_result in result["files"]
        ))

    def test_hash_mismatch_reports_failed(self):
        path = self.root / "evidence" / "mismatch.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("actual content\n", encoding="utf-8")

        inventory = self.root / "Evidence_SHA256_Inventory.csv"
        with inventory.open(
            "w", encoding="utf-8-sig", newline=""
        ) as file:
            writer = csv.DictWriter(
                file, fieldnames=["File", "SHA256", "SizeBytes"]
            )
            writer.writeheader()
            writer.writerow({
                "File": "evidence/mismatch.txt",
                "SHA256": "0" * 64,
                "SizeBytes": str(path.stat().st_size)
            })

        result = verify_case("custom", self.root)

        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["total_files"], 1)
        self.assertEqual(result["verified_files"], 0)
        self.assertEqual(result["failed_files"], 1)

        file_result = result["files"][0]
        self.assertEqual(file_result["status"], "MISMATCH")
        self.assertNotEqual(
            file_result["actual_sha256"],
            file_result["expected_sha256"]
        )

    def test_missing_file_reports_failed(self):
        inventory = self.root / "Evidence_SHA256_Inventory.csv"
        with inventory.open(
            "w", encoding="utf-8-sig", newline=""
        ) as file:
            writer = csv.DictWriter(
                file, fieldnames=["File", "SHA256", "SizeBytes"]
            )
            writer.writeheader()
            writer.writerow({
                "File": "evidence/missing.txt",
                "SHA256": hashlib.sha256(b"missing\n").hexdigest(),
                "SizeBytes": "9"
            })

        result = verify_case("custom", self.root)

        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["failed_files"], 1)

        file_result = result["files"][0]
        self.assertEqual(file_result["status"], "MISSING")
        self.assertIsNone(file_result["actual_sha256"])

    def test_invalid_path_reports_failed(self):
        inventory = self.root / "Evidence_SHA256_Inventory.csv"
        with inventory.open(
            "w", encoding="utf-8-sig", newline=""
        ) as file:
            writer = csv.DictWriter(
                file, fieldnames=["File", "SHA256", "SizeBytes"]
            )
            writer.writeheader()
            writer.writerow({
                "File": "../outside.txt",
                "SHA256": hashlib.sha256(b"outside\n").hexdigest(),
                "SizeBytes": "9"
            })

        result = verify_case("custom", self.root)

        self.assertEqual(result["status"], "FAILED")
        file_result = result["files"][0]
        self.assertEqual(file_result["status"], "INVALID_PATH")

    def test_inventory_missing_reports_inventory_missing(self):
        result = verify_case("custom", self.root)

        self.assertEqual(result["status"], "INVENTORY_MISSING")
        self.assertEqual(result["total_files"], 0)
        self.assertEqual(result["files"], [])

    def test_empty_inventory_reports_empty(self):
        self.root.joinpath(
            "Evidence_SHA256_Inventory.csv"
        ).write_text(
            "File,SHA256,SizeBytes\r\n", encoding="utf-8-sig"
        )

        result = verify_case("custom", self.root)

        self.assertEqual(result["status"], "EMPTY")
        self.assertEqual(result["total_files"], 0)
        self.assertEqual(result["failed_files"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
