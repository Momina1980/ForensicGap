import tempfile
import unittest
from pathlib import Path

from endpoint_parser.parsers.case1_artifacts_parser import (
    resolve_manifest_entry,
    resolve_manifest_path,
    resolve_manifest_path_details
)


class TestManifestPathResolution(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _write(self, relative, content="x\n"):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_unique_filename_match(self):
        expected = self._write("only/Unique.txt")

        result = resolve_manifest_path_details(
            self.root, "Unique.txt"
        )

        self.assertEqual(result["status"], "resolved")
        self.assertEqual(result["resolved_path"], expected.resolve())
        self.assertEqual(result["candidates"], [])
        self.assertEqual(
            resolve_manifest_path(self.root, "Unique.txt"),
            expected.resolve()
        )

    def test_ambiguous_filename_match_is_rejected(self):
        path_a = self._write("a/Duplicate.txt")
        path_b = self._write("b/Duplicate.txt")

        result = resolve_manifest_path_details(
            self.root, "Duplicate.txt"
        )

        self.assertEqual(result["status"], "ambiguous_match")
        self.assertIsNone(result["resolved_path"])
        self.assertEqual(len(result["candidates"]), 2)
        self.assertIn(str(path_a.resolve()), result["candidates"])
        self.assertIn(str(path_b.resolve()), result["candidates"])
        self.assertIsNone(
            resolve_manifest_path(self.root, "Duplicate.txt")
        )

    def test_unmatched_filename(self):
        result = resolve_manifest_path_details(
            self.root, "Missing.txt"
        )

        self.assertEqual(result["status"], "unmatched")
        self.assertIsNone(result["resolved_path"])
        self.assertEqual(result["candidates"], [])
        self.assertIsNone(resolve_manifest_path(self.root, "Missing.txt"))

    def test_direct_path_priority_over_duplicate_basename(self):
        direct = self._write("a/Direct.txt")
        self._write("b/Direct.txt")

        result = resolve_manifest_path_details(
            self.root, "a/Direct.txt"
        )

        self.assertEqual(result["status"], "resolved")
        self.assertEqual(result["resolved_path"], direct.resolve())

    def test_suffix_match_ambiguous_when_multiple(self):
        path_a = self._write("a/b/Suffix.txt")
        path_b = self._write("c/b/Suffix.txt")

        result = resolve_manifest_path_details(
            self.root, "b/Suffix.txt"
        )

        self.assertEqual(result["status"], "ambiguous_match")
        self.assertIsNone(result["resolved_path"])
        self.assertEqual(len(result["candidates"]), 2)

    def test_resolve_manifest_entry_ambiguous(self):
        path_a = self._write("a/AmbiguousEntry.txt")
        path_b = self._write("b/AmbiguousEntry.txt")

        resolved, status, label = resolve_manifest_entry(
            self.root, "AmbiguousEntry.txt", {}
        )

        self.assertIsNone(resolved)
        self.assertEqual(status, "ambiguous_match")
        self.assertIsNone(label)

    def test_resolve_manifest_entry_unique(self):
        expected = self._write("only/Entry.txt")

        resolved, status, label = resolve_manifest_entry(
            self.root, "Entry.txt", {}
        )

        self.assertEqual(resolved, expected.resolve())
        self.assertEqual(status, "resolved_path")
        self.assertIsNone(label)


if __name__ == "__main__":
    unittest.main(verbosity=2)
