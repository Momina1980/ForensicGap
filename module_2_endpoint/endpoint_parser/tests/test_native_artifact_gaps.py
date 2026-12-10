import csv
import tempfile
import unittest
from pathlib import Path

from endpoint_parser.parsers import common
from endpoint_parser.parsers import evtx_parser
from endpoint_parser.parsers import prefetch_amcache_parser
from endpoint_parser.parsers import registry_parser


class TestNativeArtifactGaps(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _write(self, relative, content=b""):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def test_evtx_parser_ignores_native_evtx(self):
        self._write("raw/evtx/System.evtx", b"native-evtx-bytes")

        events = evtx_parser.parse_all(self.root)

        self.assertEqual(events, [])

    def test_evtx_parse_file_returns_empty_for_evtx(self):
        evtx = self._write("raw/evtx/Security.evtx", b"native-evtx-bytes")

        events = evtx_parser.parse_file(
            evtx, self.root, "TEST", None
        )

        self.assertEqual(events, [])

    def test_registry_parser_ignores_native_hiv(self):
        self._write("raw/registry/HKCU.hiv", b"regf native hive bytes")

        events = registry_parser.parse_all(self.root)

        self.assertEqual(events, [])

    def test_registry_parse_file_returns_empty_for_hiv(self):
        hiv = self._write("raw/registry/SYSTEM.hiv", b"native-hive-bytes")

        events = registry_parser.parse_file(
            hiv, self.root, "TEST", None
        )

        self.assertEqual(events, [])

    def test_prefetch_amcache_parser_ignores_native_pf_and_hve(self):
        self._write(
            "raw/filesystem/7Z.EXE-7FE1DBBC.pf",
            b"native-prefetch-bytes"
        )
        self._write(
            "raw/filesystem/Amcache.hve",
            b"native-amcache-hive-bytes"
        )

        events = prefetch_amcache_parser.parse_all(self.root)

        self.assertEqual(events, [])

    def test_prefetch_amcache_parse_file_returns_empty_for_native(self):
        pf = self._write(
            "raw/filesystem/BGINFO.EXE-7A859B68.pf",
            b"native-prefetch-bytes"
        )
        hve = self._write(
            "raw/filesystem/Amcache.hve",
            b"native-amcache-hive-bytes"
        )

        self.assertEqual(
            prefetch_amcache_parser.parse_file(
                pf, self.root, "TEST", None
            ),
            []
        )
        self.assertEqual(
            prefetch_amcache_parser.parse_file(
                hve, self.root, "TEST", None
            ),
            []
        )

    def test_prefetch_amcache_parser_still_parses_csv_exports(self):
        amcache_csv = self._write(
            "exports/amcache/amcache_unassociated.csv",
            (
                "EntryType,ProgramId,Name,FullPath,SHA1,SHA256,"
                "Version,LinkDate\r\n"
                "File,{abc},SysInternals.exe,"
                r"C:\Users\test\SysInternals.exe,"
                + common.SYS_SHA1 + ",,2.0.0.1,2020-11-18 19:09:04\r\n"
            ).encode("utf-8")
        )

        events = prefetch_amcache_parser.parse_all(self.root)

        self.assertGreaterEqual(len(events), 1)

        amcache_events = [
            event for event in events
            if event["action"] == "amcache_entry_observed"
        ]

        self.assertGreaterEqual(len(amcache_events), 1)
        self.assertEqual(
            amcache_events[0]["details"]["sha1"],
            common.SYS_SHA1
        )
        self.assertEqual(
            amcache_events[0]["source_file"],
            common.source_relative(self.root, amcache_csv)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
