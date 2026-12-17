"""Refuse incomplete or malformed journal inventories before claiming a drain."""

import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("container_rehearsal", Path(__file__).with_name("run-containers.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class JournalSnapshotTests(unittest.TestCase):
    def test_only_the_current_generation_defines_the_backlog(self):
        data = (b"0000000002-00000000000000000001.log 160\n"
                b"0000000003-00000000000000000001.log 0\n")
        self.assertEqual(module.journal_snapshot(data), {"generation": 3, "segments": 1, "bytes": 0})

    def test_an_empty_tail_cannot_hide_other_current_records(self):
        data = (b"0000000003-00000000000000000001.log 160\n"
                b"0000000003-00000000000000000003.log 0\n")
        self.assertEqual(module.journal_snapshot(data)["bytes"], 160)

    def test_missing_duplicate_malformed_and_partial_inventories_are_refused(self):
        for data in (b"", b"bad.log 0\n", b"0000000003-00000000000000000002.log 0\n",
                     b"0000000003-00000000000000000001.log 0\n" * 2):
            with self.subTest(data=data), self.assertRaises(ValueError):
                module.journal_snapshot(data)


if __name__ == "__main__":
    unittest.main()
