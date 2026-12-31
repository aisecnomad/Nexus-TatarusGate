"""Confined hashing and deterministic output tests for tools/ci/commissioned_digests.py."""

import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tools.ci import commissioned_digests


class CommissionedDigestsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "backend-recovery.json").write_bytes(b'{"recovered":true}')
        scans = self.root / "commissioned-scans"
        (scans / "nested").mkdir(parents=True)
        (scans / "summary.json").write_bytes(b'{"z":1}')
        (scans / "nested" / "a-scan.json").write_bytes(b'{"a":2}')

    def test_digests_returns_exact_hashes_in_sorted_order(self):
        got = commissioned_digests.digests(self.root)
        self.assertEqual(
            list(got),
            [
                "backend-recovery.json",
                "commissioned-scans/nested/a-scan.json",
                "commissioned-scans/summary.json",
            ],
        )
        self.assertEqual(
            got["backend-recovery.json"],
            hashlib.sha256(b'{"recovered":true}').hexdigest(),
        )
        self.assertEqual(
            got["commissioned-scans/nested/a-scan.json"],
            hashlib.sha256(b'{"a":2}').hexdigest(),
        )
        buffer = io.StringIO()
        with mock.patch("sys.argv", ["commissioned_digests.py", str(self.root)]), mock.patch(
            "sys.stdout", buffer
        ):
            commissioned_digests.main()
        rendered = buffer.getvalue().strip()
        self.assertEqual(rendered, json.dumps(got, separators=(",", ":"), sort_keys=True))

    def test_refuses_missing_recovery_or_summary(self):
        (self.root / "backend-recovery.json").unlink()
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)
        (self.root / "backend-recovery.json").write_bytes(b"{}")
        (self.root / "commissioned-scans" / "summary.json").unlink()
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)

    def test_refuses_symlinked_file_or_directory(self):
        outside = self.root / "outside.txt"
        outside.write_bytes(b"secret")
        (self.root / "commissioned-scans" / "link.json").symlink_to(outside)
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)
        (self.root / "commissioned-scans" / "link.json").unlink()

        outside_dir = self.root / "outside-dir"
        outside_dir.mkdir()
        (outside_dir / "x.json").write_bytes(b"{}")
        (self.root / "commissioned-scans" / "linked-dir").symlink_to(outside_dir)
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)

    def test_refuses_oversized_file(self):
        with mock.patch.object(commissioned_digests, "MAX_FILE_BYTES", 4):
            with self.assertRaisesRegex(SystemExit, "bounded regular file"):
                commissioned_digests.digests(self.root)

    def test_nested_scan_reads_use_the_open_directory(self):
        scans = self.root / "commissioned-scans"
        original = scans / "nested"
        replacement = self.root / "other"
        replacement.mkdir()
        (replacement / "a-scan.json").write_bytes(b"unrelated")
        hash_regular = commissioned_digests._hash_regular

        def move_before_read(parent, name):
            if name == "a-scan.json":
                original.rename(self.root / "moved")
                original.symlink_to(replacement)
            return hash_regular(parent, name)

        with mock.patch.object(commissioned_digests, "_hash_regular", move_before_read):
            found = commissioned_digests.digests(self.root)
        self.assertEqual(found["commissioned-scans/nested/a-scan.json"],
                         hashlib.sha256(b'{"a":2}').hexdigest())

    def test_refuses_fifo_without_blocking(self):
        fifo = self.root / "commissioned-scans" / "pipe.json"
        os.mkfifo(fifo)
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)


if __name__ == "__main__":
    unittest.main()
