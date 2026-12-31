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

    def test_refuses_fifo_without_blocking(self):
        fifo = self.root / "commissioned-scans" / "pipe.json"
        os.mkfifo(fifo)
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)

    def test_refuses_symlinked_root_and_hardlinked_files(self):
        root_link = self.root.parent / (self.root.name + "-link")
        root_link.symlink_to(self.root)
        self.addCleanup(root_link.unlink, missing_ok=True)
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(root_link)

        alias = self.root / "alias.json"
        os.link(self.root / "commissioned-scans" / "summary.json", alias)
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)

    def test_refuses_excessive_nesting_and_file_count(self):
        deep = self.root / "commissioned-scans"
        for i in range(commissioned_digests.MAX_SCAN_DEPTH + 2):
            deep = deep / f"d{i}"
        deep.mkdir(parents=True)
        (deep / "leaf.json").write_bytes(b"{}")
        with self.assertRaises(SystemExit):
            commissioned_digests.digests(self.root)

        with mock.patch.object(commissioned_digests, "MAX_SCAN_FILES", 2):
            # Remove deep subtree first so file count cap is what triggers.
            (deep / "leaf.json").unlink()
            cur = deep
            while cur != self.root / "commissioned-scans":
                cur.rmdir()
                cur = cur.parent
            with self.assertRaises(SystemExit):
                commissioned_digests.digests(self.root)


if __name__ == "__main__":
    unittest.main()
