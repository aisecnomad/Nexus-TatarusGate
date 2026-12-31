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

    def test_refuses_symlinked_recovery_or_scans_root(self):
        for name in ("backend-recovery.json", "commissioned-scans"):
            with self.subTest(name=name):
                original = self.root / name
                moved = original.rename(self.root / "moved")
                original.symlink_to(moved)
                with self.assertRaises(SystemExit):
                    commissioned_digests.digests(self.root)
                original.unlink()
                moved.rename(original)

    def test_refuses_oversized_file(self):
        with (self.root / "commissioned-scans" / "summary.json").open("wb") as scan:
            scan.truncate(commissioned_digests.MAX_FILE_BYTES + 1)
        with self.assertRaisesRegex(SystemExit, "bounded regular file"):
            commissioned_digests.digests(self.root)

    def test_refuses_hidden_or_option_like_names_before_signing(self):
        for name in (".hidden", "-option"):
            with self.subTest(name=name):
                scan = self.root / "commissioned-scans" / name
                scan.write_bytes(b"{}")
                with self.assertRaisesRegex(SystemExit, "invalid name"):
                    commissioned_digests.digests(self.root)
                scan.unlink()

    def test_refuses_replaced_parent_while_reading_nested_scan(self):
        nested = self.root / "commissioned-scans" / "nested"
        other = self.root / "other"
        other.mkdir()
        (other / "a-scan.json").write_bytes(b"wrong file")
        open_file = os.open

        reads = []
        hash_regular = commissioned_digests._hash_regular

        def record_read(parent, name):
            digest = hash_regular(parent, name)
            if name == "a-scan.json":
                reads.append(digest)
            return digest

        def replace_before_open(path, flags, **kwargs):
            if Path(path).name == "a-scan.json":
                nested.rename(self.root / "previous")
                nested.symlink_to(other)
            return open_file(path, flags, **kwargs)

        with mock.patch("os.open", side_effect=replace_before_open), mock.patch.object(
            commissioned_digests, "_hash_regular", record_read
        ):
            with self.assertRaisesRegex(SystemExit, "directory changed"):
                commissioned_digests.digests(self.root)
        self.assertEqual(reads, [hashlib.sha256(b'{"a":2}').hexdigest()])

    def test_refuses_same_size_replacement_while_hashing(self):
        recovery = self.root / "backend-recovery.json"
        replacement = self.root / "other.json"
        replacement.write_bytes(b"x" * recovery.stat().st_size)
        fdopen = os.fdopen

        def replace_after_open(*args, **kwargs):
            replacement.replace(recovery)
            return fdopen(*args, **kwargs)

        with mock.patch("os.fdopen", side_effect=replace_after_open):
            with self.assertRaisesRegex(SystemExit, "file changed"):
                commissioned_digests.digests(self.root)


if __name__ == "__main__":
    unittest.main()
