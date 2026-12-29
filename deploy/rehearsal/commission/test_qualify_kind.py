"""Offline checks for the test-environment qualification driver."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_kind  # noqa: E402


class StoreSnapshot(unittest.TestCase):
    def test_parse_store_accepts_a_checksummed_snapshot(self):
        payload = json.dumps(
            {"records": {"sample-1": {"notes": []}}, "journal": [], "next_note": 1},
            separators=(",", ":"),
        ).encode()
        parsed = qualify_kind.parse_store(hashlib.sha256(payload).digest() + payload)
        self.assertEqual(parsed["record_ids"], ["sample-1"])
        self.assertEqual(parsed["journal_entries"], 0)
        self.assertEqual(parsed["notes"], {"sample-1": 0})

    def test_parse_store_refuses_a_changed_checksum(self):
        payload = b'{"records":{},"journal":[],"next_note":1}'
        with self.assertRaisesRegex(ValueError, "checksum"):
            qualify_kind.parse_store(b"\x00" * 32 + payload)

    def test_read_bounded_refuses_symlinks_and_oversized_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.write_bytes(b"12345")
            link = root / "link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                qualify_kind.read_bounded(link, 16)
            with self.assertRaisesRegex(ValueError, "exceeds"):
                qualify_kind.read_bounded(target, 4)
            self.assertEqual(qualify_kind.read_bounded(target, 5), b"12345")


if __name__ == "__main__":
    unittest.main()
