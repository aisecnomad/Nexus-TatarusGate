"""Offline checks for the test-environment qualification driver."""

import hashlib
import json
import unittest

import qualify_kind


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


if __name__ == "__main__":
    unittest.main()
