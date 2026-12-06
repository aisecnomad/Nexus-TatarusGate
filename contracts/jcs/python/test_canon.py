"""Python and the shared vectors must agree, and accepted output must be a fixed point."""

import json
import unittest
from pathlib import Path

from canon import CanonError, canonicalize

VECTORS = (
    Path(__file__).resolve().parents[3]
    / "tests"
    / "fixtures"
    / "contracts"
    / "jcs"
    / "vectors.json"
)


class RuleR(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        document = json.loads(VECTORS.read_text())
        cls.vectors = document["vectors"]
        if len(cls.vectors) < 40:
            raise AssertionError("expected the shared vector file")

    def test_every_vector(self):
        for vector in self.vectors:
            raw = vector["input"]
            if vector["accepted"]:
                got = canonicalize(raw)
                self.assertEqual(got.decode("utf-8"), vector["canonical"], vector["input"])
                again = canonicalize(got)
                self.assertEqual(again, got, vector["input"])
            else:
                with self.assertRaises(CanonError, msg=vector["input"]):
                    canonicalize(raw)

    def test_invalid_utf8_is_refused(self):
        # The shared JSON file cannot carry these inputs. They are raw bytes.
        for raw in (b'["\xff"]', b'["\xc0\xaf"]'):
            with self.assertRaises(CanonError):
                canonicalize(raw)

    def test_negative_zero_is_unsigned_zero(self):
        self.assertEqual(canonicalize("[-0]"), b"[0]")
        self.assertEqual(canonicalize("[-0.0]"), b"[0]")

    def test_non_ascii_digits_are_refused(self):
        for raw in ("٠", "١", "[1٠]", "[1.٠]", "[1e٠]", "[1e+٠]", "[²]", "[१]"):
            with self.subTest(raw=raw), self.assertRaises(CanonError):
                canonicalize(raw)


if __name__ == "__main__":
    unittest.main()
