"""Python and the shared vectors must agree, and accepted output must be a fixed point."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from canon import CanonError, canonicalize
from test_corpus import SharedCorpus  # noqa: F401  (run by unittest.main)

FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "contracts"
VECTORS = FIXTURES / "jcs" / "vectors.json"
STRICT_VECTORS = FIXTURES / "tatarus-canon" / "strict-json-vectors.json"
NUMBER_RULE_VECTORS = FIXTURES / "tatarus-canon" / "number-rule-vectors.json"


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

    def test_tatarus_canon_strict_vectors(self):
        vectors = json.loads(STRICT_VECTORS.read_text())["vectors"]
        self.assertGreaterEqual(len(vectors), 30)
        for vector in vectors:
            raw = bytes.fromhex(vector["input_hex"])
            if vector["accepted"]:
                got = canonicalize(raw)
                self.assertEqual(got.decode("utf-8"), vector["canonical"], vector.get("note", ""))
                self.assertEqual(canonicalize(got), got, vector.get("note", ""))
            else:
                with self.assertRaises(CanonError, msg=vector.get("note", vector["input_hex"])):
                    canonicalize(raw)

    def test_tatarus_canon_number_rule_vectors(self):
        vectors = json.loads(NUMBER_RULE_VECTORS.read_text())["vectors"]
        self.assertGreaterEqual(len(vectors), 40)
        for vector in vectors:
            raw = vector["input"]
            if vector["accepted"]:
                got = canonicalize(raw)
                self.assertEqual(got.decode("utf-8"), vector["canonical"], raw)
                self.assertEqual(canonicalize(got), got, raw)
            else:
                with self.assertRaises(CanonError, msg=raw):
                    canonicalize(raw)

    def test_size_and_node_limits_match_rust_canon(self):
        at_1_mib_minus = b'"' + b"a" * 1_000_006 + b'"'
        self.assertEqual(len(at_1_mib_minus), 1_000_008)
        self.assertEqual(canonicalize(at_1_mib_minus), at_1_mib_minus)

        over_1_mib = b'"' + b"a" * 1_048_575 + b'"'
        self.assertEqual(len(over_1_mib), 1_048_577)
        with self.assertRaises(CanonError):
            canonicalize(over_1_mib)

        array_200k_nodes = "[" + ",".join(["0"] * 199_999) + "]"
        self.assertEqual(canonicalize(array_200k_nodes), array_200k_nodes.encode("utf-8"))

        array_200k_plus_one = "[" + ",".join(["0"] * 200_000) + "]"
        with self.assertRaises(CanonError):
            canonicalize(array_200k_plus_one)

        object_members_under_cap = "[" + ",".join(['{"a":0}'] * 66_666) + "]"
        self.assertEqual(canonicalize(object_members_under_cap), object_members_under_cap.encode("utf-8"))

        object_members_over_cap = "[" + ",".join(['{"a":0}'] * 66_667) + "]"
        with self.assertRaisesRegex(CanonError, "node limit"):
            canonicalize(object_members_over_cap)

        # Node-limit precedence must match Rust tatarus-canon:
        # - object key at node 200,001 hits node limit before reserved/duplicate key checks
        # - malformed scalar token at node 200,001 fails lexing before node limit
        reserved_at_200001 = (
            "[" + ",".join(['{"a":0}'] * 66_666) + ',{"$serde_json::private::Number":0}]'
        )
        with self.assertRaisesRegex(CanonError, "node limit"):
            canonicalize(reserved_at_200001)

        duplicate_at_200001 = (
            "[0," + ",".join(['{"a":0}'] * 66_665) + ',{"a":0,"a":0}]'
        )
        with self.assertRaisesRegex(CanonError, "node limit"):
            canonicalize(duplicate_at_200001)

        syntax_at_200001 = "[" + ",".join(["0"] * 199_999) + ",tru]"
        with self.assertRaises(CanonError) as ctx:
            canonicalize(syntax_at_200001)
        self.assertNotIn("node limit", str(ctx.exception))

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

    def test_malformed_unicode_hex_escapes_are_refused(self):
        # CC-SWARM-046: int(..., 16) accepts signs, spaces, underscores, and non-ASCII digits;
        # RFC 8259 strictly requires 4 ASCII hex digits [0-9A-Fa-f]{4}.
        self.assertEqual(canonicalize(r'"\u0041"'), b'"A"')
        for raw in (
            r'"\u+041"',
            r'"\u-041"',
            r'"\u 041"',
            r'"\u0_41"',
            r'"\u041 "',
            '"\\u\u0660041"',
            r'"\uD83D\u+C00"',
        ):
            with self.subTest(raw=raw), self.assertRaises(CanonError):
                canonicalize(raw)

    def test_crate_number_vectors_and_length_ceiling_cca_053(self):
        from canon import MAX_NUMBER_SPELLING

        crate_vectors_path = (
            Path(__file__).resolve().parents[3]
            / "crates"
            / "tatarus-canon"
            / "tests"
            / "fixtures"
            / "numbers"
            / "vectors.json"
        )
        vectors = json.loads(crate_vectors_path.read_text(encoding="utf-8"))["vectors"]
        self.assertGreaterEqual(len(vectors), 40)
        for vector in vectors:
            raw = vector["input"]
            with self.subTest(raw=raw):
                if vector["accepted"]:
                    got = canonicalize(raw)
                    self.assertEqual(got.decode("utf-8"), vector["canonical"])
                    self.assertEqual(canonicalize(got), got)
                else:
                    with self.assertRaises(CanonError):
                        canonicalize(raw)

        self.assertEqual(MAX_NUMBER_SPELLING, 4096)
        at_4096 = "[1." + "0" * (MAX_NUMBER_SPELLING - 2) + "]"
        self.assertEqual(canonicalize(at_4096), b"[1]")
        at_4096_neg_zero = "[-0." + "0" * (MAX_NUMBER_SPELLING - 3) + "]"
        self.assertEqual(canonicalize(at_4096_neg_zero), b"[0]")
        over_4097 = "[1." + "0" * (MAX_NUMBER_SPELLING - 1) + "]"
        with self.assertRaises(CanonError):
            canonicalize(over_4097)



class UnicodeEscapes(unittest.TestCase):
    """A \\u escape is a backslash, `u` and exactly four ASCII hex digits (CC-SWARM-046)."""

    def test_four_ascii_hex_digits_are_read(self):
        self.assertEqual(canonicalize('["\\u0041"]'), b'["A"]')
        self.assertEqual(canonicalize('["\\u00e9"]'), '["\u00e9"]'.encode("utf-8"))
        self.assertEqual(canonicalize('["\\u00E9"]'), '["\u00e9"]'.encode("utf-8"))

    def test_anything_else_after_u_is_refused(self):
        for escape in [
            "+041",
            " 041",
            "0_41",
            "-041",
            "\u0660\u0660\u0664\u0661",
            "\uff10\uff10\uff14\uff11",
            "004",
            "00g1",
            "0x41",
        ]:
            document = '["\\u' + escape + '"]'
            with self.subTest(escape=escape), self.assertRaises(CanonError):
                canonicalize(document)

    def test_a_malformed_escape_cannot_alias_an_object_key(self):
        with self.assertRaises(CanonError):
            canonicalize('{"\\u+041":1,"B":2}')

    def test_a_malformed_low_surrogate_is_not_taken_for_one(self):
        for low in ["+c00", " c00", "dc_0"]:
            with self.subTest(low=low), self.assertRaises(CanonError):
                canonicalize('["\\ud83d\\u' + low + '"]')

    def test_unpaired_surrogate_str_raises_canon_error(self):
        with self.assertRaises(CanonError):
            canonicalize('"\ud800"')


if __name__ == "__main__":
    unittest.main()
