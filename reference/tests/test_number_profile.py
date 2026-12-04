"""The V9 wire profile must read its own canonical output."""

import unittest

import rfc8785

from tatarusgate.protocol import Refusal, parse, rpc


class NumberProfile(unittest.TestCase):
    def test_canonical_readback(self):
        cases = {
            b"9007199254740991": b"9007199254740991",
            b"-9007199254740991": b"-9007199254740991",
            b"0.10000000000000001": b"0.1",
            b"-0.0": b"0",
            b"1e-400": b"0",
            b"5e-324": b"5e-324",
            b"10.00E20": b"1e+21",
            b"-1E21": b"-1e+21",
            b"1." + b"0" * 59 + b"e30": b"1e+30",
            b"1.7976931348623157e308": b"1.7976931348623157e+308",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                document = b'{"v":[' + raw + b']}'
                canonical = rfc8785.dumps(parse(document))
                self.assertEqual(canonical, b'{"v":[' + expected + b']}')
                self.assertEqual(rfc8785.dumps(parse(canonical)), canonical)

    def test_refuse_ambiguous_or_unverifiable_numbers(self):
        for raw in (b"9007199254740992", b"-9007199254740992.0", b"9.007199254740992E15",
                    b"9007199254740993.0", b"1e17", b"-1e20", b"999999999999999900000.0",
                    b"999999999999999999999.0", b"1000000000000000000000",
                    b"1.23456789012345678e30", b"1." + b"0" * 60 + b"e30", b"1e400"):
            with self.subTest(raw=raw):
                with self.assertRaises(Refusal) as refusal:
                    parse(b'{"v":[' + raw + b']}')
                self.assertEqual((refusal.exception.status, refusal.exception.reason), (400, "invalid_json"))

    def test_rpc_keeps_id_type_and_rejects_invalid_numbers_before_admission(self):
        template = b'{"jsonrpc":"2.0","method":"tools/list","id":%s}'
        self.assertIs(type(rpc(template % b"17", {})["id"]), int)
        for raw, reason in ((b"17.0", "invalid_rpc"), (b"1e17", "invalid_json")):
            with self.subTest(raw=raw):
                with self.assertRaises(Refusal) as refusal:
                    rpc(template % raw, {})
                self.assertEqual((refusal.exception.status, refusal.exception.reason), (400, reason))
