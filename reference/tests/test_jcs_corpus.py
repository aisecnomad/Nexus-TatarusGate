"""Replay the shared JCS corpus (contracts/jcs/corpus) through the reference gateway.

Every implementation of the canonical wire profile runs the same corpus; see
contracts/jcs/corpus/README.md. The reference reads requests with
`protocol.parse` and writes canonical bytes with `rfc8785.dumps`, so that pair
is what the corpus is replayed through. Where the reference is declared to
differ, the difference is an `overrides.reference` entry in the corpus, worked
out by the generator from the input, and never a special case here.

The reference gives one reason, `invalid_json`, for every refusal that is not
about size, depth or node count. The corpus classes other than `size-cap`,
`depth` and `node-cap` are therefore one class to this harness.

The count assertions are the anti-silent-skip guard: the generator writes, in
corpus.counts.json, how many cases each implementation is to accept and to
refuse, and this harness must have taken exactly that many down each branch.
"""

import base64
import hashlib
import json
import unittest
from pathlib import Path

import rfc8785

from tatarusgate import protocol
from tatarusgate.protocol import Refusal

CORPUS_DIR = Path(__file__).resolve().parents[2] / "contracts" / "jcs" / "corpus"
TAG = "reference"
# The corpus is append-only, so it never has fewer cases than it had when this
# floor was last raised.
MIN_CASES = 770

# What the reference answers for each corpus class it tells apart.
REASONS = {
    "size-cap": (413, "size_limit"),
    "depth": (413, "depth_limit"),
    "node-cap": (413, "node_limit"),
}
EVERY_OTHER_CLASS = (400, "invalid_json")


def expand(spec):
    return (
        base64.b64decode(spec["prefix_b64"])
        + base64.b64decode(spec["unit_b64"]) * spec["count"]
        + base64.b64decode(spec["suffix_b64"])
    )


class SharedCorpus(unittest.TestCase):
    def test_the_reference_gives_the_corpus_verdict_for_every_case(self):
        lines = (CORPUS_DIR / "corpus.ndjson").read_text(encoding="utf-8").splitlines()
        mine = [case for case in map(json.loads, filter(str.strip, lines)) if TAG in case["applies"]]
        self.assertGreaterEqual(len(mine), MIN_CASES, "corpus shrank or applies tags broke")
        accepted = refused = 0
        for case in mine:
            raw = expand(case["input_repeat"]) if "input_repeat" in case else base64.b64decode(case["input_b64"])
            expect = case.get("overrides", {}).get(TAG, case)
            with self.subTest(case=case["id"]):
                if expect["verdict"] == "accept":
                    want = (
                        expand(case["canonical_repeat"])
                        if "canonical_repeat" in case
                        else base64.b64decode(case["canonical_b64"])
                    )
                    got = rfc8785.dumps(protocol.parse(raw))
                    self.assertEqual(got, want)
                    self.assertEqual(rfc8785.dumps(protocol.parse(got)), got, "canonical form is not a fixed point")
                    if "sha256" in case:
                        self.assertEqual(hashlib.sha256(got).hexdigest(), case["sha256"])
                    accepted += 1
                else:
                    with self.assertRaises(Refusal) as caught:
                        protocol.parse(raw)
                    self.assertEqual(
                        (caught.exception.status, caught.exception.reason),
                        REASONS.get(expect["error_class"], EVERY_OTHER_CLASS),
                    )
                    refused += 1
        want = json.loads((CORPUS_DIR / "corpus.counts.json").read_text(encoding="utf-8"))["implementations"][TAG]
        self.assertEqual(want["cases"], want["accept"] + want["refuse"])
        self.assertEqual(
            {"accept": accepted, "refuse": refused},
            {"accept": want["accept"], "refuse": want["refuse"]},
            "cases accepted and refused differ from corpus.counts.json",
        )

    def test_the_declared_differences_are_the_depth_limit_and_the_order_of_checks(self):
        # The generator states the reference's differences from the input alone. This pins
        # what kind they are, so a new kind cannot arrive as data without a change here.
        lines = (CORPUS_DIR / "corpus.ndjson").read_text(encoding="utf-8").splitlines()
        kinds = set()
        for case in map(json.loads, filter(str.strip, lines)):
            override = case.get("overrides", {}).get(TAG)
            if override is not None:
                self.assertEqual(override["verdict"], "refuse", case["id"])
                kinds.add((case["error_class"], override["error_class"]))
        self.assertEqual(
            kinds,
            {
                (None, "depth"),          # read by the kernel, deeper than the reference's 32
                ("syntax", "depth"),      # not JSON, and deeper than 32: depth is judged first
                ("node-cap", "syntax"),   # over the node cap and not JSON: read whole, then counted
            },
        )
        self.assertEqual(protocol.MAX_DEPTH, 32)


class NodeLimit(unittest.TestCase):
    def refused(self, raw):
        with self.assertRaises(Refusal) as caught:
            protocol.parse(raw)
        return caught.exception.status, caught.exception.reason

    def test_values_and_member_names_each_count_once(self):
        limit = protocol.MAX_NODES
        # One array and limit - 1 scalars.
        self.assertEqual(len(protocol.parse(b"[" + b"0," * (limit - 2) + b"0]")), limit - 1)
        self.assertEqual(self.refused(b"[" + b"0," * (limit - 1) + b"0]"), (413, "node_limit"))
        # An object is one node, its member name one and its value one.
        objects = (limit - 2) // 3
        at_limit = b"[" + b'{"a":0},' * objects + b"0]"
        self.assertEqual(1 + 3 * objects + 1, limit)
        self.assertEqual(len(protocol.parse(at_limit)), objects + 1)
        self.assertEqual(self.refused(b"[" + b'{"a":0},' * objects + b"0,0]"), (413, "node_limit"))

    def test_the_count_is_made_only_of_a_document_that_was_read(self):
        over = b"[" + b"0," * protocol.MAX_NODES + b"0"
        self.assertEqual(self.refused(over), (400, "invalid_json"))


class ReservedMemberName(unittest.TestCase):
    def test_the_reserved_member_name_is_refused_at_any_depth(self):
        for raw in (
            b'{"$serde_json::private::Number":"1"}',
            b'[{"a":{"$serde_json::private::Number":"1e999","b":2}}]',
            b'{"\\u0024serde_json::private::Number":"1"}',
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(Refusal) as caught:
                    protocol.parse(raw)
                self.assertEqual((caught.exception.status, caught.exception.reason), (400, "invalid_json"))

    def test_the_same_text_as_a_value_is_data(self):
        self.assertEqual(protocol.parse(b'["$serde_json::private::Number"]'), [protocol.RESERVED_MEMBER_NAME])


if __name__ == "__main__":
    unittest.main()
