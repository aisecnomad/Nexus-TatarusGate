"""Replay the shared JCS corpus (contracts/jcs/corpus) against this oracle.

Every implementation runs the same corpus; see corpus/README.md. The
count assertions are the anti-silent-skip guard: the generator writes, in
corpus.counts.json, how many cases each implementation is to accept and
to refuse, and this harness must have taken exactly that many down each
branch.
"""

import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from canon import CanonError, canonicalize

CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "corpus.ndjson"
COUNTS = CORPUS.with_name("corpus.counts.json")
TAG = "python"
# The corpus is append-only, so it never has fewer cases than it had when
# this floor was last raised.
MIN_CASES = 760


def expand(spec):
    return (base64.b64decode(spec["prefix_b64"])
            + base64.b64decode(spec["unit_b64"]) * spec["count"]
            + base64.b64decode(spec["suffix_b64"]))


def error_class(message):
    m = message.lower()
    if "duplicate" in m:
        return "duplicate-key"
    if "surrogate" in m:
        return "lone-surrogate"
    if "depth" in m or "nesting" in m:
        return "depth"
    if "node" in m or "value count" in m:
        return "node-cap"
    if "size limit" in m:
        return "size-cap"
    if "trailing" in m:
        return "trailing-data"
    if "not utf-8" in m or "not valid utf-8" in m:
        return "invalid-utf8"
    if "byte order mark" in m:
        return "bom"
    # A malformed number token is syntax; only the profile's number
    # refusals (magnitude band, faithfulness, caps) are unsafe-number.
    if any(s in m for s in ("magnitude", "finite", "spelling",
                            "plain integer", "canonical spelling", "too long",
                            "exceeds 64 characters")):
        return "unsafe-number"
    return "syntax"


class SharedCorpus(unittest.TestCase):
    def test_shared_corpus(self):
        cases = [json.loads(line) for line in CORPUS.read_text().splitlines()
                 if line.strip()]
        mine = [c for c in cases if TAG in c["applies"]]
        self.assertGreaterEqual(len(mine), MIN_CASES,
                                "corpus shrank or applies tags broke")
        accepted = refused = 0
        for case in mine:
            raw = (expand(case["input_repeat"]) if "input_repeat" in case
                   else base64.b64decode(case["input_b64"]))
            expect = case.get("overrides", {}).get(TAG, case)
            with self.subTest(case=case["id"]):
                if expect["verdict"] == "accept":
                    want = (expand(case["canonical_repeat"])
                            if "canonical_repeat" in case
                            else base64.b64decode(case["canonical_b64"]))
                    got = canonicalize(raw)
                    self.assertEqual(got, want)
                    self.assertEqual(canonicalize(got), got,
                                     "canonical form is not a fixed point")
                    if "sha256" in case:
                        self.assertEqual(
                            hashlib.sha256(got).hexdigest(), case["sha256"])
                    accepted += 1
                else:
                    with self.assertRaises(CanonError) as ctx:
                        canonicalize(raw)
                    self.assertEqual(error_class(str(ctx.exception)),
                                     expect["error_class"])
                    refused += 1
        want = json.loads(COUNTS.read_text())["implementations"][TAG]
        self.assertEqual(want["cases"], want["accept"] + want["refuse"])
        self.assertEqual(
            {"accept": accepted, "refuse": refused},
            {"accept": want["accept"], "refuse": want["refuse"]},
            "cases accepted and refused differ from corpus.counts.json")


if __name__ == "__main__":
    unittest.main()
