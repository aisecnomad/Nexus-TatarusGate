"""Replay the Rust canonicalisation vectors through the reference wire profile (CR-18).

``tests/fixtures/conformance/canonical/vectors.json`` is written by
``crates/tatarus-canon/tests/canonical_vectors.rs`` and is the oracle. The
reference's ``protocol.parse`` plus ``rfc8785.dumps`` is a consumer: on every
document it must refuse where Rust refuses and write Rust's bytes where Rust
accepts. Two limits differ by design and are asserted as such below: the
reference reads at most 32 levels where Rust's default is 64, and it has no
value-count limit.
"""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

import rfc8785

from tatarusgate.protocol import MAX_DEPTH, Refusal, parse

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "conformance" / "canonical"

# The reference's refusal for each kind the Rust reader reports. The reference
# tells size and depth apart from everything else; the rest is one reason.
REFUSAL_BY_KIND = {
    "too_large": (413, "size_limit"),
    "too_deep": (413, "depth_limit"),
    "byte_order_mark": (400, "invalid_json"),
    "invalid_utf8": (400, "invalid_json"),
    "duplicate_key": (400, "invalid_json"),
    "number_out_of_range": (400, "invalid_json"),
    "syntax": (400, "invalid_json"),
    "trailing_data": (400, "invalid_json"),
}


def _vectors() -> list[dict]:
    raw = (FIXTURES / "vectors.json").read_bytes()
    manifest = (FIXTURES / "SHA256SUMS").read_text(encoding="utf-8")
    if manifest != hashlib.sha256(raw).hexdigest() + "  vectors.json\n":
        raise AssertionError("SHA256SUMS does not match vectors.json")
    document = json.loads(raw)
    vectors = document["vectors"]
    if len(vectors) != 105:
        raise AssertionError("a vector was added or removed: update this count")
    return vectors


def _depth(data: bytes) -> int:
    """How deep the document nests, counting structure and nothing inside a string."""
    depth = deepest = 0
    in_string = escaped = False
    for byte in data:
        if escaped:
            escaped = False
        elif in_string:
            if byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            deepest = max(deepest, depth)
        elif byte in (0x7D, 0x5D):
            depth -= 1
    return deepest


def _read(data: bytes, limits: dict) -> bytes:
    """The reference's reading of a vector under the Rust reader's size limit.

    The reference's ``parse`` has fixed limits (1 MiB, 32 levels) rather than
    per-call ones, so the vector's byte limit is applied here before it. Its
    depth limit and its missing node limit are the reference's own and are
    asserted, not emulated.
    """
    if len(data) > limits["max_bytes"]:
        raise Refusal(413, "size_limit")
    return rfc8785.dumps(parse(data))


class CanonicalVectors(unittest.TestCase):
    def test_every_vector_is_decided_as_rust_decided_it(self) -> None:
        failures = []
        for vector in _vectors():
            data = bytes.fromhex(vector["input_hex"])
            limits = vector["limits"]
            # The reference's profile is stricter in two places, by design.
            if vector["category"] == "nodes":
                continue  # no value-count limit: see test_the_reference_has_no_node_limit
            if vector["accepted"] and _depth(data) >= MAX_DEPTH:
                continue  # 32 levels, not 64: see test_the_reference_reads_half_the_depth
            try:
                canonical = _read(data, limits)
            except Refusal as refusal:
                if vector["accepted"]:
                    failures.append(f"{vector['id']}: refused ({refusal.reason}) where Rust accepts: {vector['note']}")
                else:
                    expected = REFUSAL_BY_KIND[vector["refusal"]]
                    if vector["category"] == "depth" and (refusal.status, refusal.reason) == (413, "depth_limit"):
                        continue  # refused earlier than Rust, for depth: still a refusal
                    if (refusal.status, refusal.reason) != expected:
                        failures.append(f"{vector['id']}: refused with {refusal.reason}, Rust kind {vector['refusal']} maps to {expected[1]}")
                continue
            if not vector["accepted"]:
                failures.append(f"{vector['id']}: accepted ({canonical!r}) where Rust refuses with {vector['refusal']}: {vector['note']}")
                continue
            if canonical.hex() != vector["canonical_hex"]:
                failures.append(f"{vector['id']}: wrote {canonical!r}, Rust wrote {vector['canonical']!r}")
                continue
            self.assertEqual(hashlib.sha256(canonical).hexdigest(), vector["sha256"], vector["id"])
            self.assertEqual(canonical.decode("utf-8"), vector["canonical"], vector["id"])
            # The canonical bytes are a fixed point of the reader.
            self.assertEqual(_read(canonical, limits), canonical, vector["id"])
        self.assertEqual(failures, [])

    def test_the_rewrites_the_vectors_pin_are_the_ones_the_reference_makes(self) -> None:
        by_id = {vector["id"]: vector for vector in _vectors()}
        for vector_id, expected in (
            ("float-one-point-zero", b"[1]"),
            ("neg-zero-fraction", b"[0]"),
            ("exp-ten-pow-21", b"[1e+21]"),
            ("float-ten-millionth", b"[1e-7]"),
            ("exp-two-pow-70", b"[1.1805916207174113e+21]"),
        ):
            with self.subTest(vector_id):
                vector = by_id[vector_id]
                self.assertTrue(vector["accepted"])
                self.assertEqual(bytes.fromhex(vector["canonical_hex"]), expected)
                self.assertEqual(_read(bytes.fromhex(vector["input_hex"]), vector["limits"]), expected)
        for vector_id in ("int-two-pow-53", "int-two-pow-53-with-fraction", "exp-ten-pow-17", "int-ten-pow-21-plain", "exp-lossy-mantissa"):
            with self.subTest(vector_id):
                vector = by_id[vector_id]
                self.assertFalse(vector["accepted"])
                with self.assertRaises(Refusal) as caught:
                    _read(bytes.fromhex(vector["input_hex"]), vector["limits"])
                self.assertEqual((caught.exception.status, caught.exception.reason), (400, "invalid_json"))

    def test_the_reference_reads_half_the_depth(self) -> None:
        # Rust reads 64 levels by default; the reference stops at 32. Every
        # depth vector Rust accepts at its limit is refused here, and every one
        # Rust refuses is refused here too: the reference is the stricter
        # reader and never accepts what Rust refuses.
        self.assertEqual(MAX_DEPTH, 32)
        depth_vectors = [vector for vector in _vectors() if vector["category"] == "depth"]
        self.assertGreaterEqual(len(depth_vectors), 5)
        refused_at_rust_limit = 0
        for vector in depth_vectors:
            data = bytes.fromhex(vector["input_hex"])
            if _depth(data) < MAX_DEPTH:
                self.assertEqual(_read(data, vector["limits"]).hex(), vector["canonical_hex"], vector["id"])
                continue
            with self.assertRaises(Refusal, msg=vector["id"]) as caught:
                _read(data, vector["limits"])
            self.assertEqual((caught.exception.status, caught.exception.reason), (413, "depth_limit"), vector["id"])
            refused_at_rust_limit += vector["accepted"]
        self.assertGreaterEqual(refused_at_rust_limit, 2, "the 64-level vectors Rust accepts are refused here")

    def test_the_reference_has_no_node_limit(self) -> None:
        # Rust refuses a document with more values than `max_nodes`; the
        # reference has no such limit and reads every node vector. The
        # accepted ones must still be written as Rust writes them.
        node_vectors = [vector for vector in _vectors() if vector["category"] == "nodes"]
        self.assertGreaterEqual(len(node_vectors), 4)
        for vector in node_vectors:
            data = bytes.fromhex(vector["input_hex"])
            canonical = rfc8785.dumps(parse(data))
            if vector["accepted"]:
                self.assertEqual(canonical.hex(), vector["canonical_hex"], vector["id"])
            else:
                self.assertEqual(vector["refusal"], "too_many_nodes", vector["id"])


if __name__ == "__main__":
    unittest.main()
