#!/usr/bin/env python3
"""Writes the known-answer vectors of tatarus-merkle to standard output.

The vectors are for Merkle trees over SHA-256 as RFC 9162 section 2.1 defines
them (the tree of RFC 6962): roots, inclusion proofs and consistency proofs of
trees whose leaf i holds the data b"leaf " + str(i).encode("ascii").

This file shares no code with the crate and uses only the Python standard
library. It builds every proof from the recursive definitions of the RFC (MTH,
PATH, PROOF and SUBPROOF). Before it prints anything it checks every vector
with the verification algorithms of RFC 9162 section 2.1.3.2 and section
2.1.4.2, written out below with their bit shifts, so two different readings of
the RFC have to agree. Any disagreement prints the reason on standard error,
prints nothing on standard output and exits with status 1.

Run it from the repository root:

    python3 -I crates/tatarus-merkle/tests/fixtures/generate.py > crates/tatarus-merkle/tests/fixtures/vectors.json

The output has no date, no random value and no path, so running it again gives
the same bytes.
"""

import hashlib
import json
import sys

COMMAND = (
    "python3 -I crates/tatarus-merkle/tests/fixtures/generate.py"
    " > crates/tatarus-merkle/tests/fixtures/vectors.json"
)

# What the file holds. known_answers.rs counts these and fails when a count
# differs, so a vector that quietly went missing is noticed.
ROOT_SIZES = list(range(0, 65)) + [100, 127, 128, 129, 255, 256, 257, 1000, 1024]
INCLUSION_EVERY_INDEX_UP_TO = 12
INCLUSION_SAMPLED_SIZES = [13, 16, 17, 31, 32, 33, 64, 65, 100, 1000]
CONSISTENCY_EVERY_PAIR_UP_TO = 12
CONSISTENCY_EXTRA_PAIRS = [
    (1, 13),
    (5, 13),
    (8, 16),
    (9, 16),
    (15, 16),
    (16, 17),
    (31, 32),
    (32, 33),
    (33, 64),
    (64, 65),
    (100, 1000),
    (512, 1000),
    (999, 1000),
]
# The two algorithms of the RFC are also run over every proof of every tree up
# to this size, which is more than the vectors cover.
EXHAUSTIVE_AGREEMENT_UP_TO = 33


def fail(message):
    sys.stderr.write("generate.py: " + message + "\n")
    sys.exit(1)


def sha256(data):
    return hashlib.sha256(data).digest()


def leaf_data(i):
    return b"leaf " + str(i).encode("ascii")


# ---- The definitions of RFC 9162 section 2.1, by recursion -----------------


def split(n):
    """The largest power of two strictly less than n, for n >= 2."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(d):
    """MTH(D[n]), section 2.1.1: the Merkle tree hash of a list of leaf data."""
    n = len(d)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return sha256(b"\x00" + d[0])
    k = split(n)
    return sha256(b"\x01" + mth(d[:k]) + mth(d[k:]))


def path(m, d):
    """PATH(m, D[n]), section 2.1.3.1. The deepest sibling comes first."""
    n = len(d)
    if n == 1:
        return []
    k = split(n)
    if m < k:
        return path(m, d[:k]) + [mth(d[k:])]
    return path(m - k, d[k:]) + [mth(d[:k])]


def subproof(m, d, complete):
    """SUBPROOF(m, D[n], b), section 2.1.4.1."""
    n = len(d)
    if m == n:
        return [] if complete else [mth(d)]
    k = split(n)
    if m <= k:
        return subproof(m, d[:k], complete) + [mth(d[k:])]
    return subproof(m - k, d[k:], False) + [mth(d[:k])]


def consistency_proof(m, d):
    """PROOF(m, D[n]) = SUBPROOF(m, D[n], true)."""
    return subproof(m, d, True)


# ---- The verification algorithms of RFC 9162, with their bit shifts --------


def lsb_set(x):
    return x & 1 == 1


def verify_inclusion(leaf_hash, leaf_index, tree_size, inclusion_path, root_hash):
    """Section 2.1.3.2."""
    # 1. Compare leaf_index with tree_size. If leaf_index is greater than or
    #    equal to tree_size, fail.
    if leaf_index >= tree_size:
        return False
    # 2. Set fn to leaf_index and sn to tree_size - 1.
    fnode = leaf_index
    snode = tree_size - 1
    # 3. Set r to hash.
    r = leaf_hash
    # 4. For each value p in the inclusion_path array:
    for p in inclusion_path:
        #    If sn is 0, stop and fail.
        if snode == 0:
            return False
        #    If LSB(fn) is set, or if fn is equal to sn, then:
        if lsb_set(fnode) or fnode == snode:
            #    set r to HASH(0x01 || p || r);
            r = sha256(b"\x01" + p + r)
            #    if LSB(fn) is not set, right-shift both fn and sn equally
            #    until either LSB(fn) is set or fn is 0.
            if not lsb_set(fnode):
                while not lsb_set(fnode) and fnode != 0:
                    fnode >>= 1
                    snode >>= 1
        #    Otherwise set r to HASH(0x01 || r || p).
        else:
            r = sha256(b"\x01" + r + p)
        #    Finally, right-shift both fn and sn one time.
        fnode >>= 1
        snode >>= 1
    # 5. Compare sn to 0. Compare r against the root_hash. If sn is equal to 0
    #    and r and the root_hash are equal, the inclusion is proven.
    return snode == 0 and r == root_hash


def verify_consistency(first, second, consistency_path, first_hash, second_hash):
    """Section 2.1.4.2, for 0 < first < second."""
    if not 0 < first < second:
        return False
    path_hashes = list(consistency_path)
    # 1. If first is an exact power of 2, prepend first_hash to the path.
    if first & (first - 1) == 0:
        path_hashes.insert(0, first_hash)
    # (An empty path has no first value to start from.)
    if not path_hashes:
        return False
    # 2. Set fn to first - 1 and sn to second - 1.
    fnode = first - 1
    snode = second - 1
    # 3. If LSB(fn) is set, right-shift both equally until LSB(fn) is not set.
    while lsb_set(fnode):
        fnode >>= 1
        snode >>= 1
    # 4. Set both fr and sr to the first value in the path.
    fr = path_hashes[0]
    sr = path_hashes[0]
    # 5. For each subsequent value c in the path:
    for c in path_hashes[1:]:
        #    If sn is 0, stop and fail.
        if snode == 0:
            return False
        #    If LSB(fn) is set, or if fn is equal to sn, then:
        if lsb_set(fnode) or fnode == snode:
            #    set fr to HASH(0x01 || c || fr) and sr to HASH(0x01 || c || sr);
            fr = sha256(b"\x01" + c + fr)
            sr = sha256(b"\x01" + c + sr)
            #    if LSB(fn) is not set, right-shift both fn and sn equally
            #    until either LSB(fn) is set or fn is 0.
            if not lsb_set(fnode):
                while not lsb_set(fnode) and fnode != 0:
                    fnode >>= 1
                    snode >>= 1
        #    Otherwise set sr to HASH(0x01 || sr || c).
        else:
            sr = sha256(b"\x01" + sr + c)
        #    Finally, right-shift both fn and sn one time.
        fnode >>= 1
        snode >>= 1
    # 6. After the loop, verify that fr equals first_hash, sr equals
    #    second_hash and sn is 0.
    return fr == first_hash and sr == second_hash and snode == 0


# ---- Building the vectors ---------------------------------------------------


def ceil_log2(n):
    bits = 0
    while (1 << bits) < n:
        bits += 1
    return bits


def flip_bit(digest, bit):
    out = bytearray(digest)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


def sampled_indexes(size):
    wanted = {0, 1, size // 2, size - 2, size - 1}
    return sorted(i for i in wanted if 0 <= i < size)


def main():
    largest = max(
        max(ROOT_SIZES),
        max(INCLUSION_SAMPLED_SIZES),
        max(new for _, new in CONSISTENCY_EXTRA_PAIRS),
    )
    data = [leaf_data(i) for i in range(largest)]
    root_cache = {}

    def root_of(size):
        if size not in root_cache:
            root_cache[size] = mth(data[:size])
        return root_cache[size]

    # Known answers that do not depend on any tree.
    empty_root = sha256(b"")
    empty_leaf = sha256(b"\x00")
    if root_of(0) != empty_root:
        fail("MTH of the empty list is not the SHA-256 of the empty string")
    if root_of(1) != sha256(b"\x00" + leaf_data(0)):
        fail("MTH of one leaf is not the SHA-256 of 0x00 and its data")

    roots = [{"size": size, "root": root_of(size).hex()} for size in ROOT_SIZES]

    inclusion = []
    for size in range(1, INCLUSION_EVERY_INDEX_UP_TO + 1):
        for index in range(size):
            inclusion.append((size, index))
    for size in INCLUSION_SAMPLED_SIZES:
        for index in sampled_indexes(size):
            inclusion.append((size, index))
    inclusion_entries = []
    for size, index in inclusion:
        leaf_hash = sha256(b"\x00" + data[index])
        proof = path(index, data[:size])
        inclusion_entries.append(
            {
                "size": size,
                "index": index,
                "leaf_hash": leaf_hash.hex(),
                "root": root_of(size).hex(),
                "proof": [h.hex() for h in proof],
            }
        )
        # Self-check with the algorithm of section 2.1.3.2.
        if not verify_inclusion(leaf_hash, index, size, proof, root_of(size)):
            fail("inclusion proof of leaf %d in a tree of %d does not verify" % (index, size))
        if len(proof) > ceil_log2(size):
            fail("inclusion proof of leaf %d in a tree of %d is too long" % (index, size))
        # Negative controls, so that the check above cannot be vacuous.
        if verify_inclusion(flip_bit(leaf_hash, 0), index, size, proof, root_of(size)):
            fail("a changed leaf hash verifies (%d, %d)" % (size, index))
        if verify_inclusion(leaf_hash, index, size, proof, flip_bit(root_of(size), 255)):
            fail("a changed root verifies (%d, %d)" % (size, index))
        if proof:
            if verify_inclusion(leaf_hash, index, size, proof[:-1], root_of(size)):
                fail("a proof with a hash missing verifies (%d, %d)" % (size, index))
            if verify_inclusion(leaf_hash, index, size, proof + [proof[-1]], root_of(size)):
                fail("a proof with a hash added verifies (%d, %d)" % (size, index))
            changed = [flip_bit(proof[0], 7)] + proof[1:]
            if verify_inclusion(leaf_hash, index, size, changed, root_of(size)):
                fail("a changed proof hash verifies (%d, %d)" % (size, index))

    pairs = []
    for new in range(2, CONSISTENCY_EVERY_PAIR_UP_TO + 1):
        for old in range(1, new):
            pairs.append((old, new))
    pairs.extend(CONSISTENCY_EXTRA_PAIRS)
    consistency_entries = []
    for old, new in pairs:
        proof = consistency_proof(old, data[:new])
        consistency_entries.append(
            {
                "old": old,
                "new": new,
                "old_root": root_of(old).hex(),
                "new_root": root_of(new).hex(),
                "proof": [h.hex() for h in proof],
            }
        )
        if not verify_consistency(old, new, proof, root_of(old), root_of(new)):
            fail("consistency proof from %d to %d does not verify" % (old, new))
        if not 1 <= len(proof) <= ceil_log2(new) + 1:
            fail("consistency proof from %d to %d has an impossible length" % (old, new))
        if verify_consistency(old, new, proof, flip_bit(root_of(old), 0), root_of(new)):
            fail("a changed old root verifies (%d, %d)" % (old, new))
        if verify_consistency(old, new, proof, root_of(old), flip_bit(root_of(new), 255)):
            fail("a changed new root verifies (%d, %d)" % (old, new))
        if verify_consistency(old, new, proof[:-1], root_of(old), root_of(new)):
            fail("a proof with a hash missing verifies (%d, %d)" % (old, new))
        if verify_consistency(old, new, proof + [proof[-1]], root_of(old), root_of(new)):
            fail("a proof with a hash added verifies (%d, %d)" % (old, new))
        changed = [flip_bit(proof[0], 7)] + proof[1:]
        if verify_consistency(old, new, changed, root_of(old), root_of(new)):
            fail("a changed proof hash verifies (%d, %d)" % (old, new))

    # The two algorithms of the RFC against the definitions, for every proof of
    # every small tree, which is wider than the vectors above.
    for size in range(1, EXHAUSTIVE_AGREEMENT_UP_TO + 1):
        tree_root = root_of(size)
        for index in range(size):
            leaf_hash = sha256(b"\x00" + data[index])
            if not verify_inclusion(leaf_hash, index, size, path(index, data[:size]), tree_root):
                fail("section 2.1.3.2 rejects the proof of leaf %d of %d" % (index, size))
        for old in range(1, size):
            proof = consistency_proof(old, data[:size])
            if not verify_consistency(old, size, proof, root_of(old), tree_root):
                fail("section 2.1.4.2 rejects the proof from %d to %d" % (old, size))

    document = {
        "about": [
            "Known-answer vectors for the tatarus-merkle crate: Merkle trees over SHA-256 as RFC 9162 section 2.1 defines them (the tree of RFC 6962).",
            "Leaf i holds the data b'leaf ' followed by the decimal digits of i in ASCII, for example b'leaf 0' and b'leaf 17'.",
            "Hashes are 64 lowercase hexadecimal characters. A proof lists its hashes in the order of the RFC, the deepest sibling first.",
            "Made by crates/tatarus-merkle/tests/fixtures/generate.py, which uses only the Python standard library and shares no code with the crate.",
            "The script builds the proofs from the recursive definitions and checks each one with the algorithms of RFC 9162 sections 2.1.3.2 and 2.1.4.2 before it prints anything.",
            "Command, from the repository root: " + COMMAND,
            "Do not edit by hand. The output is reproducible byte for byte, and known_answers.rs counts the entries against the counts below.",
        ],
        "empty_root": empty_root.hex(),
        "empty_leaf_hash": empty_leaf.hex(),
        "counts": {
            "roots": len(roots),
            "inclusion": len(inclusion_entries),
            "consistency": len(consistency_entries),
        },
        "roots": roots,
        "inclusion": inclusion_entries,
        "consistency": consistency_entries,
    }
    return document


def render(document):
    """One member per line, and one vector per line, so a diff reads well."""
    compact = {"separators": (", ", ": ")}
    lines = ["{"]
    keys = list(document)
    for position, key in enumerate(keys):
        value = document[key]
        comma = "," if position + 1 < len(keys) else ""
        if isinstance(value, list):
            lines.append("  " + json.dumps(key) + ": [")
            for i, item in enumerate(value):
                item_comma = "," if i + 1 < len(value) else ""
                lines.append("    " + json.dumps(item, **compact) + item_comma)
            lines.append("  ]" + comma)
        else:
            lines.append("  " + json.dumps(key) + ": " + json.dumps(value, **compact) + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    text = render(main())
    sys.stdout.write(text)
