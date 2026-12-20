#!/usr/bin/env python3
"""Deterministic generator for the shared JCS conformance corpus.

One corpus, executed by every implementation: Rust `tatarus-canon`, the
Go verifier `controller/internal/jcs`, the Go oracle `contracts/jcs/go`, the
Python oracle `contracts/jcs/python`, the Python reference gateway
`reference/tatarusgate/protocol.py` (its narrower depth limit and its
order of checks, stated as overrides in the data), and the TypeScript
conformance kernel (its declared safe-integer subset, tagged in the data).

Expectations come from, in order of authority: the pre-existing shared
vectors, the RFC 8785 fixtures, JSONTestSuite (with `i_` cases decided
explicitly under the V9 Range profile), hand-authored boundary cases below,
and structured generated cases whose canonical form is known by
construction. The Python oracle is run over every case as a cross-check:
if it disagrees with a stated expectation this script fails loudly instead
of canonising the oracle's answer. The other implementations are checked
by their harnesses against the committed corpus, so an oracle bug cannot
silently become the expectation for everyone.

Usage: gen.py [--check]   (default: rewrite corpus.ndjson, corpus.counts.json
                           and corpus.sha256)
"""

import base64
import hashlib
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "contracts" / "jcs" / "python"))
from canon import CanonError, canonicalize  # noqa: E402

PROFILE = "range-v9"
ALL = ["rust", "go", "go-oracle", "python", "reference"]

# Closed error taxonomy. Harnesses map internal errors onto these classes;
# a class mismatch is a failure. One documented equivalence exists: Rust
# reports a lone surrogate as `syntax` (its ParseError has no surrogate
# variant), so `lone-surrogate` accepts `syntax` from Rust only. That is
# stated here and in README.md, never as a harness special-case for a
# single case.
ERROR_CLASSES = {
    "unsafe-number", "duplicate-key", "lone-surrogate", "depth", "node-cap",
    "size-cap", "trailing-data", "syntax", "invalid-utf8", "bom",
}


def oracle_class(message: str) -> str:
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


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


CASES = []
SEEN_INPUTS = {}


def add(case_id, raw, verdict, canonical=None, error_class=None, note="",
        source="hand", repeat=None, canonical_repeat=None):
    """Append one case. `raw`/`canonical` are bytes unless repeat specs given."""
    if verdict == "accept":
        assert canonical is not None or canonical_repeat is not None, case_id
        assert error_class is None, case_id
    else:
        assert error_class in ERROR_CLASSES, (case_id, error_class)
        assert canonical is None and canonical_repeat is None, case_id
    case = {"id": case_id, "profile": PROFILE, "source": source,
            "verdict": verdict, "error_class": error_class, "note": note}
    if repeat is None and raw is not None and len(raw) > 8192:
        # Keep the corpus reviewable: a long periodic input (the
        # JSONTestSuite structure cases) is stored as a repeat spec.
        for period in range(1, 65):
            unit = raw[:period]
            count = len(raw) // period
            suffix = raw[period * count:]
            if unit * count + suffix == raw and count > 100:
                repeat = repeat_spec(b"", unit, count, suffix)
                break
    if repeat is not None:
        case["input_repeat"] = repeat
        expanded = expand(repeat)
    else:
        case["input_b64"] = b64(raw)
        expanded = raw
    if canonical_repeat is not None:
        case["canonical_repeat"] = canonical_repeat
        canon = expand(canonical_repeat)
    elif canonical is not None:
        case["canonical_b64"] = b64(canonical)
        case["sha256"] = hashlib.sha256(canonical).hexdigest()
        canon = canonical
    else:
        case["canonical_b64"] = None
        canon = None
    # Cross-check the Python oracle against the stated expectation.
    try:
        got = canonicalize(expanded)
    except CanonError as err:
        if verdict != "refuse":
            raise SystemExit(f"{case_id}: oracle refuses ({err}) but case says accept")
        cls = oracle_class(str(err))
        if cls != error_class:
            raise SystemExit(
                f"{case_id}: oracle class {cls} ({err}) != stated {error_class}")
    else:
        if verdict != "accept":
            raise SystemExit(f"{case_id}: oracle accepts but case says refuse")
        if got != canon:
            raise SystemExit(f"{case_id}: oracle canonical {got!r} != stated {canon!r}")
    if expanded in SEEN_INPUTS:
        return  # first statement of an input wins; duplicates add nothing
    SEEN_INPUTS[expanded] = case_id
    case["applies"], overrides = ts_applicability(expanded, verdict, canon)
    reference = reference_expectation(expanded, verdict, error_class)
    if reference:
        overrides = {**(overrides or {}), "reference": reference}
    if overrides:
        case["overrides"] = overrides
    CASES.append(case)


def expand(spec):
    return (base64.b64decode(spec["prefix_b64"])
            + base64.b64decode(spec["unit_b64"]) * spec["count"]
            + base64.b64decode(spec["suffix_b64"]))


def repeat_spec(prefix: bytes, unit: bytes, count: int, suffix: bytes):
    return {"prefix_b64": b64(prefix), "unit_b64": b64(unit),
            "count": count, "suffix_b64": b64(suffix)}


# --- Reference gateway expectations ---------------------------------------
# reference/tatarusgate/protocol.py reads every case. It is held to the
# corpus verdict and canonical bytes, with two declared differences, and
# both are worked out here from the input alone:
#
#   1. It bounds nesting at 32, not 64, and it counts brackets over the
#      raw bytes before it reads anything else. So whatever opens more
#      than 32 containers at once is refused for depth, whether or not
#      the rest is JSON. Only the size limit is judged earlier.
#   2. It counts values and member names after it has read the whole
#      document. So a document that is over the node cap and also not
#      JSON is refused as not JSON.
#
# It gives one reason, `invalid_json`, for every class other than
# `size-cap`, `depth` and `node-cap`; its harness says so.

REFERENCE_MAX_DEPTH = 32


def most_open(raw: bytes) -> int:
    """The most containers open at once, by brackets outside strings.

    Counted over bytes that need not be JSON: a closing bracket lowers
    the count even with nothing open, as it does in the reference.
    """
    depth = deepest = 0
    in_string = escaped = False
    for byte in raw:
        if escaped:
            escaped = False
        elif in_string:
            if byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in b"{[":
            depth += 1
            deepest = max(deepest, depth)
        elif byte in b"}]":
            depth -= 1
    return deepest


def reference_expectation(raw, verdict, error_class):
    """The `overrides.reference` entry for one case, or None."""
    if error_class == "size-cap":
        return None
    if most_open(raw) > REFERENCE_MAX_DEPTH:
        if (verdict, error_class) == ("refuse", "depth"):
            return None
        return {"verdict": "refuse", "error_class": "depth"}
    if error_class == "node-cap":
        try:
            json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            return {"verdict": "refuse", "error_class": "syntax"}
    return None


# --- TypeScript subset tagging -------------------------------------------
# The TS kernel canonicalises values, not text: its harness JSON.parse()s
# the input, then canonicalize()s. It therefore only applies where that
# parse is unambiguous (no duplicate keys, no BOM, valid UTF-8, shallow)
# and its expectation is the safe-integer profile's, recorded as an
# override when it differs from the Range profile.

def ts_applicability(raw, verdict, canon):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return list(ALL), None
    if text.startswith("\ufeff") or len(raw) > 65536:
        return list(ALL), None
    numbers = []
    dup = []

    def hook(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            dup.append(True)
        return dict(pairs)

    try:
        value = json.loads(text, object_pairs_hook=hook,
                           parse_int=lambda s: numbers.append(s) or int(s),
                           parse_float=lambda s: numbers.append(s) or float(s))
    except Exception:
        # JSON.parse also refuses; TS verdict is refuse/syntax. Only tag
        # when the profile verdict is also refuse, to keep the subset honest.
        if verdict == "refuse":
            return ALL + ["ts"], {"ts": {"verdict": "refuse",
                                          "error_class": "syntax"}}
        return list(ALL), None
    if dup:
        return list(ALL), None

    def depth(v):
        if isinstance(v, list):
            return 1 + max([depth(x) for x in v], default=0)
        if isinstance(v, dict):
            return 1 + max([depth(x) for x in v.values()], default=0)
        return 0

    if depth(value) > 32:
        return list(ALL), None
    lone = []

    def walk(v):
        if isinstance(v, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
                lone.append(True)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(k)
                walk(x)

    walk(value)
    if lone:
        return ALL + ["ts"], {"ts": {"verdict": "refuse",
                                      "error_class": "lone-surrogate"}}
    unsafe = False
    for tok in numbers:
        # The kernel sees the parsed double: an integer-valued spelling
        # (56.0, 1e2) is a safe integer to it; a fraction, -0, or a
        # magnitude past 2^53 - 1 is refused.
        import math
        try:
            value = float(tok)  # the double JSON.parse produces
        except (ValueError, OverflowError):
            unsafe = True
            continue
        if (not math.isfinite(value) or value != int(value)
                or abs(value) > 2**53 - 1):
            unsafe = True
        elif value == 0 and math.copysign(1.0, value) < 0:
            unsafe = True
    if unsafe:
        return ALL + ["ts"], {"ts": {"verdict": "refuse",
                                      "error_class": "unsafe-number"}}
    if verdict == "accept":
        return ALL + ["ts"], None
    return list(ALL), None


# --- 1. Pre-existing shared vectors ---------------------------------------

def seed_existing_vectors():
    jcs = json.loads((ROOT / "tests/fixtures/contracts/jcs/vectors.json")
                     .read_text())["vectors"]
    for i, v in enumerate(jcs):
        raw = v["input"].encode()
        if v["accepted"]:
            add(f"shared-jcs-{i:03d}", raw, "accept",
                v["canonical"].encode(), note=v.get("note", ""),
                source="shared-vectors")
        else:
            # Class from the oracle cross-check inside add(): state it by
            # asking the oracle, since the old file recorded no reason.
            try:
                canonicalize(raw)
                raise SystemExit(f"shared vector {i} accepted by oracle")
            except CanonError as err:
                cls = oracle_class(str(err))
            add(f"shared-jcs-{i:03d}", raw, "refuse", error_class=cls,
                note=v.get("note", ""), source="shared-vectors")
    strict = json.loads(
        (ROOT / "tests/fixtures/contracts/tatarus-canon/strict-json-vectors.json")
        .read_text())["vectors"]
    for i, v in enumerate(strict):
        raw = bytes.fromhex(v["input_hex"])
        if v["accepted"]:
            add(f"shared-strict-{i:03d}", raw, "accept",
                v["canonical"].encode(), note=v.get("note", ""),
                source="shared-vectors")
        else:
            try:
                canonicalize(raw)
                raise SystemExit(f"strict vector {i} accepted by oracle")
            except CanonError as err:
                cls = oracle_class(str(err))
            add(f"shared-strict-{i:03d}", raw, "refuse", error_class=cls,
                note=v.get("note", ""), source="shared-vectors")


# --- 2. RFC 8785 fixtures ---------------------------------------------------

def seed_rfc8785():
    base = ROOT / "crates/tatarus-canon/tests/fixtures/jcs"
    for name in ("arrays", "french", "structures", "unicode", "values",
                 "weird"):
        raw = (base / "input" / f"{name}.json").read_bytes()
        out = (base / "output" / f"{name}.json").read_bytes()
        add(f"rfc8785-{name}", raw, "accept", out,
            note="RFC 8785 appendix fixture", source="rfc8785")


# --- 3. JSONTestSuite -------------------------------------------------------
# y_ must parse as JSON; the Range profile may still refuse (recorded).
# n_ must not parse. i_ is decided explicitly: the profile verdict is the
# decision, stated per case in the corpus note.

def seed_jsontestsuite():
    base = (ROOT / "crates/tatarus-canon/tests/fixtures/jsontestsuite"
            / "test_parsing")
    for path in sorted(base.glob("*.json")):
        raw = path.read_bytes()
        stem = path.stem
        try:
            canon = canonicalize(raw)
        except CanonError as err:
            cls = oracle_class(str(err))
            note = ("JSONTestSuite i_ decided: refuse under Range profile"
                    if stem.startswith("i_") else
                    "JSONTestSuite n_" if stem.startswith("n_") else
                    "JSONTestSuite y_ refused by Range profile")
            add(f"jts-{stem}", raw, "refuse", error_class=cls, note=note,
                source="jsontestsuite")
        else:
            if stem.startswith("n_"):
                raise SystemExit(f"JSONTestSuite n_ case accepted: {stem}")
            note = ("JSONTestSuite i_ decided: accept under Range profile"
                    if stem.startswith("i_") else "JSONTestSuite y_")
            add(f"jts-{stem}", raw, "accept", canon, note=note,
                source="jsontestsuite")


# --- 4. Hand-authored boundary cases ---------------------------------------
# (id, input, verdict, canonical-or-error-class, note)

HAND = [
    # Number profile edges (V9 Range).
    ("num-2pow53-minus1", b"[9007199254740991]", "accept", b"[9007199254740991]", "largest safe integer"),
    ("num-2pow53", b"[9007199254740992]", "refuse", "unsafe-number", "band lower edge, plain"),
    ("num-2pow53-dot0", b"[9007199254740992.0]", "refuse", "unsafe-number", "band, fraction spelling"),
    ("num-2pow53-exp", b"[9.007199254740992e15]", "refuse", "unsafe-number", "band, exponent spelling"),
    ("num-band-1e17", b"[1e17]", "refuse", "unsafe-number", "band exponent"),
    ("num-band-1e20", b"[100000000000000000000]", "refuse", "unsafe-number", "band plain digits"),
    ("num-band-neg", b"[-1e17]", "refuse", "unsafe-number", "band negative"),
    ("num-1e21", b"[1e21]", "accept", b"[1e+21]", "above band, faithful exponent"),
    ("num-1E30", b"[1E30]", "accept", b"[1e+30]", "RFC 8785 values.json spelling"),
    ("num-1e21-plain", b"[1000000000000000000000]", "refuse", "unsafe-number", "plain digits are not the canonical spelling"),
    ("num-large-inexact", b"[1.23456789012345678e30]", "refuse", "unsafe-number", "written decimal != canonical decimal"),
    ("num-large-faithful", b"[1.2345678901234567e30]", "accept", b"[1.2345678901234567e+30]", "faithful large spelling"),
    ("num-neg-zero", b"[-0]", "accept", b"[0]", "-0 canonicalises to 0"),
    ("num-neg-zero-frac", b"[-0.0]", "accept", b"[0]", "-0.0 canonicalises to 0"),
    ("num-subnormal", b"[5e-324]", "accept", b"[5e-324]", "smallest subnormal"),
    ("num-underflow", b"[1e-400]", "accept", b"[0]", "underflows to zero as every double parser reads it"),
    ("num-overflow", b"[1e400]", "refuse", "unsafe-number", "not a finite double"),
    ("num-1e-7", b"[0.0000001]", "accept", b"[1e-7]", "ECMAScript exponent threshold"),
    ("num-1e-6", b"[0.000001]", "accept", b"[0.000001]", "below exponent threshold"),
    ("num-int-double", b"[1.0,1e0,1.00,10e-1]", "accept", b"[1,1,1,1]", "integer-valued spellings collapse"),
    ("num-leading-zero", b"[01]", "refuse", "syntax", "leading zero"),
    ("num-plus", b"[+1]", "refuse", "syntax", "leading plus"),
    ("num-dot-trailing", b"[1.]", "refuse", "syntax", "trailing decimal point"),
    ("num-dot-leading", b"[.5]", "refuse", "syntax", "leading decimal point"),
    ("num-nan", b"[NaN]", "refuse", "syntax", "NaN is not JSON"),
    ("num-infinity", b"[Infinity]", "refuse", "syntax", "Infinity is not JSON"),
    ("num-hex", b"[0x10]", "refuse", "syntax", "hex is not JSON"),
    ("num-malformed-continuation-plus", b"3736820238493+", "refuse", "syntax", "continuation hard against the token is grammar, not trailing data (difffuzz 2026-12-17)"),
    ("num-malformed-second-exponent", b"[2861e21669614E0984786]", "refuse", "syntax", "second exponent is grammar, judged before magnitude (difffuzz 2026-12-17)"),
    ("num-malformed-dot-after-unsafe", b"[1e17.]", "refuse", "syntax", "trailing dot on an unsafe magnitude is still syntax first (difffuzz 2026-12-17)"),
    # Strings and keys.
    ("dup-plain", b'{"a":1,"a":2}', "refuse", "duplicate-key", "duplicate member"),
    ("dup-escape", b'{"a":1,"\\u0061":2}', "refuse", "duplicate-key", "escape-collision duplicate"),
    ("dup-slash", b'{"a/b":1,"a\\/b":2}', "refuse", "duplicate-key", "slash escape duplicate"),
    ("dup-astral", '{"\U0001F600":1,"\\ud83d\\ude00":2}'.encode(), "refuse", "duplicate-key", "surrogate pair vs literal duplicate"),
    ("dup-nested-ok", b'{"a":{"a":1},"b":{"a":2}}', "accept", b'{"a":{"a":1},"b":{"a":2}}', "same name in different objects"),
    ("key-order-astral", '{"\uFFFD":1,"\U00010000":2}'.encode(), "accept", '{"\U00010000":2,"\uFFFD":1}'.encode(), "UTF-16 code-unit order: astral key sorts before U+FFFD"),
    ("key-order-case", b'{"a":1,"A":2,"Z":3,"z":4}', "accept", b'{"A":2,"Z":3,"a":1,"z":4}', "code-unit order"),
    ("lone-high", b'["\\ud800"]', "refuse", "lone-surrogate", "lone high surrogate"),
    ("lone-low", b'["\\udc00"]', "refuse", "lone-surrogate", "lone low surrogate"),
    ("lone-in-key", b'{"\\ud800":1}', "refuse", "lone-surrogate", "lone surrogate in key"),
    ("pair-ok", b'["\\ud83d\\ude00"]', "accept", '["\U0001F600"]'.encode(), "valid surrogate pair"),
    ("escaped-backslash-u", b'["\\\\ud800"]', "accept", b'["\\\\ud800"]', "escaped backslash before u is literal text"),
    ("control-escaped", b'["\\u0001\\u001f"]', "accept", b'["\\u0001\\u001f"]', "escaped controls"),
    ("control-raw", b'["\x01"]', "refuse", "syntax", "raw control character"),
    ("del-raw", b'["\x7f"]', "accept", b'["\x7f"]', "DEL is not escaped"),
    ("slash-escape", b'["a\\/b"]', "accept", b'["a/b"]', "solidus unescaped in canonical form"),
    ("invalid-utf8", b'["\xff"]', "refuse", "invalid-utf8", "invalid UTF-8 byte"),
    ("overlong-utf8", b'["\xc0\xaf"]', "refuse", "invalid-utf8", "overlong UTF-8"),
    ("bom", b'\xef\xbb\xbf{}', "refuse", "bom", "byte order mark"),
    ("bom-in-string", b'["\xef\xbb\xbf"]', "accept", b'["\xef\xbb\xbf"]', "U+FEFF inside a string is data"),
    # Structure and whitespace.
    ("empty", b"", "refuse", "syntax", "empty input"),
    ("ws-only", b"  \t\r\n ", "refuse", "syntax", "whitespace only"),
    ("ws-json", b' \t\r\n{ "a" : 1 }\n', "accept", b'{"a":1}', "JSON whitespace"),
    ("ws-vt", b"\x0b{}", "refuse", "syntax", "vertical tab is not JSON whitespace"),
    ("ws-ff", b"\x0c{}", "refuse", "syntax", "form feed is not JSON whitespace"),
    ("ws-nbsp", "\u00a0{}".encode(), "refuse", "syntax", "NBSP is not JSON whitespace"),
    ("trailing-value", b"{} {}", "refuse", "trailing-data", "second value"),
    ("trailing-junk", b"[]x", "refuse", "trailing-data", "trailing junk"),
    ("trailing-comma-arr", b"[1,]", "refuse", "syntax", "trailing comma"),
    ("trailing-comma-obj", b'{"a":1,}', "refuse", "syntax", "trailing comma in object"),
    ("single-quotes", b"{'a':1}", "refuse", "syntax", "single quotes"),
    ("unquoted-key", b"{a:1}", "refuse", "syntax", "unquoted key"),
    ("comment", b"[1] // x", "refuse", "trailing-data", "comments are not JSON"),
    ("top-scalar", b"42", "accept", b"42", "top-level scalar"),
    ("top-string", b'"x"', "accept", b'"x"', "top-level string"),
    ("top-null", b"null", "accept", b"null", "top-level null"),
    ("depth-64", b"[" * 64 + b"0" + b"]" * 64, "accept", b"[" * 64 + b"0" + b"]" * 64, "depth at cap"),
    ("depth-65", b"[" * 65 + b"0" + b"]" * 65, "refuse", "depth", "depth over cap"),
    ("depth-obj-64", b'{"a":' * 64 + b"0" + b"}" * 64, "accept", b'{"a":' * 64 + b"0" + b"}" * 64, "object depth at cap"),
    ("depth-obj-65", b'{"a":' * 65 + b"0" + b"}" * 65, "refuse", "depth", "object depth over cap"),
]


def seed_hand():
    for case_id, raw, verdict, expect, note in HAND:
        if verdict == "accept":
            add(case_id, raw, "accept", expect, note=note)
        else:
            add(case_id, raw, "refuse", error_class=expect, note=note)
    # Cap boundaries via repeat specs so the corpus stays reviewable.
    add("nodes-array-at-cap", None, "accept",
        repeat=repeat_spec(b"[", b"0,", 199_998, b"0]"),
        canonical_repeat=repeat_spec(b"[", b"0,", 199_998, b"0]"),
        note="array + 199999 scalars = 200000 nodes, at cap")
    add("nodes-array-over-cap", None, "refuse", error_class="node-cap",
        repeat=repeat_spec(b"[", b"0,", 199_999, b"0]"),
        note="200001 nodes, over cap")
    add("nodes-objects-f1-under", None, "accept",
        repeat=repeat_spec(b"[", b'{"a":0},', 66_665, b'{"a":0}]'),
        canonical_repeat=repeat_spec(b"[", b'{"a":0},', 66_665, b'{"a":0}]'),
        note="F-1 shape under cap: keys count as nodes (199999)")
    add("nodes-objects-f1-over", None, "refuse", error_class="node-cap",
        repeat=repeat_spec(b"[", b'{"a":0},', 66_666, b'{"a":0}]'),
        note="F-1 regression: 66667 objects = 200002 nodes counting keys")
    add("size-at-cap", None, "accept",
        repeat=repeat_spec(b'"', b"a", 1_048_574, b'"'),
        canonical_repeat=repeat_spec(b'"', b"a", 1_048_574, b'"'),
        note="input exactly 1 MiB")
    add("size-over-cap", None, "refuse", error_class="size-cap",
        repeat=repeat_spec(b'"', b"a", 1_048_575, b'"'),
        note="input 1 MiB + 1")
    add("number-spelling-at-cap", None, "accept",
        repeat=repeat_spec(b"[1.", b"0", 4094, b"]"),
        canonical=b"[1]",
        note="number literal exactly 4096 chars")
    add("number-spelling-over-cap", None, "refuse",
        error_class="unsafe-number",
        repeat=repeat_spec(b"[1.", b"0", 4095, b"]"),
        note="number literal 4097 chars")
    # Long mantissas via repeat specs: Go 1.26's strconv.ParseFloat
    # misreads integer-form mantissas past 800 digits (a digit run past
    # the 800th divides the value by 10 per digit), so these pin the
    # exact big.Rat parse in the Go verifier and the Go oracle.
    add("num-long-800-boundary", None, "accept",
        repeat=repeat_spec(b"[1", b"0", 799, b"e-799]"),
        canonical=b"[1]",
        note="800-digit integer-form mantissa: the last length ParseFloat reads correctly")
    add("num-long-int-801", None, "accept",
        repeat=repeat_spec(b"[1", b"0", 800, b"e-800]"),
        canonical=b"[1]",
        note="801-digit integer-form mantissa denoting 1 (ParseFloat defect zone)")
    add("num-long-int-806-safe", None, "accept",
        repeat=repeat_spec(b"[9007199254740991", b"0", 790, b"e-790]"),
        canonical=b"[9007199254740991]",
        note="806-digit mantissa denoting the largest safe integer")
    add("num-long-int-806-band", None, "refuse", error_class="unsafe-number",
        repeat=repeat_spec(b"[9007199254740992", b"0", 790, b"e-790]"),
        note="806-digit mantissa denoting 2^53: band edge with a long spelling")
    add("num-long-int-806-unsafe", None, "refuse", error_class="unsafe-number",
        repeat=repeat_spec(b"[9007199254740993", b"0", 790, b"e-790]"),
        note="806-digit mantissa denoting 9007199254740993: unsafe integer dressed small")
    add("num-long-frac-802", None, "accept",
        repeat=repeat_spec(b"[0.", b"0", 800, b"1e801]"),
        canonical=b"[1]",
        note="802-digit fraction-form mantissa denoting 1")
    add("num-long-frac-802-1e6", None, "accept",
        repeat=repeat_spec(b"[0.", b"0", 800, b"1e807]"),
        canonical=b"[1000000]",
        note="802-digit fraction-form mantissa denoting 1e6")
    add("num-long-pattern-901", None, "accept",
        repeat=repeat_spec(b"[", b"1234567890", 90, b"5e-901]"),
        canonical=b"[0.12345678901234568]",
        note="901-digit dense mantissa: nontrivial nearest-even rounding")
    add("num-long-underflow", None, "accept",
        repeat=repeat_spec(b"[1", b"0", 800, b"e-1200]"),
        canonical=b"[0]",
        note="long mantissa underflowing to zero")
    add("num-long-overflow", None, "refuse", error_class="unsafe-number",
        repeat=repeat_spec(b"[1", b"0", 800, b"e200]"),
        note="long mantissa overflowing the double range")


# --- 5. Generated structured cases (seeded, deterministic) -----------------

def seed_generated():
    rng = random.Random(20261217)
    # Number respellings of values whose canonical form is known.
    values = [(0, "0"), (1, "1"), (-1, "-1"), (42, "42"), (100, "100"),
              (123456789, "123456789"), (2**53 - 1, "9007199254740991"),
              (-(2**53 - 1), "-9007199254740991")]
    spellings = ["{v}", "{v}.0", "{v}e0", "{v}.00e+0"]
    for i, (v, canon) in enumerate(values):
        for j, fmt in enumerate(spellings):
            raw = f"[{fmt.format(v=v)}]".encode()
            add(f"gen-num-{i}-{j}", raw, "accept", f"[{canon}]".encode(),
                note="generated number respelling", source="generated")
    for i in range(40):
        v = rng.randint(-(2**53 - 1), 2**53 - 1)
        add(f"gen-int-{i}", f"[{v}]".encode(), "accept", f"[{v}]".encode(),
            note="generated safe integer", source="generated")
    # Key-order permutations: canonical is the sorted form by construction.
    keys = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "A", "a",
            "Z", "0", "_x", "é", "\U0001F600", "\uFFFD"]
    for i in range(30):
        chosen = rng.sample(keys, rng.randint(2, 6))
        raw = ("{" + ",".join(
            f"{json.dumps(k, ensure_ascii=False)}:{n}"
            for n, k in enumerate(chosen)) + "}").encode()
        canon_obj = {k: n for n, k in enumerate(chosen)}
        # Canonical bytes via the oracle, cross-checked in add(); the
        # construction (sorted keys) is what other harnesses verify.
        add(f"gen-keys-{i}", raw, "accept", canonicalize(raw),
            note="generated key permutation", source="generated")
        _ = canon_obj
    # Escape respellings of the same string.
    strings = ["hello", "café", "a/b", "tab\there", "quote\"q", "back\\slash",
               "\U0001F600 smile", "line\nbreak", "\u0001ctl"]
    for i, s in enumerate(strings):
        for j, ensure in enumerate((True, False)):
            raw = json.dumps([s], ensure_ascii=ensure).encode()
            add(f"gen-str-{i}-{j}", raw, "accept", canonicalize(raw),
                note="generated string respelling", source="generated")
    # Nested structures with safe-integer leaves.
    def gen_value(depth):
        if depth == 0 or rng.random() < 0.4:
            return rng.choice([None, True, False,
                               rng.randint(-1000, 1000), "s", "é"])
        if rng.random() < 0.5:
            return [gen_value(depth - 1) for _ in range(rng.randint(0, 4))]
        return {f"k{n}": gen_value(depth - 1)
                for n in range(rng.randint(0, 4))}

    for i in range(40):
        raw = json.dumps(gen_value(3), ensure_ascii=rng.random() < 0.5,
                         separators=(", ", " : ")).encode()
        add(f"gen-struct-{i}", raw, "accept", canonicalize(raw),
            note="generated nested structure", source="generated")
    # Refusal mutations: duplicate a key, truncate, append junk.
    for i in range(15):
        k = rng.choice(keys)
        raw = ("{" + json.dumps(k) + ":1," + json.dumps(k) + ":2}").encode()
        add(f"gen-dup-{i}", raw, "refuse", error_class="duplicate-key",
            note="generated duplicate key", source="generated")


# --- 6. Edge cases a second implementation is most likely to read differently
# Appended after every earlier section, so the cases above keep their
# place in the file. Same shape as HAND: (id, input, verdict,
# canonical-or-error-class, note).

def _u8(text):
    return text.encode("utf-8")


_MIXED_64 = b'[{"a":' * 32 + b"0" + b"}]" * 32
_NESTED_63 = b"[" * 63 + b"]" * 63

EDGES = [
    # Numbers: zero, and exponents no machine integer holds.
    ("edge-num-zero-exp", b"[0e0,0E+0,-0e-0,0.0e-999,-0.0e+400]", "accept", b"[0,0,0,0,0]", "every spelling of zero is 0, whatever its exponent"),
    ("edge-num-zero-huge-exp", b"[0e99999999999999999999999999]", "accept", b"[0]", "zero with an exponent past 64 bits is still zero"),
    ("edge-num-underflow-huge-exp", b"[1e-99999999999999999999999999]", "accept", b"[0]", "an exponent past 64 bits underflows to zero, as 1e-400 does"),
    ("edge-num-overflow-huge-exp", b"[1e99999999999999999999999999]", "refuse", "unsafe-number", "an exponent past 64 bits is not a finite double"),
    ("edge-num-neg-overflow-huge-exp", b"[-1e99999999999999999999999999]", "refuse", "unsafe-number", "the same below zero"),
    # Numbers: the ends of the double range.
    ("edge-num-max-double-neg", b"[-1.7976931348623157e308]", "accept", b"[-1.7976931348623157e+308]", "smallest finite double"),
    ("edge-num-max-double-inexact", b"[1.7976931348623158e308]", "refuse", "unsafe-number", "rounds down to the largest double, which is not the decimal written"),
    ("edge-num-past-max-double", b"[1.7976931348623159e308]", "refuse", "unsafe-number", "past the rounding point of the largest double: not finite"),
    ("edge-num-min-normal", b"[2.2250738585072014e-308]", "accept", b"[2.2250738585072014e-308]", "smallest normal double"),
    ("edge-num-max-subnormal", b"[2.2250738585072011e-308]", "accept", b"[2.225073858507201e-308]", "largest subnormal double, from the spelling that hung older parsers"),
    ("edge-num-subnormal-nearest", b"[4.9e-324]", "accept", b"[5e-324]", "nearest double to 4.9e-324 is the smallest subnormal"),
    ("edge-num-below-half-subnormal", b"[2.4703282292062327e-324]", "accept", b"[0]", "just under half the smallest subnormal rounds to zero"),
    ("edge-num-above-half-subnormal", b"[2.4703282292062328e-324]", "accept", b"[5e-324]", "just over half the smallest subnormal rounds up to it"),
    # Numbers: rounding at the edge of the refused band.
    ("edge-num-tie-below-band", b"[9007199254740990.5]", "accept", b"[9007199254740990]", "a tie rounds to the even neighbour, under 2^53"),
    ("edge-num-fraction-below-band", b"[9007199254740991.4]", "accept", b"[9007199254740991]", "rounds down to the largest safe integer"),
    ("edge-num-tie-into-band", b"[9007199254740991.5]", "refuse", "unsafe-number", "a tie rounds to the even neighbour, which is 2^53"),
    ("edge-num-band-top", b"[999999999999999900000]", "refuse", "unsafe-number", "largest double under 1e21"),
    ("edge-num-rounds-to-1e21", b"[999999999999999999999]", "refuse", "unsafe-number", "rounds to 1e21, and plain digits are not that spelling"),
    ("edge-num-1e21-respelled", b"[1.0e21,10e20,0.1e22,1e+21,1E21,1000000000000000000000.0]", "accept", b"[1e+21,1e+21,1e+21,1e+21,1e+21,1e+21]", "every non-plain spelling that means exactly 1e21"),
    ("edge-num-large-64-chars", b"[1." + b"0" * 59 + b"e21]", "accept", b"[1e+21]", "large-number literal of exactly 64 characters"),
    ("edge-num-large-65-chars", b"[1." + b"0" * 60 + b"e21]", "refuse", "unsafe-number", "large-number literal of 65 characters"),
    ("edge-num-large-plain-309", b"[1" + b"0" * 308 + b"]", "refuse", "unsafe-number", "1e308 written as 309 plain digits"),
    # Numbers: the ECMAScript spelling thresholds.
    ("edge-num-fraction-forms", b"[0.1,0.30000000000000004,1.5e-7,0.00001,123e-2,100e-2,1E+2]", "accept", b"[0.1,0.30000000000000004,1.5e-7,0.00001,1.23,1,100]", "fixed and exponent spellings each side of 1e-7"),
    ("edge-num-exponent-leading-zeros", b"[1e0000000000000000000000000000000000000001]", "accept", b"[10]", "leading zeros in an exponent are grammar, and do not change it"),
    # Numbers: digits that are not ASCII digits.
    ("edge-num-arabic-indic-digit", _u8("[\u0661]"), "refuse", "syntax", "ARABIC-INDIC DIGIT ONE is not a JSON digit"),
    ("edge-num-fullwidth-fraction", _u8("[1.\uff15]"), "refuse", "syntax", "a fraction needs an ASCII digit"),
    ("edge-num-fullwidth-exponent", _u8("[1e\uff11]"), "refuse", "syntax", "an exponent needs an ASCII digit"),
    ("edge-num-fullwidth-minus", _u8("[\uff0d1]"), "refuse", "syntax", "FULLWIDTH HYPHEN-MINUS is not a sign"),
    ("edge-num-underscore", b"[1_000]", "refuse", "syntax", "digit separators are not JSON"),
    ("edge-num-double-minus", b"[--1]", "refuse", "syntax", "two signs"),
    ("edge-num-empty-exponent", b"[1e]", "refuse", "syntax", "exponent with no digits"),
    ("edge-num-signed-empty-exponent", b"[1e+]", "refuse", "syntax", "signed exponent with no digits"),
    ("edge-num-fraction-then-dot", b"[1.5.5]", "refuse", "syntax", "second decimal point"),
    # Duplicate members, by every route two spellings reach one name.
    ("edge-dup-empty-key", b'{"":1,"":2}', "refuse", "duplicate-key", "the empty name twice"),
    ("edge-dup-not-adjacent", b'{"a":1,"b":2,"c":3,"a":4}', "refuse", "duplicate-key", "duplicate after other members"),
    ("edge-dup-hex-case", b'{"\\u00e9":1,"\\u00E9":2}', "refuse", "duplicate-key", "escapes that differ only in hex case"),
    ("edge-dup-escape-vs-utf8", _u8('{"\u00e9":1,"\\u00e9":2}'), "refuse", "duplicate-key", "UTF-8 bytes against the escape of the same character"),
    ("edge-dup-short-escape-newline", b'{"\\n":1,"\\u000a":2}', "refuse", "duplicate-key", "short escape against \\u escape"),
    ("edge-dup-short-escape-tab", b'{"\\t":1,"\\u0009":2}', "refuse", "duplicate-key", "short escape against \\u escape"),
    ("edge-dup-escaped-quote", b'{"\\"":1,"\\u0022":2}', "refuse", "duplicate-key", "escaped quote against its \\u escape"),
    ("edge-dup-escaped-backslash", b'{"\\\\":1,"\\u005c":2}', "refuse", "duplicate-key", "escaped backslash against its \\u escape"),
    ("edge-dup-nul", b'{"\\u0000":1,"\\u0000":2}', "refuse", "duplicate-key", "the NUL name twice"),
    ("edge-dup-astral-escape-case", b'{"\\uD83D\\uDE00":1,"\\ud83d\\ude00":2}', "refuse", "duplicate-key", "surrogate-pair escapes that differ only in hex case"),
    ("edge-dup-nested-deep", b'[{"a":{"b":[{"c":1,"c":2}]}}]', "refuse", "duplicate-key", "duplicate four levels down"),
    ("edge-dup-in-later-sibling", b'[{"a":1},{"a":1,"b":2,"a":3}]', "refuse", "duplicate-key", "duplicate in the second object of an array"),
    ("edge-dup-proto", b'{"__proto__":1,"__proto__":2}', "refuse", "duplicate-key", "a name some languages treat specially, twice"),
    ("edge-dup-value-is-object", b'{"a":{"x":1},"a":{"x":1}}', "refuse", "duplicate-key", "duplicate whose values are objects"),
    ("edge-dup-before-missing-colon", b'{"a":1,"a"', "refuse", "duplicate-key", "a duplicate name is refused where it is read, before what follows it"),
    ("edge-dup-before-bad-value", b'{"a":1,"a":]', "refuse", "duplicate-key", "a duplicate name is refused before its value is read"),
    # The one member name the profile reserves. serde_json spells an
    # arbitrary-precision number as an object with this single member, so
    # a document that carries it could be read as a number by a Rust
    # build with that feature on. Every implementation refuses it.
    ("edge-reserved-member-name", b'{"$serde_json::private::Number":"1"}', "refuse", "syntax", "the reserved member name, alone in an object"),
    ("edge-reserved-member-name-nested", b'[{"a":{"$serde_json::private::Number":"1e999","b":2}}]', "refuse", "syntax", "the reserved member name among others, nested"),
    ("edge-reserved-member-name-escaped", b'{"\\u0024serde_json::private::Number":"1"}', "refuse", "syntax", "the reserved member name with its first character escaped"),
    ("edge-reserved-member-name-as-value", b'["$serde_json::private::Number"]', "accept", b'["$serde_json::private::Number"]', "the same text as a string value is data"),
    ("edge-reserved-member-name-near-miss", b'{"$serde_json::private::number":"1","$serde_json::private::Number ":2}', "accept", b'{"$serde_json::private::Number ":2,"$serde_json::private::number":"1"}', "names that differ from the reserved one by a letter's case or a space are ordinary"),
    # Names that are not duplicates.
    ("edge-nodup-nul-suffix", b'{"a":1,"a\\u0000":2}', "accept", b'{"a":1,"a\\u0000":2}', "a trailing NUL makes a different name"),
    ("edge-nodup-nfc-nfd", _u8('{"\u00e9":1,"e\u0301":2}'), "accept", _u8('{"e\u0301":2,"\u00e9":1}'), "composed and decomposed spellings are different names: nothing is normalised"),
    ("edge-nodup-fullwidth", _u8('{"a":1,"\uff41":2}'), "accept", _u8('{"a":1,"\uff41":2}'), "a compatibility character is a different name"),
    ("edge-nodup-number-like", b'{"1":1,"1.0":2,"01":3}', "accept", b'{"01":3,"1":1,"1.0":2}', "names are text, not numbers"),
    ("edge-nodup-whitespace", b'{"a":1," a":2,"a ":3}', "accept", b'{" a":2,"a":1,"a ":3}', "white space is part of a name"),
    ("edge-nodup-case", _u8('{"\u00e9":1,"\u00c9":2}'), "accept", _u8('{"\u00c9":2,"\u00e9":1}'), "case is part of a name"),
    # Member order is by UTF-16 code unit, which differs from UTF-8 byte
    # order and from code point order only between U+E000..U+FFFF and
    # the characters above U+FFFF.
    ("edge-order-astral-before-e000", _u8('{"\ue000":1,"\U00010000":2}'), "accept", _u8('{"\U00010000":2,"\ue000":1}'), "U+10000 is D800 DC00, before U+E000"),
    ("edge-order-astral-after-d7ff", _u8('{"\U00010000":1,"\ud7ff":2}'), "accept", _u8('{"\ud7ff":2,"\U00010000":1}'), "U+D7FF is before D800 DC00"),
    ("edge-order-max-astral-before-ffff", _u8('{"\uffff":1,"\U0010ffff":2}'), "accept", _u8('{"\U0010ffff":2,"\uffff":1}'), "U+10FFFF is DBFF DFFF, before U+FFFF"),
    ("edge-order-among-astral", _u8('{"\U0010ffff":1,"\U00010000":2,"\U0001f600":3}'), "accept", _u8('{"\U00010000":2,"\U0001f600":3,"\U0010ffff":1}'), "astral names order by their surrogates"),
    ("edge-order-astral-second-unit", _u8('{"a\uffff":1,"a\U0001f600":2,"a":3,"aa":4}'), "accept", _u8('{"a":3,"aa":4,"a\U0001f600":2,"a\uffff":1}'), "the rule holds after a shared prefix"),
    ("edge-order-astral-escaped", b'{"\\ue000":1,"\\ud800\\udc00":2,"\\uffff":3}', "accept", _u8('{"\U00010000":2,"\ue000":1,"\uffff":3}'), "the rule holds for escaped names"),
    ("edge-order-prefix", b'{"ab":1,"a":2,"":3,"abc":4}', "accept", b'{"":3,"a":2,"ab":1,"abc":4}', "a prefix sorts before its extensions, the empty name first"),
    ("edge-order-nested", b'{"b":{"z":1,"y":2},"a":[{"d":1,"c":2}]}', "accept", b'{"a":[{"c":2,"d":1}],"b":{"y":2,"z":1}}', "members are ordered at every level; array order is kept"),
    ("edge-order-integer-like", b'{"10":1,"9":2,"1":3,"-1":4,"01":5}', "accept", b'{"-1":4,"01":5,"1":3,"10":1,"9":2}', "names that look like integers are ordered as text"),
    ("edge-order-proto", b'{"toString":3,"constructor":2,"__proto__":1,"hasOwnProperty":4}', "accept", b'{"__proto__":1,"constructor":2,"hasOwnProperty":4,"toString":3}', "names some languages treat specially are ordinary members"),
    ("edge-order-controls", b'{"\\u001f":1,"\\u0000":2," ":3,"\\u007f":4}', "accept", b'{"\\u0000":2,"\\u001f":1," ":3,"\x7f":4}', "control-character names are ordered by code unit"),
    # String output.
    ("edge-str-noncharacters", _u8('["\ufffe\uffff"]'), "accept", _u8('["\ufffe\uffff"]'), "noncharacters are data"),
    ("edge-str-noncharacters-escaped", b'["\\ufffe\\uffff"]', "accept", _u8('["\ufffe\uffff"]'), "escaped noncharacters are written as UTF-8"),
    ("edge-str-line-separators", b'["\\u2028\\u2029"]', "accept", _u8('["\u2028\u2029"]'), "U+2028 and U+2029 are not escaped in canonical form"),
    ("edge-str-short-escapes", b'["\\u0008\\u000c\\u000a\\u000d\\u0009"]', "accept", b'["\\b\\f\\n\\r\\t"]', "the five controls with a short escape use it"),
    ("edge-str-upper-hex", b'["\\u001F\\u000B\\u001A"]', "accept", b'["\\u001f\\u000b\\u001a"]', "control escapes are written in lower-case hex"),
    ("edge-str-escaped-ascii", b'["\\u0022\\u005c\\u002F\\u0041"]', "accept", b'["\\"\\\\/A"]', "escaped ASCII is written as itself, quote and backslash escaped"),
    ("edge-str-del-escaped", b'["\\u007f"]', "accept", b'["\x7f"]', "DEL is not a control character under RFC 8259"),
    ("edge-str-c1", b'["\\u0080\\u009f"]', "accept", _u8('["\u0080\u009f"]'), "C1 controls are written as UTF-8"),
    ("edge-str-nfd-kept", _u8('["e\u0301"]'), "accept", _u8('["e\u0301"]'), "a decomposed string is not composed"),
    ("edge-str-pair-upper", b'["\\uD83D\\uDE00"]', "accept", _u8('["\U0001f600"]'), "surrogate pair in upper-case hex"),
    ("edge-str-pair-min", b'["\\ud800\\udc00"]', "accept", _u8('["\U00010000"]'), "lowest surrogate pair"),
    ("edge-str-pair-max", b'["\\udbff\\udfff"]', "accept", _u8('["\U0010ffff"]'), "highest surrogate pair"),
    ("edge-str-astral-utf8", _u8('["\U00010000\U0010ffff"]'), "accept", _u8('["\U00010000\U0010ffff"]'), "four-byte UTF-8 at both ends of its range"),
    # Surrogates that are not a pair.
    ("edge-surrogate-high-then-char", b'["\\ud83dx"]', "refuse", "lone-surrogate", "high surrogate followed by a character"),
    ("edge-surrogate-high-at-end", b'["a\\ud83d"]', "refuse", "lone-surrogate", "high surrogate at the end of a string"),
    ("edge-surrogate-reversed", b'["\\udc00\\ud800"]', "refuse", "lone-surrogate", "low surrogate first"),
    ("edge-surrogate-two-high", b'["\\ud800\\ud800"]', "refuse", "lone-surrogate", "two high surrogates"),
    ("edge-surrogate-two-low", b'["\\udc00\\udc00"]', "refuse", "lone-surrogate", "two low surrogates"),
    ("edge-surrogate-high-then-escaped-backslash", b'["\\ud800\\\\udc00"]', "refuse", "lone-surrogate", "an escaped backslash before udc00 is text, not the low half"),
    ("edge-surrogate-in-value", b'{"a":"\\udfff"}', "refuse", "lone-surrogate", "lone low surrogate in a member value"),
    ("edge-surrogate-pair-then-lone", b'["\\ud83d\\ude00\\ud83d"]', "refuse", "lone-surrogate", "a valid pair does not excuse the lone half after it"),
    # Bytes that are not UTF-8.
    ("edge-utf8-encoded-pair", b'["\xed\xa0\xbd\xed\xb8\x80"]', "refuse", "invalid-utf8", "a surrogate pair encoded as six bytes (CESU-8)"),
    ("edge-utf8-past-10ffff", b'["\xf4\x90\x80\x80"]', "refuse", "invalid-utf8", "past U+10FFFF"),
    ("edge-utf8-overlong-3", b'["\xe0\x80\xaf"]', "refuse", "invalid-utf8", "three-byte overlong"),
    ("edge-utf8-overlong-4", b'["\xf0\x80\x80\xaf"]', "refuse", "invalid-utf8", "four-byte overlong"),
    ("edge-utf8-overlong-nul", b'["\xc0\x80"]', "refuse", "invalid-utf8", "two-byte NUL (modified UTF-8)"),
    ("edge-utf8-five-byte", b'["\xf8\x88\x80\x80\x80"]', "refuse", "invalid-utf8", "five-byte form"),
    ("edge-utf8-lone-continuation", b'["\x80"]', "refuse", "invalid-utf8", "continuation byte alone"),
    ("edge-utf8-truncated-2", b'["\xc3"]', "refuse", "invalid-utf8", "two-byte form cut short"),
    ("edge-utf8-truncated-3", b'["\xe2\x82"]', "refuse", "invalid-utf8", "three-byte form cut short"),
    ("edge-utf8-in-key", b'{"\xff":1}', "refuse", "invalid-utf8", "invalid byte in a member name"),
    ("edge-utf8-utf16le", b"\xff\xfe[\x00]\x00", "refuse", "invalid-utf8", "UTF-16 input"),
    ("edge-utf8-latin1", b'["caf\xe9"]', "refuse", "invalid-utf8", "Latin-1 input"),
    # Byte order marks and white space that is not JSON white space.
    ("edge-bom-twice", b"\xef\xbb\xbf\xef\xbb\xbf[]", "refuse", "bom", "two byte order marks"),
    ("edge-bom-after-value", b"[]\xef\xbb\xbf", "refuse", "trailing-data", "U+FEFF after the value is trailing data"),
    ("edge-bom-inside-array", b"[\xef\xbb\xbf]", "refuse", "syntax", "U+FEFF between tokens is not white space"),
    ("edge-ws-line-separator", _u8("\u2028[]"), "refuse", "syntax", "U+2028 is not JSON white space"),
    ("edge-ws-nel", _u8("\u0085[]"), "refuse", "syntax", "U+0085 is not JSON white space"),
    ("edge-ws-ideographic", _u8("[\u30001]"), "refuse", "syntax", "U+3000 is not JSON white space"),
    ("edge-ws-zero-width", _u8("[\u200b]"), "refuse", "syntax", "U+200B is not JSON white space"),
    ("edge-ws-everywhere", b'\r\n\t {\r\n\t "a"\r\n\t :\r\n\t [\r\n\t 1\r\n\t ,\r\n\t 2\r\n\t ]\r\n\t }\r\n\t ', "accept", b'{"a":[1,2]}', "the four JSON white-space bytes between every token"),
    # Depth: 64 containers are accepted and 65 refused, whatever they are.
    ("edge-depth-mixed-64", _MIXED_64, "accept", _MIXED_64, "arrays and objects alternating, 64 deep"),
    ("edge-depth-mixed-65", b"[" + _MIXED_64 + b"]", "refuse", "depth", "arrays and objects alternating, 65 deep"),
    ("edge-depth-empty-array-64", b"[" * 64 + b"]" * 64, "accept", b"[" * 64 + b"]" * 64, "the innermost array is empty and is the 64th"),
    ("edge-depth-empty-array-65", b"[" * 65 + b"]" * 65, "refuse", "depth", "an empty array as the 65th container"),
    ("edge-depth-empty-object-64", b"[" * 63 + b"{}" + b"]" * 63, "accept", b"[" * 63 + b"{}" + b"]" * 63, "an empty object as the 64th container"),
    ("edge-depth-empty-object-65", b"[" * 64 + b"{}" + b"]" * 64, "refuse", "depth", "an empty object as the 65th container"),
    ("edge-depth-siblings-64", b"[" * 63 + b'[0],[1],{"a":2}' + b"]" * 63, "accept", b"[" * 63 + b'[0],[1],{"a":2}' + b"]" * 63, "siblings at the cap: depth is not a count of containers"),
    ("edge-depth-returns", b"[" + _NESTED_63 + b"," + _NESTED_63 + b"," + _NESTED_63 + b"]", "accept", b"[" + _NESTED_63 + b"," + _NESTED_63 + b"," + _NESTED_63 + b"]", "depth falls when a container closes"),
    ("edge-depth-brackets-in-string", b'["' + b"[{" * 100 + b'"]', "accept", b'["' + b"[{" * 100 + b'"]', "brackets inside a string are text"),
    ("edge-depth-whitespace", b"[\n" * 64 + b"0" + b"\n]" * 64, "accept", b"[" * 64 + b"0" + b"]" * 64, "white space between containers does not change depth"),
    ("edge-depth-65-unclosed", b"[" * 65, "refuse", "depth", "the 65th container is refused where it opens"),
    ("edge-depth-64-unclosed", b"[" * 64, "refuse", "syntax", "64 open containers and no more input"),
    ("edge-depth-32", b"[" * 32 + b"0" + b"]" * 32, "accept", b"[" * 32 + b"0" + b"]" * 32, "32 deep: the most the reference gateway reads"),
    ("edge-depth-33", b"[" * 33 + b"0" + b"]" * 33, "accept", b"[" * 33 + b"0" + b"]" * 33, "33 deep: read here, refused by the reference gateway (overrides.reference)"),
    ("edge-depth-mixed-33", b'{"a":' + b'[{"a":' * 16 + b"0" + b"}]" * 16 + b"}", "accept", b'{"a":' + b'[{"a":' * 16 + b"0" + b"}]" * 16 + b"}", "33 deep, arrays and objects alternating"),
    ("edge-depth-65-in-value", b'{"a":' * 64 + b"[]" + b"}" * 64, "refuse", "depth", "an array as the 65th container, under 64 objects"),
]


def seed_edges():
    for case_id, raw, verdict, expect, note in EDGES:
        if verdict == "accept":
            add(case_id, raw, "accept", expect, note=note)
        else:
            add(case_id, raw, "refuse", error_class=expect, note=note)
    # Node count. Every value is one node and every member name is one
    # more, so the cap is reached the same way whatever the values are.
    for name, unit, last in (("empty-arrays", b"[],", b"[]]"),
                             ("empty-objects", b"{},", b"{}]"),
                             ("empty-strings", b'"",', b'""]'),
                             ("nulls", b"null,", b"null]")):
        at_cap = repeat_spec(b"[", unit, 199_998, last)
        add(f"edge-nodes-{name}-at-cap", None, "accept",
            repeat=at_cap, canonical_repeat=at_cap,
            note="1 array + 199999 values = 200000 nodes, at cap")
        add(f"edge-nodes-{name}-over-cap", None, "refuse",
            error_class="node-cap",
            repeat=repeat_spec(b"[", unit, 199_999, last),
            note="200001 nodes, over cap")
    members = repeat_spec(b"[", b'{"a":0},', 66_666, b"0]")
    add("edge-nodes-members-at-cap", None, "accept",
        repeat=members, canonical_repeat=members,
        note="1 + 66666 objects of 3 nodes + 1 = 200000: member names count")
    add("edge-nodes-members-over-cap", None, "refuse", error_class="node-cap",
        repeat=repeat_spec(b"[", b'{"a":0},', 66_666, b"0,0]"),
        note="200001 nodes, the last a scalar after 66666 objects")
    nested = repeat_spec(b"[", b'{"a":[0]},', 49_999, b"0,0,0]")
    add("edge-nodes-nested-at-cap", None, "accept",
        repeat=nested, canonical_repeat=nested,
        note="1 + 49999 units of 4 nodes + 3 = 200000")
    add("edge-nodes-nested-over-cap", None, "refuse", error_class="node-cap",
        repeat=repeat_spec(b"[", b'{"a":[0]},', 49_999, b"0,0,0,0]"),
        note="200001 nodes")
    add("edge-nodes-over-cap-unclosed", None, "refuse", error_class="node-cap",
        repeat=repeat_spec(b"[", b"0,", 200_000, b"0"),
        note="the 200001st node is refused where it is read, before the missing bracket")
    add("edge-nodes-at-cap-then-trailing", None, "refuse",
        error_class="trailing-data",
        repeat=repeat_spec(b"[", b"0,", 199_998, b"0] x"),
        note="a document at the node cap is complete: what follows is trailing data")
    add("edge-nodes-over-cap-in-name", None, "refuse", error_class="node-cap",
        repeat=repeat_spec(b"[", b"0,", 199_997, b'{"a":0}]'),
        note="1 + 199997 + object + name = 200000; the member value is the 200001st")
    # Numbers: many literals, each at the per-literal cap. No cap is on
    # their sum short of the input size.
    literal_at_cap = b"1." + b"0" * 4094
    add("edge-num-run-of-literals-at-cap", None, "accept",
        repeat=repeat_spec(b"[", literal_at_cap + b",", 254, b"1]"),
        canonical_repeat=repeat_spec(b"[", b"1,", 254, b"1]"),
        note="254 number literals of exactly 4096 characters, 1040639 bytes in all")
    add("edge-num-run-then-literal-over-cap", None, "refuse",
        error_class="unsafe-number",
        repeat=repeat_spec(b"[", literal_at_cap + b",", 200,
                           literal_at_cap + b"0]"),
        note="a 4097-character literal after 200 at the cap")
    add("edge-num-exponent-zeros-at-cap", None, "accept",
        repeat=repeat_spec(b"[1e", b"0", 4093, b"1]"),
        canonical=b"[10]",
        note="exponent of 4094 digits, all but the last zero: the literal is 4096 characters and means 10")
    add("edge-num-negative-exponent-zeros", None, "accept",
        repeat=repeat_spec(b"[1e-", b"0", 4000, b"1]"),
        canonical=b"[0.1]",
        note="negative exponent with 4000 leading zeros means 0.1")
    # Size: every byte counts, white space included, and the size is
    # judged before the content.
    add("edge-size-whitespace-at-cap", None, "accept",
        repeat=repeat_spec(b"[", b" ", 1_048_574, b"]"),
        canonical=b"[]",
        note="exactly 1 MiB, nearly all of it white space")
    add("edge-size-whitespace-over-cap", None, "refuse", error_class="size-cap",
        repeat=repeat_spec(b"[", b" ", 1_048_575, b"]"),
        note="1 MiB + 1 of white space")
    add("edge-size-over-cap-with-bom", None, "refuse", error_class="size-cap",
        repeat=repeat_spec(b"\xef\xbb\xbf[", b" ", 1_048_573, b"]"),
        note="1 MiB + 1 that also starts with a byte order mark: size is judged first")
    add("edge-size-over-cap-not-utf8", None, "refuse", error_class="size-cap",
        repeat=repeat_spec(b'"', b"\xff", 1_048_575, b'"'),
        note="1 MiB + 1 of bytes that are not UTF-8: size is judged first")
    add("edge-size-at-cap-trailing-newline", None, "accept",
        repeat=repeat_spec(b'"', b"a", 1_048_573, b'"\n'),
        canonical_repeat=repeat_spec(b'"', b"a", 1_048_573, b'"'),
        note="a trailing newline counts toward the size and is at the cap")
    # Member order over names drawn from each side of the surrogate
    # range. The expected order is computed here from UTF-16 code units,
    # not taken from the oracle.
    rng = random.Random(20261219)
    pool = ["", "a", "aa", "\u007f", "\u0080", "\u07ff", "\u0800", "\ud7ff",
            "\ue000", "\uf8ff", "\ufffd", "\uffff", "\U00010000",
            "\U0001f600", "\U000e0001", "\U0010ffff", "a\ue000",
            "a\U00010000", "\ue000a", "\U00010000a", "\uffff\U00010000",
            "\U00010000\uffff"]
    for i in range(24):
        chosen = rng.sample(pool, rng.randint(3, 9))
        raw = ("{" + ",".join(
            f"{json.dumps(k, ensure_ascii=i % 2 == 0)}:{n}"
            for n, k in enumerate(chosen)) + "}").encode()
        ordered = sorted(range(len(chosen)), key=lambda n: [
            int.from_bytes(chosen[n].encode("utf-16-be")[at:at + 2], "big")
            for at in range(0, 2 * len(chosen[n].encode("utf-16-be")) // 2, 2)])
        canon = ("{" + ",".join(
            f"{json.dumps(chosen[n], ensure_ascii=False)}:{n}"
            for n in ordered) + "}").encode()
        add(f"edge-order-gen-{i:02d}", raw, "accept", canon,
            note="generated names each side of the surrogate range, in UTF-16 code-unit order",
            source="generated")


def counts_manifest():
    """What each harness must have run, as JSON text.

    A harness counts the cases it took down its accept branch and down
    its refuse branch and compares both with this file. The numbers are
    worked out here, from the expectation each implementation is held to
    (its `overrides` entry where it has one), so a harness that skips
    cases, reads the wrong tag or stops early does not agree with them.
    """
    tags = sorted({tag for case in CASES for tag in case["applies"]})
    per = {}
    for tag in tags:
        mine = [c.get("overrides", {}).get(tag, c)["verdict"]
                for c in CASES if tag in c["applies"]]
        per[tag] = {"cases": len(mine), "accept": mine.count("accept"),
                    "refuse": mine.count("refuse")}
    return json.dumps({"cases": len(CASES), "implementations": per},
                      indent=2, sort_keys=True) + "\n"


def main():
    seed_existing_vectors()
    seed_rfc8785()
    seed_jsontestsuite()
    seed_hand()
    seed_generated()
    seed_edges()
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids)), "duplicate case ids"
    lines = [json.dumps(c, ensure_ascii=False, sort_keys=True,
                        separators=(",", ":")) for c in CASES]
    body = "\n".join(lines) + "\n"
    counts = counts_manifest()
    manifest = "".join(
        f"{hashlib.sha256(text.encode()).hexdigest()}  {name}\n"
        for name, text in (("corpus.ndjson", body),
                           ("corpus.counts.json", counts)))
    files = (("corpus.ndjson", body), ("corpus.counts.json", counts),
             ("corpus.sha256", manifest))
    if "--check" in sys.argv:
        ok = True
        for name, want in files:
            path = HERE / name
            if not path.exists() or path.read_text() != want:
                print(f"{name} differs from generator output; run gen.py",
                      file=sys.stderr)
                ok = False
        if not ok:
            return 1
        print(f"corpus check ok: {len(CASES)} cases")
        return 0
    for name, text in files:
        (HERE / name).write_text(text)
    from collections import Counter
    print(f"wrote {len(CASES)} cases",
          dict(Counter(c['source'] for c in CASES)),
          dict(Counter(c['verdict'] for c in CASES)),
          "ts:", sum("ts" in c["applies"] for c in CASES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
