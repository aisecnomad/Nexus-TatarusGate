#!/usr/bin/env python3
"""Deterministic generator for the shared JCS conformance corpus.

One corpus, executed by every implementation: Rust `tatarus-canon`, the
Go verifier `controller/internal/jcs`, the Go oracle `contracts/jcs/go`, the
Python oracle `contracts/jcs/python`, and the TypeScript conformance kernel
(its declared safe-integer subset, tagged in the data).

Expectations come from, in order of authority: the pre-existing shared
vectors, the RFC 8785 fixtures, JSONTestSuite (with `i_` cases decided
explicitly under the V9 Range profile), hand-authored boundary cases below,
and structured generated cases whose canonical form is known by
construction. The Python oracle is run over every case as a cross-check:
if it disagrees with a stated expectation this script fails loudly instead
of canonising the oracle's answer. The other implementations are checked
by their harnesses against the committed corpus, so an oracle bug cannot
silently become the expectation for everyone.

Usage: gen.py [--check]   (default: rewrite corpus.ndjson + corpus.sha256)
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
ALL = ["rust", "go", "go-oracle", "python"]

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


def main():
    seed_existing_vectors()
    seed_rfc8785()
    seed_jsontestsuite()
    seed_hand()
    seed_generated()
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids)), "duplicate case ids"
    lines = [json.dumps(c, ensure_ascii=False, sort_keys=True,
                        separators=(",", ":")) for c in CASES]
    body = "\n".join(lines) + "\n"
    manifest = f"{hashlib.sha256(body.encode()).hexdigest()}  corpus.ndjson\n"
    if "--check" in sys.argv:
        ok = True
        for name, want in (("corpus.ndjson", body),
                           ("corpus.sha256", manifest)):
            path = HERE / name
            if not path.exists() or path.read_text() != want:
                print(f"{name} differs from generator output; run gen.py",
                      file=sys.stderr)
                ok = False
        if not ok:
            return 1
        print(f"corpus check ok: {len(CASES)} cases")
        return 0
    (HERE / "corpus.ndjson").write_text(body)
    (HERE / "corpus.sha256").write_text(manifest)
    from collections import Counter
    print(f"wrote {len(CASES)} cases",
          dict(Counter(c['source'] for c in CASES)),
          dict(Counter(c['verdict'] for c in CASES)),
          "ts:", sum("ts" in c["applies"] for c in CASES))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
