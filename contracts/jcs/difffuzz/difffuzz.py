#!/usr/bin/env python3
"""Differential fuzzing for the JCS canonicalisers (plan slice 4).

Feeds identical bytes to three implementations of the V9 Range profile
and compares verdict, error class and canonical bytes:

  rust    crates/tatarus-canon, via the feature-gated canon-difffuzz bin
  go      controller/internal/jcs (shipping), via its difffuzz test binary
  python  contracts/jcs/python oracle, imported in-process

Fixed controls check the profile boundaries before the seeded cases.
The two seeded generators alternate deterministically:
structure-aware generation biased to the profile edges (number band
boundaries and spellings, mantissas past the 800 digits Go's
strconv.ParseFloat reads correctly, duplicate/escaped/astral keys,
depth and node counts near the caps), and byte-level mutation of
shared-corpus seeds.

Deterministic mode (CI):  --seed N --cases 10000   (default)
Campaign mode (release):  --seconds 3600           (batches until the
deadline; the seed advances per batch and is printed, so any mismatch
reproduces with --seed/--cases alone)

A control mismatch prints the case name, input digest and implementations.
A seeded mismatch prints the seed, case index, input as base64, each
implementation's result, and a corpus-regression NDJSON line ready to
review and append to contracts/jcs/corpus/corpus.ndjson (expectations
from the Python oracle; a human confirms which side is right before it
lands). Exit status: 0 = zero mismatches, 1 = mismatch, 2 = harness
error. See README.md in this directory for the CI wiring.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "python"))

from canon import CanonError, canonicalize  # noqa: E402

Result = tuple[str, str | None, bytes | None]

DEFAULT_SEED = 20261217
DEFAULT_CASES = 10_000
BATCH = 2_000
MAX_SEED_BYTES = 4_096  # corpus seeds larger than this are cap shapes, not mutation fodder
# One helper batch is ~2,000 cases and finishes in well under a second at the
# measured rate. This bound stops a wedged helper; subprocess kills the child
# before TimeoutExpired is raised.
HELPER_TIMEOUT_SECONDS = 60


# ---------------------------------------------------------------- oracle

def python_error_class(message: str) -> str:
    """Map oracle messages to the corpus taxonomy.

    Mirrors contracts/jcs/python/test_corpus.py:error_class; keep the two
    in step (the corpus harness is the authority).
    """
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
    if any(s in m for s in ("magnitude", "finite", "spelling",
                            "plain integer", "canonical spelling", "too long",
                            "exceeds 64 characters")):
        return "unsafe-number"
    return "syntax"


def run_python(raw: bytes) -> Result:
    try:
        return ("accept", None, canonicalize(raw))
    except CanonError as err:
        return ("refuse", python_error_class(str(err)), None)


def run_helper(argv: list[str], cases: list[bytes]) -> list[Result]:
    """One batch through a helper speaking the line protocol.

    JCS_DIFFFUZZ_HELPER selects the Go test-binary entry point. The Rust
    helper ignores the variable.
    """
    payload = "\n".join(base64.b64encode(c).decode() or "-" for c in cases) + "\n"
    env = os.environ.copy()
    env["JCS_DIFFFUZZ_HELPER"] = "1"
    try:
        proc = subprocess.run(
            argv,
            input=payload,
            capture_output=True,
            text=True,
            timeout=HELPER_TIMEOUT_SECONDS,
            env=env,
        )
    except subprocess.TimeoutExpired as err:
        raise RuntimeError(
            f"helper {argv} timed out after {HELPER_TIMEOUT_SECONDS}s and was stopped"
        ) from err
    if proc.returncode != 0:
        raise RuntimeError(f"helper {argv} exited {proc.returncode}: {proc.stderr[:500]}")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != len(cases):
        raise RuntimeError(f"helper {argv} replied {len(lines)} lines for {len(cases)} cases")
    results = []
    for line in lines:
        verdict, _, rest = line.partition(" ")
        if verdict == "accept":
            results.append(("accept", None, base64.b64decode(rest)))
        elif verdict == "refuse":
            results.append(("refuse", rest.strip(), None))
        else:  # internal-mismatch and anything unexpected is a finding
            results.append((verdict, rest.strip(), None))
    return results


def agrees(results: dict[str, tuple]) -> bool:
    """All three agree on verdict, class and canonical bytes.

    One documented equivalence (corpus/README.md): Rust has no
    lone-surrogate ParseError variant and reports syntax.
    """
    verdicts = {r[0] for r in results.values()}
    if len(verdicts) != 1:
        return False
    if verdicts == {"accept"}:
        return len({r[2] for r in results.values()}) == 1
    classes = {r[1] for r in results.values()}
    if len(classes) == 1:
        return True
    # Only Rust may use the equivalence; Go and Python must both name
    # the lone surrogate.
    return (results["rust"][1] == "syntax"
            and results["go"][1] == results["python"][1] == "lone-surrogate")


# ------------------------------------------------------------ generation

NUMBER_EDGES = [
    "0", "-0", "1", "-1", "0.1", "4.50", "1e2", "1E2", "1e+2", "100.0",
    "9007199254740991", "9007199254740992", "9007199254740993",
    "-9007199254740991", "-9007199254740992", "9.007199254740991e15",
    "9.007199254740992e15", "1e15", "1e16", "1e17", "1e20", "1e21",
    "1E30", "1e30", "1.0e30", "1.23456789012345678e30", "123456789012345678901234567890",
    "999999999999999999999", "1000000000000000000000", "5e-324", "2.5e-324",
    "1e-7", "0.0000001", "0.000001", "1e-6", "1.7976931348623157e308",
    "1e309", "-1e309", "0e999", "0.0e-999", "123456789.123456789",
    "3.141592653589793", "2e-308", "4.9e-324", "9007199254740991.0",
    "9007199254740992.0", "1" + "0" * 63, "1" + "0" * 64, "1" + "0" * 65,
    "0." + "0" * 100 + "1", "1e" + "9" * 20, "01", "+1", ".5", "1.",
    "1e", "1e+", "-", "NaN", "Infinity", "0x10", "1_000",
]
KEY_POOL = [
    '"a"', '"b"', '"A"', '"aa"', '"a\\u0062"', '"\\u0061"', '"\\u0041"',
    '"\\ud800\\udc00"', '"\\udc00\\ud800"', '"\\ud800"', '"\\udfff"',
    '"\\ue000"', '"\\uffff"', '"\U00010000"', '"\ue000"', '"é"', '"e\\u0301"',
    '""', '" "', '"\\n"', '"\\u0000"', '"\\ud83d\\ude00"', '"😀"',
    '"$serde_json::private::Number"', '"__proto__"', '"constructor"',
]
STRING_POOL = KEY_POOL + [
    '"hello"', '"\\u0048\\u0065\\u006c\\u006c\\u006f"', '"tab\\there"',
    '"\\/"', '"\\\\"', '"\\""', '"\\x"', '"\\u00"', '"\\u00g0"',
    '"line1\nline2"', '"\x01"', '"\x1f"', '"\x7f"', '"\xc3\xa9"',
]
SCALARS = ["true", "false", "null", "True", "nul", "nulll"]


def gen_number(rng: random.Random) -> str:
    if rng.random() < 0.6:
        return rng.choice(NUMBER_EDGES)
    kind = rng.randrange(5)
    if kind == 0:  # integer near the safe boundary
        base = (1 << 53) + rng.randint(-4, 4)
        return str(rng.choice([base, -base]))
    if kind == 1:  # random decimal spelling
        digits = "".join(rng.choice("0123456789") for _ in range(rng.randint(1, 25)))
        frac = rng.choice(["", "." + "".join(rng.choice("0123456789")
                                             for _ in range(rng.randint(1, 10)))])
        exp = rng.choice(["", f"e{rng.randint(-330, 330)}", f"E+{rng.randint(0, 40)}"])
        return rng.choice(["", "-"]) + digits + frac + exp
    if kind == 2:  # magnitude sweeping the band
        return f"{rng.randint(1, 999)}e{rng.randint(13, 24)}"
    if kind == 3:  # long mantissa past the 800 digits ParseFloat reads
        # correctly: dense digits, trailing-zero runs, and both forms,
        # with the exponent sweeping accept, band-refuse and overflow
        digits = rng.randint(780, 1200)
        body = "".join(rng.choice("0123456789") for _ in range(digits))
        if rng.random() < 0.15:
            body = body[:rng.randint(1, 16)].ljust(digits, "0")  # trailing-zero run
        shift = rng.choice([rng.randint(-2, 12), rng.randint(-400, -300),
                            rng.randint(200, 330), rng.randint(-1200, -1100)])
        exp = -digits + shift
        if rng.random() < 0.5:
            return f"{body}e{exp}"  # integer form
        return f"0.{body[1:]}e{exp + digits}"  # fraction form
    return str(rng.randint(-(1 << 53), 1 << 53))


def gen_string(rng: random.Random) -> str:
    if rng.random() < 0.7:
        return rng.choice(STRING_POOL)
    chars = "abcXYZ 09é😀\x00\x1f\"\\/"
    body = "".join(rng.choice(chars) for _ in range(rng.randint(0, 12)))
    return json.dumps(body, ensure_ascii=rng.random() < 0.5)


def gen_value(rng: random.Random, depth: int) -> str:
    roll = rng.random()
    if depth > 6 or roll < 0.45:
        return rng.choice([gen_number(rng), gen_string(rng), rng.choice(SCALARS)])
    if roll < 0.72:  # array; occasionally wide or deep
        if depth == 0 and rng.random() < 0.03:
            n = rng.choice([500, 1_000, 2_000])
            return "[" + ",".join(gen_number(rng) for _ in range(n)) + "]"
        items = [gen_value(rng, depth + 1) for _ in range(rng.randint(0, 6))]
        return "[" + ",".join(items) + "]"
    # object, with duplicate-key injection (incl. escape collisions)
    pairs = []
    keys = [rng.choice(KEY_POOL) for _ in range(rng.randint(0, 5))]
    if keys and rng.random() < 0.25:
        keys.append(rng.choice(keys))
    if rng.random() < 0.1:
        keys += ['"a"', '"\\u0061"']
    for key in keys:
        pairs.append(f"{key}:{gen_value(rng, depth + 1)}")
    return "{" + ",".join(pairs) + "}"


def gen_structured(rng: random.Random) -> bytes:
    roll = rng.random()
    if roll < 0.04:  # depth near the 64 cap
        depth = rng.randint(58, 70)
        text = "[" * depth + gen_number(rng) + "]" * depth
    elif roll < 0.07:  # whitespace set and trailing data
        ws = rng.choice([" ", "\t", "\n", "\r", "\x0b", "\x0c", "\xa0", "﻿"])
        text = ws + gen_value(rng, 0) + rng.choice([ws, ws + "{}", ws + "x", ""])
    elif roll < 0.09:  # BOM / invalid UTF-8 prefixes handled as bytes below
        return rng.choice([b"\xef\xbb\xbf", b"\xff", b"\xc0\xaf", b"\xed\xa0\x80"]) \
            + gen_value(rng, 0).encode()
    else:
        text = gen_value(rng, 0)
    return text.encode("utf-8", "surrogatepass") if isinstance(text, str) else text


def load_seeds(corpus: Path) -> list[bytes]:
    seeds = []
    for line in corpus.read_text().splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        if "input_b64" not in case:
            continue  # repeat-spec cap shapes are not mutation fodder
        raw = base64.b64decode(case["input_b64"])
        if 0 < len(raw) <= MAX_SEED_BYTES:
            seeds.append(raw)
    if not seeds:
        raise RuntimeError(f"no mutation seeds in {corpus}")
    return seeds


MUTATION_TOKENS = [b"e", b"E", b"+", b"-", b".", b"0", b"9", b'"', b"\\u0061",
                   b"\\ud800", b"[", b"]", b"{", b"}", b",", b":", b" ",
                   b"\x00", b"\xff", b"true", b"null", b"1e21", b"9007199254740992"]


def gen_mutated(rng: random.Random, seeds: list[bytes]) -> bytes:
    data = bytearray(rng.choice(seeds))
    for _ in range(rng.randint(1, 4)):
        if not data:
            data = bytearray(b"{}")
        op = rng.randrange(5)
        at = rng.randrange(len(data) + 1)
        if op == 0 and at < len(data):  # flip a byte
            data[at] = rng.randrange(256)
        elif op == 1:  # insert a token
            data[at:at] = rng.choice(MUTATION_TOKENS)
        elif op == 2 and len(data) > 1:  # delete a span
            end = min(len(data), at + rng.randint(1, 8))
            del data[at:end]
        elif op == 3:  # truncate or extend
            data = data[:at] if rng.random() < 0.5 else data + rng.choice(MUTATION_TOKENS)
        else:  # splice a span from another seed
            other = rng.choice(seeds)
            start = rng.randrange(len(other))
            data[at:at] = other[start:start + rng.randint(1, 16)]
    return bytes(data)


def generate(seed: int, count: int, seeds: list[bytes]) -> list[tuple[str, bytes]]:
    """Deterministic case list: even indices structured, odd mutated."""
    rng = random.Random(seed)
    cases = []
    for i in range(count):
        if i % 2 == 0:
            cases.append(("structured", gen_structured(rng)))
        else:
            cases.append(("mutated", gen_mutated(rng, seeds)))
    return cases


# -------------------------------------------------------------- reporting

def corpus_line(seed: int, index: int, mode: str, raw: bytes,
                oracle: tuple) -> str:
    verdict, error_class, canonical = oracle
    line = {
        "applies": ["rust", "go", "go-oracle", "python"],
        "canonical_b64": base64.b64encode(canonical).decode() if canonical else None,
        "error_class": error_class,
        "id": f"difffuzz-{seed}-{index}",
        "input_b64": base64.b64encode(raw).decode(),
        "note": f"differential fuzz mismatch ({mode}); expectations from the "
                "Python oracle — confirm which side is right before landing",
        "profile": "range-v9",
        "source": "difffuzz",
        "verdict": verdict,
    }
    if canonical:
        line["sha256"] = hashlib.sha256(canonical).hexdigest()
    return json.dumps(line, sort_keys=True, separators=(",", ":"))


def profile_controls() -> list[tuple[str, bytes, bytes | str]]:
    """Expected canonical bytes on acceptance, or the required refusal class.

    Build these outside the random stream so a seed always replays the same
    mutations. The 4 KiB seed limit excludes the object-count boundaries.
    """
    # Array + 66,666 * (object + member name + value) = 199,999 nodes.
    # Keep even the escaped form under the independent 1 MiB input cap.
    escaped = b"[" + br'{"\u0061":-0},' * 66_666
    canonical = b"[" + b'{"a":0},' * 66_666

    # At depth 64, a supplementary character sorts before U+E000 by
    # UTF-16 code units. State the bytes independently of all three parsers.
    left, right = b"[" * 63, b"]" * 63
    raw = left + br'{"\ue000":-0,"\ud800\udc00":9007199254740991}' + right
    ordered = left + '{"\U00010000":9007199254740991,"\ue000":0}'.encode() + right
    return [
        ("nodes-200000", escaped + b"0]", canonical + b"0]"),
        ("nodes-200001", escaped + b"0,0]", "node-cap"),
        ("object-keys-265", canonical + b'{"a":0}]', "node-cap"),
        ("unicode-order-depth-64", raw, ordered),
        ("canonical-depth-64", ordered, ordered),
        ("unicode-order-depth-65", b"[" + raw + b"]", "depth"),
        ("duplicate-at-depth-64", left + br'{"a":0,"\u0061":1}' + right, "duplicate-key"),
        ("unsafe-at-depth-64", left + b'{"a":9007199254740992}' + right, "unsafe-number"),
    ]


def evaluate(raws: list[bytes], rust_bin: str, go_bin: str) -> dict[str, list[Result]]:
    return {
        "rust": run_helper([rust_bin], raws),
        "go": run_helper([go_bin], raws),
        "python": [run_python(raw) for raw in raws],
    }


def check_controls(rust_bin: str, go_bin: str) -> int:
    controls = profile_controls()
    results = evaluate([raw for _, raw, _ in controls], rust_bin, go_bin)
    mismatches = 0
    for i, (name, raw, expected) in enumerate(controls):
        want = (("accept", None, expected) if isinstance(expected, bytes)
                else ("refuse", expected, None))
        wrong = [impl for impl, rows in results.items() if rows[i] != want]
        if wrong:
            mismatches += 1
            # Keep logs bounded for the large generated documents.
            print(f"CONTROL MISMATCH {name} implementations={','.join(wrong)} "
                  f"input_sha256={hashlib.sha256(raw).hexdigest()}")
    print(f"JCS profile controls: {len(controls)} cases, {mismatches} mismatches")
    return mismatches


def run_batch(seed: int, cases: list[tuple[str, bytes]],
              rust_bin: str, go_bin: str, offset: int = 0) -> int:
    results = evaluate([raw for _, raw in cases], rust_bin, go_bin)
    mismatches = 0
    for i, (mode, raw) in enumerate(cases):
        per_impl = {name: res[i] for name, res in results.items()}
        if agrees(per_impl):
            continue
        mismatches += 1
        print(f"MISMATCH seed={seed} index={offset + i} mode={mode}")
        print(f"  input_b64={base64.b64encode(raw).decode()}")
        for name in ("rust", "go", "python"):
            verdict, error_class, canonical = per_impl[name]
            detail = (base64.b64encode(canonical).decode()
                      if canonical is not None else error_class)
            print(f"  {name}: {verdict} {detail}")
        print(f"  corpus-line: {corpus_line(seed, offset + i, mode, raw, per_impl['python'])}")
    return mismatches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int,
                        default=int(os.environ.get("DIFFFUZZ_SEED", DEFAULT_SEED)))
    parser.add_argument("--cases", type=int,
                        default=int(os.environ.get("DIFFFUZZ_CASES", DEFAULT_CASES)))
    parser.add_argument("--seconds", type=float,
                        default=float(os.environ.get("DIFFFUZZ_SECONDS", 0)),
                        help="campaign mode: run batches until this deadline")
    parser.add_argument("--corpus", type=Path,
                        default=HERE.parent / "corpus" / "corpus.ndjson")
    parser.add_argument("--rust-bin", default=os.environ.get(
        "DIFFFUZZ_RUST_BIN", str(ROOT / "target" / "debug" / "canon-difffuzz")))
    parser.add_argument("--go-bin", default=os.environ.get(
        "DIFFFUZZ_GO_BIN", str(ROOT / "target" / "difffuzz-go")))
    args = parser.parse_args(argv)

    for name, path in (("rust", args.rust_bin), ("go", args.go_bin)):
        if not Path(path).is_file():
            print(f"difffuzz: {name} helper not built: {path}\n"
                  "build: cargo build -p tatarus-canon --features difffuzz "
                  "--bin canon-difffuzz && (cd controller && go test -c "
                  "-o ../target/difffuzz-go ./internal/jcs/difffuzz)",
                  file=sys.stderr)
            return 2

    try:
        if check_controls(args.rust_bin, args.go_bin):
            return 1
        seeds = load_seeds(args.corpus)
        started = time.monotonic()
        total = mismatches = 0
        seed = args.seed
        while True:
            count = BATCH if args.seconds else args.cases
            cases = generate(seed, count, seeds)
            mismatches += run_batch(seed, cases, args.rust_bin, args.go_bin)
            total += count
            if not args.seconds or time.monotonic() - started >= args.seconds:
                break
            seed += 1
    except RuntimeError as err:
        print(f"difffuzz: {err}", file=sys.stderr)
        return 2
    elapsed = time.monotonic() - started
    print(f"difffuzz: {total} cases, seeds {args.seed}..{seed}, "
          f"{mismatches} mismatches, {elapsed:.1f}s")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
