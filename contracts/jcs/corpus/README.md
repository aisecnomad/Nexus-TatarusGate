# Shared JCS conformance corpus

One corpus, executed by every canonical-JSON implementation in this
repository, so two parsers cannot drift while CI stays green:

| Tag | Implementation | Harness |
|---|---|---|
| `rust` | `crates/tatarus-canon` | `crates/tatarus-canon/tests/corpus.rs` |
| `go` | `controller/internal/jcs` (differential verifier) | `controller/internal/jcs/corpus_test.go` |
| `go-oracle` | `contracts/jcs/go` | `contracts/jcs/go/corpus_test.go` |
| `python` | `contracts/jcs/python` | `contracts/jcs/python/test_corpus.py` |
| `reference` | `reference/tatarusgate/protocol.py` (the Python reference gateway; depth 32) | `reference/tests/test_jcs_corpus.py` |
| `ts` | `conformance/src/canonical.ts` (safe-integer subset) | `conformance/test/corpus.test.ts` |

Each harness runs in an existing Verified CI lane (rust, controller,
contracts, reference, conformance).

## The count check

`corpus.counts.json` says, for each tag, how many cases that
implementation is to accept and how many it is to refuse. The generator
works the numbers out from the expectation each implementation is held
to. Each harness counts the cases it took down its accept branch and
down its refuse branch, after the assertions of that branch, and
compares both numbers with the file. A harness that skips cases, reads
the wrong tag, stops early or takes a case down the wrong branch does
not agree with it. Each harness also keeps a floor under the total; the
corpus is append-only, so the floor only rises.

## Format

`corpus.ndjson`, one case per line. Inputs and canonical outputs are
base64 so invalid UTF-8, BOM and control bytes survive. Long periodic
inputs (cap boundaries, JSONTestSuite structure cases) use an
`input_repeat` / `canonical_repeat` spec instead:
`prefix + unit * count + suffix`, each part base64.

Fields: `id` (stable), `profile` (`range-v9`, the V9 Range profile),
`source`, `applies`, `input_b64` or `input_repeat`, `verdict`
(`accept`/`refuse`), `canonical_b64` or `canonical_repeat` plus `sha256`
of the canonical bytes, `error_class`, `note`, and optional `overrides`
(per-implementation expectation where a declared profile differs — the
TypeScript safe-integer subset and the reference gateway; exclusions
and divergences are data, never harness special-cases).

## Declared differences

Three implementations are held to something other than the profile
verdict for some cases. Each difference is stated in the data.

- `ts` canonicalises values, not text, and takes safe integers only. It
  runs the cases whose `applies` list names it, and an `overrides.ts`
  entry gives its verdict where that differs.
- `reference` reads every case. It bounds nesting at 32 where the
  profile bounds it at 64, and it counts brackets over the raw bytes
  before it reads anything else, so whatever opens more than 32
  containers is refused for depth. It counts nodes after it has read the
  whole document, so a document over the node cap that is also not JSON
  is refused as not JSON. Both are `overrides.reference` entries, worked
  out in `gen.py` from the input alone. It gives one reason,
  `invalid_json`, for every class other than `size-cap`, `depth` and
  `node-cap`.
- `rust` reports a lone surrogate as `syntax` (below).

The Python SDK (`sdk/python/tatarusgate_middleware`) does not implement
the profile and does not run the corpus. Its sorted-key encoding is
compared only with itself, inside one process
([known limit JCS-2](../../../docs/kernel/known-limits.md#canonical-json-across-implementations)).

## Error taxonomy

Closed set: `unsafe-number`, `duplicate-key`, `lone-surrogate`, `depth`,
`node-cap`, `size-cap`, `trailing-data`, `syntax`, `invalid-utf8`, `bom`.
Harnesses map internal errors onto these classes; a class mismatch fails
("both refuse, different reason" must not mask a divergence). One
documented equivalence: Rust has no lone-surrogate `ParseError` variant
and reports `syntax`, so a `lone-surrogate` case accepts `syntax` from
the Rust harness only.

## Provenance and regeneration

`gen.py` builds the corpus deterministically (seeded, no network) from
the pre-existing shared vectors, the RFC 8785 fixtures, JSONTestSuite
(`i_` cases decided explicitly under the Range profile, stated in each
note), hand-authored boundary cases, and structured generated cases.
Expectations are stated in the generator; the Python oracle is run as a
cross-check and the generator fails if it disagrees, so oracle bugs do
not silently canonise. `python3 gen.py --check` proves the committed
corpus and `corpus.counts.json` equal generator output; `corpus.sha256`
covers both and makes silent edits visible in review.

## What the cases cover

Besides the earlier sources, the `edge-` cases state the places a second
implementation is most likely to read differently:

- **Node count.** The cap reached with empty arrays, empty objects,
  strings, literals, member names and nested mixes, at the cap and one
  over; a document over the cap that is also cut short; a document at
  the cap followed by trailing data.
- **Duplicate members.** Every route by which two spellings reach one
  name (escape against UTF-8, short escape against `\u`, hex case,
  surrogate-pair escapes), at depth and in a later sibling; a duplicate
  followed by broken input; and names that are not duplicates (a
  trailing NUL, composed against decomposed, compatibility characters,
  case, white space). The reserved member name is refused.
- **Numbers.** Zero under every exponent, exponents no machine integer
  holds, both ends of the double range, the subnormal rounding points,
  ties at the edge of the refused band, every spelling of 1e21, the
  64-character and 4,096-character caps, a megabyte of literals each at
  the cap, and digits that are not ASCII digits.
- **Unicode.** Member order each side of the surrogate range (UTF-16
  code units, not UTF-8 bytes or code points), fixed and generated;
  every unpaired-surrogate shape; ill-formed UTF-8 of each kind;
  noncharacters, U+2028 and U+2029, C1 controls and escape spellings;
  byte order marks and white space that is not JSON white space.
- **Depth.** 64 and 65 containers as arrays, objects and mixes, empty
  and not, with siblings at the cap and white space between; brackets
  inside strings; 32 and 33 for the reference gateway.

The corpus is append-only with stable IDs. Changing an expectation
requires an ADR-linked commit message. Every differential found by
fuzzing or review lands here as a regression case in the fix PR.
