# Shared JCS conformance corpus

One corpus, executed by every canonical-JSON implementation in this
repository, so two parsers cannot drift while CI stays green:

| Tag | Implementation | Harness |
|---|---|---|
| `rust` | `crates/tatarus-canon` | `crates/tatarus-canon/tests/corpus.rs` |
| `go` | `controller/internal/jcs` (differential verifier) | `controller/internal/jcs/corpus_test.go` |
| `go-oracle` | `contracts/jcs/go` | `contracts/jcs/go/corpus_test.go` |
| `python` | `contracts/jcs/python` | `contracts/jcs/python/test_corpus.py` |
| `ts` | `conformance/src/canonical.ts` (safe-integer subset) | `conformance/test/corpus.test.ts` |

Each harness runs in an existing Verified CI lane (rust, controller,
contracts, conformance) and asserts it executed exactly the number of
cases whose `applies` list names it — a harness that silently runs zero
cases fails.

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
TypeScript safe-integer subset; exclusions and divergences are data,
never harness special-cases).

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
corpus equals generator output; `corpus.sha256` makes silent edits
visible in review.

The corpus is append-only with stable IDs. Changing an expectation
requires an ADR-linked commit message. Every differential found by
fuzzing or review lands here as a regression case in the fix PR.
