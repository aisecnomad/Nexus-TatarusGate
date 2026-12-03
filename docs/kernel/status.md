# Status of the Rust kernel workspace

This page says what exists on this branch, what was verified and how to
check it yourself. Numbers come from runs in one container (4 CPUs, Rust
1.97.0 and 1.100.0); nothing here was measured for speed, and no run used a
hardware key store. If this page and the code disagree, the code is right: fix
the page.

**Verified on commit 10c4062, on Rust 1.97.0 (the workspace minimum) and on
Rust 1.100.0 (the version pinned by the `rust-toolchain.toml` of upstream
agentgateway at its commit `b22a72a`):** `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings` and
`cargo test --workspace --locked` pass on both, with 1,643 tests on each, none
ignored and no failures. On the same tree `python3 tools/traceability/validate.py`
accepts the requirements register (3,889 requirements in 23 files),
`coverage.py --check` finds the coverage report current, and the 9 unit tests
of the traceability tools pass.

## Reproduce

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tools/traceability/validate.py
python3 tools/traceability/coverage.py --check
python3 -m unittest discover -s tools/traceability
```

The same three Rust gates on the newer toolchain, in a build directory of its
own so that the two do not overwrite each other:

```bash
rustup toolchain install 1.100.0 --profile minimal --component clippy --component rustfmt
export CARGO_TARGET_DIR=/tmp/tatarus-target-1100
cargo +1.100.0 fmt --all --check
cargo +1.100.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.100.0 test --workspace --locked
```

Run the workspace form, not one crate at a time. Building the whole workspace
turns on features that a single crate does not (Cedar enables serde_json's
`preserve_order`), and one test passed per crate and failed in the workspace
before it was fixed.

## What Rust 1.100.0 changed

The workspace did not build clean on 1.100.0 until these were fixed. Each fix
also builds on 1.97.0, so one source tree serves both. Any other Rust code that
is to share the fork's toolchain will meet the same three.

| Where | What 1.100.0 reports | Fix |
|---|---|---|
| `ManualClock::advance` (tatarus-core) and `SealingKey::seal` (tatarus-crypto) | `AtomicXxx::fetch_update` is deprecated in favour of `try_update`, which 1.97.0 does not have | An explicit compare-exchange loop with the same semantics |
| hex decoding in tatarus-core and tatarus-trust | clippy `chunks_exact_to_as_chunks` | `as_chunks::<2>()`, stable since 1.88; the length is checked before the loop |
| `charset_id!` invocations in tatarus-core | rustfmt lays out macro invocations differently | The 1.100.0 layout, which 1.97.0 also accepts |

Cargo also warned about a `homepage` equal to `repository` and about five
workspace dependency entries that no crate uses. Both are removed.

The two compare-exchange loops each have a test, and each test was checked
against a mutant that replaces the loop by a load followed by a store (a lost
update): `concurrent_advances_are_all_counted` fails against it in 30 of 30
runs and `concurrent_callers_cannot_seal_past_the_limit` in 30 of 30. The first
version of the second test, with one seal per thread, failed in 0 of 10 runs
against the same mutant, so it could not have caught a regression; this is why
a new concurrency test here is run against a mutant before it is trusted.

## Compared with another branch's foundation

Another session built its own `tatarus-canon` and `tatarus-crypto`. The
[differential tool](../../tools/differential/README.md) runs both on the same
inputs. On 2026-12-03 the two canonicalizers agreed on all 303,575 inputs, and
the two crypto crates agreed on every comparison that must agree (digests,
MACs, Ed25519, ES256, HKDF). They differ in four designed ways, listed in the
tool's README; the one that matters is that the other crate accepts
small-order Ed25519 public keys, under which a fixed signature verifies for
every message (identity point) or for a quarter to a half of them.

The same tool ran `tatarus-canon` against the Go `pkg/jcs` of pull request 3:
they agree on every input both accept (248,399, identical bytes), and the Go
package also accepts 29,134 that this crate refuses on purpose, because it
rounds integers beyond 2^53 (`9007199254740993` and `9007199254740992` give one
canonical form) and replaces lone surrogates with U+FFFD.

## Traceability

No requirement is marked implemented or verified: no code or document refers to a requirement ID yet.
What exists is an upper bound ([coverage](../traceability/coverage.md), generated from a hand-kept
[component map](../traceability/component-code.yaml)). Of the 3,889 requirements, 2,290 (1,442 of the 2,757
security-critical ones) name a component that has no code on any branch, so no branch can meet them yet.
The other 1,599 could be met by code that exists, and they are the candidates for requirement-level
evidence (a named, passing test), which is the next layer and is not built.

## What is built

Each crate was written against a contract, then attacked by a separate
reviewer who fixed the defects they could demonstrate with a test. What a
reviewer found and nobody fixed is in [known limits](known-limits.md).

| Crate | Purpose | Tests | Source lines |
| --- | --- | ---: | ---: |
| `tatarus-core` | Shared vocabulary: identifiers, outcomes, reasons, limits, the clock | 44 | 3,629 |
| `tatarus-canon` | Strict JSON parser and RFC 8785 canonical form | 142 | 4,448 |
| `tatarus-crypto` | Signing, verification, hashing and key custody classes over aws-lc-rs | 196 | 6,944 |
| `tatarus-trust` | Signed statements (DSSE), pinned roots, thresholds of distinct people, rollback protection | 109 | 5,230 |
| `tatarus-net` | Mutual TLS 1.3 with SPIFFE identities, bounded HTTP server and client, Unix sockets | 190 | 6,896 |
| `tatarus-devpki` | Development-only certificate authority for tests | 12 | 903 |
| `tatarus-policy` | Cedar evaluation; a verified permit is a type only an evaluation can build | 208 | 7,799 |
| `tatarus-schema` | Fail-closed JSON Schema subset and the typed projection policy reads | 147 | 3,425 |
| `tatarus-mcp` | Strict MCP mediation for the 2025 and 2026 protocol eras | 179 | 7,580 |
| `tatarus-wal` | Framed log, signed statements, replica server, quorum client, reconciliation | 211 | 5,311 |
| `tatarus-registry` | The signed Registry: entries, two-reviewer load, drift verdicts | 203 | 3,335 |

## What is not on this branch

These belong to other sessions or are held for a ruling on the
[ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

- **Owned by other sessions:** delegation tokens, approvals, revocation,
  receipts, the Engine, dataflow and pinning (the `zealous-bardeen` branch),
  the Python reference gateway (PR 2), a Go implementation (PR 3).
- **Held until the trust-service language is ruled:** the Token Service,
  Revocation service, Approval Verifier, gateway and `tatarusctl`.
- **Not built by anyone yet:** see [deviations](deviations.md), "What the
  specification asks for that is not built".
- **Foundation overlap:** the other Rust workspace has its own `canon`,
  `crypto` and `policy` crates under the same names. Which pair lands is a
  ledger decision.

## What is not verified

- No performance number. The specification's targets (for example 15 ms for
  a write-ahead-log write, one second for a kill) are not measured.
- No hardware key store or KMS. The software key store always reports
  evaluation custody, so every high-impact call is refused by design.
- Real-disk durability: fsync ordering is tested by fault injection, not by
  a power cut.
- No fuzzing run beyond the property tests in the crates.
- CI has never run this branch; it has no pull request.
