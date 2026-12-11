# Status of the Rust kernel workspace

This page says what exists on `main`, what is verified in CI, and how to
check it yourself. Measured latency numbers (on shared cloud runners, not the
8-vCPU reference rig) live in [measurements](measurements.md); no run has used
a hardware key store. If this page and the code disagree, the code is right:
fix the page.

**Current workspace snapshot (`main@202b2b2`, pinned Rust `1.100.0` via
`rust-toolchain.toml`, MSRV `1.97.0`):**

- **40 Rust crates** under `crates/` (expanded from the original 11 foundation
  crates across Phases 0–2 and early Phases 3a/3b), passing **`2,549`** tests
  (`0` failed, `7` ignored) across `170` test and doctest suites via
  `cargo test --workspace --locked`.
- **Go off-path controller & JCS oracle** (`controller/` `110` test runs,
  `contracts/jcs/go` `4` tests — `114` Go `-race` test runs total, Go
  stdlib-only), **TypeScript decision conformance suite** (`conformance/`, `25`
  tests), **Python reference gateway** (`reference/`, `123` unit tests), and
  **CI verification suite** (`tools/ci/tests`, `158` unit tests).
- **Traceability register:** `python3 tools/traceability/validate.py` accepts
  all **3,889** normative requirements across 23 files; `coverage.py --check`
  reports **20 of 36** components with code (`18` `library`, `2` `primitives`,
  `16` `none` — `2,285` requirements upper-bound, `1,604` naming unbuilt
  components); `evidence.py --check` verifies **342** requirements with
  test-backed evidence (`5` `full`, `337` `partial`, `0` `qualified` over
  `488` named tests); all **29** traceability unit tests pass.
- **CI gates on `main`:** [`Verified CI`](../../.github/workflows/verified-ci.yml)
  enforces `cargo fmt --all --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo test --workspace --locked`,
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`,
  `cargo-deny` (`deny.toml`), traceability checks, Go `-race` tests, and
  contract fixture verification (`tests/fixtures/contracts/tatarus-canon/SHA256SUMS`).
- The large-number rule, the HTTP/2 flood tests of `tatarus-net` and the
  pinned JWS verifier of `tatarus-crypto` are described in the
  [security review](security-review.md). For per-phase implementation ledgers
  and open operational exit gates, see [Phase 0](../phase-0.md),
  [Phase 1](../phase-1.md), and [Phase 2](../phase-2.md).

## Reproduce

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
python3 tools/traceability/validate.py
python3 tools/traceability/coverage.py --check
python3 -m unittest discover -s tools/traceability
```

The pinned toolchain is 1.100.0, so the four Rust gates above already run on
it. To run the workspace minimum as well, in a build directory of its own so
that the two do not overwrite each other:

```bash
rustup toolchain install 1.97.0 --profile minimal --component clippy --component rustfmt
export CARGO_TARGET_DIR=/tmp/tatarus-target-197
cargo +1.97.0 fmt --all --check
cargo +1.97.0 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.97.0 test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo +1.97.0 doc --workspace --no-deps --locked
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

The same tool ran `tatarus-canon` against the Go `pkg/jcs` of pull request 3 at
`32a9aa5`: they agreed on every input both accept (248,399, identical bytes),
and the Go package also accepted 29,134 that this crate refused, because it
rounded integers beyond 2^53 (`9007199254740993` and `9007199254740992` gave one
canonical form) and replaced lone surrogates with U+FFFD. The package has since
been fixed on both counts, and the result of the rule below is in the next
section.

## The rule for numbers of 2^53 or more

A double cannot tell `9007199254740992` from `9007199254740993`, so a reader
that keeps integers exact and one that reads doubles can disagree about one
document, and a signature over canonical bytes could cover two meanings. The
rule this crate had (refuse plain digits from 2^53 up, round a fraction or an
exponent) closed that but was not a fixed point: `[1e17]` was written as
`[100000000000000000]`, which `parse` refused. The rule now, which the Go
package of pull request 3 applies as well (proposed in [ledger comment
7396022291](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7396022291),
adopted in Go in
[7396231178](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7396231178)):

- below 2^53 in magnitude a number is read as the nearest double, as before;
- from 2^53 up to, but not including, 10^21 it is refused however it is
  written (decision V9, `Range`; see the note after the list);
- from 10^21 up it is accepted only when the canonical spelling of its double
  has exactly the value that was written, so a number written as plain digits,
  whose canonical spelling has an exponent, is refused;
- a spelling of an exponentiated number from 10^21 up is at most 64 characters
  (and raw JSON number tokens across all magnitudes are capped at 4,096
  characters before conversion).

`1e+21`, `1e23`, `1E30` and `1.1805916207174113e+21` are accepted;
`9007199254740992`, `9007199254740992.0`, `1e17`, `100000000000000000` and
`1e20` (all in the refused band), `1.23456789012345678e30` and
`1000000000000000000000` (canonically `1e+21`) are refused. Every accepted
number is written in a form that is accepted again and written the same way,
so a verifier that re-reads the bytes it hashed hashes the same bytes. The one
exception is a `Value` built in code from a double in the refused band:
`to_canonical_bytes` writes it as plain digits, as RFC 8785 says, and `parse`
refuses what it wrote. Typed integers (`Number::from_i64`, `to_value`) are
still refused beyond 2^53 - 1: they carry no spelling.

The band was added by the V9 vote on the ledger so that this crate accepts
no document that the Nexus-Symbiote reader refuses on its number rule; the
earlier rule of this section accepted plain digits that are their own canonical
form, such as `9007199254740992` and `100000000000000000`.

What backs it, all in `tatarus-canon` unless said otherwise:

- 46 shared vectors (`tests/fixtures/numbers/vectors.json`), replayed by
  `tests/number_vectors.rs`, which also checks that the canonical form of each
  accepted vector is accepted and unchanged;
- property tests against an oracle that is not the crate's own (Rust's exact
  and shortest float formatting and a separate decimal comparison): every
  double from 2^53 up to 10^21 is refused as its exact digits, with `.0`, and
  as its shortest digits with an exponent; from 10^21 up the exact digits are
  refused and the shortest digits with an exponent are accepted; and every
  accepted number is a fixed point;
- a mutation check of the judgement, made before V9 and not repeated for the
  whole list since: 19 single-edit mutants of `visit.rs` and
  `spelling.rs` (drop the judgement, compare by value where text is needed and
  the reverse, skip the confirmation of the token, move the threshold or the
  length bound, refuse or accept a typed number, and seven slips in the decimal
  comparison) are each killed by at least one test;
- a mutation check of the band added by V9: four single-edit mutants of the
  check in `visit.rs` (drop it, move its edge from `<` to `<=`, widen it to
  10^22, narrow it to 10^20) are each killed by at least six named tests;
- the cross-implementation run, made before V9 and not repeated for it
  (`tools/differential`, 645,388 inputs): against
  the Go package at `753fc09` all 645,388 agree (426,766 accepted with
  identical bytes, 218,622 refused by both). The other Rust crate
  (`zealous-bardeen` at `2531328`) still has the earlier rule and differs on
  102,653 inputs; a script written for the check, with its own statement of
  both rules, finds each difference to be a number that the two rules judge
  differently;
- `tatarus-policy`: a number from 2^53 up to 10^21 never reaches policy, and
  one of 10^21 or more reaches it as a float and is denied
  (`permit_binding.rs`).

Cross-implementation alignment and what remains open. The V9 `[2^53, 10^21)`
refused band and the 4,096-character raw number token ceiling are now enforced
across `tatarus-canon`, the Go controller and JCS contract oracle
(`controller/internal/jcs`, `contracts/jcs/go`), and the Python reference
gateway and JCS oracle (`reference/tatarusgate/protocol.py`,
`contracts/jcs/python`), verified against
`crates/tatarus-canon/tests/fixtures/numbers/vectors.json` in CI. What remains
unverified here is a live differential replay against an
external Nexus-Symbiote verifier binary (whose plain-digit refusal from 2^53 up
was reported by the Go session rather than executed in this repository) and a
post-V9 rerun of the 645,388-input `tools/differential` corpus.

## Traceability

No requirement is marked qualified yet. [Evidence](../traceability/evidence.md)
exists for **342 of 3,889** requirements (**303 of 2,757** security-critical:
`5` `full`, `337` `partial`, `0` `qualified` over `488` named tests), by name of
test and with what each test does not show. Beyond that is an upper bound
([coverage](../traceability/coverage.md), generated from the hand-kept
[component map](../traceability/component-code.yaml)): of the **3,889**
requirements, **1,604** (**949** of the 2,757 security-critical ones) name at
least one component with no Rust crate yet (`level: none`), while **2,285**
(**58.8%**: `1,483` at `library`, `802` at `primitives`) have code for every
named component on `main`.

## What is built

Each crate is implemented against its specification/ADR contract and reviewed
with adversarial negative tests; unfixed findings remain recorded in
[known limits](known-limits.md). The workspace contains **40
Rust crates** under `crates/` (grouped below; 38 at `main@202b2b2`), plus the Go stdlib off-path
reconciler under `controller/` and the Python reference gateway under
`reference/`:

| Group | Crates on `main` (`40` total) | Reference Ledger |
| --- | --- | --- |
| **Foundation kernel (`11`)** | `tatarus-core`, `tatarus-canon`, `tatarus-crypto`, `tatarus-trust`, `tatarus-net`, `tatarus-devpki`, `tatarus-policy`, `tatarus-schema`, `tatarus-mcp`, `tatarus-wal`, `tatarus-registry` | Original foundation kernel (historically 1,688 tests at `6a14391`) |
| **Phase 0 revocation & CLI (`4`)** | `tatarus-revocation`, `tatarus-revocation-state`, `tatarus-revocation-api`, `tatarusctl` | [Phase 0](../phase-0.md) |
| **Phase 1 identity, delegation & evidence (`12`)** | `tatarus-edge-auth`, `tatarus-token`, `tatarus-token-service`, `tatarus-exchange-proof`, `tatarus-postgres-replay`, `tatarus-idp-events`, `tatarus-idp-session`, `tatarus-federation`, `tatarus-dispatch-record`, `tatarus-audit-ledger`, `tatarus-state-store`, `tatarus-node-state` | [Phase 1](../phase-1.md) |
| **Phase 2 policy, Envoy, egress, adapters & global revocation (`9`)** | `tatarus-engine`, `tatarus-pap`, `tatarus-pep`, `tatarus-envoy`, `tatarus-egress`, `tatarus-dataplane-diff`, `tatarus-relationship`, `tatarus-vault`, `tatarus-revocation-global` | [Phase 2](../phase-2.md) |
| **Phase 3a / 3b kernels (`2`)** | `tatarus-approval` (WebAuthn/lanes/rotas kernel), `tatarus-inspection` (deterministic zones, spotlighting, PII/secrets/injection/MNPI scanners, risk router, streaming hold-back) | [Roadmap](../roadmap.md) |

| **Release 1a path assembly (`3`)** | `tatarus-extproc` (the Envoy `ext_proc` request path with its dispatch intent on the signed Receipt WAL), `tatarus-extproc-server` (Envoy's `ext_authz` and `ext_proc` services as gRPC over mutual TLS, one call thread from `Check` to the end of its stream, behind a `Gateway`; its `deployment` module binds the ports to the signed Registry, Token Service verifier, revocation replica, route rate limiter, decision Engine and WAL recorder, with the Token Service client failing closed until R1a-4; a library, the binary is the next increment), `tatarus-connector` (the first-party connector: an OAuth resource server behind mutual TLS with one read and one reversible write, the backend credential held by it alone, and a `serve`/`backend` binary) | [ADR 0027](../adr/0027-release-1a-is-one-qualified-path.md), [release contract](../release-contract.md) |

*(Count check: `11 + 4 + 12 + 9 + 2 + 3 = 41` crates matching `crates/*` in `Cargo.toml`.)*

## What is not built yet

See [deviations](deviations.md) ("What the specification asks for that is not
built") and [coverage](../traceability/coverage.md) for the exact list of
unbuilt components (`16` components at `level: none`, plus networked production
service binaries, Helm packaging, and GPU/auditor inference services).

## What is not verified

- **Reference-rig performance:** Shared-runner measurements for Cedar policy
  evaluation (`tatarus-policy`) and local high-assurance SVID proofs
  (`tatarus-exchange-proof`) are recorded in [measurements](measurements.md).
  No number has been collected on the dedicated 8-vCPU / 3-AZ reference rig.
  Cedar evaluation is at or under the `<= 600 µs` Phase 2 target
  ([ADR 0028](../adr/0028-policy-evaluation-target.md)) at the 99th percentile
  on small and typical bundles in three shared-container runs, the worst line
  within 3% of it, and is over it on the large bundle.
- **Hardware key custody:** No KMS or HSM backend is connected in CI. The
  software key store reports `Evaluation` custody so high-impact calls fail
  closed by design.
- **Real-disk power-cut durability:** `fsync` ordering is tested by fault
  injection, not by a physical power cut.
- **Continuous fuzzing:** Six `libFuzzer` targets covering untrusted parse
  surfaces (`tatarus-canon`, `tatarus-schema`, `tatarus-mcp` request, SSE, and
  response paths) live under [`fuzz/`](../../fuzz/README.md) and run on PRs and
  a weekly schedule via
  [`.github/workflows/fuzz.yml`](../../.github/workflows/fuzz.yml) alongside
  the `68` `proptest!` suites; dedicated persistent corpus minimization,
  long-horizon production campaigns, and fuzzing of later-phase crates remain
  open.
- **Live cluster operational gates:** `Verified CI` runs on every PR and push
  to `main`, including local/kind rehearsals (`revocation-cluster.yml`,
  `envoy-wire-baseline.yml`, `spire-workload-api.yml`, `upstream-baseline.yml`,
  `fork-roundtrip.yml`), while 30-day rolling kill drills, 3-AZ PostgreSQL/WAL
  failover drills, live multi-region revocation, and independent security
  reviews remain open operational gates.
