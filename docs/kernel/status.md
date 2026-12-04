# Status of the Rust kernel workspace

This page says what exists on this branch, what was verified and how to
check it yourself. Numbers come from runs in one container (4 CPUs, Rust
1.97.0 and 1.100.0); nothing here was measured for speed, and no run used a
hardware key store. If this page and the code disagree, the code is right: fix
the page.

**Verified on commit `e8ec458`, on Rust 1.100.0 (the pinned toolchain: ledger
V5 makes it follow agentgateway's, whose `rust-toolchain.toml` at its commit
`b22a72a` names 1.100.0) and on Rust 1.97.0 (the workspace minimum,
`rust-version`):** `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings` and
`cargo test --workspace --locked` pass on both, with 1,960 tests in 61 test
binaries on each, none ignored and no failures (commit `4e199c0` had 1,710 in 50), and
`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` builds the
documentation of all 12 crates of the workspace without a warning: the 11 described
below and `tatarus-pep`, which another session builds and this page does not cover. On
the same tree `python3 tools/traceability/validate.py` accepts the requirements
register (3,889 requirements in 23 files), `coverage.py --check` finds the
coverage report current, `evidence.py --check` finds the 14 evidence entries
and their tests, the 29 unit tests of the traceability tools pass, and
`sha256sum -c SHA256SUMS` passes in `tests/fixtures/contracts/tatarus-canon`.
The large-number rule, the HTTP/2 flood tests of `tatarus-net` and the pinned
JWS verifier of `tatarus-crypto` are described in the
[security review](security-review.md).

`cargo-deny` is not installed in the container that ran the gates above, so it was not run
there. The `Supply chain` workflow ran it on `34340cd` and passed (the GitHub API, read at
15:39 UTC on 2026-12-04), and no `Cargo.toml`, `Cargo.lock` or `deny.toml` differs between
`34340cd` and `e8ec458`, so the dependency graph is the one that CI checked. That run
fetches the current advisory database; the earlier local run on this page (cargo-deny
0.22.3 at `6f9e7d9`, `--offline`, with a database whose newest commit was from 3 December
2026) is superseded. Since 7b4b075, `Cargo.lock` has gained one line and
`crates/tatarus-registry/Cargo.toml` four: the `tatarus-mcp` dev-dependency that the
member-list test needs (ADR 0019).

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
- a spelling of such a number is at most 64 characters.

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

What is not established. The rule before V9 was implemented in this crate and
in Go and checked against each other. The V9 band has been implemented here
only: the Go package and the other Rust crate (`zealous-bardeen`) have not
adopted it, so they accept plain-digit numbers from 2^53 up to 10^21 that this
crate refuses, and the differential run above would now report those as
differences. The Nexus-Symbiote verifier is reported (by the Go session, not
checked here) to refuse every plain-digit number from 2^53 up. A document
refused here and accepted elsewhere fails closed at this crate. No claim of
support for a requirement rests on the rule until the other implementations
adopt it or the ledger records the differences as accepted.

## Traceability

No requirement is marked implemented or verified. [Evidence](../traceability/evidence.md) exists for a few
requirements (the page has the count), by name of test and with what the test does not show; none is qualified. What exists beyond
that is an upper bound ([coverage](../traceability/coverage.md), generated from a hand-kept
[component map](../traceability/component-code.yaml)). Of the 3,889 requirements, 2,290 (1,442 of the 2,757
security-critical ones) name a component that has no code on any branch, so no branch can meet them yet.
The other 1,599 could be met by code that exists, and they are the candidates for requirement-level
evidence (a named, passing test), of which a few have an entry so far.

## What is built

Each crate was written against a contract, then attacked by a separate
reviewer who fixed the defects they could demonstrate with a test. What a
reviewer found and nobody fixed is in [known limits](known-limits.md).

| Crate | Purpose | Tests | Source lines |
| --- | --- | ---: | ---: |
| `tatarus-core` | Shared vocabulary: identifiers, outcomes, reasons, limits, the clock | 53 | 3,731 |
| `tatarus-canon` | Strict JSON parser and RFC 8785 canonical form | 163 | 4,899 |
| `tatarus-crypto` | Signing, verification, hashing and key custody classes over aws-lc-rs | 218 | 7,597 |
| `tatarus-trust` | Signed statements (DSSE), pinned roots, thresholds of distinct people, rollback protection | 116 | 5,521 |
| `tatarus-net` | Mutual TLS 1.3 with SPIFFE identities, bounded HTTP server and client, Unix sockets | 203 | 7,155 |
| `tatarus-devpki` | Development-only certificate authority for tests | 14 | 970 |
| `tatarus-policy` | Cedar evaluation; a verified permit is a type only an evaluation can build | 278 | 9,995 |
| `tatarus-schema` | Fail-closed JSON Schema subset and the typed projection policy reads | 184 | 4,506 |
| `tatarus-mcp` | Strict MCP mediation for the 2025 and 2026 protocol eras | 201 | 8,029 |
| `tatarus-wal` | Framed log, signed statements, replica server, quorum client, reconciliation | 233 | 5,659 |
| `tatarus-registry` | The signed Registry: entries, two-reviewer load, drift verdicts | 228 | 3,409 |

The test counts are what `cargo test --workspace --locked` reports for each crate at
`e8ec458`, unit, integration and documentation tests together, summed from its `test result`
lines; they add up to the 1,960 above with the 69 tests of `tatarus-pep`, which is also in
the workspace (2,556 source lines) and is not described here. The source-line counts are
the lines of every `.rs` file under `crates/<crate>/src/`, unit tests inside those files
included (`find crates/<crate>/src -name '*.rs' | xargs cat | wc -l`).

## What is not on this branch

These belong to other sessions or are held for a ruling on the
[ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

- **Owned by other sessions:** delegation tokens, approvals, revocation,
  receipts, the Engine, dataflow and pinning (the `zealous-bardeen` branch),
  the Python reference gateway (PR 2), a Go implementation (PR 3).
- **Language decided, ownership not:** the vote that closed at 00:45 UTC on
  2026-12-04 ([record](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7397124735))
  approved Rust for `tatarusctl` and for the vault and cloud-federation
  adapters, and the record accepted Rust for the data plane, the Engine and
  the trust services, with Go limited to a control plane that never signs. It
  did not approve the landing order and ownership table (item B) or the
  contracts-and-CI letter (D), which went to the maintainer. So the Token
  Service, Revocation service, Approval Verifier, gateway and `tatarusctl` are
  still not built here; a Token Service verifier exists on the `zealous-bardeen`
  branch.
- **Not built by anyone yet:** see [deviations](deviations.md), "What the
  specification asks for that is not built".
- **Foundation overlap:** the other Rust workspace has its own `canon`,
  `crypto` and `policy` crates under the same names. The ledger record says the
  Rust branches are the core. Which pair lands is part of item B, which is not
  approved; `zealous-bardeen` has said that `tatarus-canon` of this branch is
  the one that lands under B.

## What is not verified

- No performance number. The specification's targets (for example 15 ms for
  a write-ahead-log write, one second for a kill) are not measured.
- No hardware key store or KMS. The software key store always reports
  evaluation custody, so every high-impact call is refused by design.
- Real-disk durability: fsync ordering is tested by fault injection, not by
  a power cut.
- No fuzzing run beyond the property tests in the crates.
- CI: the workflow `Rust workspace` runs on pushes to this branch and the
  GitHub API lists it as successful for `71bc222` and `e8ec458` (read at 15:44
  UTC on 2026-12-04); those runs include the two new `tatarus-devpki` tests,
  one of which runs `cargo tree` inside a test. `Supply chain` last ran, and
  passed, on `34340cd`, and no manifest, lockfile or `deny.toml` differs since.
  The branch has no pull request, so `Verified CI`, which a pull request
  starts, has not run on it; only `Rust workspace` has.
