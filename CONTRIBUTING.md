# Contributing

Start with the [local checks](docs/getting-started.md) for the component you plan to change. If you update a [Release 1a claim](docs/release-contract.md), link the test that exercises it and describe what still requires a deployment.

[ADR 0001](docs/adr/0001-language-follows-the-plane.md) explains the language choices.

| Component | Language | Build / Test |
|-----------|----------|--------------|
| Data plane, Engine, Token Service, Revocation Service, Approval, Inspection core, Audit/WAL, Vault/Federation adapters, CLI (`tatarusctl`) | Rust `1.100.0` (MSRV `1.97`, pinned in `rust-toolchain.toml`) | `cargo test --workspace --locked` |
| [Verification and reconciliation libraries](controller/README.md) | Go `1.26.12+` (standard library) | `go -C controller test -race -count=1 ./...` |
| Decision conformance suite (`conformance/`) | TypeScript (`Node 22.6+`; `Node 24` in CI) | `(cd conformance && npm test --ignore-scripts)` |
| Canonical JSON oracles (`contracts/jcs/`) | Go `1.26.12+` and Python | `go -C contracts/jcs/go test -count=1 ./...` and `(cd contracts/jcs/python && python3 test_canon.py)` |
| [Reference gateway](reference/README.md) | Python 3.12 with `venv`, SQLite and OpenSSL | `python3.12 -I reference/demo.py` |
| [Local revocation drill](docs/getting-started.md#rust-cli-and-local-drill) | Python 3.12+ and a built `tatarusctl` | See [Running tests](#running-tests) |
| [Traceability and release evidence](docs/traceability/README.md) | Python and [pinned PyYAML](tools/ci/requirements-traceability.txt) | See [Running tests](#running-tests) |
| Parse-surface fuzz targets (`fuzz/`) | Rust nightly (`nightly-2026-12-06`) + `cargo-fuzz` | `(cd fuzz && cargo +nightly-2026-12-06 fuzz run fuzz_canon_parse -- -max_total_time=60)` |
| Admin console *(planned — Phase 5)* | TypeScript | *Not yet built* |

## Prerequisites

```bash
# Rust — rustup automatically installs the pinned 1.100.0 toolchain from rust-toolchain.toml
rustc --version

# Go for controller/ and the JCS contract oracle. Race tests need cgo and a C compiler.
go version  # 1.26.12+

# Node.js (for decision conformance suite under conformance/; `--experimental-strip-types` requires 22.6+, CI runs 24)
node --version  # 22.6+

# Python 3.12 for the reference gateway and the pinned traceability wheels
python3.12 --version

# Optional: local Kubernetes cluster for kind baseline rehearsals
kind --version
```

## Running tests

Run these commands from the repository root on Unix. The Go module under `controller/` verifies shared contracts and tests reconciliation logic off the request path. It contains no runnable controller command.

```bash
# Rust workspace (format, clippy, tests, docs)
cargo fmt --all --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Go verification and reconciliation, then both canonical JSON oracles
go -C controller vet ./... && go -C controller test -race -count=1 ./...
go -C contracts/jcs/go vet ./... && go -C contracts/jcs/go test -count=1 ./...
(cd contracts/jcs/python && python3 test_canon.py)

# Decision conformance vectors (TypeScript; zero dependencies, no package-lock.json)
(cd conformance && npm test --ignore-scripts)

# Reference gateway and executable documentation examples
python3.12 -m venv reference/.venv
reference/.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r reference/requirements.txt
(cd reference && .venv/bin/python -m unittest discover -s tests -v)

# Local Phase 0 revocation drill & contract fixtures
cargo build --locked -p tatarusctl
python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"
python3 -I tests/check_contracts.py

# Traceability checks with the pinned Linux x86-64 wheels
python3.12 -m venv tools/traceability/.venv
py=tools/traceability/.venv/bin/python
"$py" -m pip install --require-hashes --only-binary=:all: -r tools/ci/requirements-traceability.txt
"$py" tools/traceability/validate.py
"$py" tools/traceability/coverage.py --check
"$py" tools/traceability/known_limits.py --check
"$py" tools/traceability/evidence.py --check
"$py" tools/traceability/acceptance.py
"$py" -m unittest discover -s tools/traceability
```

The default Rust test run skips cases that require external binaries or services. For gateway changes, [run the stock Envoy pilot](docs/getting-started.md#stock-envoy-pilot) and check that both named tests pass. See [the full rehearsal](docs/how-to/qualify-the-read-pilot.md) for additional cases. To rerun the tests listed in the register, follow the [evidence reproduction guide](docs/traceability/README.md#reproduce-the-named-rust-cases).

## ADRs

Design decisions go in `docs/adr/` as Context → Decision → Consequences. Open a PR with a new ADR to propose a change.

## Pull requests

- One concern per PR. Include a regression test with each security fix.
- Tests green before review
- State security implications if the change touches a trust boundary
- No unrelated changes

### CI gates

`Verified CI` covers Rust (build, test, clippy, fmt, doc), `cargo-deny`, MSRV (`1.97`), Go, contract fixtures, TypeScript conformance, Python reference, traceability, fork, sidecar, middleware, a required 10-second smoke run for each parse-surface fuzz target, workflow hygiene, and secret scan. The [fuzz guide](fuzz/README.md) covers the longer PR and weekly campaigns. `dependency-review.yml` and CodeQL run on every PR.

Source, dependency and fixture changes also require the instrumented workspace
coverage measurement through Verified CI. Its reviewed baseline remains 87.54%
with 0.5 percentage-point tolerance. A trusted base-tree selector may skip only
identical trees or four explicit root prose files; unknown inputs run coverage.
See [required coverage](tools/ci/README.md#required-coverage) for the selection,
runner budget and superseded-run behavior.

`main` requires `Verified CI` (strict up-to-date) and CodeQL. See [`branch-protection.md`](docs/governance/branch-protection.md).

Follow the [workflow pin policy](tools/ci/README.md#adding-or-changing-a-lane): remote actions use full commit SHAs, container actions use full image digests, and the reviewed SLSA reusable builders use release tags whose builder identities the release gate verifies. Run `python3 tools/ci/check_action_pins.py` after changing a workflow.

### Documenting capabilities

State whether a capability is a library API, an embedded integration, or available through a standalone executable. Link its implementation and the tests that exercise the claimed path. Keep the [README entry points](README.md#what-runs-today) consistent with that distinction. Record deployment qualification only in the [release contract](docs/release-contract.md) and [acceptance matrix](docs/traceability/acceptance.md), with the required deployment evidence.

### Review

Request an independent review of the current change from a maintainer with write access
who is neither the author nor the last pusher. Request another review after a new push.
Sessions sharing a GitHub identity count as one reviewer. Trust-boundary changes
require security review. The project targets two reviewers for the platform floor,
trust services, key management and release pipeline when staffing permits.

The [branch protection guide](docs/governance/branch-protection.md) records which rules
GitHub enforces and how an owner checks them. A green CI result alone supplies
no approval.

## Security rules (non-negotiable)

- **Never weaken or skip a check to make a test pass.** Fix the implementation unless the test itself is wrong.
- **Never skip release-pipeline controls** (`--no-verify`, unsigned commits, unreviewed deps).
- **Errors deny.** A policy evaluation that errors out is a deny in every mode. Never fall back to permit.
- **Model output, tool results and agent messages are untrusted.** Treat them like user input crossing a trust boundary.
- **No secrets in code.** Credentials go through the Token Vault or call handles.

## Thin fork rule

The agentgateway fork has a budget of ~**20 upstream files**. It adds only what must run inside the proxy, in separate crates behind small hooks (gate 2 token/revocation, gate 3 rate limits, Engine call, receipt spool). Everything else is a separate process.

**Upstream first.** Generic hardening is offered upstream before the fork carries it. Keep changes minimal, in separate crates, never editing upstream resource kinds. Run upstream's test suite alongside TatarusGate's.

Rebase weekly with test and performance gates. Adopt upstream minor releases within 2 working days and ship security fixes within 72 hours.

## Licensing

MIT ([LICENSE](LICENSE)). Dependencies: permissive allowlist enforced in CI — no AGPL, SSPL, RSAL, or BUSL. Model weights: Apache-2.0/MIT default; Llama/Gemma terms are opt-in.

Adding a dependency: check the allowlist, pin by hash, verify provenance (SLSA/Sigstore), confirm the package is the one you intended.
