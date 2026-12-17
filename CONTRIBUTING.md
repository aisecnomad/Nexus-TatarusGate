# Contributing

[ADR 0001](docs/adr/0001-language-follows-the-plane.md) assigns a language per plane:

| Component | Language | Build / Test |
|-----------|----------|--------------|
| Data plane, Engine, Token Service, Revocation Service, Approval, Inspection core, Audit/WAL, Vault/Federation adapters, CLI (`tatarusctl`) | Rust `1.100.0` (MSRV `1.97`, pinned in `rust-toolchain.toml`) | `cargo test --workspace --locked` |
| Off-path control plane reconciler (`controller/`) | Go `1.26.12+` (stdlib-only, zero third-party deps) | `go -C controller test -race ./...` |
| Decision conformance suite (`conformance/`) | TypeScript (`Node 22.6+`; `Node 24` in CI) | `(cd conformance && npm test --ignore-scripts)` |
| Contract oracles (`contracts/`) | Go `1.26.12+` + Python | `(cd contracts/jcs/go && go test ./...)` |
| Reference gateway (`reference/`), local drills (`examples/`), and traceability tooling (`tools/traceability/`) | Python `3.12+` | `python3 examples/local_drill.py` |
| Parse-surface fuzz targets (`fuzz/`) | Rust nightly (`nightly-2026-12-06`) + `cargo-fuzz` | `(cd fuzz && cargo +nightly-2026-12-06 fuzz run fuzz_canon_parse -- -max_total_time=60)` |
| Admin console *(planned — Phase 5)* | TypeScript | *Not yet built* |

### Prerequisites

```bash
# Rust — rustup automatically installs the pinned 1.100.0 toolchain from rust-toolchain.toml
rustc --version

# Go for controller/ and the JCS contract oracle. Race tests need cgo and a C compiler.
go version  # 1.26.12+

# Node.js (for decision conformance suite under conformance/; `--experimental-strip-types` requires 22.6+, CI runs 24)
node --version  # 22.6+

# Python 3.12+ (for local drills, reference gateway, contract checks, and traceability tooling)
python3 --version

# Optional: local Kubernetes cluster for kind baseline rehearsals
kind --version
```

### Running Tests

```bash
# Rust workspace (format, clippy, tests, docs)
cargo fmt --all --check
RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Go off-path controller & JCS oracle
go -C controller vet ./... && go -C controller test -race -count=1 ./...
(cd contracts/jcs/go && go test ./...)

# Decision conformance vectors (TypeScript; zero dependencies, no package-lock.json)
(cd conformance && npm test --ignore-scripts)

# Reference gateway (see reference/README.md for venv setup)
(cd reference && .venv/bin/python -m unittest discover -s tests -v)

# Local Phase 0 revocation drill & contract fixtures
cargo build --locked -p tatarusctl
python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"
python3 tests/check_contracts.py

# Traceability register, component coverage, and evidence checks (requires PyYAML)
python3 tools/traceability/validate.py
python3 tools/traceability/coverage.py --check
python3 tools/traceability/evidence.py --check
```

## ADRs

Design decisions go in `docs/adr/` as Context → Decision → Consequences. Open a PR with a new ADR to propose a change.

## Pull requests

- One concern per PR. Include a regression test with each security fix.
- Tests green before review
- State security implications if the change touches a trust boundary
- No unrelated changes

### CI gates

`Verified CI` covers Rust (build, test, clippy, fmt, doc), `cargo-deny`, MSRV (`1.97`), Go, contract fixtures, TypeScript conformance, Python reference, traceability, fork, sidecar, middleware, a required 10-second smoke run for each parse-surface fuzz target, workflow hygiene, and secret scan. The [fuzz guide](fuzz/README.md) covers the longer PR and weekly campaigns. `dependency-review.yml` and CodeQL run on every PR.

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
