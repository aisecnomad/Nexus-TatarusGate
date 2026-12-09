# Contributing to TatarusGate

## Code of Conduct

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md). Be respectful, constructive, and professional.

## Development Setup

TatarusGate follows [ADR 0001 — Language follows the plane](docs/adr/0001-language-follows-the-plane.md). Each plane has its own toolchain:

| Component | Language | Build / Test |
|-----------|----------|--------------|
| Data plane, Engine, Token Service, Revocation Service, Approval, Inspection core, Audit/WAL, Vault/Federation adapters, CLI (`tatarusctl`) | Rust `1.100.0` (MSRV `1.97`, pinned in `rust-toolchain.toml`) | `cargo test --workspace --locked` |
| Off-path control plane reconciler (`controller/`) | Go `1.24+` (stdlib-only, zero third-party deps) | `go -C controller test -race ./...` |
| Decision conformance suite (`conformance/`) | TypeScript (`Node 22.6+`; `Node 24` in CI) | `(cd conformance && npm test --ignore-scripts)` |
| Contract oracles (`contracts/`) | Go + Python | `(cd contracts/jcs/go && go test ./...)` |
| Reference gateway (`reference/`), local drills (`examples/`), and traceability tooling (`tools/traceability/`) | Python `3.12+` | `python3 examples/local_drill.py` |
| Parse-surface fuzz targets (`fuzz/`) | Rust nightly (`nightly-2026-12-06`) + `cargo-fuzz` | `(cd fuzz && cargo +nightly-2026-12-06 fuzz run fuzz_canon_parse -- -max_total_time=60)` |
| Admin console *(planned — Phase 5)* | TypeScript | *Not yet built* |

### Prerequisites

```bash
# Rust — rustup automatically installs the pinned 1.100.0 toolchain from rust-toolchain.toml
rustc --version

# Go (for off-path controller/ and JCS contract oracle)
go version  # 1.24+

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

# Reference gateway (Python oracle; see reference/README.md for venv setup)
(cd reference && .venv/bin/python -m pytest tests/)

# Local Phase 0 revocation drill & contract fixtures
python3 examples/local_drill.py
python3 tests/check_contracts.py

# Traceability register, component coverage, and evidence checks (requires PyYAML)
python3 tools/traceability/validate.py
python3 tools/traceability/coverage.py --check
python3 tools/traceability/evidence.py --check
```

## Architecture Decision Records

Design decisions are proposed and recorded as ADRs in `docs/adr/`. Each ADR follows the format:

1. **Context** — the forces at play
2. **Decision** — what was decided and why
3. **Consequences** — what changes, what is traded

To propose a design change, open a pull request with a new ADR. Discussion happens on the PR. Accepted ADRs are merged; superseded ones are marked as such and link to their replacement.

## Pull Request Process

### What a good PR looks like

- **One concern per PR.** A security fix is the smallest change that closes the issue, plus a regression test.
- **Tests pass.** The CI suite must be green before review.
- **Security implications are stated.** If your change touches a trust boundary, say what it affects.
- **No unrelated changes.** Propose refactors separately.

### CI Gates

Every PR runs the `Verified CI` aggregate (`.github/workflows/verified-ci.yml`): the Rust lane (build, tests, `clippy` with warnings denied, `rustfmt`, `cargo doc`), `cargo-deny` advisories/bans/licences/sources against `deny.toml`, the declared-MSRV build (`1.97`), the Go `controller/`, `contracts/`, TypeScript `conformance/`, Python `reference/`, and `tools/traceability/` lanes, plus workflow-hygiene (`check_action_pins.py`, `zizmor`) and full-history secret-scan jobs. `.github/workflows/dependency-review.yml` runs on every pull request, and CodeQL default setup runs SAST.

The `main` branch ruleset (`docs/governance/branch-protection.md`) enforces `Verified CI` (strict up-to-date) and CodeQL results as required checks on pull requests. Required approving reviews stay at zero until a second maintainer joins.

### Review requirements

- One reviewer for most changes — target rule once a second maintainer exists (currently 0 required approving reviews under the single-maintainer ruleset recorded in `docs/governance/branch-protection.md`)
- Two reviewers for changes to the platform floor, trust services, key management, or the release pipeline once multi-maintainer review is active
- Security review required for changes that cross a trust boundary

## Security Considerations

These are non-negotiable:

- **Never weaken, skip, or disable a security check to make a test pass.** If a test is wrong, say so and fix the test.
- **Never skip the release-pipeline controls** (`--no-verify`, unsigned commits, unreviewed dependencies).
- **Errors deny.** A policy evaluation that errors out is a deny in every mode. Do not add fallback-to-permit logic.
- **Model output is untrusted.** Code that handles model output, tool results, or agent messages must treat them as untrusted input. Apply the same scrutiny you would to user-supplied data crossing a trust boundary.
- **No secrets in code.** Credentials go through the Token Vault or call handles, never in source, configuration files, or environment variables checked into the repository.

## The Thin Fork Rule

The agentgateway fork has a budget of approximately **20 upstream files**. The fork adds only what must run inside the proxy, in separate crates behind small hooks:

- Delegation-token validation and revocation lookup (gate 2)
- Stream reset, rate limits, identity-keyed budgets (gate 3)
- The call to the Engine, approval pause signal relay, local receipt spool

**Everything else is a separate process.** The Engine, inspection services, and trust services are not in the fork.

### Upstream first

Generic hardening is offered to agentgateway before the fork carries it. If upstream accepts the hooks TatarusGate needs, the fork moves back onto unmodified upstream. When contributing to the fork:

- Keep changes minimal and in separate crates
- Never edit upstream resource kinds — new kinds are additive
- Run the upstream test suite alongside TatarusGate's own

### Rebase cadence

- Weekly rebase with test and performance gates
- Upstream minor releases adopted within 2 working days
- Upstream security fixes shipped within 72 hours

## Licensing

- **TatarusGate's own code:** MIT (see [LICENSE](LICENSE))
- **Dependencies:** Constrained to a permissive allowlist enforced in CI. Nothing under AGPL, SSPL, RSAL, or BUSL may ship or be the only way to meet a runtime need.
- **Model weights:** The default bundle holds Apache-2.0 and MIT models. Models under Llama or Gemma terms are opt-in adapters.

When adding a dependency:
1. Check its license against the allowlist
2. Pin it by hash or digest
3. Verify provenance and signatures (SLSA, Sigstore) where available
4. Confirm the package exists and is the one you intended (typosquatting check)

---

Questions? Open a discussion or reach out to the maintainers.
