# Contributing to TatarusGate

## Code of Conduct

All contributors are expected to follow our Code of Conduct. Be respectful, constructive, and professional.

## Development Setup

TatarusGate is a polyglot project. The components in **this repository** today:

| Component | Language | Build |
|-----------|----------|-------|
| Security kernel (policy, registry, engine, vault, revocation, …) | Rust workspace under `crates/` | `cargo build --workspace` |
| CLI (`tatarusctl`) | Rust (`crates/tatarusctl`) | `cargo build -p tatarusctl` |
| Controller reconciler (off-path config verification) | Go (`controller/`) | `go build ./...` |
| Contract oracles (canonical JSON) | Go + Python (`contracts/`) | `go test ./...` / `pytest` |
| Reference gateway (read-only fixture) | Python 3.12+ (`reference/`) | see `reference/README.md` |
| Decision conformance suite | TypeScript (`conformance/`) | `npm test` |

The architecture also specifies a Go Token Service, a Go Revocation Service, a TypeScript admin console, and Python inspection services. Those are the specified **target** components; their code lives in open pull requests or later phases, not on `main` today. This table is updated as they land.

### Prerequisites

```bash
# Rust (pinned toolchain, installed automatically by rustup)
rustup show

# Go (for the controller and contract oracles)
go version  # 1.23+

# Node.js (for the conformance suite)
node --version  # 20+

# Python (for the reference gateway and contract oracle)
python3.12 --version

# Development cluster (for the revocation drill under examples/)
kind create cluster --name tatarusgate-dev
```

### Running Tests

```bash
# Rust workspace (kernel, CLI, PEP, vault, revocation, …)
cargo test --workspace

# Controller reconciler and Go contract oracle
(cd controller && go test ./...) && (cd contracts/jcs/go && go test ./...)

# Reference gateway
(cd reference && .venv/bin/python -m pytest tests/)

# Decision conformance vectors
(cd conformance && npm ci && npm test)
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

Every PR runs the `Verified CI` aggregate (`.github/workflows/verified-ci.yml`): the Rust lane (build, test, clippy with warnings denied, rustfmt), `cargo-deny` advisories/bans/licences/sources against `deny.toml`, the declared-MSRV build, the controller, contracts, conformance and traceability lanes, plus workflow-hygiene and secret-scan jobs. The dependency-review action runs on every pull request, and CodeQL (default setup) runs SAST on every commit.

Branch protection requires the `Verified CI` check before a merge, in strict mode (green on a head up to date with `main`); `docs/governance/branch-protection.md` records the rulesets as applied. What stays a process rule until there is a second maintainer is review: required approving reviews are zero, so the single maintainer can merge a pull request they opened themselves.

### Review requirements

- One reviewer for most changes — this is the target rule; today the single maintainer merges their own pull requests (see `docs/governance/branch-protection.md`, "required approving reviews stay at zero until there is a second maintainer")
- Two reviewers for changes to the platform floor, trust services, key management, or the release pipeline, once a second maintainer exists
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
