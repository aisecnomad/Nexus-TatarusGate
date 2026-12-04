# Contributing to TatarusGate

## Code of Conduct

All contributors are expected to follow our Code of Conduct. Be respectful, constructive, and professional.

## Development Setup

TatarusGate is a polyglot project. Each component has its own toolchain:

| Component | Language | Build |
|-----------|----------|-------|
| Enforcement point (agentgateway fork) | Rust | `cargo build` |
| Engine (policy evaluation, pins, taint) | Rust | `cargo build` |
| Token Service, Revocation Service | Go 1.23+ | `go build` |
| Admin console | TypeScript | `npm run build` |
| CLI (`tatarusctl`) | Go | `go build` |
| Inspection services | Python 3.12+ | `uv sync` |

### Prerequisites

```bash
# Rust (stable)
rustup update stable

# Go
go version  # 1.23+

# Node.js (for admin console)
node --version  # 20+

# Development cluster
kind create cluster --name tatarusgate-dev
```

### Running Tests

```bash
# Rust components
cargo test --workspace

# Go components
go test ./...

# Full integration suite (requires a running cluster)
make integration-test

# Security regression pack
make security-test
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

Every PR runs these checks. All must pass before merge.

| Gate | What It Checks |
|------|---------------|
| **License check** | No dependency under AGPL, SSPL, RSAL, or BUSL |
| **Performance regression** | The in-process path stays within 15% of upstream on the reference rig |
| **Security regression pack** | Confused deputy, audience replay, changed tool definition, policy-merge weakening, registration spoofing, missed revocation, sandbox egress, policy evaluation error |
| **Fixture replay** | Signed AgentBOM attestations, CycloneDX projections, Capability Card exports, findings reports, and all rejection fixtures replay correctly |
| **Fuzz targets** | Parser fuzz targets run without new crashes |

### Review requirements

- One reviewer for most changes
- Two reviewers for changes to the platform floor, trust services, key management, or the release pipeline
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
