<div align="center">

# Nexus TatarusGate

<img src="docs/images/hero-gate.jpg" alt="Nexus TatarusGate — Open-Source Security Gateway for AI Agents" width="100%"/>

**Open-source security gateway for AI agents.**

Every tool call carries a scoped, short-lived token. Every high-impact action waits for a human signature.<br/>
Every decision leaves a signed, chained receipt. The controls sit outside the model, where injection cannot reach.

<br/>

[![Verified CI][verified-ci-badge]][verified-ci-url]
[![SBOM][sbom-badge]][sbom-url]
[![SLSA Provenance][slsa-badge]][slsa-url]
[![OpenSSF Scorecard][scorecard-badge]][scorecard-url]
[![Dependency Review][dep-review-badge]][dep-review-url]

[![License: MIT][license-badge]][license-url]
[![Release evidence][tests-badge]](docs/traceability/acceptance.md)

<br/>

[Architecture](docs/architecture.md) · [Security Model](docs/security-model.md) · [Quick Start](#quick-start) · [Specification](docs/spec/architecture.md) · [Roadmap](docs/roadmap.md)

</div>

<br/>

## The problem

Prompt injection guardrails are theatre. They filter the phrase _"ignore previous instructions"_ while real attacks ride inside tool results, PDFs, and agent-to-agent messages that the model is designed to trust. No model reliably separates data from instructions against an adaptive attacker.

The security boundary cannot live inside the model.

Meanwhile, every agent inherits risk from its entire supply chain — models, datasets, MCP servers, tool registries, memory files. A single prompt injection in a [GitHub issue became a full supply-chain compromise](docs/security-model.md#real-world-context) in February 2026. AI gateways — the very enforcement points organizations depend on — were [compromised twice through their own supply chains](docs/security-model.md#real-world-context) in 2026.

The governance gap between what policy says and what agents actually do at runtime is the real risk. TatarusGate closes it with deterministic controls that run outside the model, where prompt injection cannot reach.

## What TatarusGate does

TatarusGate sits between agents and everything they reach — models, tools, other agents, memory — and enforces deterministic controls on every request.

Three design assumptions shape every control:

1. **The model can be talked into anything.** Controls that hold sit outside the model.
2. **Any single component can be compromised.** Each is analyzed under [component compromise](docs/security-model.md#if-a-component-is-compromised).
3. **A hijacked agent alone must not move data or money** without passing deterministic checks, human approval where policy demands it, and a signed audit trail.

### Guarantees

| Guarantee | Mechanism | Bound |
|-----------|-----------|-------|
| Hijacked agent cannot exceed policy | Cedar policy evaluated outside the model; platform floor that team policy cannot weaken | Evaluation error = deny |
| Authority only narrows | RFC 8693 token exchange at every hop; single audience, key-bound, 60 s max lifetime | Hop budget of 3 |
| Untrusted content cannot grant authority | Data zones by origin, spotlighting, taint tracking, inspection — can only restrict, never grant | Fast path < 100 ms |
| Human approves what policy holds | WebAuthn signature over exact request digest | Single use, 5 min challenge |
| Anything can be stopped | Kill switch pushed to gateways; mint-time check as independent path | < 1 s p99 in-cluster, 5 s cross-cluster |
| Everything can be proved | Signed, hash-chained receipt per decision; Receipt WAL for high-impact actions | No receipt = no action |

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-overview.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-overview.svg"/>
    <img src="docs/images/architecture-overview.svg" alt="TatarusGate Architecture Overview" width="100%"/>
  </picture>
</p>

Every request passes through an **eight-gate lifecycle**: authenticate → verify tokens → admit → validate → authorize → inspect → preview/approve/dispatch → record. A failure at any gate is a deny. An error in policy evaluation is a deny. There is no fallback to permissive.

### The control plane

TatarusGate implements a vendor-neutral [Agent Control Plane](docs/spec/architecture.md) — the infrastructure layer that decides whether an agent's action is authorized, outside the model, where prompt injection cannot reach.

| Layer | What it does | Key components |
|-------|-------------|----------------|
| **Identity & delegation** | SPIFFE/SPIRE workload identity; RFC 8693 token exchange at every hop; 60 s tokens, single audience, key-bound | `tatarus-net`, `tatarus-edge-auth`, `tatarus-token-service`, `tatarus-federation` |
| **Policy engine** | Cedar policy with platform floor (forbid-only, two signers) + team policy; OPA/Rego as external advisor (restrict-only); errors deny | `tatarus-policy`, `tatarus-engine`, `tatarus-pap` |
| **Data zones & taint** | Every input classified by origin (Zone 1: system/verified, Zone 2: user, Zone 3: tools/web/agents/memory); Zone 3 is spotlighted and tainted; taint never clears | `tatarus-inspection`, `tatarus-core` |
| **Human approval** | WebAuthn signatures over exact request digest; compare mode and code-entry mode; rate limits, rotas, drills | `tatarus-approval` |
| **Observability** | Signed hash-chained receipts; Receipt WAL; Merkle-checkpointed Audit Ledger; OpenTelemetry across LLM/MCP/A2A hops | `tatarus-audit-ledger`, `tatarus-wal`, `tatarus-dispatch-record` |
| **Kill switch** | Push path over authenticated streams + mint-time check; revoke a tree, workload, user, tool, or tenant | `tatarus-revocation*`, `tatarusctl` |
| **Supply-chain governance** | AgentBOM-based admission; tool definitions pinned by digest; two-reviewer grants; provenance verification | `tatarus-agentbom`, `tatarus-governance`, `tatarus-registry` |
| **Protocol mediation** | MCP (2025-06-18 through 2026-07-28), A2A v1.0, model provider APIs; tool definitions and server instructions pinned | `tatarus-mcp`, `tatarus-envoy`, `tatarus-egress` |

### Enforcement modes

The same Engine runs behind four deployment modes:

| Mode | Assurance | Use case |
|------|-----------|----------|
| **Gateway** | Highest — agent cannot bypass | Production Kubernetes; `agentgateway` fork or Envoy `ext_authz`/`ext_proc` |
| **Boundary sidecar** | High — egress locked | Per-pod enforcement with network policy |
| **Middleware** | Advisory without gateway | LangGraph, OpenAI Agents SDK integration |
| **Tool hook** | Advisory without gateway | Claude Code, Codex CLI, Cursor, IDE agents |

High-impact actions always require confirmation from a gateway or boundary sidecar.

### Delegation model

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/delegation-model.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/delegation-model.svg"/>
    <img src="docs/images/delegation-model.svg" alt="Delegation Model — RFC 8693 Token Exchange" width="100%"/>
  </picture>
</p>

Every agent-to-agent or agent-to-tool call uses [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) token exchange. Each hop narrows authority — never widens it.

- **60-second max lifetime** — a missed revocation is bounded by token expiry
- **Single audience** — a token works at exactly one destination
- **Key-bound** (`cnf` claim) — stolen tokens cannot be replayed from another workload
- **Hop budget** — platform ceiling of 3; `untrusted_content` and `sensitive_data` taint travels with the delegation tree

## Supply-chain controls

An agent's behaviour is shaped by its model, its data, and its tools. Each is an attack vector. TatarusGate enforces supply-chain integrity at build time and at runtime:

| Control | Enforcement |
|---------|-------------|
| **Exact version pins** | Every dependency uses `=` prefix — no semver ranges; toolchain pinned (`1.100.0`) |
| **`forbid(unsafe_code)`** | All 39 workspace crates |
| **Crypto provider** | Single provider (`aws-lc-rs`); `ring`, `openssl`, `native-tls` banned |
| **Network** | `reqwest` and ambient trust banned; all HTTP through `tatarus-net` |
| **`deny.toml`** | Advisory audits, license allowlist, source restrictions |
| **SLSA provenance** | Source attestations verified in CI |
| **Dependency review** | New dependencies reviewed on every pull request |
| **OpenSSF Scorecard** | Automated security health checks |
| **SBOM** | CycloneDX bill of materials per build |

## Quick start

> **Status:** Release 1a is in engineering. See the [implementation status](docs/roadmap.md) and [phase details](docs/phase-0.md) for what runs today.

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate
```

**Build and test** (pinned Rust `1.100.0` toolchain):

```bash
cargo build --workspace --locked
cargo test  --workspace --locked
cargo run   --locked -p tatarusctl -- --help
```

**Run the Go controller tests and local revocation drill:**

```bash
(cd controller && go test -race ./...)
python3 examples/local_drill.py
```

`tatarusctl` subcommands cover revocation authority/journal operations, receipt spool operations, and two-signer policy bundles. See [Getting Started](docs/getting-started.md) for the full onboarding flow.

## Editions

| Feature | Core (MIT) | Enterprise |
|---------|:----------:|:----------:|
| Engine, Cedar policy, eight-gate lifecycle | &#x2713; | &#x2713; |
| Signed receipts, receipt chain, reconciliation | &#x2713; | &#x2713; |
| Kill switch (single cluster) | &#x2713; | &#x2713; |
| Token Service, delegation, SPIFFE identity | &#x2713; | &#x2713; |
| Fast-path inspection, human approval | &#x2713; | &#x2713; |
| Multi-cluster revocation (global tier) | — | &#x2713; |
| Deep-path auditor | Open-weight | Customer-supplied |
| MNPI barriers and processing domains | — | &#x2713; |
| Native Token Vault, admin console | — | &#x2713; |

## Documentation

| Document | What it covers |
|----------|----------------|
| [Architecture](docs/architecture.md) | Components, data flows, design principles |
| [Specification](docs/spec/architecture.md) | Target architecture with open questions left open |
| [Security Model](docs/security-model.md) | Threat model, trust boundaries, component compromise analysis |
| [Getting Started](docs/getting-started.md) | Installation, onboarding, first deployment |
| [Policy Guide](docs/policy-guide.md) | Writing Cedar policies, action classes, the platform floor |
| [Deployment](docs/deployment.md) | Topologies, operations, availability, disaster recovery |
| [Roadmap](docs/roadmap.md) | Phased delivery, release gates, [implementation status](docs/traceability/acceptance.md) |
| [Traceability](docs/traceability/README.md) | Requirement register, coverage map, test evidence |
| [Compliance](docs/compliance.md) | SOC 2, ISO 27001, EU AI Act, NIST AI RMF mappings |

## Companion projects

| Project | Role |
|---------|------|
| [Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote) | AgentBOM toolkit — the signed inventory of what an agent is built from |
| [Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan) | Agent discovery — finds what is running and compares it to approved inventory |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Code provenance is on the [code provenance](docs/governance/code-provenance.md) page.

## Security

Report vulnerabilities via [SECURITY.md](SECURITY.md). Do not open a public issue.

## License

MIT. Dependencies constrained to a permissive allowlist — nothing under AGPL, SSPL, RSAL, or BUSL ships.

---

<div align="center">

**[Architecture](docs/architecture.md)** · **[Security Model](docs/security-model.md)** · **[Getting Started](docs/getting-started.md)** · **[Roadmap](docs/roadmap.md)** · **[Contributing](CONTRIBUTING.md)**

</div>

<!-- Badge references -->
[verified-ci-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/verified-ci.yml/badge.svg
[verified-ci-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/verified-ci.yml
[sbom-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/sbom.yml/badge.svg
[sbom-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/sbom.yml
[slsa-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/slsa-provenance.yml/badge.svg
[slsa-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/slsa-provenance.yml
[scorecard-badge]: https://api.securityscorecards.dev/projects/github.com/aisecnomad/Nexus-TatarusGate/badge
[scorecard-url]: https://securityscorecards.dev/viewer/?uri=github.com/aisecnomad/Nexus-TatarusGate
[dep-review-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/dependency-review.yml/badge.svg
[dep-review-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/dependency-review.yml
[license-badge]: https://img.shields.io/badge/License-MIT-blue.svg
[license-url]: LICENSE
[tests-badge]: https://img.shields.io/badge/release-evidence-blue
