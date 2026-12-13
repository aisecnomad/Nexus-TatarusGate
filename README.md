<div align="center">

# Nexus TatarusGate

<img src="docs/images/hero-gate.jpg" alt="Nexus TatarusGate — Open-Source Security Gateway for AI Agents" width="100%"/>

**Open-source security gateway for AI agents.**

**Release 1a is in engineering.** The controls and editions below are design targets. See the [release contract](docs/release-contract.md) for the scope of Release 1a.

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

## The Why

Agentic AI has crossed an inflection point: it has shifted from conversational LLMs (text-in, text-out chatbots) to systems that use tools, hold persistent memory, plan across multiple steps, and execute with delegated authority to agents/sub-agents. AI Agents maintain state, read and write data, and delegate work to sub-agents.

Enterprise business application teams are shipping them into production with real privileges, payment APIs, customer records, source repositories, production databases, filesystem and shell access.

A coding agent (Claude Code, Codex, M365 Copilot, etc.)  can clone or change a repository, read and write to production databases and filesystems, execute shell code, interact with web UI DOMs, and process financial transactions.

A payment & reconciliation agent can prepare or submit a payment. A customer support agent can alter a customer data record.

However, existing enterprise security architectures fail when applied to agentic AI:

Traditional Application Security (AppSec) and supply chain security assume static, deterministic code paths that can be scanned at build time or gated via fixed IAM roles. Agents generate non-deterministic tool outputs and execute dynamically at runtime. In addition, every agent inherits risk from its supply chain of models, datasets, MCP servers, tool registries, and memory files. The [two gateway incidents](docs/security-model.md#real-world-context) illustrate this accurately.

LLM Safety Frameworks: Rely on prompt engineering, system-prompt instructions, or in-model guardrails. These operate inside the non-deterministic reasoning space and are inherently susceptible to prompt injection, context poisoning, and goal drift. prompt injection filter can block the phrase _"ignore previous instructions"_ and still miss instructions hidden in tool results, web pages, READMEs, PRs, PDFs, or messages from other agents (indirect prompt injection). The model may treat that content as a command, so the security boundary cannot live inside the model.

Traditional Identity & Access Management (IAM): Treats non-human identities as static service accounts, with long-lived tokens, failing to govern multi-hop delegation chains where an agent acts on behalf of a human principal with broad, unattenuated credentials.

When an agent takes a consequential, hard-to-reverse, high-impact action such as executing an unauthorized wire transfer, dropping a database table, or leaking sensitive customer data, the enterprise faces an existential governance failure: it cannot prove what happened, why it happened, or who authorized it.

The security question is not whether the model is aligned. It is whether the enterprise can prove what an agent did, on whose authority, and what stopped it. 

Today most enterprises cannot.


## The What

TatarusGate places controls outside the model so a model response alone cannot grant access.

Its design covers traffic on configured routes through a policy enforcement point (PEP) and relies on default-deny egress and controlled credential issuance. See the [deployment assumptions](docs/spec/architecture.md).

### Design principles and assumptions

1. **The model can be talked into anything.** Controls must sit outside the model.
2. **Any single component can be compromised.** Each is analyzed under [component compromise](docs/security-model.md#if-a-component-is-compromised).
3. **A hijacked agent alone must not perform high-impact actions (move data or money)** without passing deterministic checks, human approval where policy demands it, and a signed audit trail.
4. **Defense In Depth: Non-deterministic guardrails (classifiers, prompt engineering) are necessary but must never be the sole control. Deterministic policy enforcement must sit outside the agent’s reasoning loop and context window.
5. **ALeast Agency: The cheapest and most reliable control is the tool, capability, or network destination the agent was never granted. Default-deny is the baseline.
6. **Zero Trust: Every agent action is untrusted until proven authorized by policy against a cryptographically attested identity and current context (NIST SP 800–207)
7. **ADeterministic Policies + Non-Deterministic Guardrails: Deterministic policy-as-code (Cedar, OPA/Rego, or equivalent) is the enforcement backbone. Non-deterministic classifiers and judges provide defense in depth only.
8. **OASIS-Style Authorization Extended for Agents: PEP / PDP / PIP/ PAP decomposition from OASIS XACML: classic attribute-based access control engineered for non-deterministic behavior.

### Design targets

The [acceptance dashboard](docs/traceability/acceptance.md) tracks evidence for the ten Release 1a claims and the roadmap exit criteria.

| Guarantee | Mechanism | Bound |
|-----------|-----------|-------|
| A hijacked AI agent cannot exceed policy | Cedar policy evaluated outside the model; platform floor that team policy cannot weaken | Evaluation error = deny |
| An AI agent’s authority only narrows | RFC 8693 token exchange at each hop, single audience, key-bound, 60 s max lifetime | Agent hop budget of 2 by default, 3 at most |
| Untrusted content cannot grant authority | Data zones by origin, spotlighting, taint tracking, inspection — can only restrict, never grant | Fast path < 100 ms |
| Human approves what policy holds | WebAuthn signature over exact request digest | Single use, 5 min challenge |
| A kill switch stops new authority | Gateway push and a check at token minting | Connected gateways target < 1 s p99 to last dispatch. In-flight calls can still arrive. The kill does not cancel work already accepted. See [RC-6](docs/release-contract.md#rc-6-new-authority-can-be-stopped-and-an-effect-is-bounded-at-the-resource). |
| High-impact dispatch requires a durable record | Write intent to the Receipt WAL before dispatch and record the outcome afterward | [RC-7](docs/release-contract.md#rc-7-no-record-no-action) covers missing outcomes and reconciliation |

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-overview.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-overview.svg"/>
    <img src="docs/images/architecture-overview.svg" alt="TatarusGate Architecture Overview" width="100%"/>
  </picture>
</p>

The **eight-gate lifecycle** runs from authentication through token verification, admission, validation, authorization, inspection, dispatch and recording. Policy evaluation errors deny the request. A check after dispatch can withhold a response, but it cannot undo a committed action.

### The control plane

The [Agent Control Plane](docs/architecture.md) places the authorization decision outside the model. The [component map](docs/traceability/coverage.md) tracks implementation scope.

| Layer | What it does | Key components |
|-------|-------------|----------------|
| **Identity & delegation** | SPIFFE/SPIRE workload identity; RFC 8693 token exchange at every hop; 60 s tokens, single audience, key-bound | `tatarus-net`, `tatarus-edge-auth`, `tatarus-token-service`, `tatarus-federation` |
| **Policy engine** | Cedar policy with platform floor (forbid-only, two signers) + team policy; OPA/Rego as external advisor (restrict-only); errors deny | `tatarus-policy`, `tatarus-engine`, `tatarus-pap` |
| **Data zones & taint** | [Origin-based zones](docs/spec/architecture.md#data-zones) distinguish pinned content, authorized task input and untrusted data. Zone 3 taints the delegation tree. | `tatarus-inspection`, `tatarus-core` |
| **Human approval** | WebAuthn signatures over exact request digest; compare mode and code-entry mode; rate limits, rotas, drills | `tatarus-approval` |
| **Observability** | Signed hash-chained receipts; Receipt WAL; Merkle-checkpointed Audit Ledger; OpenTelemetry across LLM/MCP/A2A hops | `tatarus-audit-ledger`, `tatarus-wal`, `tatarus-dispatch-record` |
| **Kill switch** | Push path over authenticated streams + mint-time check; revoke a tree, workload, user, tool, or tenant | `tatarus-revocation*`, `tatarusctl` |
| **Supply-chain governance** | AgentBOM-based admission; tool definitions pinned by digest; two-reviewer grants; provenance verification | `tatarus-agentbom`, `tatarus-governance`, `tatarus-registry` |
| **Protocol mediation** | MCP (2025-06-18 through 2026-07-28), A2A v1.0, model provider APIs; tool definitions and server instructions pinned | `tatarus-mcp`, `tatarus-envoy`, `tatarus-egress` |

### Enforcement modes

The design uses the same Engine in four deployment modes.

| Mode | Assurance | Use case |
|------|-----------|----------|
| **Gateway** | Highest — agent cannot bypass | Production Kubernetes; `agentgateway` fork or Envoy `ext_authz`/`ext_proc` |
| **Boundary sidecar** | High — egress locked | Per-pod enforcement with network policy |
| **Middleware** | Advisory without gateway | LangGraph, OpenAI Agents SDK integration |
| **Tool hook** | Advisory without gateway | Claude Code, Codex CLI, Cursor, IDE agents |

High-impact actions on remote targets must cross a gateway or boundary sidecar.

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
- **Hop budget** — platform ceiling of 3 hops. An agent spends one, and so does a tool server the Registry marks `agentic: true`. A tool server and a model do not spend a hop. `untrusted_content` and `sensitive_data` taint travels with the delegation tree

## Supply-chain controls

The repository applies these checks to its own dependencies and build pipeline. The [security model](docs/security-model.md) covers runtime admission.

| Control | Enforcement |
|---------|-------------|
| **Exact version pins** | Direct third-party Rust workspace dependencies use `=` pins. Rust is pinned to `1.100.0`. |
| **`forbid(unsafe_code)`** | All workspace crates inherit the [workspace lints](Cargo.toml) |
| **Crypto provider** | Single provider (`aws-lc-rs`); `ring`, `openssl`, `native-tls` banned |
| **Network** | `reqwest` and ambient trust stores are banned. `tatarus-net` supplies shared HTTP and mutual TLS support. |
| **`deny.toml`** | Advisory audits, license allowlist, source restrictions |
| **SLSA provenance** | [Source archive verification](.github/workflows/slsa-provenance.yml) on version tags and manual runs |
| **Dependency review** | New dependencies reviewed on every pull request |
| **OpenSSF Scorecard** | Automated security health checks |
| **SBOM** | [CycloneDX inventory of the reference gateway](.github/workflows/sbom.yml) on pull requests and pushes to main |

## Quick start

Use a Unix system with Rust installed via rustup. The [local drill](docs/phase-0.md#run-the-local-drill) uses Python 3.12 or newer. The controller race tests require Go 1.24 or newer, cgo and a C compiler.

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
python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"
```

`tatarusctl` supports revocation, receipt spool operations and two-signer policy bundles. [Getting Started](docs/getting-started.md) marks planned deployment steps as **[future]**.

## Editions

| Feature | Core (MIT) | Enterprise |
|---------|:----------:|:----------:|
| Engine, Cedar policy, eight-gate lifecycle | &#x2713; | &#x2713; |
| Signed receipts, receipt chain, reconciliation | &#x2713; | &#x2713; |
| Kill switch (single cluster) | &#x2713; | &#x2713; |
| Token Service, delegation, SPIFFE identity | &#x2713; | &#x2713; |
| Fast-path inspection, human approval | &#x2713; | &#x2713; |
| Multi-cluster revocation (global tier) | — | &#x2713; |
| Deep-path auditor | Open-weight auditor | Customer-supplied auditor model |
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
| [Deployment Guide](docs/deployment.md) | Topologies, operations, availability, disaster recovery |
| [Roadmap](docs/roadmap.md) | Phased delivery plan, release gates, timelines |
| [Benchmarks](docs/benchmarks.md) | Proposed agent-security benchmarks for the release gate: pinned sources, harness, metrics and pass rules |
| [Phase 0](docs/phase-0.md) · [Phase 1](docs/phase-1.md) · [Phase 2](docs/phase-2.md) | Ground-truth per-phase implementation status, local drills, and open exit gates |
| [Traceability & Coverage](docs/traceability/README.md) | 3,889-requirement register, component coverage map, and test-backed evidence |
| [ADRs](docs/adr/README.md) · [Kernel Status & Known Limits](docs/kernel/status.md) | Architecture decision records, workspace status, measurements, and open limits |
| [Compliance](docs/compliance.md) | SOC 2, ISO 27001, EU AI Act, NIST AI RMF mappings |

## Companion projects

| Project | Role |
|---------|------|
| [Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote) | AgentBOM toolkit — the signed inventory of what an agent is built from |
| [Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan) | Agent discovery — finds what is running and compares it to approved inventory |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Code provenance is on the [code provenance](docs/governance/code-provenance.md) page.

The controls, performance targets and editions described here reflect the target architecture. See the [Release 1a contract](docs/release-contract.md) for scope and the [acceptance dashboard](docs/traceability/acceptance.md) for deployment evidence.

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
