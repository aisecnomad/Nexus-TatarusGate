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
[![Tests: 2,990+][tests-badge]](#current-implementation-status)

<br/>

[Architecture](docs/architecture.md) · [Security Model](docs/security-model.md) · [Getting Started](docs/getting-started.md) · [Policy Guide](docs/policy-guide.md) · [Roadmap](docs/roadmap.md)

</div>

<br/>

## Table of Contents

- [Why This Exists](#why-this-exists)
- [Current Implementation Status](#current-implementation-status)
- [Architecture at a Glance](#architecture-at-a-glance)
- [Core Capabilities](#core-capabilities)
- [The Eight-Gate Request Lifecycle](#the-eight-gate-request-lifecycle)
- [Delegation Model](#delegation-model)
- [Data Zones](#data-zones)
- [Enforcement Modes](#enforcement-modes)
- [Supply-Chain Controls](#supply-chain-controls)
- [Quick Start](#quick-start)
- [Editions](#editions)
- [Documentation](#documentation)
- [Companion Projects](#companion-projects)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

---

## Why This Exists

AI gateways hold inference providers, cloud credentials, etc., and a view of every prompt; in 2026, they were [compromised twice](docs/security-model.md#real-world-context) through their own supply chains. 
An AI gateway is a prime target as the primary policy enforcement point (PEP). TatarusGate is built from that premise: **assume the model is compromised; assume any single component can be compromised**.

Principles: deterministic policy evaluation, cryptographic delegation, hardware-rooted key management, human approval of high-impact actions, signed audit trails, and a kill switch.

## Current Implementation Status

> **Pre-Release 1a (active engineering on `main`):** TatarusGate currently ships **38 Rust crates** under `crates/`, a Go stdlib off-path reconciler under `controller/`, a Python reference gateway under `reference/`, a TypeScript conformance suite under `conformance/`, five `cargo-fuzz` parse targets under `fuzz/`, and **2,990+ automated checks** (`2,549` passed, `7` ignored across `170` Rust workspace test/doctest suites, `114` Go `-race` test runs, `25` TypeScript conformance tests, `123` Python reference tests, `158` CI Python tests, and `29` traceability tests). Library code exists for **20 of 36** specified components (`58.8%` upper-bound coverage of the 3,889-requirement specification; **342 requirements** with test-backed entries in [`docs/traceability/evidence.md`](docs/traceability/evidence.md)). **No release (`1a`, `1b`, or `2`) has exited operational qualification yet.**

| Phase | Scope | Code / Library Status | Operational Exit Gate | Details |
|-------|-------|-----------------------|-----------------------|---------|
| **Phase 0** | Foundations, gateway data plane (fork retired by [ADR 0027](docs/adr/0027-retire-the-agentgateway-fork.md); stock Envoy per CR-11), revocation, local spool, CI gates | ~85% built (incl. V21 `MPL-2.0` replacement) | Open (8-vCPU rig, 30-day drill, upstream hooks, HSM ceremony) | [Phase 0](docs/phase-0.md) |
| **Phase 1** | SPIFFE mTLS, Token Service, RFC 8693, IdP termination, Receipt WAL, Audit Ledger, fenced state | 100% of libraries merged (`17/17`) | Open (networked service binaries, live 3-AZ DB/SPIRE, rig costs) | [Phase 1](docs/phase-1.md) |
| **Phase 2** | Cedar Engine, PAP proofs, Registry, Envoy `ext_authz`/`ext_proc`, egress, vault/ReBAC adapters, global revocation | 100% of libraries merged (`13/13`) | Open (Cedar `< 100 µs` target, live Envoy wire diff against `tatarus-pep` per CR-11, 3-region kill) | [Phase 2](docs/phase-2.md) |
| **Phase 3a (Release 1a)** | Human approval, static taint, sandbox pods/shim, behaviour detector, runbooks | ~25% (`tatarus-approval` core + static taint merged) | Open | [Roadmap](docs/roadmap.md#phase-3a--the-deterministic-boundary) |
| **Phase 3b (Release 1b)** | Data zones, spotlighting, fast-path & deep-path inspection, live taint | ~55% (`tatarus-inspection` deterministic core merged; no GPU/auditor inference yet) | Open | [Roadmap](docs/roadmap.md#phase-3b--inspection-and-live-taint) |
| **Phase 4–5 (Release 2)** | Sidecar/middleware/hooks, memory guard, native vault, AgentBOM compiler, discovery loop, MNPI, FIPS | Primitives only (~0–5%) | Open | [Roadmap](docs/roadmap.md#phase-4--modes-memory-and-vault) |

## Architecture at a Glance

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-overview.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-overview.svg"/>
    <img src="docs/images/architecture-overview.svg" alt="TatarusGate Architecture Overview" width="100%"/>
  </picture>
</p>

Every request passes through an **eight-gate lifecycle**: authenticate, verify tokens, admit, validate, authorize, inspect, preview/approve/dispatch, inspect/record response. Each gate is a deterministic check. A failure at any gate is a deny.

## Core Capabilities

Target capabilities from the [Architecture Specification](docs/spec/architecture.md), with current `main` implementation status:

| # | Capability | What It Does | Current Status (`main`) |
|---|-----------|-------------|-------------------------|
| 1 | **Prompt Injection Defence** | Data zones classify every input by origin. Zone 3 (untrusted) content is spotlighted, scanned by fast-path classifiers (<100 ms), and escalated to a deep-path auditor model for high-impact actions. | **Library (deterministic)** — zones, spotlighting, local scanners, risk router (`tatarus-inspection`); GPU/auditor inference planned (Phase 3b) |
| 2 | **Data Loss Prevention** | Taint tracking across delegation trees. PII and secrets are detected, masked, or denied at egress. Reversible tokens replace sensitive values and restore them only toward cleared destinations. | **Library (partial)** — local PII/secrets scanners & static taint (`tatarus-inspection`, `tatarus-policy`); live taint & reversible tokens planned (Phase 3b) |
| 3 | **Tool & Agent Governance** | Every tool is pinned by definition digest. Action classes (code execution, financial, production write, external sink) determine policy. AgentBOM-based admission with signed provenance. | **Library (Phase 2)** — `rfc8785-jcs-v2` pins, two-reviewer grants, action classes (`tatarus-registry`, `tatarus-engine`); AgentBOM compiler planned (Phase 5) |
| 4 | **Human Approval** | WebAuthn signatures over the exact request digest. Compare mode and code-entry mode. Rate limits, lanes, rotas, and drills that measure approver reliability. | **Library (Phase 3a core)** — WebAuthn verification, lanes, rotas, broker/verifier core (`tatarus-approval`); HTTP origin & Token Service binding planned |
| 5 | **Guardrails** | A two-stage inspection pipeline — fast-path open classifiers and deep-path auditor (different model family) — with configurable risk routing between them. | **Primitives** — risk router, windowing, content cache, fail-closed auditor contracts (`tatarus-inspection`); model inference services planned (Phase 3b) |
| 6 | **Memory Protection** | Procedural, episodic, and semantic memory partitioned by owner and trust. A memory guard on every read/write enforces provenance, scope, and expiry. Taint follows memory. | **Planned (Phase 4)** |
| 7 | **Compliance Automation** | Signed decision receipts, OCSF export, evidence packs for SOC 2 / ISO 27001 / EU AI Act / NIST AI RMF. MNPI barriers and processing-domain controls for financial services. | **Library (partial)** — signed receipt chains, RFC 6962 checkpoints, evidence pack API (`tatarus-audit-ledger`); OCSF, CLI export & MNPI barriers planned (Phase 5) |
| 8 | **Kill Switch** | <1 s p99 in-cluster, 5 s cross-cluster. Push path over authenticated streams plus mint-time check. Revoke a tree, a workload, a user, a tool, or an entire tenant. | **Library + local/kind drill** — journal, mTLS stream/pull, freshness ladder, global tier, V22/V23 isolation (`tatarus-revocation*`, `tatarusctl`); live 30-day & multi-region drills open |
| 9 | **Identity & Delegation** | SPIFFE/SPIRE workload identity. RFC 8693 token exchange at every hop. 60 s max token lifetime, single audience, key-bound. Hop budgets enforce delegation depth. | **Library (Phase 1)** — `tatarus-net`, `tatarus-edge-auth`, `tatarus-token`, `tatarus-token-service`, `tatarus-exchange-proof`, `tatarus-federation`; networked service binary open |
| 10 | **Protocol Mediation** | MCP (revisions 2025-06-18 through 2026-07-28), A2A v1.0, and model provider APIs. Tool definitions pinned, server instructions pinned, hosted tools stripped. | **Library (MCP + Envoy + egress)** — `tatarus-mcp`, `tatarus-envoy`, `tatarus-egress`; full A2A & hosted-tool result handling planned |
| 11 | **Policy Engine** | Cedar policy with formal verification via SMT solver. Platform floor (forbid-only, two signers) + team policy. OPA/Rego as external advisor (restrict-only). Errors always deny. | **Library (Phase 2)** — Cedar floor/team eval, publish-time proofs, OPA advisor port, `tatarusctl policy` (`tatarus-policy`, `tatarus-engine`, `tatarus-pap`); `< 100 µs` p99 optimization open |
| 12 | **Observability** | Signed, hash-chained receipts per decision. Receipt WAL for high-impact actions. OpenTelemetry traces across LLM/MCP/A2A hops. Behaviour detection. No personal data in telemetry by default. | **Library (partial)** — Receipt WAL, dispatch records, Audit Ledger, OTel baseline (`tatarus-wal`, `tatarus-dispatch-record`, `tatarus-audit-ledger`); behaviour detector planned (Phase 3a) |
| 13 | **Multi-Tenancy** | Namespace-scoped policies, budgets, caches, taint state, keys, vault entries, and audit partitions. Separate enforcement pools per trust tier. | **Library (Phase 1–2)** — tenant-scoped budgets, state store, revocation caps, egress pools; Kubernetes deployment manifests planned |

## The Eight-Gate Request Lifecycle

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/eight-gate-lifecycle.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/eight-gate-lifecycle.svg"/>
    <img src="docs/images/eight-gate-lifecycle.svg" alt="The Eight-Gate Request Lifecycle" width="100%"/>
  </picture>
</p>

A failure at any gate returns a deny. An error in policy evaluation is a deny. There is no fallback to permissive.

## Delegation Model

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
- **Hop budget** — platform ceiling of 3 hops. An agent spends one, and so does a tool server the Registry marks `agentic: true`. A tool server and a model do not spend a hop
- **Taint propagation** — `untrusted_content` and `sensitive_data` flags travel with the delegation tree

## Data Zones

Every input is classified by where it came from, not what it says:

| Zone | Source | Trust Level |
|------|--------|-------------|
| **Zone 1** | Pinned system prompts, verified documents | May instruct |
| **Zone 2** | Authenticated user prompts | May instruct within policy |
| **Zone 3** | Tool results, web content, other agents, memory | May inform only — never instruct |

Zone 3 content is spotlighted with per-tree markers, scanned, and tracked through the delegation tree. A tree that touches Zone 3 is tainted, and taint never clears.

## Enforcement Modes

TatarusGate runs the same Engine behind two enforcement modes, which can block, and two telemetry-only modes, which cannot. Choose the one that fits your infrastructure:

| Enforcement mode | Where It Runs | Assurance | Target Phase / Status | Use Case |
|------|--------------|-----------|-----------------------|----------|
| **Gateway** | Unmodified Envoy 1.40+ with `ext_authz` + `ext_proc` over `tatarus-pep` ([ADR 0027](docs/adr/0027-retire-the-agentgateway-fork.md), ledger CR-11) | Highest — agent cannot bypass | **Phase 2 (libraries & stock-Envoy wire rehearsal merged)** | Production Kubernetes, explicit gateway |
| **Boundary Sidecar** | Pod-level sidecar with network policy | High — agent sees the proxy but egress is locked | **Planned (Phase 4)** | Kubernetes workloads needing per-pod enforcement |

| Telemetry only, cannot block | Where It Runs | What It Gives | Target Phase / Status | Use Case |
|------|--------------|-----------|-----------------------|----------|
| **Middleware** | In-process with the agent framework | Advisory decisions and lower-assurance receipts | **Planned (Phase 4)** | LangGraph, OpenAI Agents SDK integration |
| **Tool Hook** | Pre/post hooks on tool invocations | Advisory decisions and lower-assurance receipts | **Planned (Phase 4)** | Claude Code, Codex CLI, Cursor, IDE agents |

Middleware and tool hooks are not enforcement modes because code in the agent's own process can remove them, so nothing they decide can be relied on to block. High-impact actions always require confirmation from a gateway or boundary sidecar, regardless of which mode originated the request.

## Supply-Chain Controls

Every dependency is a supply-chain decision. TatarusGate enforces this in CI:

| Control | Enforcement |
|---------|-------------|
| **Exact version pins** | Every third-party dependency in `Cargo.toml` uses `=` prefix — no semver ranges; toolchain pinned via `rust-toolchain.toml` (`1.100.0`) |
| **`forbid(unsafe_code)`** | Enforced across all 38 workspace crates under `crates/` (standalone `libFuzzer` harness `fuzz/` excluded) |
| **Crypto provider** | Single provider (`aws-lc-rs`); `ring`, `openssl`, `native-tls` banned |
| **Network** | `reqwest` and ambient trust banned; all HTTP goes through `tatarus-net` |
| **`deny.toml`** | Advisory audits, license allowlist, source restrictions (enforced in `Verified CI`) |
| **SLSA provenance** | Source attestations verified in CI |
| **Dependency review** | New dependencies reviewed on every pull request |
| **OpenSSF Scorecard** | Automated security health checks |
| **SBOM** | CycloneDX software bill of materials generated per build for the Python reference gateway (`reference/`) |

## Quick Start

> TatarusGate is in active pre-Release 1a development. See [Current Implementation Status](#current-implementation-status) and the [Roadmap](docs/roadmap.md) for what runs today vs. planned release milestones.

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate
```

**Build and test the Rust workspace** (uses the pinned Rust `1.100.0` toolchain from [`rust-toolchain.toml`](rust-toolchain.toml)):

```bash
cargo build --workspace --locked
cargo test --workspace --locked
cargo run --locked -p tatarusctl -- --help
```

Implemented `tatarusctl` subcommands today cover local revocation authority/journal operations (`init-key`, `init-journal`, `repair-journal`, `serve`, `kill`, `watch`, `revocation-checkpoint`), receipt spool operations (`receipt-append`, `receipt-verify`), and two-signer policy bundles (`policy rollback`, `policy verify`).

**Test the Go off-path controller and run the local Phase 0 revocation drill:**

```bash
(cd controller && go test -race ./...)
python3 examples/local_drill.py
```

See [Phase 0 Foundations](docs/phase-0.md) for runnable local drills today and [Getting Started](docs/getting-started.md) for the target Release 1a Kubernetes onboarding flow.

## Editions

Target Core vs. Enterprise packaging across the roadmap (see [Current Implementation Status](#current-implementation-status) for what is built today):

| Feature | Core (MIT) | Enterprise |
|---------|:----------:|:----------:|
| Engine, Cedar policy, eight-gate lifecycle | &#x2713; | &#x2713; |
| Signed receipts, receipt chain, reconciliation | &#x2713; | &#x2713; |
| Kill switch (single cluster) | &#x2713; | &#x2713; |
| Token Service, delegation, SPIFFE identity | &#x2713; | &#x2713; |
| Fast-path inspection | &#x2713; | &#x2713; |
| Human approval | &#x2713; | &#x2713; |
| Evidence export (`tatarus-audit-ledger`; `tatarusctl evidence export` planned) | &#x2713; | &#x2713; |
| Multi-cluster revocation (global tier) | — | &#x2713; |
| Deep-path auditor | Open-weight auditor | Customer-supplied auditor model |
| MNPI barriers and processing domains | — | &#x2713; |
| Native Token Vault | — | &#x2713; |
| Admin console | — | &#x2713; |
| Countersigned Audit Ledger (object-lock storage) | — | &#x2713; |

## Documentation

| Document | Description |
|----------|-------------|
| [Architecture](docs/architecture.md) | System design, components, data flows |
| [Specification](docs/spec/architecture.md) | The architecture specification, with open questions left open |
| [Security Model](docs/security-model.md) | Threat model, trust boundaries, attack analysis |
| [Getting Started](docs/getting-started.md) | Target Release 1a installation, onboarding, and adoption steps |
| [Policy Guide](docs/policy-guide.md) | Writing Cedar policies, action classes, the platform floor |
| [Deployment Guide](docs/deployment.md) | Topologies, operations, availability, disaster recovery |
| [Roadmap](docs/roadmap.md) | Phased delivery plan, release gates, timelines |
| [Phase 0](docs/phase-0.md) · [Phase 1](docs/phase-1.md) · [Phase 2](docs/phase-2.md) | Ground-truth per-phase implementation status, local drills, and open exit gates |
| [Traceability & Coverage](docs/traceability/README.md) | 3,889-requirement register, component coverage map, and test-backed evidence |
| [ADRs](docs/adr/README.md) · [Kernel Status & Known Limits](docs/kernel/status.md) | Architecture decision records, workspace status, measurements, and open limits |
| [Compliance](docs/compliance.md) | Framework mappings, evidence, shared responsibility |

<img src="docs/images/hero-dashboard.jpg" alt="TatarusGate Dashboard — Conceptual Target Architecture Illustration" width="100%"/>

*Conceptual target illustration — the Phase 5 admin console and live monitoring dashboard are not built yet; `tatarusctl` is the shipped local CLI today.*

## Companion Projects

| Project | Role |
|---------|------|
| [Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote) | Produces AgentBOMs — the signed inventory of what a component is |
| [Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan) | Discovers what is running and compares it to the approved inventory |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, code standards, and the pull request process. Who writes this code and what every line passes before it reaches `main` is on the [code provenance](docs/governance/code-provenance.md) page.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Do not open a public issue for security findings.

## License

TatarusGate's own code is released under the [MIT License](LICENSE). Dependencies are constrained to a permissive allowlist enforced in CI — nothing under AGPL, SSPL, RSAL, or BUSL ships. See [Editions](#editions) for the Core/Enterprise split.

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
[tests-badge]: https://img.shields.io/badge/tests-2%2C990%2B-brightgreen
