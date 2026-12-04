# Nexus TatarusGate

<p align="center">
  <img src="docs/images/hero-gate.jpg" alt="Nexus TatarusGate — Open-Source Security Gateway for AI Agents" width="100%"/>
</p>

> **Status: Phase 0 — Foundations.** The Rust kernel workspace ships 19 crates with 1,940+ tests, a reference Python gateway with signed receipt chains, canary policy qualification, and token profile conformance vectors, plus an agentgateway thin fork with five security patches. Cedar policy evaluation, SPIFFE identity scaffolding, cryptographic receipt signing, revocation state, PEP enforcement pipeline, and supply-chain controls (SLSA provenance, exact dependency pins, `forbid(unsafe_code)`) are implemented and tested. No container image, Helm chart, or release binary has been published yet. Work is coordinated in the [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

**A security gateway for AI agents.** TatarusGate sits between your agents and everything they reach — models, tools, other agents, memory, and the outside world — and enforces deterministic security controls that no prompt can override.

Agents get hijacked. Models get talked into things. TatarusGate ensures that when they do, the blast radius is bounded: every tool call carries a scoped, short-lived token; every high-impact action waits for a human signature; every decision leaves a signed, chained receipt. The controls that matter live outside the model, where an injection cannot reach them.

<p align="center">
  <img src="docs/images/hero-dashboard.jpg" alt="TatarusGate Dashboard — CLI, Monitoring, and Threat Detection" width="100%"/>
</p>

---

## Why This Exists

AI gateways hold provider keys, cloud credentials, and a view of every prompt — and in 2026, they were [compromised twice](docs/security-model.md#real-world-context) through their own supply chains. An AI gateway is a prime target. TatarusGate is built from that premise: **assume the model is compromised, assume any single component can be compromised**, then ask what still holds.

What holds: deterministic policy evaluation, cryptographic delegation, hardware-rooted key management, human approval of exact actions, signed audit trails, and a kill switch that works in under a second.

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

| # | Capability | What It Does |
|---|-----------|-------------|
| 1 | **Prompt Injection Defence** | Data zones classify every input by origin. Zone 3 (untrusted) content is spotlighted, scanned by fast-path classifiers (<100 ms), and escalated to a deep-path auditor model for high-impact actions. |
| 2 | **Data Loss Prevention** | Taint tracking across delegation trees. PII and secrets are detected, masked, or denied at egress. Reversible tokens replace sensitive values and restore them only toward cleared destinations. |
| 3 | **Tool & Agent Governance** | Every tool is pinned by definition digest. Action classes (code execution, financial, production write, external sink) determine policy. AgentBOM-based admission with signed provenance. |
| 4 | **Human Approval** | WebAuthn signatures over the exact request digest. Compare mode and code-entry mode. Rate limits, lanes, rotas, and drills that measure approver reliability. |
| 5 | **Guardrails** | A two-stage inspection pipeline — fast-path open classifiers and deep-path auditor (different model family) — with configurable risk routing between them. |
| 6 | **Memory Protection** | Procedural, episodic, and semantic memory partitioned by owner and trust. A memory guard on every read/write enforces provenance, scope, and expiry. Taint follows memory. |
| 7 | **Compliance Automation** | Signed decision receipts, OCSF export, evidence packs for SOC 2 / ISO 27001 / EU AI Act / NIST AI RMF. MNPI barriers and processing-domain controls for financial services. |
| 8 | **Kill Switch** | <1 s p99 in-cluster, 5 s cross-cluster. Push path over authenticated streams plus mint-time check. Revoke a tree, a workload, a user, a tool, or an entire tenant. |
| 9 | **Identity & Delegation** | SPIFFE/SPIRE workload identity. RFC 8693 token exchange at every hop. 60 s max token lifetime, single audience, key-bound. Hop budgets enforce delegation depth. |
| 10 | **Protocol Mediation** | MCP (revisions 2025-06-18 through 2026-07-28), A2A v1.0, and model provider APIs. Tool definitions pinned, server instructions pinned, hosted tools stripped. |
| 11 | **Policy Engine** | Cedar policy with formal verification via SMT solver. Platform floor (forbid-only, two signers) + team policy. OPA/Rego as external advisor (restrict-only). Errors always deny. |
| 12 | **Observability** | Signed, hash-chained receipts per decision. Receipt WAL for high-impact actions. OpenTelemetry traces across LLM/MCP/A2A hops. Behaviour detection. No personal data in telemetry by default. |
| 13 | **Multi-Tenancy** | Namespace-scoped policies, budgets, caches, taint state, keys, vault entries, and audit partitions. Separate enforcement pools per trust tier. |

## Enforcement Modes

TatarusGate runs the same Engine across four deployment modes. Choose the one that fits your infrastructure:

| Mode | Where It Runs | Assurance | Use Case |
|------|--------------|-----------|----------|
| **Gateway** | Standalone proxy or agentgateway fork | Highest — agent cannot bypass | Production Kubernetes, explicit gateway |
| **Boundary Sidecar** | Pod-level sidecar with network policy | High — agent sees the proxy but egress is locked | Kubernetes workloads needing per-pod enforcement |
| **Middleware** | In-process with the agent framework | Medium — advisory without a gateway | LangGraph, OpenAI Agents SDK integration |
| **Tool Hook** | Pre/post hooks on tool invocations | Medium — advisory without a gateway | Claude Code, Codex CLI, Cursor, IDE agents |

High-impact actions always require confirmation from a gateway or boundary sidecar, regardless of which mode originated the request.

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

## Editions

| Feature | Core (MIT) | Enterprise |
|---------|------------|------------|
| Engine, Cedar policy, eight-gate lifecycle | Yes | Yes |
| Signed receipts, receipt chain, reconciliation | Yes | Yes |
| Kill switch (single cluster) | Yes | Yes |
| Token Service, delegation, SPIFFE identity | Yes | Yes |
| Fast-path inspection | Yes | Yes |
| Human approval | Yes | Yes |
| Evidence export (`tatarusctl evidence export`) | Yes | Yes |
| Multi-cluster revocation (global tier) | — | Yes |
| Deep-path auditor | Open-weight auditor | Customer-supplied auditor model |
| MNPI barriers and processing domains | — | Yes |
| Native Token Vault | — | Yes |
| Admin console | — | Yes |
| Countersigned Audit Ledger in object-lock storage | — | Yes |

## Quick Start

> TatarusGate is in active development. See the [Roadmap](docs/roadmap.md) for release timelines.

```bash
# Clone the repository
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate

# See the getting started guide for deployment
cat docs/getting-started.md
```

## Documentation

| Document | Description |
|----------|-------------|
| [Architecture](docs/architecture.md) | System design, components, data flows |
| [Specification](docs/spec/architecture.md) | The architecture specification, with open questions left open |
| [Security Model](docs/security-model.md) | Threat model, trust boundaries, attack analysis |
| [Getting Started](docs/getting-started.md) | Installation, first deployment, adoption steps |
| [Policy Guide](docs/policy-guide.md) | Writing Cedar policies, action classes, the platform floor |
| [Deployment Guide](docs/deployment.md) | Topologies, operations, availability, disaster recovery |
| [Roadmap](docs/roadmap.md) | Phased delivery plan, release gates, timelines |
| [Compliance](docs/compliance.md) | Framework mappings, evidence, shared responsibility |

## Companion Projects

| Project | Role |
|---------|------|
| [Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote) | Produces AgentBOMs — the signed inventory of what a component is |
| [Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan) | Discovers what is running and compares it to the approved inventory |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, code standards, and the pull request process.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Do not open a public issue for security findings.

## License

TatarusGate's own code is released under the [MIT License](LICENSE). Dependencies are constrained to a permissive allowlist enforced in CI — nothing under AGPL, SSPL, RSAL, or BUSL ships. See [Editions](#editions) for the Core/Enterprise split.
