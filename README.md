# Nexus TatarusGate

> **Status: design stage.** This repository currently describes the specified target architecture. Nothing has been released: there is no container image, Helm chart, package or `tatarusctl` binary yet, and no control described here counts as implemented until its acceptance evidence is linked. Work in progress is coordinated in the [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

**A security gateway for AI agents.** TatarusGate sits between your agents and everything they reach — models, tools, other agents, memory, and the outside world — and enforces deterministic security controls that no prompt can override.

Agents get hijacked. Models get talked into things. TatarusGate ensures that when they do, the blast radius is bounded: every tool call carries a scoped, short-lived token; every high-impact action waits for a human signature; every decision leaves a signed, chained receipt. The controls that matter live outside the model, where an injection cannot reach them.

---

## Why This Exists

AI gateways hold provider keys, cloud credentials, and a view of every prompt — and in 2026, they were [compromised twice](docs/security-model.md#real-world-context) through their own supply chains. An AI gateway is a prime target. TatarusGate is built from that premise: **assume the model is compromised, assume any single component can be compromised**, then ask what still holds.

What holds: deterministic policy evaluation, cryptographic delegation, hardware-rooted key management, human approval of exact actions, signed audit trails, and a kill switch that works in under a second.

## Architecture at a Glance

```
                    ┌─────────────────────────────────────────────┐
                    │              TatarusGate                     │
  Agents ──────►   │                                              │
                    │  ┌──────────┐  ┌────────┐  ┌────────────┐  │   ──────► Models
  Users  ──────►   │  │  Engine   │  │ Token  │  │ Revocation │  │   ──────► Tools
                    │  │ (Cedar   │  │Service │  │  Service   │  │   ──────► Other Agents
  Partners ────►   │  │  Policy)  │  │        │  │            │  │   ──────► Memory
                    │  └──────────┘  └────────┘  └────────────┘  │   ──────► External APIs
                    │  ┌──────────┐  ┌────────┐  ┌────────────┐  │
                    │  │Inspection│  │ Human  │  │  Registry  │  │
                    │  │ Pipeline │  │Approval│  │ & Supply   │  │
                    │  │(Fast+Deep)  │        │  │  Chain     │  │
                    │  └──────────┘  └────────┘  └────────────┘  │
                    └─────────────────────────────────────────────┘
```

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

```
Request ──► Gate 1: Authenticate (mTLS / OAuth)
         ──► Gate 2: Verify delegation token (revocation check)
         ──► Gate 3: Admit (rate limits, budgets, identity-keyed caps)
         ──► Gate 4: Validate (schema, size, pin check)
         ──► Gate 5: Authorize (Cedar policy evaluation)
         ──► Gate 6: Inspect request (fast path → deep path → risk router)
         ──► Gate 7: Preview / Approve / Dispatch (human approval if required)
         ──► Gate 8: Inspect response + Record receipt
```

A failure at any gate returns a deny. An error in policy evaluation is a deny. There is no fallback to permissive.

## Delegation Model

Every agent-to-agent or agent-to-tool call uses [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) token exchange. Each hop narrows authority — never widens it.

- **60-second max lifetime** — a missed revocation is bounded by token expiry
- **Single audience** — a token works at exactly one destination
- **Key-bound** (`cnf` claim) — stolen tokens cannot be replayed from another workload
- **Hop budget** — platform ceiling of 3 hops; a hop is spent only when the callee is an agent or a tool server the Registry marks `agentic: true`. A plain tool server or a model spends none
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
