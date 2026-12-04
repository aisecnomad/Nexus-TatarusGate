# Nexus TatarusGate

> **Status: design stage.** This repository currently describes the specified target architecture. Nothing has been released: there is no container image, Helm chart, package or `tatarusctl` binary yet, and no control described here counts as implemented until its acceptance evidence is linked. Work in progress is coordinated in the [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

**A security gateway for AI agents.** TatarusGate sits between your agents and everything they reach — models, tools, other agents, memory, and the outside world — and enforces deterministic security controls that no prompt can override.

Agents get hijacked. Models get talked into things. TatarusGate ensures that when they do, the blast radius is bounded: every tool call carries a scoped, short-lived token; every high-impact action waits for a human signature; every decision leaves a signed, chained receipt. The controls that matter live outside the model, where an injection cannot reach them.

---

## Why This Exists

AI gateways hold provider keys, cloud credentials, and a view of every prompt — and in 2026, they were [compromised twice](docs/security-model.md#real-world-context) through their own supply chains. An AI gateway is a prime target. TatarusGate is built from that premise: **assume the model is compromised, assume any single component can be compromised**, then ask what still holds.

What holds: deterministic policy evaluation, cryptographic delegation, hardware-rooted key management, human approval of exact actions, signed audit trails, and a kill switch with a target of under one second at the 99th percentile within a cluster (not yet built or measured).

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

Every request passes through an **eight-gate lifecycle**: authenticate, verify tokens, admit, validate, authorize, inspect, preview/approve/dispatch, inspect/record response. Gates 1 to 5 and 7 are deterministic checks; gates 6 and 8 include probabilistic inspection. A policy refusal is a deny. A dependency that is down or late is a 503 with `Retry-After`, never an allow.

## Core Capabilities

The numbers are the specification's own and are the ones the [roadmap](docs/roadmap.md) refers to.

| # | Capability | How TatarusGate Delivers It |
|---|-----------|-------------|
| 1 | **System-prompt spotlighting** | Labels every input with its data zone, marks Zone 3 content with cache-stable markers and adds matching rules to the system prompt. |
| 2 | **Open-source classifiers on a fast path** (under 50 to 100 ms) | Open-weight classifiers and local pattern detectors screen inspected messages for injected instructions, personal data, secrets and unsafe code. |
| 3 | **Alignment auditor on a deep path** | An auditor model from a different family checks a proposed action against the user's verified goal, enterprise policy and the zone of everything the agent read. |
| 4 | **Policy rules for high-impact actions** | A Cedar platform floor and team policy in Cedar or JSON gate code execution, payments and production data. An external OPA advisor may restrict further. An error is a deny. |
| 5 | **Routing between fast path and deep path** | A risk router sends inspected traffic through the fast path and only risky actions to the deep path, with capacity reserved per reason and per tenant. |
| 6 | **Multimodal: text, image, audio, video** | Conversion workers run OCR, transcription and frame sampling in the request's processing domain. Converted content keeps its source's zone. |
| 7 | **Data loss prevention for personal data and MNPI** | Personal data is detected and labelled, redacted or tokenised by route. MNPI is caught by label, restricted list and information barrier. |
| 8 | **OpenTelemetry, W3C trace context and signed receipts** | One trace across LLM, MCP and A2A hops, and a signed, hash-chained receipt per decision. |
| 9 | **SPIFFE/SPIRE, STS and Entra identity** | Workload identity resolves to one principal per agent, bound to the image digest and the pod instance. |
| 10 | **RFC 8693 on-behalf-of, OAuth 2.1 and OIDC** | The Token Service exchanges a token at every hop and brokers third-party credentials that agents never read. Tokens live at most 60 s, name one audience and are key-bound. |
| 11 | **Envoy and agentgateway** | Two open-source data planes: a thin agentgateway fork, and unmodified Envoy through its external authorization and processing filters. |
| 12 | **Four deployment modes** | One engine behind a gateway, a sidecar, framework middleware and coding-agent hooks. |
| 13 | **Persistent memory: procedural, episodic, semantic** | Skills and rule files are scanned, signed and pinned. Memory reads and writes pass a memory guard with separate curated and scratchpad partitions. |
| n/a | **Operations** | Kill switch, administration and builds. Revocation target: under 1 s at the 99th percentile within a cluster. Cross-cluster revocation uses the Enterprise global tier. |

## Enforcement Modes

TatarusGate runs the same Engine across four deployment modes. Choose the one that fits your infrastructure:

| Mode | Where It Runs | Assurance | Use Case |
|------|--------------|-----------|----------|
| **Gateway** | Standalone proxy or agentgateway fork | Highest — agent cannot bypass | Production Kubernetes, explicit gateway |
| **Boundary Sidecar** | Pod-level sidecar with network policy | High — agent sees the proxy but egress is locked | Kubernetes workloads needing per-pod enforcement |
| **Middleware** | In-process with the agent framework | Medium — advisory without a gateway | LangGraph, OpenAI Agents SDK integration |
| **Tool Hook** | Pre/post hooks on tool invocations | Medium — advisory without a gateway | Claude Code and Codex CLI first (Phase 4); other agents through a devcontainer boundary sidecar until native translators follow |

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

A refusal at a gate returns its own status: for example 401 at gate 1, 429 at gate 3 and 403 at gate 5. An error in policy evaluation is a deny. A dependency that is down or misses its deadline is a 503. There is no fallback to permissive.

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
| Deep-path auditor (open-weight model) | Yes | Yes |
| Native Token Vault | Yes | Yes |
| Human approval | Yes | Yes |
| Evidence export (`tatarusctl evidence export`) | Yes | Yes |
| Multi-cluster revocation (global tier) | — | Yes |
| Deep-path auditor | Open-weight auditor | Customer-supplied auditor model |
| MNPI barriers and processing domains | — | Yes |
| HSM-backed multi-tenant vault federation | — | Yes |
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
