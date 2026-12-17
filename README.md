<div align="center">

# Nexus TatarusGate

<img src="docs/images/hero-gate.jpg" alt="Nexus TatarusGate — Open-Source Security Gateway for AI Agents" width="100%"/>

**Deterministic Agent Control Plane and security gateway for AI agents — outside the model loop.**

[![Verified CI][verified-ci-badge]][verified-ci-url]
[![SBOM][sbom-badge]][sbom-url]
[![SLSA Provenance][slsa-badge]][slsa-url]
[![OpenSSF Scorecard][scorecard-badge]][scorecard-url]
[![Dependency Review][dep-review-badge]][dep-review-url]
[![License: MIT][license-badge]][license-url]
[![Release evidence][tests-badge]](docs/traceability/acceptance.md)

[The Why](#the-why) · [The What](#the-what) · [Quick Start](#quick-start) · [Architecture](docs/architecture.md) · [Security Model](docs/security-model.md) · [Policy Guide](docs/policy-guide.md) · [Release Contract](docs/release-contract.md)

</div>

---

> **Status: Pre-Release 1a (in engineering).** [Engineering distribution builds](docs/how-to/install-pre-release-1a.md) prepare Linux amd64 binaries, a Debian package, OCI runtime images and a Helm chart. They are unsigned and unqualified; no protected Release 1a has been published. Today, **0 of 10** [Release 1a contract](docs/release-contract.md) claims are qualified on a deployed cluster. Controls, latency targets, and editions below are **design targets** unless linked to verified code.

## What runs today

Choose the entry point for the behavior you want to evaluate. The [release contract](docs/release-contract.md) and [acceptance matrix](docs/traceability/acceptance.md) record deployment qualification separately.

| Entry point | Available behavior | Implementation and evidence |
|-------------|--------------------|-----------------------------|
| **Engineering distribution** | Five service executables, binary and Debian archives, runtime images and a chart with explicit state bootstrap. Deployment still requires independently provisioned signed inputs, identities and authority. | [Install and operate a candidate](docs/how-to/install-pre-release-1a.md) · [artifact workflow](.github/workflows/engineering-distribution.yml) |
| **Local reference demo** | A disposable Python gateway demonstrates a governed read, revocation denial, and signed receipt verification. | [Run the demo](#quick-start) · [`reference/demo.py`](reference/demo.py) |
| **Standalone Rust processing server** | The stock Envoy pilot reads through the Engine, Token Service, and first-party connector. The executable cannot stage the task grant, ticket, and agent proof needed for an approved write. | [Pilot guide and limits](docs/how-to/qualify-the-read-pilot.md) · [binary startup tests](crates/tatarus-extproc-server/tests/service_binary.rs) |
| **Embedded Rust processing server** | The trusted approval host verifies a WebAuthn ceremony with durable authenticator counters, then stages one exact additive request. The embedding supplies authenticated login, independent delivery, relationship lookup and task counters. | [Approval host integration](docs/how-to/service-approval-ceremony.md#embed-the-trusted-processor-approval-host) · [approved-write tests](crates/tatarus-extproc-server/tests/token_exchange/approved.rs) |

For other components, start with the [component map](docs/traceability/coverage.md), then follow its source links and the [named test evidence](docs/traceability/evidence.md). A library entry alone does not establish that a standalone service invokes it.

---

## The Why

Agentic AI has crossed an inflection point: production systems are no longer text-in, text-out chatbots. Modern agents maintain persistent state, call tools, execute shell commands, read and write production databases, and delegate work to sub-agents with real credentials.

A coding agent can clone or rewrite a repository. A payment and reconciliation agent that drafts a transfer often holds credentials that submit it. A support agent can alter customer records. Once an agent holds delegated authority, the central security question stops being *"Is the model's output safe?"* and becomes:

> **What did the agent do, on whose authority, under which policy — and can we prove it to auditors and regulators?**

Two properties define an agent's risk surface and require separate controls:

- **Autonomy** — how much of the execution plan an agent chooses and modifies without asking. Constrained by **process controls** (approval gates, checkpoints, escalation paths).
- **Agency** — the capability blast radius through tools, APIs, credentials, and network egress. Constrained by **deterministic runtime controls** (IAM/delegation boundaries, tool allowlists, sandboxes, default-deny egress). High agency with low autonomy is still a privileged insider threat.

Without an external control plane, every autonomous agent operates as a **high-privilege software insider** with mutable intent, machine-speed tool access, and no provable audit trail. Static compliance frameworks ([ISO/IEC 42001](https://www.iso.org/standard/42001), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)) are necessary baselines, but a point-in-time audit of a non-deterministic agent is like a photograph of a river. Under the EU AI Act, non-compliance with high-risk system requirements ([Article 15: Accuracy, Robustness and Cybersecurity](https://artificialintelligenceact.eu/article/15/) and [Article 12: Record-Keeping](https://artificialintelligenceact.eu/article/12/)) carries fines up to [€15 million or 3% of global annual turnover](https://artificialintelligenceact.eu/article/99/), and supplying incorrect or incomplete records to regulators carries fines up to [€7.5 million or 1%](https://artificialintelligenceact.eu/article/99/).

### Why existing enterprise security architectures fail

| Existing layer | What it assumes | Why it breaks on AI agents |
|----------------|-----------------|----------------------------|
| **Traditional AppSec** | Static, deterministic code paths verified at build time | Agents synthesize non-deterministic tool sequences dynamically at runtime; build checks alone cannot decide whether a specific payment is authorized ([2026 gateway incidents](docs/security-model.md#real-world-context)) |
| **In-model LLM guardrails** | Safety rules enforced inside the prompt or model weights | Operates in the same non-deterministic reasoning space it polices; vulnerable to indirect prompt injection, context poisoning, and goal drift |
| **Traditional IAM** | Static service accounts with long-lived tokens and API keys | Cannot govern multi-hop human-to-agent-to-sub-agent delegation chains or attenuate authority per call |

### Why prompt injection remains hard to solve

We solved SQL injection with parameterized queries and XSS with output encoding and CSP because SQL and HTML have formal grammars that let a parser separate code from data. **Natural language does not.** An LLM-backed agent ingests trusted instructions and untrusted data inside the same attention window — so control/data separation cannot be enforced reliably inside the model; it must be enforced **outside** it.

Prompt injection turns into a breach when an agent combines Simon Willison's **[Lethal Trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)**: (1) access to private data or secrets, (2) exposure to untrusted content, and (3) external communication or state-changing tools. Every inbound channel (search results, inboxes, tickets, repositories, uploaded files) is an attack surface; every outbound channel (email, HTTP requests, commits, calendar invites) is an exfiltration path.

> **War story — EchoLeak (`CVE-2025-32711`, June 2025, CVSS 9.3):** Researchers demonstrated the first zero-click indirect prompt injection against Microsoft 365 Copilot by chaining four bypasses: evading the XPIA classifier, using reference-style Markdown links to slip past link redaction, triggering auto-fetched images, and abusing a Teams proxy to defeat CSP. A crafted email sufficed; the victim never clicked anything.

Six compounding surfaces widen the gap further:

- **Persistent memory sleeper payloads:** Poisoning a vector store, knowledge graph, or procedural skill file ([`SKILL.md`](https://agentskills.io/specification)) today can trigger unauthorized actions weeks later in a clean session.
- **Multimodal channels:** Instructions embedded in images, audio, or video bypass text-only filters.
- **Multi-agent trust crossings:** When an externally exposed Agent A delegates to an internally privileged Agent B, an indirect injection in A crosses trust boundaries into B's write privileges.
- **MCP tool poisoning and rug-pulls:** An MCP server is untrusted content with an API attached. Poisoned tool descriptions inject instructions on every turn, and a server reviewed cleanly at adoption can silently mutate definitions later (MITRE ATLAS `AML.T0109`).
- **Adaptive, tool-aware attackers:** Frontier models and static filters post low attack success rates (ASR) on static prompt suites, then degrade sharply under adaptive, scenario-aware attacks ([AgentDojo](https://arxiv.org/abs/2406.13352), [AgentDyn](https://arxiv.org/abs/2602.03117)) while producing production false positives on benign third-party text.
- **Mutable coding-agent hooks:** Pre/post tool hooks in coding agents (Claude Code, Codex CLI, Cursor) are only as trustworthy as their config source; workspace settings the agent can edit turn the hook itself into an attack vector.

---

## The What

### Why single-layer guardrails hit a security-vs-utility wall

Current prompt-injection defenses fall into four families. Published evaluations (such as AgentDyn and AgentDojo) show that no single guardrail family simultaneously stops adaptive attacks and preserves open-ended task utility:

| Defense family | Mechanism & examples | Strengths | Structural failure mode & published trade-offs |
|----------------|----------------------|-----------|------------------------------------------------|
| **1. Prompt engineering** | Frame/delimit context window (Sandwiching, Spotlighting) | Near-zero latency, zero training cost, preserves baseline utility (~52–56% on agentic suites) | Zero hard guarantees — trusted and hostile text share attention layers; bypassed by delimiter spoofing, multi-turn dripping, and encoding. On AgentDyn (GPT-4o), ASR drops only from 37.8% undefended to 31.2% (sandwiching) and 27.6% (spotlighting). |
| **2. Classifiers & detectors** | Secondary model scores payloads (PromptGuard 2, PIGuard, ProtectAI DeBERTa; AWS Bedrock Guardrails, Azure Prompt Shields, Google Model Armor) | Stops static/opportunistic injections at the perimeter; useful for telemetry and rate limiting | Adds per-hop latency and suffers severe false-positive vs. miss trade-offs on HTML/code/JSON. On AgentDyn, PromptGuard 2 drops utility under attack to 20.8% while leaving 27.2% ASR; ProtectAI and PIGuard over-refuse so aggressively that utility collapses to 0.6–1.5%. |
| **3. Alignment & fine-tuning** | Train instruction/data hierarchy into weights (Meta SecAlign) | Zero runtime latency overhead; strong published trade-off (Meta SecAlign 70B posts 8.98% ASR at 53.4% utility on AgentDyn; ~1.9% ASR on AgentDojo) | Slow and expensive to patch during a zero-day (retraining vs. rule update); still probabilistic against adaptive optimization attacks; cannot make an unauthorized tool call impossible. |
| **4. System-level defenses** | Constrain action space outside the model (CaMeL, DRIFT, Progent, Tool Filter) | Survives complete model compromise; deterministic containment tied to data provenance | Rigid static plans collapse open-ended utility (self-inflicted DoS). On AgentDyn, CaMeL posts 0.0% ASR at 0.0% utility ("perfectly secure and perfectly useless"); Tool Filter falls under 5% utility; DRIFT's best trade-off (0.8% ASR at 27.1% utility) still sacrifices half of undefended utility. |

*Benchmark note:* The figures above cite published external evaluations (AgentDyn / AgentDojo) illustrating guardrail family trade-offs. TatarusGate's own [benchmark plan](docs/benchmarks.md) proposes twelve suites ([AutoDojo](docs/benchmarks.md#1-autodojo), [A2ASecBench](docs/benchmarks.md#5-a2asecbench), [LLMail-Inject](docs/benchmarks.md#2-llmail-inject), [InjecAgent](docs/benchmarks.md#11-injecagent), and eight others) with no reported TatarusGate runs yet; the [deterministic benchmark](docs/benchmark-results-deterministic.md) reports eleven library checks and one in-process timing run.

### The Agent Control Plane (ACP)

In December 2025, [Forrester formally recognized the Agent Control Plane](https://www.forrester.com/blogs/announcing-our-evaluation-of-the-agent-control-plane-market/) as an enterprise control layer that [inventories, governs, orchestrates, and assures heterogeneous AI agents](https://www.forrester.com/blogs/agent-control-planes-still-need-a-robust-standards-stack/) across five pillars: (1) Agent Inventory & Identity, (2) Policies & Guardrails, (3) Monitoring & Insights, (4) Control & Coordination, and (5) Risk, Compliance & Auditing.

Cloud platforms — [Amazon Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/what-is-bedrock-agentcore.html), [Google Gemini Enterprise Agent Platform](https://docs.cloud.google.com/gemini-enterprise-agent-platform/build), and [Microsoft Foundry Agent Service](https://learn.microsoft.com/en-us/azure/foundry/agents/overview) + [Foundry Control Plane](https://azure.microsoft.com/en-us/products/ai-foundry/control-plane) — ship partial implementations inside their own ecosystems. No single vendor ships a complete vendor-neutral control plane.

TatarusGate places policy outside the model so the gateway can evaluate a proposed action before a connector executes it. The [stock Envoy pilot](docs/how-to/qualify-the-read-pilot.md) exercises this design over loopback for a buffered MCP `tools/call` with a first-party connector.

#### Five core ACP principles

1. **Defense in depth:** Non-deterministic guardrails (prompting, classifiers, alignment) shape intent and detect threats, never serve as the sole gate. Deterministic policy sits outside the model loop.
2. **Least agency:** Default-deny baseline — the strongest control is the tool, scope, or egress destination an agent was never granted.
3. **Zero Trust (NIST SP 800-207):** Every agent action is untrusted until authorized against a cryptographically attested identity, narrowed delegation token, and live context.
4. **Deterministic policy + probabilistic guardrails:** Only deterministic Cedar policy can `permit`. Classifiers, auditor models, and optional OPA/Rego advisors can only restrict or hold.
5. **OASIS XACML extended for consequence-aware authorization:** Separates **PEP** (Gateway, Egress Proxy, Sandbox, Kill Switch), **PDP** (Cedar Engine, Inspection), **PIP** (Registry, SPIFFE Identity, AgentBOM, Observability), and **PAP** (signed CI/CD policy bundles) to evaluate *what an action will do*, not merely *which credential arrived*.

#### Five operational design targets

- **Middleware enforcement:** Intercepts every governed tool call and API request in real time before external side effects occur.
- **Deterministic policy:** Software-enforced Cedar rules categorically block forbidden actions regardless of what a hijacked model attempts.
- **Non-deterministic guardrails as backup:** Origin zones, spotlighting, fast-path classifiers, and cross-family deep-path auditors layer defense in depth.
- **Verifiable observability:** Hash-chained signed decision receipts, quorum pre-dispatch Receipt WAL, and OpenTelemetry traces across LLM/MCP/A2A hops (continuous dynamic governance aligned with [NIST CAISI](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure) and [NCCoE](https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization) initiatives).
- **Active intervention:** Holds high-impact calls for WebAuthn human approval, interrupts tainted trajectories mid-flight, and enforces cluster kill switches.

#### Why a vendor-neutral control plane

Major cloud platforms each ship strong single-ecosystem slices, while leaving four cross-cutting gaps open — cryptographic **AgentBOM** enforcement, **origin/taint-aware** context guardrails, a **multi-mode kill switch**, and **cross-vendor** fleet governance:

| ACP capability | AWS Bedrock AgentCore | Google Gemini Enterprise | Microsoft Foundry + Control Plane | TatarusGate *(vendor-neutral design target)* |
|----------------|----------------------|--------------------------|-----------------------------------|----------------------------------------------|
| **Identity & delegation** | IAM/STS + OBO + Token Vault | SPIFFE X.509 SVIDs (24 h) | Entra Agent ID + Conditional Access + OBO | SPIFFE/SPIRE + RFC 8693 (≤ 60 s, `cnf`, hop cap) |
| **Gateway & policy** | AgentCore Gateway + Cedar | Agent Gateway + Policies | AI Gateway (APIM) + Foundry Controls | Envoy / thin fork + Cedar floor + restrict-only OPA |
| **Inspection & taint** | Bedrock Guardrails (I/O only) | Model Armor (I/O + tool screening) | Azure AI Content Safety + Purview | Origin Data Zones + sticky tree taint + fast/deep path |
| **Sandbox & egress** | Firecracker microVMs + VPC | Managed runtime + VPC-SC | Hosted agents + Network Security Perimeter | MicroVM/egress-deny boundary + pinned origins |
| **AgentBOM & kill switch** | Registry preview; no AgentBOM | Agent Registry; no AgentBOM | Agent 365 Registry; no AgentBOM | Signed CycloneDX 1.7 AgentBOM (`Nexus-Symbiote`) + signed push/pull kill switch |

---

## Design targets and control tiers

Every security control is classified into one of four tiers: **Enforced** (cryptographic/deterministic), **Bounded** (structural containment given deployment invariants), **Detected** (probabilistic; restrict-only), or **Assumed** (owned by the operator/platform).

The [Release 1a contract](docs/release-contract.md) and [acceptance dashboard](docs/traceability/acceptance.md) track deployment evidence for ten falsifiable claims:

| Design target | Tier | Mechanism | Failure / bound | Evidence today |
|---------------|------|-----------|-----------------|----------------|
| **Hijacked agent cannot exceed policy** | **Enforced** | Cedar evaluated outside the model; two-signer forbid-only platform floor team policy cannot weaken | Evaluation error = deny (`policy_error`) | Library: [`shipped_floor.rs`](crates/tatarus-policy/tests/shipped_floor.rs) ([RC-2](docs/release-contract.md#rc-2-policy-decides-outside-the-model-and-the-floor-cannot-be-weakened)) |
| **Authority only narrows across hops** | **Enforced** | RFC 8693 token exchange at each hop: single audience, sender key-bound (`cnf`), 60 s max lifetime | Hop budget default 2, ceiling 3 | Library: [`phase1_attack_matrix.rs`](crates/tatarus-token-service/tests/phase1_attack_matrix.rs) ([RC-3](docs/release-contract.md#rc-3-authority-only-narrows)) |
| **Untrusted content cannot grant authority** | **Bounded** + **Detected** | Origin-based data zones, spotlighting, monotonic taint, fast/deep inspection (restrict-only) | Fast-path miss = `503` on protected routes; target < 100 ms | Library: [`security_hardening.rs`](crates/tatarus-engine/tests/security_hardening.rs) ([RC-4](docs/release-contract.md#rc-4-untrusted-content-cannot-grant-authority)) |
| **Human approves exact request** | **Enforced** | WebAuthn signature over canonical request digest on own-origin Verifier; code-entry for high-value actions | Single use, 5 min challenge | Library: [`ticket_lifecycle_and_e2e.rs`](crates/tatarus-approval/tests/ticket_lifecycle_and_e2e.rs) |
| **Kill switch halts new authority** | **Bounded** | Signed push/pull revocation + Token Service mint check; disconnected node halts writes at 5 s | Target < 1 s p99 connected; does not undo committed backend work | Library (5 s rule): [`fail_closed.rs`](crates/tatarus-pep/tests/fail_closed.rs) ([RC-6](docs/release-contract.md#rc-6-new-authority-can-be-stopped-and-an-effect-is-bounded-at-the-resource)) |
| **High-impact calls leave durable evidence** | **Enforced** | Intent written to quorum Receipt WAL before dispatch; signed outcome + hash-chained receipt afterward | WAL unavailable = `503` before dispatch | Library: [`dispatch_record.rs`](crates/tatarus-dispatch-record/tests/dispatch_record.rs) ([RC-7](docs/release-contract.md#rc-7-no-record-no-action)) |

> **Deployment prerequisites (Assumed):** TatarusGate only governs traffic that crosses a PEP. Production deployments require default-deny egress network policies, no ambient backend credentials in agent pods, and verified CNI enforcement. See [deployment assumptions](docs/spec/architecture.md) and [Network Security](docs/deployment.md#network-security).

---

## Quick start

Verify a governed MCP call, a revocation deny, and signed receipt verification locally in under two minutes.

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate
```

### 1. Run a governed MCP call and revocation demo

Requires Unix with Python 3.12, `venv`, OpenSSL, SQLite, and network access to the hash-locked wheels in [`reference/requirements.txt`](reference/requirements.txt).

```bash
python3.12 -I reference/demo.py
```

The disposable loopback demo executes two paths and cleans up its temporary environment and keys on exit:

1. **Allow path:** Authenticates the caller, checks Cedar policy and the pinned tool digest, exchanges a key-bound token, and returns `catalog_lookup` (`HTTP 200`).
2. **Revoke & deny path:** Revokes the transaction, repeats the identical call, and rejects it (`HTTP 401`).
3. **Receipt check:** Verifies seven signed decision records (`PASS` × 3).

> **Scope note:** This single-tenant, read-only loopback demo exercises a slice of Phases 0–2. See [`reference/README.md`](reference/README.md) for manual operation and [Release 1a](docs/release-contract.md) for the production qualification path.

### 2. Build and test the Rust kernel, Go controller, and local drill

Requires Unix with Rust `1.100.0` (installed via `rustup` from [`rust-toolchain.toml`](rust-toolchain.toml); MSRV `1.97.0`), Python 3.12+, and Go `1.26.12`+ with `cgo` and a C compiler for the controller race tests.

```bash
# Build and test the locked Rust workspace
cargo build --workspace --locked
cargo test --workspace --locked
cargo run --locked -p tatarusctl -- --help

# Run Go controller race tests and the local revocation/receipt drill
(cd controller && go test -race ./...)
python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"
```

`tatarusctl` implements local key and journal management, revocation authority/watcher/kill operations, receipt spool append/verify, bounded WAL reconciliation, and two-signer policy verification and rollback. See [Getting Started](docs/getting-started.md) for the local workflow and the [engineering installation guide](docs/how-to/install-pre-release-1a.md) for the current Helm chart. Broader production onboarding steps remain marked `[future]`.

---

## Architecture at a glance

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-overview.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-overview.svg"/>
    <img src="docs/images/architecture-overview.svg" alt="TatarusGate Architecture Overview" width="100%"/>
  </picture>
</p>

Every request traverses an **eight-gate lifecycle**: `Authenticate → Verify Token → Admit → Validate → Authorize → Inspect Request → Preview / Approve / Dispatch → Inspect & Record Response`. Failure or evaluation error at any gate denies the call. Post-dispatch checks can withhold a response, never undo a committed backend action.

### Control plane layers

Track crate-level coverage in the [component map](docs/traceability/coverage.md) and [kernel status](docs/kernel/status.md). [Crate status](docs/kernel/crate-status.md) lists which crates a binary links and which are library-only.

| Layer | Responsibility | Key crates |
|-------|---------------|------------|
| **Identity & delegation** | SPIFFE/SPIRE workload identity; RFC 8693 hop-by-hop exchange; 60 s, single-audience, key-bound tokens | `tatarus-net`, `tatarus-edge-auth`, `tatarus-token-service`, `tatarus-federation` |
| **Policy engine** | Cedar PDP with two-signer forbid-only platform floor + team bundles; restrict-only OPA/Rego advisor; errors deny | `tatarus-policy`, `tatarus-engine`, `tatarus-pap` |
| **Data zones & taint** | [Origin-based zones](docs/spec/architecture.md#data-zones) separate pinned instructions, authorized user input, and untrusted Zone 3 data; Zone 3 taints the tree | `tatarus-inspection`, `tatarus-core` |
| **Human approval** | Own-origin WebAuthn signature over canonical request digest; compare and code-entry modes; rate limits, rotas, drills | `tatarus-approval`, `tatarus-approval-verifier` |
| **Audit & evidence** | Hash-chained signed receipts; quorum Receipt WAL; Merkle-checkpointed Audit Ledger; OpenTelemetry tracing | `tatarus-audit-ledger`, `tatarus-wal`, `tatarus-dispatch-record` |
| **Kill switch** | Authenticated push/pull streams + mint-time revocation check; target tree, workload, user, tool, or tenant | `tatarus-revocation*`, `tatarusctl` |
| **Supply-chain governance** | Signed CycloneDX 1.7 AgentBOM admission; JCS-pinned tool definitions; two-reviewer grants; provenance verification | `tatarus-agentbom`, `tatarus-governance`, `tatarus-registry` |
| **Protocol mediation** | MCP (`2025-06-18`–`2026-07-28`), A2A v1.0, model provider APIs; pinned tool definitions and server instructions | `tatarus-mcp`, `tatarus-envoy`, `tatarus-egress` |

### Enforcement modes

The design requires high-impact remote actions to cross a gateway or boundary sidecar. Release 1a targets one stock Envoy gateway in one cluster. The thin `agentgateway` fork and the other three modes are experimental. [Release 1a scope](docs/release-contract.md#the-path)

| Mode | Intended boundary | Evidence and scope today |
|------|-------------------|--------------------------|
| **Gateway** | Only the connector can reach the backend. | Stock Envoy exercises the route over loopback. The write pilot reopens the backend store and verifies the committed note. Isolation from both the workload and the proxy still needs a cluster test. [RC-1](docs/release-contract.md#rc-1-there-is-no-way-round) |
| **Boundary sidecar** | Default-deny egress forces per-pod or VM traffic through the sidecar. | Experimental. Deployed isolation is outside the Release 1a contract. |
| **Middleware** | The agent can bypass an in-process SDK. | Advisory for LangGraph and OpenAI Agents SDK integrations. |
| **Tool hook** | The agent can bypass a local host hook. | Advisory for Claude Code, Codex CLI, Cursor and IDE agents. |

### Delegation model

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/delegation-model.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/delegation-model.svg"/>
    <img src="docs/images/delegation-model.svg" alt="Delegation Model — RFC 8693 Token Exchange" width="100%"/>
  </picture>
</p>

Every agent-to-agent or agent-to-tool hop performs [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) token exchange. Authority narrows at every hop and never widens:

- **60-second max lifetime:** Bounds the exposure window of any missed revocation.
- **Single audience:** Valid at exactly one destination (`SPIFFE ID` or Registry entry).
- **Key-bound (`cnf`):** Stolen tokens cannot be replayed from another workload.
- **Hop budget:** Default 2 hops, platform ceiling 3. Agents and tool servers marked `agentic: true` in the Registry spend a hop; plain tool servers and models do not. Monotonic `untrusted_content` and `sensitive_data` taint travels with the tree.

---

## Repository supply-chain controls

The workspace enforces these build and dependency invariants in CI today ([`Cargo.toml`](Cargo.toml), [`deny.toml`](deny.toml), [`.github/workflows/verified-ci.yml`](.github/workflows/verified-ci.yml)):

| Control | Enforced rule |
|---------|--------------|
| **Exact pins & locked builds** | All third-party Rust dependencies use `=` version pins (`--locked`); Rust pinned to `1.100.0` (MSRV `1.97.0`) |
| **Memory & panic safety** | `forbid(unsafe_code)` plus `deny` on `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, and truncation casts |
| **Single crypto & TLS 1.3** | `aws-lc-rs` only via `tatarus-crypto`; `ring`, `openssl`, `openssl-sys`, `native-tls` banned; TLS 1.2 not compiled in |
| **No ambient network trust** | `reqwest`, `rustls-native-certs`, and `webpki-roots` banned; all TLS uses `tatarus-net` with explicit trust bundles |
| **Dependency & licence audit** | `cargo-deny` enforces RustSec advisories, permissive licence allowlist (no AGPL/SSPL/RSAL/BUSL), and crates.io-only sources |
| **CI attestation & hygiene** | Commit-pinned actions with a [documented SLSA generator release-tag exception](tools/ci/README.md#release-gate); read-only default token; [SLSA source provenance](.github/workflows/slsa-provenance.yml); [CycloneDX SBOM](.github/workflows/sbom.yml); OpenSSF Scorecard |

---

## Editions (design target)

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

---

## Documentation map

| Goal | Start here | Also see |
|------|-----------|----------|
| **Run locally today** | [Getting Started](docs/getting-started.md) | [Reference Gateway](reference/README.md) · [Phase 0 Local Drill](docs/phase-0.md) |
| **Understand the architecture** | [Architecture](docs/architecture.md) | [Target Specification](docs/spec/architecture.md) · [ADRs](docs/adr/README.md) |
| **Review threat posture** | [Security Model](docs/security-model.md) | [Security Invariants](docs/security-invariants.md) · [Security Policy](SECURITY.md) |
| **Author Cedar policies** | [Policy Guide](docs/policy-guide.md) | [Executable Policy Tests](crates/tatarus-policy/tests/docs_examples.rs) |
| **Plan operations & DR** | [Deployment Guide](docs/deployment.md) | [Runbooks Index](docs/how-to/runbooks.md) · [Compliance](docs/compliance.md) |
| **Audit build & release progress** | [Release 1a Contract](docs/release-contract.md) | [Kernel Status](docs/kernel/status.md) · [Deviations](docs/kernel/deviations.md) · [Traceability](docs/traceability/README.md) · [Roadmap](docs/roadmap.md) |

### Companion projects and background essays

- **[Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote):** AgentBOM toolkit — signed CycloneDX 1.7 inventory of what an agent is built from.
- **[Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan):** Agent discovery — finds shadow agents across repos, IdP grants, logs, and clouds and compares them against approved inventory.
- **Architecture & governance series:** [Prompt-Injection Guardrails Fail in Production](https://medium.com/@EmmanuelDahunsi/your-prompt-injection-guardrails-are-just-theatre-fail-in-production-and-you-dont-even-know-12a5c1ce77f8) · [Treat AI Agents as High-Privilege Insiders](https://medium.com/@EmmanuelDahunsi/treat-ai-agents-as-high-privilege-insiders-not-chatbots-669064cceb5e) · [Agentic AI Controls That Matter (Parts 1–3)](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-controls-that-actually-matter-part-1-8785838fad69) · [Agent Control Plane (Parts 1–2)](https://medium.com/@EmmanuelDahunsi/agent-control-plane-acp-part-1-70c98c78dd3f) · [The Agentic AI Governance Gap](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-governance-gap-0d7484b14aca)

---

## Contributing, security, and licence

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [code provenance](docs/governance/code-provenance.md).
- **Security reports:** Follow [SECURITY.md](SECURITY.md). Do not open a public issue.
- **Licence:** MIT © 2026 Emmanuel Dahunsi (AISecNomad) ([`LICENSE`](LICENSE)). Only permissive third-party licences ship (enforced by [`deny.toml`](deny.toml)).

---

<div align="center">

**[Architecture](docs/architecture.md)** · **[Security Model](docs/security-model.md)** · **[Getting Started](docs/getting-started.md)** · **[Policy Guide](docs/policy-guide.md)** · **[Deployment](docs/deployment.md)** · **[Contributing](CONTRIBUTING.md)**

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
