# Background and design target

This page holds the problem TatarusGate is designed for and the control plane it aims to become. It describes a design, not the current binaries. For what runs today, read the [README](../README.md#what-it-does-today), [crate status](kernel/crate-status.md) and [known limits](kernel/known-limits.md).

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
| **Traditional AppSec** | Static, deterministic code paths verified at build time | Agents synthesize non-deterministic tool sequences dynamically at runtime; build checks alone cannot decide whether a specific payment is authorized ([2026 gateway incidents](security-model.md#real-world-context)) |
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

Current prompt-injection defenses fall into four families. Published external evaluations (such as [AgentDyn](https://arxiv.org/abs/2602.03117) and [AgentDojo](https://arxiv.org/abs/2406.13352)) show that no single guardrail family simultaneously stops adaptive attacks and preserves open-ended task utility:

| Defense family | Mechanism & examples | Strengths | Structural failure mode & published trade-offs |
|----------------|----------------------|-----------|------------------------------------------------|
| **1. Prompt engineering** | Frame/delimit context window (Sandwiching, Spotlighting) | Near-zero latency, zero training cost, preserves baseline utility (~52–56% on agentic suites) | Zero hard guarantees — trusted and hostile text share attention layers; bypassed by delimiter spoofing, multi-turn dripping, and encoding. On AgentDyn (GPT-4o), ASR drops only from 37.8% undefended to 31.2% (sandwiching) and 27.6% (spotlighting). |
| **2. Classifiers & detectors** | Secondary model scores payloads (PromptGuard 2, PIGuard, ProtectAI DeBERTa; AWS Bedrock Guardrails, Azure Prompt Shields, Google Model Armor) | Stops static/opportunistic injections at the perimeter; useful for telemetry and rate limiting | Adds per-hop latency and suffers severe false-positive vs. miss trade-offs on HTML/code/JSON. On AgentDyn, PromptGuard 2 drops utility under attack to 20.8% while leaving 27.2% ASR; ProtectAI and PIGuard over-refuse so aggressively that utility collapses to 0.6–1.5%. |
| **3. Alignment & fine-tuning** | Train instruction/data hierarchy into weights (Meta SecAlign) | Zero runtime latency overhead; strong published trade-off (Meta SecAlign 70B posts 8.98% ASR at 53.4% utility on AgentDyn; ~1.9% ASR on AgentDojo) | Slow and expensive to patch during a zero-day (retraining vs. rule update); still probabilistic against adaptive optimization attacks; cannot make an unauthorized tool call impossible. |
| **4. System-level defenses** | Constrain action space outside the model (CaMeL, DRIFT, Progent, Tool Filter) | Survives complete model compromise; deterministic containment tied to data provenance | Rigid static plans collapse open-ended utility (self-inflicted DoS). On AgentDyn, CaMeL posts 0.0% ASR at 0.0% utility ("perfectly secure and perfectly useless"); Tool Filter falls under 5% utility; DRIFT's best trade-off (0.8% ASR at 27.1% utility) still sacrifices half of undefended utility. |

*Benchmark note:* The figures above cite published external evaluations (AgentDyn / AgentDojo) illustrating guardrail family trade-offs. For TatarusGate's own benchmarks, see the [in-process deterministic benchmark](benchmark-results-deterministic.md), the [gateway benchmark](benchmark-results-gateway.md) (added latency by gate, revocation, receipt log failures and refusals of benign reads, over loopback) and the [planned twelve-suite model benchmark plan](benchmarks.md) (no model-suite runs reported yet).

### The Agent Control Plane (ACP)

In December 2025, [Forrester formally recognized the Agent Control Plane](https://www.forrester.com/blogs/announcing-our-evaluation-of-the-agent-control-plane-market/) as an enterprise control layer that [inventories, governs, orchestrates, and assures heterogeneous AI agents](https://www.forrester.com/blogs/agent-control-planes-still-need-a-robust-standards-stack/) across five pillars: (1) Agent Inventory & Identity, (2) Policies & Guardrails, (3) Monitoring & Insights, (4) Control & Coordination, and (5) Risk, Compliance & Auditing.

**TatarusGate's design is an Agent Control Plane as runtime middleware** between agents and the systems they act on (models, tools, MCP servers, APIs, databases, sub-agents). What runs today is narrower: a gateway for MCP tool calls. The design decouples deterministic enforcement from non-deterministic model reasoning so agents retain utility on open-ended tasks while high-impact actions stay strictly bounded.

#### Five core ACP principles

1. **Defense in depth:** Non-deterministic guardrails (prompting, classifiers, alignment) shape intent and detect threats, never serve as the sole gate. Deterministic policy sits outside the model loop.
2. **Least agency:** Default-deny baseline — the strongest control is the tool, scope, or egress destination an agent was never granted.
3. **Zero Trust (NIST SP 800-207):** Every agent action is untrusted until authorized against a cryptographically attested identity, narrowed delegation token, and live context.
4. **Deterministic policy + probabilistic guardrails:** Only deterministic Cedar policy can `permit`. Classifiers, auditor models, and optional OPA/Rego advisors can only restrict or hold.
5. **OASIS XACML extended for consequence-aware authorization:** Separates **PEP** (Gateway, Egress Proxy, Sandbox, Kill Switch), **PDP** (Cedar Engine, Inspection), **PIP** (Registry, SPIFFE Identity, AgentBOM, Observability), and **PAP** (signed CI/CD policy bundles) to evaluate *what an action will do*, not merely *which credential arrived*.

#### Five operational characteristics of the design

- **Middleware enforcement:** Intercepts every governed tool call and API request before external side effects occur. *Today: MCP tool calls.*
- **Deterministic policy:** Software-enforced Cedar rules categorically block forbidden actions regardless of what a hijacked model attempts.
- **Non-deterministic guardrails as backup:** Origin zones, spotlighting, fast-path classifiers, and cross-family deep-path auditors layer defense in depth. *Today: none of these is on the request path.*
- **Verifiable observability:** Hash-chained signed decision receipts, quorum pre-dispatch Receipt WAL, and OpenTelemetry traces across LLM/MCP/A2A hops (continuous dynamic governance aligned with [NIST CAISI](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure) and [NCCoE](https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization) initiatives). *Today: MCP tool calls only; no LLM or A2A hops.*
- **Active intervention:** Holds high-impact calls for WebAuthn human approval, interrupts tainted trajectories mid-flight, and enforces cluster kill switches. *Today: kill switches; approval only in an engineering pilot; no taint interruption.*

#### Why a vendor-neutral control plane

Major cloud platforms each ship strong single-ecosystem slices, while leaving four cross-cutting gaps open — cryptographic **AgentBOM** enforcement, **origin/taint-aware** context guardrails, a **multi-mode kill switch**, and **cross-vendor** fleet governance:

| ACP capability | [AWS Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/what-is-bedrock-agentcore.html) | [Google Gemini Enterprise](https://docs.cloud.google.com/gemini-enterprise-agent-platform/build) | [Microsoft Foundry + Control Plane](https://learn.microsoft.com/en-us/azure/foundry/agents/overview) | TatarusGate *(vendor-neutral design target)* |
|----------------|-----------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------|----------------------------------------------|
| **Identity & delegation** | IAM/STS + OBO + Token Vault | SPIFFE X.509 SVIDs (24 h) | Entra Agent ID + Conditional Access + OBO | SPIFFE/SPIRE + RFC 8693 (≤ 60 s, `cnf`, hop cap) |
| **Gateway & policy** | AgentCore Gateway + Cedar | Agent Gateway + Policies | AI Gateway (APIM) + Foundry Controls | Envoy / thin fork + Cedar floor + restrict-only OPA |
| **Inspection & taint** | Bedrock Guardrails (I/O only) | Model Armor (I/O + tool screening) | Azure AI Content Safety + Purview | Origin Data Zones + sticky tree taint + fast/deep path |
| **Sandbox & egress** | Firecracker microVMs + VPC | Managed runtime + VPC-SC | Hosted agents + Network Security Perimeter | MicroVM/egress-deny boundary + pinned origins |
| **AgentBOM & kill switch** | Registry preview; no AgentBOM | Agent Registry; no AgentBOM | Agent 365 Registry; no AgentBOM | Signed CycloneDX 1.7 AgentBOM (`Nexus-Symbiote`) + signed push/pull kill switch |

---

## Design diagrams

The diagrams show the design. Several of their boxes are not built.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/architecture-overview.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="images/architecture-overview.svg"/>
    <img src="images/architecture-overview.svg" alt="TatarusGate Architecture Overview" width="100%"/>
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/delegation-model.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="images/delegation-model.svg"/>
    <img src="images/delegation-model.svg" alt="Delegation Model — RFC 8693 Token Exchange" width="100%"/>
  </picture>
</p>

## Control plane layers

| Layer | Responsibility | Key crates |
|-------|---------------|------------|
| **Identity & delegation** | SPIFFE/SPIRE workload identity; RFC 8693 hop-by-hop exchange; 60 s, single-audience, key-bound tokens | `tatarus-net`, `tatarus-edge-auth`, `tatarus-token-service`, `tatarus-tokend`, `tatarus-federation` |
| **Policy engine** | Cedar PDP with two-signer forbid-only platform floor + team bundles; restrict-only OPA/Rego advisor; errors deny | `tatarus-policy`, `tatarus-engine`, `tatarus-pap`, `tatarus-advisor-opa` |
| **Data zones & taint** | [Origin-based zones](spec/architecture.md#data-zones) separate pinned instructions, authorized user input, and untrusted Zone 3 data; Zone 3 taints the tree | `tatarus-inspection`, `tatarus-core`, `tatarus-memory` |
| **Human approval** | Own-origin WebAuthn signature over canonical request digest; compare and code-entry modes; rate limits, rotas, drills | `tatarus-approval`, `tatarus-approval-verifier` |
| **Audit & evidence** | Hash-chained signed receipts; quorum Receipt WAL; Merkle-checkpointed Audit Ledger; bounded CLI WAL reconciliation; OpenTelemetry tracing | `tatarus-audit-ledger`, `tatarus-wal`, `tatarus-wald`, `tatarus-dispatch-record`, `tatarus-receipt-spool` |
| **Kill switch** | Authenticated push/pull streams + mint-time revocation check; 5 s stale-write cutoff; target tree, workload, user, tool, or tenant | `tatarus-revocation*`, `tatarusctl` |
| **Supply-chain governance** | Signed CycloneDX 1.7 AgentBOM admission; JCS-pinned tool definitions; two-reviewer grants; provenance verification | `tatarus-agentbom`, `tatarus-governance`, `tatarus-registry` |
| **Protocol mediation** | MCP (`2025-06-18`–`2026-07-28`), A2A v1.0, model provider APIs; pinned tool definitions and server instructions | `tatarus-mcp`, `tatarus-envoy`, `tatarus-extproc-server`, `tatarus-connector`, `tatarus-egress` |

Several of these crates are in no binary.

## Enforcement modes

One Engine evaluates the same rules across four deployment modes. High-impact remote actions must cross a **Gateway** or **Boundary sidecar**:

| Mode | Bypassable by agent? | Assurance | Target use case |
|------|---------------------|-----------|-----------------|
| **Gateway** | No (network boundary) | Full (**Enforced**) | Production Kubernetes (stock Envoy or experimental thin `agentgateway` fork) |
| **Boundary sidecar** | No (default-deny egress) | Full (**Enforced**) | Per-pod or VM enforcement with locked egress (experimental) |
| **Middleware** | Yes (in-process) | Advisory only | LangGraph, OpenAI Agents SDK integration |
| **Tool hook** | Yes (local host) | Advisory only | Claude Code, Codex CLI, Cursor, IDE agents |

> **Deployment prerequisites (Assumed):** The gateway governs only traffic that crosses a PEP. Operators must [isolate the backend](deployment.md#network-security), enforce default-deny egress, and keep backend credentials out of agent workloads.

## Proposed editions

This table describes the longer-term design. Neither edition has shipped.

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
