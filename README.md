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

[The Why](#the-why) · [The What](#the-what) · [Quick Start](#quick-start) · [Architecture](#architecture-at-a-glance) · [Security Model](docs/security-model.md) · [Policy Guide](docs/policy-guide.md) · [Contributing](CONTRIBUTING.md)

**Pre-Release 1a (in engineering).** Distributed artifacts are unsigned; **0 of 10** [release claims](docs/release-contract.md) are qualified on a deployment. [Recorded engineering results](docs/how-to/pre-release-1a-claims.md) · [Local 10-claim checker](docs/how-to/check-engineering-claims.md).

</div>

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

Current prompt-injection defenses fall into four families. Published external evaluations (such as [AgentDyn](https://arxiv.org/abs/2602.03117) and [AgentDojo](https://arxiv.org/abs/2406.13352)) show that no single guardrail family simultaneously stops adaptive attacks and preserves open-ended task utility:

| Defense family | Mechanism & examples | Strengths | Structural failure mode & published trade-offs |
|----------------|----------------------|-----------|------------------------------------------------|
| **1. Prompt engineering** | Frame/delimit context window (Sandwiching, Spotlighting) | Near-zero latency, zero training cost, preserves baseline utility (~52–56% on agentic suites) | Zero hard guarantees — trusted and hostile text share attention layers; bypassed by delimiter spoofing, multi-turn dripping, and encoding. On AgentDyn (GPT-4o), ASR drops only from 37.8% undefended to 31.2% (sandwiching) and 27.6% (spotlighting). |
| **2. Classifiers & detectors** | Secondary model scores payloads (PromptGuard 2, PIGuard, ProtectAI DeBERTa; AWS Bedrock Guardrails, Azure Prompt Shields, Google Model Armor) | Stops static/opportunistic injections at the perimeter; useful for telemetry and rate limiting | Adds per-hop latency and suffers severe false-positive vs. miss trade-offs on HTML/code/JSON. On AgentDyn, PromptGuard 2 drops utility under attack to 20.8% while leaving 27.2% ASR; ProtectAI and PIGuard over-refuse so aggressively that utility collapses to 0.6–1.5%. |
| **3. Alignment & fine-tuning** | Train instruction/data hierarchy into weights (Meta SecAlign) | Zero runtime latency overhead; strong published trade-off (Meta SecAlign 70B posts 8.98% ASR at 53.4% utility on AgentDyn; ~1.9% ASR on AgentDojo) | Slow and expensive to patch during a zero-day (retraining vs. rule update); still probabilistic against adaptive optimization attacks; cannot make an unauthorized tool call impossible. |
| **4. System-level defenses** | Constrain action space outside the model (CaMeL, DRIFT, Progent, Tool Filter) | Survives complete model compromise; deterministic containment tied to data provenance | Rigid static plans collapse open-ended utility (self-inflicted DoS). On AgentDyn, CaMeL posts 0.0% ASR at 0.0% utility ("perfectly secure and perfectly useless"); Tool Filter falls under 5% utility; DRIFT's best trade-off (0.8% ASR at 27.1% utility) still sacrifices half of undefended utility. |

*Benchmark note:* The figures above cite published external evaluations (AgentDyn / AgentDojo) illustrating guardrail family trade-offs. For TatarusGate's own benchmarks, see the [in-process deterministic benchmark](docs/benchmark-results-deterministic.md), the [gateway benchmark](docs/benchmark-results-gateway.md) (added latency by gate, revocation, receipt log failures and refusals of benign reads, over loopback), the [local-scanner detector results](docs/benchmark-results-local-scanners.md) (NotInject, BrowseSafe-Bench and LongPIBench; no ML classifiers) and the [planned twelve-suite model benchmark plan](docs/benchmarks.md) (no model-suite runs reported yet).

### The Agent Control Plane (ACP)

In December 2025, [Forrester formally recognized the Agent Control Plane](https://www.forrester.com/blogs/announcing-our-evaluation-of-the-agent-control-plane-market/) as an enterprise control layer that [inventories, governs, orchestrates, and assures heterogeneous AI agents](https://www.forrester.com/blogs/agent-control-planes-still-need-a-robust-standards-stack/) across five pillars: (1) Agent Inventory & Identity, (2) Policies & Guardrails, (3) Monitoring & Insights, (4) Control & Coordination, and (5) Risk, Compliance & Auditing.

**TatarusGate implements the Agent Control Plane as concrete runtime middleware** sitting between agents and every external system (models, tools, MCP servers, APIs, databases, sub-agents). It decouples deterministic enforcement from non-deterministic model reasoning so agents retain utility on open-ended tasks while high-impact actions stay strictly bounded.

#### Five core ACP principles

1. **Defense in depth:** Non-deterministic guardrails (prompting, classifiers, alignment) shape intent and detect threats, never serve as the sole gate. Deterministic policy sits outside the model loop.
2. **Least agency:** Default-deny baseline — the strongest control is the tool, scope, or egress destination an agent was never granted.
3. **Zero Trust (NIST SP 800-207):** Every agent action is untrusted until authorized against a cryptographically attested identity, narrowed delegation token, and live context.
4. **Deterministic policy + probabilistic guardrails:** Only deterministic Cedar policy can `permit`. Classifiers, auditor models, and optional OPA/Rego advisors can only restrict or hold.
5. **OASIS XACML extended for consequence-aware authorization:** Separates **PEP** (Gateway, Egress Proxy, Sandbox, Kill Switch), **PDP** (Cedar Engine, Inspection), **PIP** (Registry, SPIFFE Identity, AgentBOM, Observability), and **PAP** (signed CI/CD policy bundles) to evaluate *what an action will do*, not merely *which credential arrived*.

#### Five operational characteristics

- **Middleware enforcement:** Intercepts every governed tool call and API request in real time before external side effects occur.
- **Deterministic policy:** Software-enforced Cedar rules categorically block forbidden actions regardless of what a hijacked model attempts.
- **Inspection libraries** provide origin zones, spotlighting, fast-path classifiers and cross-family deep-path auditors. The Release 1a gateway runs without content inspection.
- **Verifiable observability:** Hash-chained signed decision receipts, quorum pre-dispatch Receipt WAL, and OpenTelemetry traces across LLM/MCP/A2A hops (continuous dynamic governance aligned with [NIST CAISI](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure) and [NCCoE](https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization) initiatives).
- The **standalone [Release 1a gateway](docs/release-contract.md#the-path)** refuses high-impact calls, treats unknown tree taint as tainted and enforces cluster kill switches. Embedders can supply a [live taint source](crates/tatarus-extproc-server/src/deployment/mod.rs) and integrate a [WebAuthn approval host](docs/how-to/service-approval-ceremony.md) for the supported annotation operation.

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

<a id="what-runs-today"></a>
## Quick start

### 1. Read through the gateway with an unmodified MCP client

The official MCP Python client lists and calls tools through stock Envoy, `tatarus-extproc-server`, the Token Service and the pilot tool server, all on loopback with disposable keys. It runs once per protocol era.

Requires Linux x86-64, Git, the Rust toolchain in [`rust-toolchain.toml`](rust-toolchain.toml), Python 3.12+ with `venv`, `curl`, and network access for the pinned Envoy release (about 107 MB) and the [hash-pinned client packages](examples/mcp-client/requirements.txt). The first Rust build takes several minutes.

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate

# Stock Envoy 1.40.2, checked against the digest the repository pins
envoy="$PWD/target/envoy-1.40.2"
mkdir -p target
curl --fail --location --proto '=https' --proto-redir '=https' --output "$envoy" \
  https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64
pin=$(sed -n 's/^[[:space:]]*envoySHA[[:space:]]*=[[:space:]]*"\([0-9a-f]\{64\}\)"$/\1/p' examples/envoy-baseline/main.go)
printf '%s  %s\n' "$pin" "$envoy" | sha256sum --check --strict && chmod 0700 "$envoy"

# The official MCP client
python3 -m venv target/mcp-client
target/mcp-client/bin/python -m pip install --require-hashes --only-binary=:all: \
  -r examples/mcp-client/requirements.txt

TATARUS_ENVOY_BIN="$envoy" TATARUS_MCP_PYTHON="$PWD/target/mcp-client/bin/python" \
  cargo test --locked -p tatarus-extproc-server --test token_exchange -- \
  --exact --ignored --nocapture live::an_unmodified_mcp_client_reads_through_stock_envoy
```

For each era the client prints what it was allowed to do. The write is listed but refused, because no signed task covers it:

```text
protocol: 2025-11-25
tools: annotate_record, get_record
get_record inv-2026-001: Invoice 2026-001
get_record inv-2026-999: tool error
annotate_record: refused: The call could not be authorized.
```

[`client.py`](examples/mcp-client/client.py) is what an agent needs: a workload certificate, a delegation token bound to it, and the gateway's address and identity. The keys, policy and registry here are test fixtures, and this is not a qualified deployment.

### 2. Revocation and audit demo (Python reference, < 2 min)

Requires Unix, Git, Python 3.12 with `venv` and SQLite, OpenSSL, and network access to the [pinned wheels](reference/requirements.txt).

```bash
python3.12 -I reference/demo.py
```

The disposable loopback [reference gateway](reference/README.md) is a separate Python implementation, not the Rust binaries. It creates temporary keys and a virtual environment, runs an allow + revoke + audit-verification flow, and cleans up on exit:

```text
PASS  catalog_lookup returned Model Context Protocol (HTTP 200).
PASS  The same transaction was refused after revocation (HTTP 401).
PASS  Verified seven signed records and removed the demo environment.
```

### 3. Build and test the Rust workspace, CLI, and Go verifiers

Requires Unix with Rust `1.100.0` (pinned in [`rust-toolchain.toml`](rust-toolchain.toml); MSRV `1.97.0`), Python 3.12+, and Go `1.26.12+` with `cgo` and a C compiler for the race detector.

```bash
# Build and test the locked Rust workspace (71 crates, 11 binaries)
cargo test --workspace --locked
cargo build --locked -p tatarusctl
python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"

# Run Go verification & JCS contract oracle tests
go -C controller test -race -count=1 ./...
go -C contracts/jcs/go test -count=1 ./...
```

`tatarusctl` commands available today include key/journal init & repair, revocation `serve`/`kill`/`watch`/`revocation-checkpoint`, [`reconcile-wal`](docs/how-to/reconcile-replicas.md), `receipt-append`/`receipt-verify`, and `policy verify` / `rollback-propose` / `rollback-cosign` / `rollback` ([Getting Started](docs/getting-started.md#local-cli-commands)).

---

## Architecture at a glance

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-overview.svg"/>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-overview.svg"/>
    <img src="docs/images/architecture-overview.svg" alt="TatarusGate Architecture Overview" width="100%"/>
  </picture>
</p>

The **eight-gate lifecycle** describes the design.

`Authenticate → Verify Token → Admit → Validate → Authorize → Inspect Request → Preview / Approve / Dispatch → Inspect & Record Response`

The [Release 1a gateway](docs/release-contract.md#the-path) skips content inspection at gate 6. Before dispatch, an evaluation error denies the call. At gate 8, the gateway validates the MCP response and records the outcome. If the receipt write fails, the gateway can [release a valid response marked unrecorded](crates/tatarus-extproc-server/src/deployment/response.rs). Withholding a response cannot undo a committed backend action.

The workspace has **71 Rust crates** and builds **11 binaries**. The 53 crates linked into binaries form the trusted computing base and are the workspace's `default-members`. Each of the 18 library-only crates declares its tier in its own manifest. There are 17 experimental crates and one test support crate. CI rejects any binary that links one until a maintainer explicitly promotes the crate. See [Crate Status](docs/kernel/crate-status.md) and its machine-readable form, [`trusted-computing-base.json`](docs/kernel/trusted-computing-base.json), [Kernel Status](docs/kernel/status.md), [Component Map](docs/traceability/coverage.md), and [Known Limits](docs/kernel/known-limits.md) to distinguish shipped binary paths from library-only code.

### Control plane layers

| Layer | Responsibility | Key crates |
|-------|---------------|------------|
| **Identity & delegation** | SPIFFE/SPIRE workload identity; RFC 8693 hop-by-hop exchange; 60 s, single-audience, key-bound tokens | `tatarus-net`, `tatarus-edge-auth`, `tatarus-token-service`, `tatarus-tokend`, `tatarus-federation` |
| **Policy engine** | Cedar PDP with two-signer forbid-only platform floor + team bundles; restrict-only OPA/Rego advisor; errors deny | `tatarus-policy`, `tatarus-engine`, `tatarus-pap`, `tatarus-advisor-opa` |
| **Data zones & taint** | [Origin-based zones](docs/spec/architecture.md#data-zones) separate pinned instructions, authorized user input, and untrusted Zone 3 data; Zone 3 taints the tree | `tatarus-inspection`, `tatarus-core`, `tatarus-memory` |
| **Human approval** | Own-origin WebAuthn signature over canonical request digest; compare and code-entry modes; rate limits, rotas, drills | `tatarus-approval`, `tatarus-approval-verifier` |
| **Audit & evidence** | Hash-chained signed receipts; quorum Receipt WAL; Merkle-checkpointed Audit Ledger; bounded CLI WAL reconciliation; OpenTelemetry tracing | `tatarus-audit-ledger`, `tatarus-wal`, `tatarus-wald`, `tatarus-dispatch-record`, `tatarus-receipt-spool` |
| **Kill switch** | Authenticated push/pull streams + mint-time revocation check; 5 s stale-write cutoff; target tree, workload, user, tool, or tenant | `tatarus-revocation*`, `tatarusctl` |
| **Supply-chain governance** | Signed CycloneDX 1.7 AgentBOM admission; JCS-pinned tool definitions; two-reviewer grants; provenance verification | `tatarus-agentbom`, `tatarus-governance`, `tatarus-registry` |
| **Protocol mediation** | MCP (`2025-06-18`–`2026-07-28`), A2A v1.0, model provider APIs; pinned tool definitions and server instructions | `tatarus-mcp`, `tatarus-envoy`, `tatarus-extproc-server`, `tatarus-connector`, `tatarus-egress` |

### Enforcement modes

One Engine evaluates the same rules across four deployment modes. High-impact remote actions must cross a **Gateway** or **Boundary sidecar**:

| Mode | Bypassable by agent? | Assurance | Target use case |
|------|---------------------|-----------|-----------------|
| **Gateway** | No (network boundary) | Full (**Enforced**) | Production Kubernetes (stock Envoy or experimental thin `agentgateway` fork) |
| **Boundary sidecar** | No (default-deny egress) | Full (**Enforced**) | Per-pod or VM enforcement with locked egress (experimental) |
| **Middleware** | Yes (in-process) | Advisory only | LangGraph, OpenAI Agents SDK integration |
| **Tool hook** | Yes (local host) | Advisory only | Claude Code, Codex CLI, Cursor, IDE agents |

> **Deployment prerequisites (Assumed):** The gateway governs only traffic that crosses a PEP. Operators must [isolate the backend](docs/deployment.md#network-security), enforce default-deny egress, and keep backend credentials out of agent workloads.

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

## Build and supply-chain controls

[Verified CI](.github/workflows/verified-ci.yml) enforces these workspace, dependency, and pipeline controls on every PR and push to `main` ([`Cargo.toml`](Cargo.toml), [`deny.toml`](deny.toml)). Source provenance, the SBOM and the Scorecard have workflows of their own.

| Control | Enforced rule |
|---------|--------------|
| **Exact pins & locked builds** | All third-party Rust dependencies use `=` version pins (`--locked`); Rust pinned to `1.100.0` (MSRV `1.97.0`); Go pinned to `1.26.12` |
| **Memory & panic safety** | `forbid(unsafe_code)` plus `deny` on `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, and truncation casts |
| **Single crypto & TLS 1.3** | `aws-lc-rs` only via `tatarus-crypto`; `ring`, `openssl`, `openssl-sys`, `native-tls` banned; TLS 1.2 not compiled in |
| **No ambient network trust** | `reqwest`, `rustls-native-certs`, and `webpki-roots` banned; all TLS uses `tatarus-net` with explicit trust bundles |
| **Dependency & licence audit** | `cargo-deny` checks RustSec advisories, the licence allowlist and crates.io-only sources. The separate [Scorecard](.github/workflows/scorecard.yml) workflow reports findings on `main` and weekly. Its OSV checks are advisory. |
| **Cross-language verification & CI attestation** | Rust/Go/Python JCS differential fuzzing (`canon-difffuzz`), SHA-pinned GitHub Actions, read-only default token, [SLSA source provenance](.github/workflows/slsa-provenance.yml), [CycloneDX SBOM](.github/workflows/sbom.yml), OpenSSF Scorecard |

---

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

---

## Documentation map

| Goal | Start here | Also see |
|------|-----------|----------|
| **Run locally today** | [Getting Started](docs/getting-started.md) | [Reference Gateway](reference/README.md) · [Phase 0 Local Drill](docs/phase-0.md) |
| **Understand the architecture** | [Architecture](docs/architecture.md) | [Target Specification](docs/spec/architecture.md) · [Crate Status](docs/kernel/crate-status.md) · [ADRs](docs/adr/README.md) |
| **Review threat posture** | [Security Model](docs/security-model.md) | [Security Invariants](docs/security-invariants.md) · [Security Policy](SECURITY.md) |
| **Author Cedar policies** | [Policy Guide](docs/policy-guide.md) | [Executable Policy Tests](crates/tatarus-policy/tests/docs_examples.rs) |
| **Plan operations & DR** | [Deployment Guide](docs/deployment.md) | [Runbooks Index](docs/how-to/runbooks.md) · [Compliance](docs/compliance.md) |
| **Audit build & progress** | [Acceptance Dashboard](docs/traceability/acceptance.md) | [Kernel Status](docs/kernel/status.md) · [Deviations](docs/kernel/deviations.md) · [Evidence Register](docs/traceability/evidence.md) · [Roadmap](docs/roadmap.md) |

### Companion projects and background essays

- **[Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote):** AgentBOM toolkit — creates a signed CycloneDX 1.7 inventory of an agent's components.
- **[Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan):** Agent discovery — compares agents discovered in repositories, identity grants, logs, and clouds against approved inventory.
- **Architecture & governance series:** [Prompt-Injection Guardrails Fail in Production](https://medium.com/@EmmanuelDahunsi/your-prompt-injection-guardrails-are-just-theatre-fail-in-production-and-you-dont-even-know-12a5c1ce77f8) · [Treat AI Agents as High-Privilege Insiders](https://medium.com/@EmmanuelDahunsi/treat-ai-agents-as-high-privilege-insiders-not-chatbots-669064cceb5e) · [Agentic AI Controls That Matter (Parts 1–3)](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-controls-that-actually-matter-part-1-8785838fad69) · [Agent Control Plane (Parts 1–2)](https://medium.com/@EmmanuelDahunsi/agent-control-plane-acp-part-1-70c98c78dd3f) · [The Agentic AI Governance Gap](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-governance-gap-0d7484b14aca)

---

## Contributing, security, and licence

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [code provenance](docs/governance/code-provenance.md).
- **Security reports:** Follow [SECURITY.md](SECURITY.md). Do not open a public issue.
- **Licence:** [MIT licence](LICENSE) © 2026 Emmanuel Dahunsi (AISecNomad). Only permissive third-party licences ship (enforced by [`deny.toml`](deny.toml)).

---

## Release 1a

- [Release 1a contract](docs/release-contract.md) · [Acceptance dashboard](docs/traceability/acceptance.md) · [Recorded engineering results](docs/how-to/pre-release-1a-claims.md) · [Local 10-claim checker](docs/how-to/check-engineering-claims.md) · [Qualification guide](docs/how-to/qualify-release-1a.md) · [Candidate review](docs/how-to/review-release-candidate.md)
- [Single-image build](docs/how-to/build-pre-release-1a.md) ([chart](deploy/helm/tatarusgate/README.md), [Debian 13 `fb040fe`](docs/engineering-results/fb040fe.md)) · [Per-service build](docs/how-to/install-pre-release-1a.md) ([chart](deploy/helm/tatarusgate/README.md); its [cluster rehearsal](examples/release-1a/README.md) is [not runnable at this revision](docs/kernel/known-limits.md#library-claims-that-are-not-a-live-control-tg-aud-077)) · [Commissioned build](deploy/distribution/README.md) ([chart](deploy/helm/tatarusgate/README.md), [`kind` exercise](deploy/rehearsal/commission/README.md)) · [Evaluation bundle](docs/how-to/install-evaluation-bundle.md)
- [Stock Envoy pilot](docs/how-to/qualify-the-read-pilot.md) · [Isolated Docker pilot](docs/getting-started.md#isolated-docker-pilot) · [Embedded approval host](docs/how-to/service-approval-ceremony.md#embed-the-trusted-processor-approval-host) · [Backend replacement rehearsal](deploy/rehearsal/README.md) · [Isolated Envoy timings](docs/traceability/envoy-isolated/README.md) · [Route latency guide](docs/how-to/measure-route-latency.md) · [Revocation collector](docs/how-to/collect-revocation-evidence.md)

---

<div align="center">

**[The Why](#the-why)** · **[The What](#the-what)** · **[Quick Start](#quick-start)** · **[Architecture](docs/architecture.md)** · **[Security Model](docs/security-model.md)** · **[Contributing](CONTRIBUTING.md)** · **[Release 1a](docs/release-contract.md)**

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
