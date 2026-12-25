# Architecture

> **Scope: Target architecture across all releases.** In **Release 1a** (pre-release, 0 of 10 deployed claims met), the qualified path is a single-cluster stock Envoy deployment handling buffered MCP `tools/call` ([Release 1a contract](release-contract.md)). For what is built in Rust today and where it diverges from the target spec, see [Kernel Status](kernel/status.md), [Deviations](kernel/deviations.md), [Phase 0–2](phase-0.md), and [Test Evidence](traceability/evidence.md).

An AI agent reads an external email, a pull request, or a tool response — and acts on it before a human ever sees the output. Treat an agent as a **high-privilege software insider** whose runtime intent can be rewritten by any response body it parses.

Single-layer defenses force an unacceptable choice: prompt engineering and classifiers fail against adaptive indirect injections or collapse task utility on benign third-party text, while rigid static plan compilers (such as CaMeL) achieve near-zero attack success by breaking open-ended production workflows ([guardrail trade-offs](background.md#the-what)).

**TatarusGate implements the Agent Control Plane (ACP) as concrete runtime middleware outside the model loop.** Building on [Forrester's December 2025 Agent Control Plane category](https://www.forrester.com/blogs/announcing-our-evaluation-of-the-agent-control-plane-market/), it provides a vendor-neutral blueprint that sits between agents and every external system — models, tools, MCP servers, APIs, databases, memory, and sub-agents — complementing or grading vendor-scoped stacks ([Amazon Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/what-is-bedrock-agentcore.html), [Google Gemini Enterprise Agent Platform](https://docs.cloud.google.com/gemini-enterprise-agent-platform/build), [Microsoft Foundry Agent Service](https://learn.microsoft.com/en-us/azure/foundry/agents/overview) + [Control Plane](https://azure.microsoft.com/en-us/products/ai-foundry/control-plane)).

---

## Core mental model: OASIS XACML extended for consequence-aware authorization

Traditional IAM verifies *which credential arrived*. TatarusGate extends the OASIS XACML decomposition to verify **what the agent is about to do**, on whose delegated authority, and under which taint and policy state:

| XACML role | Responsibility | TatarusGate components |
|------------|---------------|------------------------|
| **PEP** *(Policy Enforcement Point)* | Intercepts every call in real time; blocks, holds, sandboxes, or kills | Gateway (`tatarus-pep` / Envoy / fork), Egress Proxy (`tatarus-egress`), Sandbox, Kill Switch |
| **PDP** *(Policy Decision Point)* | Evaluates deterministic Cedar rules and runs restrict-only context inspection | Engine (`tatarus-engine`, `tatarus-policy`), Fast/Deep Inspection (`tatarus-inspection`), optional OPA advisor |
| **PIP** *(Policy Information Point)* | Supplies cryptographically attested identity, pins, inventory, and taint context | Registry (`tatarus-registry`), SPIFFE/SPIRE + Token Service, AgentBOM (`tatarus-agentbom`), Audit/Observability |
| **PAP** *(Policy Administration Point)* | Authors, proves, signs (two signers), and distributes policy via CI/CD | Policy Admin Point (`tatarus-pap`), Controller (`controller/`), `tatarusctl` |

Five invariants govern every component:

1. **The model is not a security boundary.** Trusted instructions and untrusted data share one attention window. Controls that hold sit outside the model loop.
2. **Deterministic code decides (**Enforced**).** Policy evaluation, token verification, pin checks, taint propagation, and revocation run as deterministic code. Classifiers and auditor models (**Detected**) only restrict or hold — never permit.
3. **Least agency (**Bounded**).** Default-deny baseline: narrower tools, pinned schemas, 60 s tokens, and hop/call budgets cap blast radius before a kill lands.
4. **Zero Trust & assume compromise (NIST SP 800-207).** Every call requires attested identity and live context; every component is designed to limit damage if subverted ([Security Model](security-model.md#if-a-component-is-compromised)).
5. **No unattributed action (**Enforced**).** Every call carries a verifiable delegation chain and emits a signed receipt; high-impact calls write durable intent before dispatch (supporting auditability requirements such as [EU AI Act Articles 12 and 15](https://artificialintelligenceact.eu/article/12/)).

---

## System components and trust boundaries

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted / Agent Boundary"]
        AG["Agent Workload (SPIFFE SVID)"]
    end

    subgraph DataPlane["Data Plane (Request Path)"]
        EP["Enforcement Point (Envoy / Fork / Sidecar)"]
        ENG["Engine (Cedar · Pins · Taint · Routing)"]
    end

    subgraph TrustServices["Trust Services (High-Value · Isolated)"]
        TS["Token Service (RFC 8693 · Approvals · Totals)"]
        RS["Revocation Service (Signed Kills · 1 s Heartbeat)"]
        TV["Token Vault (Per-Tenant Encrypted Creds)"]
    end

    subgraph Inspection["Inspection Plane (No Credentials · Restrict-Only)"]
        FP["Fast Path (Open Classifiers · Cache)"]
        DP["Deep Path (Cross-Family Auditor Model)"]
    end

    subgraph Approval["Approval Plane (Dedicated Web Origin)"]
        AV["Approval Verifier (WebAuthn Signing UI)"]
        AB["Approval Broker (Lanes · Rotas · Reminders)"]
    end

    subgraph AdminPlane["Control / Admin Plane (Off Request Path)"]
        REG["Registry (AgentBOMs · Pins · Signed Grants)"]
        PAP["Policy Admin Point (Proofs · Signed Bundles)"]
        CTRL["Controller (Signature Verify · xDS)"]
    end

    subgraph Audit["Immutable Evidence (Separate Admin Domain)"]
        WAL["Receipt WAL (3-AZ Quorum Intent Log)"]
        AL["Audit Ledger (Merkle Checkpoints)"]
        OLS["Object-Lock Storage"]
    end

    AG -->|"mTLS SVID / OAuth 2.1"| EP
    EP -->|"Local socket + peer check"| ENG
    ENG --> TS
    ENG --> FP
    ENG --> DP
    ENG --> AV
    TS --> RS
    TS --> TV
    EP -->|"Write intent before dispatch"| WAL
    EP --> AL
    AL --> OLS
    REG --> CTRL
    PAP --> CTRL
    CTRL -.->|"Signed config & policy"| EP
```

| Component | Responsibility | On request path? | Failure behavior | Current implementation |
|-----------|---------------|:---:|------------------|------------------------|
| **Enforcement Point** | Terminates mTLS/OAuth, enforces gates 1–3 & 7–8, forwards canonical bytes | Yes | Fail-closed (`503`) | `tatarus-pep`, `tatarus-envoy`, `tatarus-extproc-server` ([D1](kernel/deviations.md)) |
| **Engine** | Evaluates Cedar, checks tool pins, tracks taint, routes inspection/approval | Yes | Fail-closed (`503` / `policy_error`) | Library: `tatarus-engine`, `tatarus-policy` ([D2](kernel/deviations.md)) |
| **Token Service** | Mints/exchanges delegation tokens, verifies WebAuthn approvals, tracks cumulative totals | Yes | New tokens `503`; live tokens run to expiry (≤ 60 s) | `tatarus-token-service`, `tatarus-tokend` ([D3](kernel/deviations.md)) |
| **Revocation Service** | Publishes signed kills and 1 s signed freshness heartbeats | Heartbeat | Degradation ladder (writes stop at 5 s) | `tatarus-revocation*`, `tatarusctl` ([D16](kernel/deviations.md)) |
| **Token Vault** | Stores per-tenant encrypted third-party credentials; injects only toward pinned origins | Yes (egress) | `503` (model routes ride 60 s lease) | Port: `tatarus-vault`, `tatarus-vault-hashicorp` |
| **Registry** | Indexes signed AgentBOMs, tool pins, and two-reviewer grants | No | Last signed snapshot continues | Library: `tatarus-registry`, `tatarus-agentbom` |
| **Policy Admin Point (PAP)** | Runs publish-time proofs and builds two-signer Cedar bundles | No | Existing bundles continue | Library: `tatarus-pap` ([D13](kernel/deviations.md)) |
| **Controller** | Verifies signed config/bundles and pushes via xDS | No | Enforcement points keep last signed config | Go reconciler (`controller/`) |
| **Fast-Path Service** | Runs open classifiers with content-hash cache | Yes | `503` on protected routes (see [Inspection](#inspection-pipeline)) | Library scanners: `tatarus-inspection`; GPU service planned |
| **Deep-Path Service** | Cross-family auditor model for high-impact/escalated calls | On escalation | Hold → pending approval or `503` | Planned (Phase 3b) |
| **Approval Verifier / Broker** | Dedicated-origin WebAuthn signing page / queue routing & rotas | Async | Calls stay pending → expire denied | Library: `tatarus-approval`, `tatarus-approval-verifier` ([D11](kernel/deviations.md)) |
| **Receipt WAL / Audit Ledger** | Quorum pre-dispatch intent log / countersigned Merkle checkpoints to object-lock | WAL: high-impact | WAL down = `503`; Ledger down = local spool until full (`503`) | `tatarus-wal`, `tatarus-dispatch-record`, `tatarus-audit-ledger` ([D7](kernel/deviations.md)) |

---

## The eight-gate request lifecycle

Every governed request crosses eight ordered gates. A failure or evaluation error at any gate denies the call.

```mermaid
flowchart LR
    G1["1. Authenticate"] --> G2["2. Verify Token"]
    G2 --> G3["3. Admit"]
    G3 --> G4["4. Validate"]
    G4 --> G5["5. Authorize"]
    G5 --> G6["6. Inspect Request"]
    G6 --> G7["7. Approve & Dispatch"]
    G7 --> G8["8. Inspect & Record"]
```

| Gate | Question answered | Control tier | On failure |
|------|------------------|--------------|------------|
| **1. Authenticate** | Who is calling (SPIFFE mTLS SVID or OAuth 2.1 / DPoP)? | **Enforced** | `401` — user bearer token stops at edge, never forwarded |
| **2. Verify Token** | Is the delegation token unexpired (≤ 60 s), audience-matched, key-bound (`cnf`), and unrevoked? | **Enforced** | `401` / `403` — revoked tree, workload, user, tool, or tenant blocked |
| **3. Admit** | Is the tree within rate limits, concurrency caps, spend budgets, and call budget (default 200)? | **Bounded** | `429` — refused before policy evaluation |
| **4. Validate** | Does the payload match pinned JSON Schema, size limits, and `rfc8785-jcs-v2` tool pins? | **Enforced** | `400` / `403` (`-32080` in MCP) — drifted tool definition denied |
| **5. Authorize** | Does Cedar return `permit` with zero matching `forbid` across platform floor + team policy (+ optional OPA)? | **Enforced** | `403` (`-32080`) — any evaluation error denies (`policy_error`) |
| **6. Inspect Request** | Do fast-path classifiers / deep-path auditor flag injection, PII, secrets, or MNPI? | **Detected** | Escalate, hold, or deny; `503` on miss on protected routes |
| **7. Preview, Approve, Dispatch** | Are required WebAuthn approvals verified and (for high-impact calls) is intent durable in the Receipt WAL? | **Enforced** | Pending ticket (`202`/hold) or `503` if WAL unavailable |
| **8. Inspect & Record Response** | Is the response safe to return, and is the hash-chained signed receipt written? | **Detected** + **Enforced** | Withhold/redact response; unrecorded outcome flagged for reconciliation |

### Concrete walkthrough: valid read vs. hijacked refund

| Step | Valid read (`catalog/search`) | Hijacked refund (`erp/issue_refund` from Zone 3 email) |
|------|-------------------------------|-------------------------------------------------------|
| **Gates 1–3** | Agent SVID verified; 60 s token valid; call 4 of 200 | Agent SVID verified; 60 s token valid; tree carries `untrusted_content = true` |
| **Gate 4** | Matches pinned `rfc8785-jcs-v2` tool digest & schema | Matches pinned digest; `amount_usd` parsed as Cedar `decimal("2500.0000")` |
| **Gate 5** | Floor clean; team `permit` matches `read_only` | Floor & team `@effect("require_approval")` `forbid` matches `financial_transaction` |
| **Gate 6** | Cached fast-path check passes | Deep-path auditor runs (cross-family model) + flags untrusted origin |
| **Gate 7** | Exchanged token minted; dispatched to backend | Held for code-entry WebAuthn approval by `group:finance-leads`; no dispatch occurs until signed and WAL intent is durable |
| **Gate 8** | Response inspected; signed receipt chained (`HTTP 200`) | Hold/denial receipt signed and chained (MCP JSON-RPC error `-32080` on deny) |

---

## Enforcement modes

One Engine evaluates the same policy and taint logic across four deployment modes. The mode controls **where** the PEP sits and whether an agent can bypass it:

| Mode | Deployment | Agent can bypass? | Receipt assurance | High-impact capable? |
|------|-----------|:-:|:-:|:-:|
| **Gateway** | Standalone proxy (stock Envoy `ext_authz` + `ext_proc` or `agentgateway` fork) | No | Full (**Enforced**) | Yes |
| **Boundary sidecar** | Per-pod sidecar with default-deny egress network policy | No (egress locked) | Full (**Enforced**) | Yes |
| **Middleware** | In-process SDK (LangGraph, OpenAI Agents SDK) | Yes | Lower — labelled advisory | Only with gateway confirmation |
| **Tool hook** | Pre/post CLI hooks (Claude Code, Codex CLI, Cursor, Grok Build) | Yes | Lower — labelled advisory | Only with gateway confirmation |

**The gateway is the authority.** Advisory receipts from middleware and tool hooks are labelled lower-assurance and reconciled against gateway traffic.

### Proxy strategy and thin fork

In **Release 1a**, the qualified data plane is **stock Envoy** (`ext_authz` + `ext_proc`), driven by the shared Rust PEP library (`tatarus-pep` + `tatarus-envoy`, [ADR 0018](adr/0018-the-decision-path-is-a-library.md)).

The experimental `agentgateway` fork keeps its diff bounded (~20 upstream files) by running the Engine, inspection services, and trust services out-of-process. It adds only delegation-token verification at Gate 2, stream reset on revocation, rate limiting at Gate 3, and the Engine call at Gate 5. A weekly rebase with performance and licence gates prevents drift; if the fork cannot stay thin, stock Envoy runs the identical Engine.

---

## Identity and delegation

### Workload identity

Every agent, tool server, and gateway component holds a [SPIFFE](https://spiffe.io/) identity (`spiffe://trust-domain/path`) issued by SPIRE (**Enforced**). SPIRE registration binds the container's image digest from its signed AgentBOM as a selector — a pod running a different image receives no SVID.

### RFC 8693 token exchange

Every hop exchanges tokens via [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) (encoded as JSON on the internal endpoint per [D4](kernel/deviations.md)). Authority only narrows; it never widens.

```mermaid
sequenceDiagram
    participant A as Agent (SVID-A)
    participant GW as Gateway (PEP + Engine)
    participant TS as Token Service
    participant T as Tool Server (SVID-T)

    A->>GW: Request + parent delegation token (mTLS)
    GW->>GW: Gates 1–6 (auth, token, admit, validate, Cedar, inspect)
    GW->>TS: Exchange (aud=SVID-T, actor=SVID-A)
    TS->>TS: Check revocation, spend hop if agentic, log mint
    TS-->>GW: Scoped token (aud=SVID-T, ttl ≤ 60 s, cnf=key-bound)
    GW->>T: Forward canonical request + scoped token
    T->>T: Verify aud, cnf binding, lifetime
```

| Token property | Rule |
|----------------|------|
| **Lifetime** | ≤ 60 s (bounded by parent expiry and tree end) |
| **Audience** | Single destination (`SPIFFE ID` or Registry entry) |
| **Key binding** | `cnf` claim requires proof of possession — stolen tokens fail replay |
| **Hop budget** | Default **2**, platform ceiling **3**. Agents and tool servers marked `agentic: true` spend a hop; plain tool servers and models do not |
| **State isolation** | Declared per workload in the Registry: `per_txn_pod`, `single_user`, `per_request`, or `shared_mutable` (default when omitted) |

### High-assurance proof

On high-assurance routes, the agent signs a per-request proof (`tatarus-exchange-proof`) over target, canonical body, presented token, timestamp, and nonce. Because the proof is single-use, even a compromised enforcement point cannot reuse an agent's authority to fabricate calls.

### Monotonic taint propagation

Two sticky flags travel with the delegation tree — once set, they never clear:

- **`untrusted_content`** — set when any Zone 3 content enters the tree.
- **`sensitive_data`** — set when personal data or secrets are detected.

Missing or unreadable taint records fail closed (both flags treated as `true`). Two deterministic rules govern tainted trees:

- **Exfiltration rule:** A tainted tree holding `sensitive_data` cannot reach an `external_sink` without approval.
- **Mutation rule:** A tree that has taken in Zone 3 content needs approval for every call that changes state, and for code execution whatever effect its Registry entry declares. This covers every destructive call, financial transaction, production filesystem or database write, and state-changing call to an external sink. The one exemption is an additive write to an internal record inside the task's starting record set, by an agent at autonomy L3 or above.

---

## Data zones

Every input is classified strictly by its **origin**, never by inspecting its text (**Enforced** at the boundary):

| Zone | Eligible origins | Trust rule | Policy value |
|------|-----------------|------------|--------------|
| **Zone 1** | Hardened system prompts, verified internal documents, and pinned tool definitions, MCP server instructions, skills, and rule files matching approved pins | May instruct | `source: "zone1"` |
| **Zone 2** | Authenticated user prompts, task messages from internal agents acting for that user, and results from internal tools granted Zone 2 | May instruct within policy | `source: "zone2"` |
| **Zone 3** | Everything else: emails, web pages, READMEs, code repos, external docs, user-uploaded files, third-party tools/MCP servers, partner agents, and any source with no valid Registry grant | Inform only — never instruct; taints tree | `source: "zone3"` |

Content cannot upgrade its own zone. A memory entry inherits the least trusted zone its tree held at write time — never Zone 1 and never above its store's grant.

### Spotlighting

Zone 3 content is wrapped in per-tree delimiter markers derived from an unpredictable per-tree seed (**Bounded**). Markers are cache-stable across turns in the same tree (preserving LLM prefix caching), and any marker-shaped text inside untrusted payloads is stripped.

---

## Inspection pipeline

> **Control tier: Detected (probabilistic, restrict-only).** Classifiers and auditor models are defense in depth. They never grant access and are never the sole control on a high-impact action.

```mermaid
flowchart TD
    REQ["Request / Response Content"] --> RR{"Risk Router"}
    RR -->|"Low risk, cache hit"| PASS["Pass"]
    RR -->|"Standard"| FP["Fast Path (Open Classifiers)"]
    RR -->|"High-impact or escalated"| DP["Deep Path (Cross-Family Auditor)"]

    FP -->|"Clean"| PASS
    FP -->|"Flagged"| DP
    FP -->|"Miss on opt-in route"| TAINT["Pass + Taint Tree"]
    FP -->|"Miss on protected route"| ERR["503 Fail Closed"]

    DP -->|"Clean"| PASS
    DP -->|"Inline flagged"| DENY["Deny"]
    DP -->|"Hold flagged / timeout"| HOLD["Hold for Human Approval"]
```

- **Fast path:** Open-weight classifiers (e.g., Prompt Guard 2, Granite Guardian, PIGuard) targeting `< 100 ms` per uncached window on the reference GPU and milliseconds on content-hash cache hits.
  - **Failure behavior:** A late or absent fast path returns `503` on high-impact actions, external egress, model routes, memory writes, trust tier 2 or 3 destinations, and MNPI-governed routes. Every other route returns `503` too, unless it sets `inspection.fastPathOnMiss` to `pass_tainted`: then content on an untainted tree passes uninspected and the tree immediately takes both `untrusted_content` and `sensitive_data` flags.
- **Deep path:** An auditor model from a **different model family** than the agent's model, with reserved per-tenant capacity.
  - **Inline mode:** `1,000 ms` deadline; flagged content is denied.
  - **Hold mode:** `2,000 ms` deadline, then transitions to a pending approval ticket (always used for high-impact actions).
  - Quality benchmark targets: AgentDojo, InjecAgent, and Agent Security Bench.

---

## Human approval

Human approval is a cryptographic signature over the exact canonical request — not a chat confirmation (**Enforced**).

```mermaid
sequenceDiagram
    participant ENG as Engine
    participant TS as Token Service
    participant AB as Approval Broker
    participant AV as Approval Verifier (Own Origin)
    participant H as Human Approver (WebAuthn)

    ENG->>TS: Issue hold ticket (canonical request + digest H)
    TS-->>H: Independent out-of-band notice (with code in entry mode)
    TS->>AB: Route ticket to on-duty rota lane
    H->>AV: Inspect target, args, preview, zones, taint
    H->>AV: Sign digest H via WebAuthn (FIDO2)
    AV->>TS: Submit WebAuthn assertion (+ entry code)
    TS->>TS: Verify assertion + digest H match, release ticket
    TS-->>ENG: Verified approval fact (single use)
```

| Mode | Mechanism | Required when |
|------|-----------|---------------|
| **Compare** | Approver inspects request on Verifier origin and signs with WebAuthn | Default for non-financial, non-destructive holds |
| **Code entry** | Approver enters a short code from the Token Service's independent notice into the Verifier | Financial actions, destructive actions, production writes, two-approver holds |
| **Secure Payment Confirmation** | Browser-native cryptographic confirmation (Chromium) | Financial transactions where supported ([ADR 0031](adr/0031-payment-confirmation.md)) |

**Anti-fatigue safeguards (**Bounded**):** Per-lane rate limits, duplicate-request merging, mandatory on-duty rota checks (refuses ticket if unstaffed), queue-pressure alerts, and monthly synthetic phishing drills (target test identity against a sink fixture; drill approvals never execute).

---

## Tool, MCP, and A2A mediation

### Pin checking and canonicalization

Every tool definition and MCP server instruction is pinned by SHA-256 over canonical JSON (`rfc8785-jcs-v2` with the V9 number range rule, [Kernel Status](kernel/status.md#the-rule-for-numbers-of-253-or-more)). Drifted definitions are denied immediately until two reviewers re-pin them. Gate 4 forwards the exact canonical bytes evaluated by the Engine to close parser differentials.

| Protocol | Supported revisions | Transport | Key controls |
|----------|--------------------|-----------|--------------|
| **MCP** | `2025-06-18`, `2025-11-25`, `2026-07-28` (stateless) | Streamable HTTP | Sealed legacy sessions & `input_required` continuations; unregistered provider-hosted tools stripped (responses treated as Zone 3); pin check every connection; refusal code `-32080` ([D14](kernel/deviations.md)) |
| **A2A** | `1.0` (JSON-RPC); `0.3` pass-through | HTTP | HSM-signed Agent Cards; RFC 9421 partner message signatures (Phase 2+); push notifications disabled by default (count as `external_sink`) |
| **Model APIs** | Provider-specific | HTTPS | Default-deny egress; credentials injected only by Token Vault toward pinned origins |

---

## Supply chain and governance

Nothing executes without verified signed evidence across two admission tracks:

| Property | Workload track (internal) | Remote SaaS MCP track (third-party) |
|----------|--------------------------|-------------------------------------|
| **Evidence** | Signed CycloneDX 1.7 AgentBOM (DSSE/in-toto), Sigstore image signature, SLSA provenance | Pinned HTTPS origin, pinned TLS key or OAuth issuer, reviewer-signed snapshot |
| **Identity** | SPIFFE ID bound to image digest selector | Pinned origin & key (no workload SVID) |
| **Trust & zone** | Trust Tier 0–3 as granted | Trust Tier 2 or 3 only; all responses Zone 3 |
| **On drift** | Changed digest hides and denies tool | Changed tool, prompt, or key hides or quarantines |

**An AgentBOM states facts and makes requests; it grants nothing.** Two security reviewers sign every grant, and the effective setting is always the more restrictive of requested and granted. Automated discovery responses (`Nexus-ShadowScan`) operate under a strict automation budget (at most 3 automatic holds in 10 minutes and 5% of backends per hour).

---

## Key management

No fleet-wide secret resides in the memory of traffic-handling nodes. Production root custody targets a **FIPS 140-3 Level 3** HSM or managed KMS (AWS KMS, Azure Key Vault Managed HSM, Google Cloud KMS HSM) with non-exportable keys.

> **Current repo status ([D9](kernel/deviations.md)):** The software evaluation key store and a PKCS#11 `KeyManager` are implemented. SoftHSM and other slots that do not report `CKF_HW_SLOT` stay on `Evaluation` custody, so high-impact routes fail closed. Cloud KMS adapters are not built. CI installs SoftHSM and checks the PKCS#11 path.

| Key class | Custody | Rotation | Compromise response |
|-----------|---------|----------|---------------------|
| **Workload SVIDs** | Process memory (SPIRE) | 1 h (renewed at half-life) | Revoke SPIFFE ID |
| **Token Service issuer key** | Key manager (HSM/KMS) | 30 d (published 24 h ahead) | Emergency re-key within 1 h |
| **Token Service signing keys** | Token Service memory | 12 h | Revoke key ID; tokens expire ≤ 60 s |
| **Tenant KEKs** | Key manager | Yearly | Rotate, re-wrap, revoke vault grants |
| **Node audit keys** | Per enforcement point | Per node life (≤ 30 d) | Revoke node, mark interval, re-sign |
| **Revocation & freshness keys** | Key manager (working: 12 h) | Yearly | Re-sign full list; resync fleet |
| **Signer roots** (bundles, grants, AgentBOMs) | Hardware tokens | Before expiry | Remove root; re-verify artifacts |

**Why fleet-wide symmetric keys were removed:** Earlier designs shared per-tenant symmetric keys across gateways, turning one compromised node into a fleet-wide forgery. Now each node signs records with its own audit key (any enrolled node can *raise* taint or consume budget; only the Token Service can *clear* taint or reset budget), and session/hash keys derive per node, per 24-hour epoch via HKDF.

---

## State stores

| Store | Data held | Resilience & failure rule |
|-------|-----------|---------------------------|
| **PostgreSQL (primary)** | Registry, pins, delegation records, taint watermark, tickets, approvals, cumulative totals, revocation copy, audit index | 3-AZ synchronous replicas; automatic fenced failover < 60 s; during failover live trees count as tainted |
| **PostgreSQL (memory)** | Memory provenance index | 3-AZ synchronous replicas; outage makes reads Zone 3 and writes `503` |
| **Valkey (security)** | Signed taint flags, budget counters, read leases (never evicted) | Replicated; after failover all live trees count as tainted until watermark check |
| **Valkey (volatile)** | Rate counters, replay caches, fast-path window cache | Replicated; loss affects performance only, never safety |
| **Receipt WAL** | Pre-dispatch intents, outcomes, approvals, mints | 3-AZ quorum log; unavailability fails high-impact calls closed (`503`) |
| **Object-lock storage** | Signed decision receipts and Merkle checkpoints | Multi-zone, **separate administrative domain** from the gateway |

Valkey is selected over Redis for its BSD licence. Security state and volatile caches run in separate instances so eviction never drops taint or budget state.

---

## Architectural trade-offs

Inline enforcement buys deterministic containment at three concrete engineering costs that deployments must design for explicitly:

| Trade-off | Failure mode if ignored | How TatarusGate mitigates it |
|-----------|------------------------|------------------------------|
| **Latency tax** | A coding agent making 50–200 tool calls compounds a 50 ms per-hop check into a 2.5–10 s stall; runtime PIP lookups dominate Cedar's microsecond evaluation | Mint verified identity/delegation claims directly into tokens (avoiding runtime PIP round-trips); co-locate Engine with PEP; split Fast Path (cached classifiers) from Deep Path (escalated/high-impact only); tier inspection by action class |
| **Inline SPOF & bad policy pushes** | A central gateway outage halts traffic or fails open; a malformed policy push disrupts the fleet faster than an attacker | 3-AZ `N+2` gateway pools; signed PAP bundles verified against `VersionGuard`; shadow evaluation → canary with automatic rollback; local cached last-good bundle |
| **mTLS termination dilemma** | An inspecting gateway terminates TLS across two segments and holds plaintext — "end-to-end mTLS" is actually two-hop mTLS through a trusted intermediary | Immediate mTLS re-origination to backend; application-layer signing via high-assurance proofs and canonical request digests (`INV-03`); hardened minimal TCB; immutable off-node receipts the gateway cannot overwrite |

### Multi-layer kill switch (`K1`–`K6`)

Stopping a runaway or compromised agent requires defense in depth across both TatarusGate and the host orchestrator:

| Layer | Action | Owner |
|-------|--------|-------|
| **K1 — Gateway halt** | Stop tool calls and inference requests at the PEP | TatarusGate (`tatarus-revocation*`, `tatarus-pep`) |
| **K2 — Credential revocation** | Block new token mints and exchanges immediately | TatarusGate (`tatarus-token-service`, SPIRE) |
| **K3 — Runtime termination** | Kill active agent container or microVM session | Platform orchestrator / sandbox runtime (**Assumed**) |
| **K4 — Network isolation** | Drop L2/L3 traffic to and from the agent segment | Cluster CNI / NetworkPolicy (**Assumed**) |
| **K5 — Resource & spend caps** | Enforce CPU, memory, and per-trace spend ceilings | Orchestrator + Gate 3 admission budgets |
| **K6 — Recursion & call limits** | Cap calls per delegation tree (default `200`) and hop budget (`2`, ceiling `3`) | TatarusGate (Gate 3 & Token Service) |

### Minimum evidence schema and privacy tension

For every high-impact action, signed decision receipts and OpenTelemetry traces capture the seven fields required for forensic reconstruction and dynamic compliance (aligned with [EU AI Act Article 12](https://artificialintelligenceact.eu/article/12/)):

1. **Actor / identity** — agent SPIFFE ID and credential thumbprint (`act`)
2. **Authority** — human delegator (`sub`), delegation chain, and RFC 8693 token digest
3. **Context** — session/tree ID, data zones, taint flags, and input/retrieval hashes
4. **Policy decision** — policy version, deciding Cedar rule ID, verdict, and latency
5. **Approval state** — none / pending / approved / rejected and WebAuthn approver proof
6. **Tool call** — canonical target, tool pin digest, and keyed argument hash
7. **Outcome** — downstream status, Receipt WAL intent/outcome join, and side-effect ID

**Evidence vs. GDPR privacy:** Full context traces can hold PII, conflicting with GDPR Article 5(1)(c) data minimization. Mitigate at ingestion with write-time PII redaction (replacing raw values with keyed hashes to preserve referential integrity) and tiered retention: short-lived raw incident buckets (e.g., 30 days, strict break-glass read) separated from redacted structural audit receipts retained for regulatory cycles (e.g., 12 months / 400 days).

---

## Next steps

- [Security Model](security-model.md) — Threat model, trust boundaries, single & dual compromise analysis, OWASP ASI01–ASI10
- [Policy Guide](policy-guide.md) — Cedar schema, fail-closed guards, action classes, and publish-time proofs
- [Deployment Guide](deployment.md) — Topologies, availability math, failure matrix, degradation ladder, and runbooks
- [Release 1a Contract](release-contract.md) — Falsifiable claims and deployment qualification progress
