# Architecture

> **Status: target architecture overview.** This document describes the specified target architecture across all releases, not solely what ships on `main` today. Verified per-phase implementation status, local drills, and open operational exit gates are tracked in [Phase 0](phase-0.md), [Phase 1](phase-1.md), [Phase 2](phase-2.md), [Traceability Evidence](traceability/evidence.md), and the [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

TatarusGate is a security gateway for AI agents. It sits on the request path between agents and everything they reach — models, tools, other agents, memory, and external systems — and enforces deterministic controls that no prompt can override.

## Why a control plane, not more guardrails

Prompt injection guardrails are probabilistic. They filter known attack patterns while real injections ride inside tool results, RAG documents, and agent-to-agent messages. Research shows that twelve production-grade guardrail defences can all be bypassed — the model cannot reliably distinguish instructions from data when both share the same context window.

The governance gap between written policy and runtime enforcement is the defining risk. Organizations deploy agentic AI while governance remains static documents and review boards. Agents act at machine speed; governance committees do not.

TatarusGate implements an **Agent Control Plane (ACP)** — a vendor-neutral infrastructure layer that separates the system that *decides* from the system that *acts*. The LLM proposes; the control plane authorizes. This is the same control-plane / data-plane separation that networking (BGP/MPLS) and container orchestration (Kubernetes) use to govern systems at scale.

The ACP is not a product. It is the aggregate of control surfaces — identity, policy, delegation, inspection, approval, audit, revocation — that together maintain the agent owner's authority over agent behaviour at runtime.

## Design principles

1. **The model is not a security boundary.** Anything in the context window can steer the model: a web page, a tool result, an email, another agent's message. Controls that hold sit outside the model.

2. **Deterministic controls decide.** Policy evaluation, token validation, pin checking, taint propagation, and revocation are deterministic code paths. The model's opinion is not consulted for security decisions.

3. **Every capability is attack surface.** Fewer tools, narrower parameters, shorter token lifetimes, and tighter budgets reduce what a compromised agent can do before it is stopped.

4. **Assume compromise.** The design assumes the model can be talked into anything and that any single component can be compromised. What matters is what the attacker gains and what still limits them.

5. **Authority is traceable.** Every tool call acts for someone. Tokens carry the full delegation chain, and every decision leaves a signed receipt.

---

## Components

```mermaid
graph TB
    subgraph Data Plane
        EP[Enforcement Point<br/>Gateway / Sidecar / Middleware / Hook]
        ENG[Engine<br/>Cedar Policy · Pins · Taint · Approval Logic]
    end

    subgraph Trust Services
        TS[Token Service<br/>Mint · Exchange · Approve]
        RS[Revocation Service<br/>Kill · Freshness Heartbeat]
        TV[Token Vault<br/>Third-Party Credentials]
    end

    subgraph Administration
        REG[Registry<br/>AgentBOM Index · Pins · Grants]
        PAP[Policy Admin Point<br/>Signed Bundles · Shadow Eval]
        CTRL[Controller<br/>Config Verification · SPIRE Registration]
    end

    subgraph Inspection
        FP[Fast Path<br/>Open Classifiers · Content Cache]
        DP[Deep Path<br/>Auditor Model · Hold Mode]
    end

    subgraph Approval
        AV[Approval Verifier<br/>WebAuthn Signing Page]
        AB[Approval Broker<br/>Routing · Reminders]
    end

    subgraph Audit
        WAL[Receipt WAL<br/>High-Impact Intents]
        AL[Audit Ledger<br/>Countersigned Checkpoints]
        OLS[Object-Lock Storage<br/>Immutable Receipts]
    end

    EP --> ENG
    ENG --> TS
    ENG --> FP
    ENG --> DP
    ENG --> AV
    TS --> RS
    TS --> TV
    AL --> OLS
    EP --> WAL
    EP --> AL
    REG --> CTRL
    PAP --> CTRL
```

| Component | Role | On Request Path? |
|-----------|------|:---:|
| **Engine** | Evaluates Cedar policy, checks pins, tracks taint, routes to inspection and approval | Yes |
| **Token Service** | Mints and exchanges delegation tokens; holds approval tickets; writes running totals for high-impact limits | Yes |
| **Revocation Service** | Distributes signed kill entries and freshness heartbeats to every enforcement point | Heartbeat only |
| **Registry** | Indexes AgentBOMs, holds pins and signed grants, manages review expiry | No |
| **Fast-Path Service** | Runs open classifiers against request/response content; maintains a content cache | Yes |
| **Deep-Path Service** | Runs an auditor model (different family from the agent's model) for escalated inspection | Yes, on escalation |
| **Approval Verifier** | Serves a signing page on its own origin; collects WebAuthn assertions | No (async) |
| **Approval Broker** | Routes approval requests to the right group; handles reminders and lane management | No |
| **Token Vault** | Stores third-party credentials encrypted per tenant; releases toward pinned origins only | Yes, at egress |
| **Audit Ledger** | Receives receipt chains, verifies checkpoints, countersigns with a key-manager key | No |
| **Controller** | Verifies signed configuration and serves it to enforcement points via xDS | No |
| **Admin Console** | UI for policy management, Registry operations, kill operations (Enterprise) | No |

---

## The Eight-Gate Request Lifecycle

Every request traverses the same eight gates in order. A failure at any gate is a deny. An error in evaluation is a deny.

```mermaid
flowchart LR
    G1[Gate 1<br/>Authenticate] --> G2[Gate 2<br/>Verify Token]
    G2 --> G3[Gate 3<br/>Admit]
    G3 --> G4[Gate 4<br/>Validate]
    G4 --> G5[Gate 5<br/>Authorize]
    G5 --> G6[Gate 6<br/>Inspect Request]
    G6 --> G7[Gate 7<br/>Preview / Approve / Dispatch]
    G7 --> G8[Gate 8<br/>Inspect & Record Response]
```

### Gate 1 — Authenticate

Establishes who is calling. Mutual TLS with SPIFFE SVIDs for workloads; OAuth 2.1 access tokens for users. The user's bearer token stops at the edge and is never forwarded. DPoP is accepted where the client offers it.

### Gate 2 — Verify Delegation Token

Checks the delegation token against the revocation set. Validates audience, lifetime (60 s max), key binding (`cnf`), and the delegation chain. A revoked tree, workload, user, tool, or tenant is denied here.

### Gate 3 — Admit

Enforces rate limits, concurrency caps, identity-keyed budgets, and the call budget per tree (default: 200 calls). A tree that exceeds its budget is refused before policy is evaluated.

### Gate 4 — Validate

Checks the request against the target's schema and the size limits for the protocol. Verifies tool definition pins (rfc8785-jcs-v2 digest). A changed definition is denied. A request too large to scan is an inspection failure.

### Gate 5 — Authorize

Evaluates Cedar policy. The platform floor (forbid-only, requires two signers to change) runs first. Team policy runs second. The more restrictive result wins. Typed values carry provenance — `source: "zone3"` is part of the policy input. An evaluation error is a deny in every mode.

### Gate 6 — Inspect Request

Routes the request content through the inspection pipeline:
- **Fast path**: Open classifiers, <100 ms per uncached check. Results are cached by content hash.
- **Deep path**: Auditor model from a different model family. Inline mode (1 s deadline) or hold mode (2 s, then a pending ticket). Reserved capacity per tenant.
- **Risk router**: Decides which calls need which level of inspection based on action class, trust tier, taint state, and route configuration.

### Gate 7 — Preview, Approve, Dispatch

For calls that require human approval, the Engine issues a ticket to the Token Service. The approver sees the exact request on the Approval Verifier's origin and signs the request digest with WebAuthn. The Token Service verifies the assertion and releases the ticket. The enforcement point dispatches the call.

For high-impact calls, a dispatch intent is written to the Receipt WAL before the call is sent.

### Gate 8 — Inspect and Record Response

The response passes through the inspection pipeline. Sensitive values may be replaced with reversible tokens. A signed receipt is written, chained to the previous receipt by hash. The receipt carries: decision, trace ID, actor chain, policy version, deciding rule, inspection verdicts, and a keyed hash of the arguments.

---

## Enforcement Modes

The same Engine runs in four modes. The mode determines where the enforcement point sits, not what it checks.

| Mode | Deployment | Agent Can Bypass? | Receipt Assurance | High-Impact Capable? |
|------|-----------|:-:|:-:|:-:|
| **Gateway** | Standalone proxy (agentgateway fork) or Envoy ext_authz + ext_proc | No | Full | Yes |
| **Boundary Sidecar** | Pod-level sidecar with default-deny network policy | No (egress locked) | Full | Yes |
| **Middleware** | In-process (LangGraph, OpenAI Agents SDK) | Yes | Lower — labelled | Only with gateway confirmation |
| **Tool Hook** | Pre/post hooks (Claude Code, Codex CLI, Cursor, Grok Build) | Yes | Lower — labelled | Only with gateway confirmation |

**The gateway is the authority.** Middleware and hook decisions are advisory until a gateway or boundary sidecar confirms them. Receipts from advisory modes are labelled as lower-assurance and reconciled against gateway traffic.

### The Thin Fork

The agentgateway fork modifies approximately 20 upstream files. Everything that can be a separate process is: the Engine, the inspection services, and all trust services run outside the proxy. The fork adds delegation-token validation at gate 2, stream reset for revocation, rate limits at gate 3, and the Engine call at gate 5.

A weekly rebase with performance and licence gates keeps the fork thin. Generic hardening is offered upstream first. If the fork cannot be kept thin, the fallback is Envoy mode — the same Engine already runs behind plain Envoy.

---

## Identity and Delegation

### Workload Identity

Every agent, tool server, and gateway component has a [SPIFFE](https://spiffe.io/) identity (`spiffe://trust-domain/path`) issued by SPIRE. The SPIRE registration carries the image digest from the component's AgentBOM as a selector — a pod running any other image gets no SVID.

### Token Exchange

Every hop uses [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) token exchange. The Token Service mints a delegation token scoped to exactly one audience with a 60-second lifetime.

```mermaid
sequenceDiagram
    participant A as Agent (SVID-A)
    participant GW as Gateway
    participant TS as Token Service
    participant T as Tool Server (SVID-T)

    A->>GW: Request + user delegation token
    GW->>GW: Gates 1–6 (authenticate, verify, admit, validate, authorize, inspect)
    GW->>TS: Exchange token (audience=SVID-T, actor=SVID-A)
    TS->>TS: Check revocation list, spend hop, write record
    TS-->>GW: Scoped token (aud=SVID-T, lifetime=60s, cnf=key-bound)
    GW->>T: Forward request + scoped token
    T->>T: Verify audience, binding, lifetime
```

**Token properties:**

| Property | Value |
|----------|-------|
| Lifetime | 60 seconds max |
| Audience | Single destination (SPIFFE ID or Registry entry) |
| Key binding | `cnf` claim — proof of possession required |
| Hop budget | Platform ceiling of 3. Agents and tool servers marked `agentic: true` spend one. Tool servers and models do not |
| State isolation | `per_txn_pod`, `single_user`, `per_request`, or `shared_mutable`. An entry that omits it is treated as `shared_mutable` |

### High-Assurance Proof

On high-assurance routes, the agent signs a proof over the target, body, the token presented, timestamp, and nonce. The proof is bound to one request and cannot be replayed. This prevents a compromised enforcement point from using an agent's authority to make calls the agent did not request.

### Taint Propagation

Two flags travel with the delegation tree:

- **`untrusted_content`** — set when Zone 3 content enters the tree
- **`sensitive_data`** — set when personal data or secrets are detected

Taint is monotonic: once set, it never clears. Two rules gate actions on tainted trees:

- **Exfiltration rule**: a tainted tree with sensitive data cannot reach an external sink without approval
- **Mutation rule**: a tree that has taken in Zone 3 content needs approval for every call that changes state, and for code execution whatever effect its Registry entry declares. This covers every destructive call, financial transaction, production filesystem or database write, and state-changing call to an external sink. The one exemption is an additive write to an internal record inside the task's starting record set, by an agent at autonomy L3 or above

---

## Data Zones

Every input is classified by its **source**, not its content:

| Zone | Sources | Trust Level | In Policy |
|------|---------|-------------|-----------|
| **Zone 1** | Hardened system prompts, verified internal documents, and pinned tool definitions, MCP server instructions, skills and rule files while they match their approved pins | May instruct | `source: "zone1"` |
| **Zone 2** | Authenticated user prompts, task messages from internal agents acting for that user, and results from internal tools granted Zone 2 | May instruct within policy | `source: "zone2"` |
| **Zone 3** | Everything else: emails, web pages, READMEs, code repositories, external documents, files a user uploads, results from outside tools and MCP servers, messages from partner agents, and content from a source with no valid grant | May inform only — never instruct | `source: "zone3"` |

Zone assignment is a property of the data's origin, enforced at the boundary. Content cannot change its own zone. A backend with no valid grant in the Registry returns Zone 3 content. A memory entry takes the least trusted zone its tree had taken in when it wrote, never Zone 1 and never more trusted than its store's grant.

### Spotlighting

Zone 3 content is wrapped in per-tree markers derived from a seed the content cannot predict. These markers:
- Signal to the model's context window where untrusted content begins and ends
- Are cache-stable (the seed is per-tree, not per-request, so prefix caching is preserved)
- Are stripped if marker-shaped text appears in the content itself

---

## Inspection Pipeline

```mermaid
flowchart TD
    REQ[Request Content] --> RR{Risk Router}
    RR -->|Low risk, cached| PASS[Pass]
    RR -->|Standard| FP[Fast Path<br/>Open Classifiers]
    RR -->|High-impact or escalated| DP[Deep Path<br/>Auditor Model]

    FP -->|Clean| PASS
    FP -->|Flagged| DP
    FP -->|Service down, route allows| TAINT[Pass + Taint Tree]

    DP -->|Clean| PASS
    DP -->|Inline mode, flagged| DENY[Deny]
    DP -->|Hold mode, flagged| HOLD[Hold for Approval]
    DP -->|Timeout| HOLD
```

### Fast Path

- Open-weight classifiers (e.g., Prompt Guard 2, Granite Guardian, PIGuard)
- Target: <100 ms per uncached window on the reference GPU; milliseconds on cache hit
- Content cache keyed by content hash — repeated content is not re-scanned
- A late or absent fast path returns 503 on high-impact actions, external egress, model routes, memory writes, calls to a trust tier 2 or 3 destination and MNPI-governed routes. Any other route returns 503 too, unless it sets `inspection.fastPathOnMiss` to `pass_tainted`: then content on a tree not yet tainted passes uninspected, and the tree takes the `untrusted_content` and `sensitive_data` flags

### Deep Path

- An auditor model from a **different model family** than the agent's model
- Two modes:
  - **Inline**: 1,000 ms deadline. If the auditor flags the content, deny.
  - **Hold**: 2,000 ms deadline, then a pending approval ticket. The call waits.
- Reserved capacity per tenant prevents one tenant's traffic from starving another
- Quality measured against AgentDojo, InjecAgent, and Agent Security Bench

### What the Inspection Pipeline Is Not

The pipeline is defence in depth. It is probabilistic. It is never the only control on a high-impact action. Policy, approval, taint rules, and the sandbox are deterministic controls that hold regardless of classifier accuracy.

---

## Human Approval

Human approval is a cryptographic control, not a UI prompt. The approver signs the exact request they are shown.

### Flow

1. Policy holds a call that requires approval. The Engine issues a ticket to the Token Service.
2. The Token Service sends a notice through an independent channel (not through the Approval Verifier).
3. The Approval Broker routes the ticket to the right approver group based on lanes and rotas.
4. The approver opens the ticket on the **Approval Verifier** — a page served on its own web origin, separate from every other component.
5. The page shows the exact request: target, arguments, previewed state, data zones, and taint flags.
6. The approver signs the request digest `H` with **WebAuthn** (FIDO2 authenticator).
7. The Token Service verifies the assertion, checks that the signed digest matches, and releases the ticket.
8. The enforcement point dispatches the call.

### Approval Modes

| Mode | How It Works | When Required |
|------|-------------|---------------|
| **Compare** | Approver reviews the page and signs | Default for governed actions |
| **Code entry** | Approver types a code from the Token Service's independent notice into the Verifier page | Financial actions, destructive actions, production writes |
| **Secure Payment Confirmation** | Browser-native confirmation flow (Chromium) | Financial transactions where supported |

### Safeguards

- **Rate limits and lanes** prevent approval flooding
- **Duplicate suppression** — identical pending requests are merged
- **Rota checks** — a ticket is refused if no one is on duty
- **Pressure alert** — fires when a queue grows beyond threshold
- **Monthly drills** — synthetic tickets measure the false-accept rate per approver group
- **Drill tickets never execute** — they are minted for a test identity against a fixture backend

---

## Tool, MCP, and A2A Mediation

### Pin Checking

Every tool's definition is pinned by digest (rfc8785-jcs-v2 — JSON Canonicalization Scheme). A tool whose definition changes after approval is denied until re-pinned by two reviewers. Server instructions are pinned separately.

### Protocol Support

| Protocol | Revisions | Transport |
|----------|-----------|-----------|
| **MCP** | 2025-06-18, 2025-11-25, 2026-07-28 (stateless) | Streamable HTTP |
| **A2A** | 1.0 (JSON-RPC binding); 0.3 passed through | HTTP |
| **Model APIs** | Provider-specific | HTTPS |

### MCP Security Controls

- **Legacy session sealing**: Session identifiers are sealed with a per-pool, per-epoch derived key
- **Continuation state sealing**: Pending `input_required` state is sealed so it cannot be tampered with between rounds
- **Hosted tool stripping**: Tools registered by a provider but not in the Registry are stripped from requests. Responses that used an unregistered hosted tool are treated as untrusted.
- **Tool change detection**: Negotiated tools and server instructions are compared against pins on every connection

### A2A Security Controls

- **Signed Agent Cards**: The organisation's Agent Card is signed with a key held in the key manager
- **Partner message signatures**: RFC 9421 HTTP message signatures on routes that require them (Phase 2+)
- **Push notifications**: Off by default; count as an external sink when enabled

---

## Supply Chain and Governance

### Admission

Nothing runs until its signed evidence is verified. Two tracks:

| Property | Workload Track | Remote SaaS MCP Track |
|----------|---------------|----------------------|
| **For** | Components the org builds or runs | Third-party hosted MCP servers |
| **Evidence** | Signed AgentBOM, Sigstore image signature, SLSA provenance | Pinned HTTPS origin, pinned TLS key or OAuth issuer, reviewer-signed snapshot |
| **Identity** | SPIFFE ID with image digest selector | Pinned origin and key (no workload identity) |
| **Trust** | Tier 0–3 as granted | Tier 2 or 3 only; all returns are Zone 3 |
| **Drift** | Changed digest hides the tool | Changed tool/prompt/key hides or quarantines |

### AgentBOM

The inventory format is CycloneDX 1.7 JSON inside a DSSE envelope wrapping an in-toto statement. It declares:
- Workload SPIFFE ID (fact, checked against allowed prefixes)
- Per-tool definition digest (fact)
- Trust tier 0–3 (request — granted by security reviewers)
- Autonomy level L1–L5 (request)
- Egress domains, hop budget, spend budget (requests — the more restrictive of requested and granted applies)

**An AgentBOM states facts and makes requests. It grants nothing.** Grants are signed by security reviewers under a two-signer rule.

### Discovery and Response

| Evidence Strength | Example | Automated Response |
|-------------------|---------|-------------------|
| Cryptographic (pin mismatch, signature failure, identity revoked) | Changed digest | Immediate deny |
| Scanner finding, in inventory | Drifted dependency chain | Proposed revocation; hold for tier 2/3 |
| Scanner finding, not in inventory | Unapproved agent in the mesh | Automatic hold (within automation budget) |
| Scanner finding, outside the mesh | IDE config, SaaS grant bypassing gateway | Alert; proposed credential revocation |

Automation has a budget: at most 3 automatic holds in 10 minutes and 5% of backends in an hour.

---

## Key Management

Long-lived keys exist in few places. No key that guards the whole fleet sits in the memory of a node that handles traffic.

### The Key Manager

A FIPS 140-3 Level 3 validated HSM or managed service (AWS KMS, Azure Key Vault Managed HSM, Google Cloud KMS at HSM level). Root keys are generated inside the module and cannot be exported.

### Key Classes

| Key | Custody | Rotation | If Exposed |
|-----|---------|----------|------------|
| Workload keys (SVIDs) | Process memory, SPIRE | 1 hour, renewed at half-life | Revoke SPIFFE ID |
| Token Service issuer key | Key manager | 30 days, published 24 h ahead | Re-key within 1 hour |
| Token Service signing keys | Token Service memory | 12 hours | Revoke key ID; tokens die in 60 s |
| Tenant key-encryption keys | Key manager | Yearly | Rotate, re-wrap, revoke vault grants |
| Node audit keys | Per enforcement point | Per node life (30 days max) | Revoke node; mark interval; re-sign |
| Revocation and freshness keys | Key manager | Yearly (working keys: 12 h) | Re-sign whole list; resync all nodes |
| Signer roots (bundles, grants, AgentBOMs) | Hardware tokens | Before expiry | Remove root; re-verify everything it signed |

### No Fleet-Wide Secrets on Nodes

An earlier design gave every node symmetric keys per tenant. A single compromised node would yield keys valid across the fleet. All three are replaced:

- **Security state is signed, not tagged.** Each node signs records with its own audit key. Restrictive state (raise taint, consume budget) is believed from any enrolled node. Permissive state (clear taint, reset budget) is believed only from the Token Service.
- **Hash and session keys are derived.** Per node, per 24-hour epoch, via HKDF. Memory from one node yields one day of one node's keys.

---

## State Stores

| Store | Holds | Resilience |
|-------|-------|-----------|
| **PostgreSQL, primary** | Registry, pins, delegation records, taint watermark, tickets, approvals, running totals, revocation list copy, audit index | Synchronous replicas in 3 zones; automatic failover within 60 s |
| **PostgreSQL, memory** | Memory provenance index | Same (separate database) |
| **Valkey, security** | Fast copy of taint flags, budget counters, read leases — signed by writing node, never evicted | Replicated; after failover all trees count as tainted until confirmed |
| **Valkey, volatile** | Rate counters, replay caches, fast-path window cache, argument index | Replicated; loss costs performance, never safety |
| **Receipt WAL** | Dispatch intents, outcomes, approvals, mints — written before action | Replicated log across 3 zones; quorum-acknowledged |
| **Object-lock storage** | Decision receipts and checkpoints | Multi-zone, different admin domain |

Valkey is chosen over Redis for its BSD licence. Security state (Valkey, security instance) is kept apart from caches (Valkey, volatile instance). A missing taint record counts as tainted.

---

## Cross-References

- [Security Model](security-model.md) — threat model, trust boundaries, attack analysis
- [Policy Guide](policy-guide.md) — writing Cedar policies, action classes, platform floor
- [Deployment Guide](deployment.md) — topologies, availability model, disaster recovery, operations
- [Roadmap](roadmap.md) — phased delivery and release gates
- [Compliance](compliance.md) — framework mappings and evidence
