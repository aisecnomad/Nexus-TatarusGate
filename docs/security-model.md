# Security Model & Threat Analysis

For security reviewers. What TatarusGate assumes, where the trust boundaries are, what happens when a component is compromised, and what remains as residual risk. For how it works, start with [Architecture](architecture.md).

---

## Design assumptions

**Treat AI agents as high-privilege insiders, not chatbots.** An agent with tool access holds credentials, reads sensitive data, and can modify production systems. It operates with the same risk profile as a privileged service account — except it takes instructions from untrusted content.

Three assumptions shape every control:

1. **The model can be talked into anything.** A web page, a tool result, an email, another agent's message — any content that enters the model's context can steer it. No prompt fully prevents that. The controls that hold sit outside the model: the credentials a tool holds, what the resource server authorizes, what the sandbox and egress rules allow, and which actions wait for a person.

2. **Any single component can be compromised.** The design is evaluated component by component under [If a Component Is Compromised](#if-a-component-is-compromised). A hijacked agent behind a compromised enforcement point is the critical two-failure pairing, analyzed separately.

3. **A hijacked agent alone must not be enough to move data or money without passing the deterministic checks on the request path.** Policy evaluation, delegation token scoping, human approval, taint rules, and the kill switch are all outside the model's control.

---

## Real-World Context

AI gateways hold provider keys, cloud credentials, and a view of every prompt. In 2026, the component TatarusGate replaces in many estates — a shared AI gateway — was compromised through its own supply chain twice.

| Incident | What Happened | What It Shows |
|----------|--------------|---------------|
| **LiteLLM, March 2026** (v1.82.7, v1.82.8) | A compromised security-scanner GitHub Action in the project's CI leaked its PyPI publishing token. The malicious versions carried a credential stealer that ran on install through a Python startup file. | A scanner is part of the supply chain. A long-lived publishing credential is a single point of failure. |
| **LiteLLM, October 2026** (v1.107.0) | The version was published to PyPI and container registries with a credential stealer, for about two hours. The official source tag was clean. The artifacts had been built from a repository the attacker controlled. | A release can be malicious while the source is clean. A signature proves who built, and says nothing about what was built from. |

Three parts of TatarusGate's design answer these incidents directly:

- No long-lived credential sits on a node that handles traffic
- Admission checks **where** an artifact was built from (source repository, builder identity) as well as who signed it
- A running component whose digest changes is hidden and denied automatically

See [Build and Release Integrity](spec/architecture.md#build-and-release-integrity) for the full pipeline controls.

---

## Trust Boundaries

| Boundary | What Crossing It Requires |
|----------|--------------------------|
| **Caller → Enforcement point** | A workload identity with proof of possession (mTLS), or a user's OAuth access token over server TLS. The user's token is a bearer token unless the client offers DPoP, and it stops at the edge. |
| **Enforcement point → Engine** | A local socket with a peer check. In middleware and tool-hook modes the caller is a process the agent can control — the answer is advisory until a gateway or boundary sidecar confirms it. |
| **Enforcement point → Target** | A delegation token for that one audience. The target is pinned by SPIFFE ID or Registry entry. |
| **Content → Model context** | Its data zone comes from its source, never from the content. Zone 3 when the source has no valid grant. Zone 3 is spotlighted, and the tree is marked tainted. |
| **Engine → Inspection services / Policy advisor** | Content or a decision input only. These services hold no credentials, and their answer can only restrict. |
| **Administration → Enforcement** | Signed configuration and signed policy bundles. Two signers required for the platform floor. |
| **Revocation → Enforcement** | Signed, numbered entries and a signed freshness heartbeat. The key that signs them is held only by the Revocation service. |
| **CI / Scanners → Administration** | Signed AgentBOMs. Signed findings from one allowlisted scanner identity. |
| **Human approver → System** | A WebAuthn assertion obtained on the Approval Verifier's origin, verified by the Token Service. The assertion signs a digest of the exact stored request. |
| **Services → Key manager** | One workload identity per key, with every use logged in the module's own log and in the Audit Ledger. |
| **Organization → Partner** | A signed Agent Card and an OAuth client. Message signatures (RFC 9421) on routes that require them. Federated identity is deferred. |

---

## If a Component Is Compromised

Each row assumes the agent is always hijacked (assumption 1). The table takes one additional compromise at a time.

| Compromised Component | What the Attacker Gains | What Limits Them |
|----------------------|------------------------|-----------------|
| **An agent** (by prompt injection) | That agent's tools, within its scope and its delegation trees. | Policy outside the model, taint rules, approval requirements, budgets, the hop budget. |
| **An MCP server** | The content it returns and whatever is sent to it. | Tool definition pins, the action class held in the Registry (not the server's self-declared hint), output scanning, taint, the sandbox and egress enforcement, tokens valid for one audience only. |
| **An agent workload** (holding a valid SVID) | Everything that agent may do, for users who invoke it. In a multi-user workload, can mix content between trees. | Narrow per-agent policy. Cannot obtain a token for a user who has not delegated to it. Behaviour detection and kill by SPIFFE ID or instance. `per_txn_pod` isolation where mixing is unacceptable. |
| **A shared runtime** (hosting several logical agents) | Every logical agent in the process. | It is one principal. Logical-agent labels only narrow. High-impact grants attach to the workload. |
| **An enforcement point / Engine** | Traffic through that node. Can renew tokens for trees it has served for up to 15 minutes (default mode). Can alter its own standard receipts until their checkpoint leaves the node (10 s while checkpoints are on time). | Cannot mint tokens, forge another node's receipts, or clear taint. Can exchange only for assigned namespaces, actors, and audiences. High-impact routes and deeper hops need the agent's own proof. High-impact receipts are written off-node first (Receipt WAL). |
| **Middleware / Tool hook / Cooperative sidecar** (or its host machine) | That agent's local decisions. Can skip checks and write false receipts. | High-impact targets are reachable only through a gateway or boundary sidecar. Receipts from these modes are labelled lower-assurance and reconciled against gateway traffic. |
| **Fast-path or deep-path service** | Sight of inspected content. Power to pass what it should flag. | Holds no credentials and cannot grant. Deterministic policy, taint, and approval still apply. Runs inside the processing domain of the content it sees. |
| **External policy advisor (OPA)** | Power to deny or hold calls on routes that consult it. | Cannot permit. Worst case is denial of service on those routes. |
| **Token Service** *(most valuable target)* | Ability to mint delegation tokens and accept approvals. | Root keys in the key manager. Mint log is reconciled against decision receipts — a token with no matching request is detected. Enforcement points still apply policy and backend pins. **Detected but not contained.** |
| **Token Vault** | Third-party access tokens it can be made to release. | Encryption per tenant, no administrative read path, release only toward pinned origins, a receipt for every injection. |
| **Approval Broker** | Power to delay, drop, or misroute approval requests. | Cannot obtain a signature. Tickets, challenges, and notices belong to the Token Service. |
| **Approval Verifier** | Power to show an approver one request and collect a signature for another. | Entry-mode codes bind high-value approvals to the Token Service's own independent notice. Payment uses the browser's Secure Payment Confirmation where available. Can unlock only a request that policy already held, once. **Compare-mode approvals remain exposed** — the floor requires entry mode for financial and destructive calls. |
| **Key manager** | The roots: ability to certify signing keys and unwrap tenant keys. | A validated hardware module (FIPS 140-3 Level 3), non-exportable keys, one identity per key, a custodian quorum (3 of 5), and double logging with alerts on unexpected use. |
| **Revocation service** | Power to withhold kills or issue false ones. | Entries are signed with keys held for it alone. Withheld heartbeats make nodes stale (which restricts, via the degradation ladder). The mint-time check is an independent path. Lifting an entry needs two people. |
| **Administration** (controller, Registry, policy admin point) | Ability to push configuration. | Bundles are signed with keys it does not hold. Rollback is refused. The platform floor needs two signers. Registry grants are signed by security reviewers and verified by the Engine, which refuses an older grant version. It never sees traffic. |
| **Scanner / CI** | Ability to submit AgentBOMs and findings. | AgentBOM signatures are checked against pinned roots, per namespace, with the source repository pinned. Findings only propose, and automation has a budget (3 auto-holds in 10 min, 5% of backends/hour). |
| **A tenant** | Its own namespace. | Namespace-scoped policy, per-tenant budgets/caches/taint/keys/vault entries, platform forbid policies. |
| **An administrator** | The admin API. | Phishing-resistant sign-in, separate roles, two people for anything that widens access, receipts in object-lock storage under another administrative domain. |

---

## Two Failures at Once

The pairing that matters most: **a hijacked agent behind a compromised enforcement point.**

### What Still Holds

- A destructive tool needs a delegation token that carries an approval, which the **Token Service verifies for itself** and the backend can check independently.
- The node can obtain tokens **only for the namespaces, actors, and audiences assigned to it**, and on high-assurance routes only with the agent's own cryptographic proof.
- The **mint log**, which the node cannot alter, records every token it obtained. Reconciliation detects unexplained mints.

### What Does Not Hold

Any check that the node alone performs. A call that policy would have held or refused on that node can pass until the node is noticed.

### How the Node Is Noticed

- **Mint-log reconciliation** — a token with no matching decision receipt raises an alert
- **Node attestation** — the node's SVID and audit key are bound to its image digest; a changed image loses its identity
- **Checkpoint lag** — a checkpoint that arrives more than 30 s late at the Audit Ledger triggers an alert

### Containment

The [node compromise runbook](deployment.md#runbooks) targets containment in 5 minutes (SVID and audit key revoked, node drained) and state re-signing in 15 minutes per tenant. Trees the node served count as tainted until re-signed. Trees it could have renewed in the last 15 minutes are killed.

A compromised Token Service is **not contained at all, only detected**, which is why it runs apart from traffic with its root keys in the key manager.

---

## Specific Attack Mitigations

| Attack | How It Is Closed | Reference |
|--------|-----------------|-----------|
| **Stolen delegation token replay** | Token is bound to its sender's key (`cnf` claim). Only the designated audience can exchange it. | [Delegation](architecture.md#identity-and-delegation) |
| **Enforcement point replays agent's proof** | High-assurance proof is bound to one request: target, body, the token presented with it, time, and nonce. | [Delegation](architecture.md#identity-and-delegation) |
| **Hop budget bypass via protocol alternation** | A hop is spent by what the callee *is* (agent, tool, model), never by how it is reached (MCP, A2A, HTTP). | [Delegation](architecture.md#identity-and-delegation) |
| **Parser differential** (backend parses differently from Engine) | The enforcement point forwards the canonical form that the Engine evaluated. | [Architecture](architecture.md#tool-mcp-and-a2a-mediation) |
| **Tool description/instruction change after approval** | The pin covers each field. The gateway serves the approved text, not the server's current text. | [Architecture](architecture.md#tool-mcp-and-a2a-mediation) |
| **Tool action class spoofing** (server marks destructive tool as read-only) | Policy reads the action class approved in the Registry, never the server's hint. | [Policy Guide](policy-guide.md) |
| **Approval display attack** (show one request, sign another) | The approval signs a digest of the stored request, which runs byte-for-byte. Code-entry mode binds the signature to the Token Service's independent notice display. | [Architecture](architecture.md#human-approval) |
| **State change between approval and dispatch** | The preview is part of the signed digest and is checked again at dispatch. A backend enforcing expected-preview-digest fails a write whose target changed. Where it doesn't, the signing page discloses the gap. | [Architecture](architecture.md#human-approval) |
| **Approval flood** (fatigue approvers into rubber-stamping) | Rate limits, lanes, duplicate suppression, rotas, the pressure alert, and drills that measure false-accept rate. | [Architecture](architecture.md#human-approval) |
| **Split transfer** (stay under per-txn approval limit) | Cumulative limits per user, agent, and time window, never multiplied across clusters. | [Policy Guide](policy-guide.md) |
| **Taint laundering** (via memory, new session, second agent) | Taint follows memory partitions and the workload's declared state. A root a workload starts is linked to the trees it serves. | [Data Protection](spec/architecture.md#data-protection) |
| **Trusted value impersonation** (untrusted value matches a trusted one) | Short and low-entropy values and schema literals never inherit trust. | [Architecture](architecture.md#inspection-pipeline) |
| **Injection via user paste** | Input-method metadata, demotion to Zone 3 per route, and a flag for the approver. **A residual remains** — pasted text counts as the user's words unless a route demotes it. | [Architecture](architecture.md#inspection-pipeline) |
| **Spotlighting marker forgery** | Markers derive from a per-tree seed. Marker-shaped text is stripped. | [Architecture](architecture.md#inspection-pipeline) |
| **Reversible token exfiltration** | A reversible token is restored only toward a destination cleared for that data class and that user. | [Data Protection](spec/architecture.md#data-protection) |
| **A2A webhook exfiltration** | Push notifications are off by default and count as an external sink (requires approval). | [Architecture](architecture.md#tool-mcp-and-a2a-mediation) |
| **Hosted tool bypass** (model calls a provider tool no enforcement point sees) | Unregistered hosted tools are stripped from the request. A response that used one is treated as untrusted. | [Architecture](architecture.md#tool-mcp-and-a2a-mediation) |
| **Shell command obfuscation** | The command rules are advice. The sandbox is the boundary — egress-deny, no ambient credentials. | [Sandboxed Execution](spec/architecture.md#sandboxed-execution) |
| **Connection/credential sharing** between users in an unmodified server | One call at a time behind the proxy shim. Connection pool flushed between calls. | [Sandboxed Execution](spec/architecture.md#sandboxed-execution) |
| **Revocation service DoS** | Two delivery paths (push + pull), reserved capacity, the degradation ladder, and partition mode. | [Deployment](deployment.md#revocation-freshness-and-the-degradation-ladder) |
| **Clock manipulation** (stretch token or approval lifetime) | Authenticated time (RFC 8915), checked against the signed heartbeat. Beyond 500 ms of skew the node is marked stale and the degradation ladder applies. | [Deployment](deployment.md#revocation-freshness-and-the-degradation-ladder) |
| **State store write** (clear taint, raise budget) | The authoritative watermark is in the Token Service. Node records are signed, and only the Token Service can write permissive state. Any enrolled node can raise taint or consume a budget; none can lower them. | [Architecture](architecture.md#key-management) |
| **Look-alike repository build** | Provenance must name the pinned source repository and the pinned builder. An independent rebuild must match. | [Build and Release Integrity](spec/architecture.md#build-and-release-integrity) |
| **Policy probing** (map rules via denial patterns) | Callers get a generic reason. The detail stays in the receipt. A burst of denials raises an alert. | [Architecture](architecture.md#the-eight-gate-request-lifecycle) |
| **Protocol downgrade** | Each route lists the revisions and transports it accepts. Nothing falls back silently. Every downgrade is logged. | [Architecture](architecture.md) |

---

## OWASP Top 10 for Agentic Applications (2026)

| Risk | Main Controls | Residual Risk |
|------|--------------|---------------|
| **ASI01 — Agent goal hijack** | Policy outside the model, data zones, spotlighting, fast and deep inspection paths, taint rules. | A hijacked agent can still use what it is allowed without approval, including in-scope additive writes. Pasted text counts as the user's words unless a route demotes it. |
| **ASI02 — Tool misuse and exploitation** | Policy and argument rules, argument provenance, record-level ownership checks, action classes, approval, budgets, and credentials bound to one operation. | Harm inside the allowed arguments. A call whose outcome is unknown until it is resolved. |
| **ASI03 — Identity and privilege abuse** | SVIDs bound to image and instance, key-bound tokens, narrowing at every hop, high-assurance proof, the vault. | A compromised workload acts as itself until revoked. A compromised enforcement point holds its trees for up to 15 minutes (default mode). A credential a cloud provider has already issued stays valid there until it expires. |
| **ASI04 — Agentic supply chain vulnerabilities** | AgentBOM admission with pinned sources, tool/instruction/prompt pins, skill scanning, image signatures, sandboxing. | A harmful tool that a human approved. A server that changes behaviour without changing its definition. A hosted server whose build cannot be attested. |
| **ASI05 — Unexpected code execution** | Sandboxed MCP servers, the code-execution action class, egress enforcement, no interpreter inside an enforcement point. | A sandbox escape. A local shell under a coding agent that always fails open. A high-impact tool with no operation template, where the binding stops at the server. |
| **ASI06 — Memory and context poisoning** | The memory guard, owner and trust partitions, provenance, expiry, taint that follows memory, skills verified at load. | Stores TatarusGate does not mediate. Memory held inside the agent process outside middleware mode. |
| **ASI07 — Insecure inter-agent communication** | Mutual TLS, signed Agent Cards, per-operation authorization, hop semantics by callee kind, message signatures on partner routes. | A partner compromised inside its own estate. |
| **ASI08 — Cascading failures** | Hop budget, cost budgets, a call budget per tree (200 default), bulkheads, the degradation ladder, admission control. | An outage when a shared fail-closed dependency is lost beyond its tolerance. |
| **ASI09 — Human-agent trust exploitation** | Approval of raw arguments on a dedicated origin, an independent notice, code-entry mode, rate limits, drills. | A human who approves a harmful request that was shown accurately. A lying signing page for approvals in compare mode. |
| **ASI10 — Rogue agents** | A named owner and an expiry for every agent, behaviour detection, the kill switch, discovery scans. | Agents that never touch an enforcement point, until discovery. Work that a backend accepted before the kill. |

The specification's control matrix is not yet published in this repository. [Compliance](compliance.md) names the evidence an auditor can ask for under each risk and maps to NIST SP 800-53.

---

## The supply chain of agency

An agent's behaviour is shaped by three supply chains. Any of them can be compromised independently.

| Layer | Attack surface | What TatarusGate enforces |
|-------|---------------|---------------------------|
| **Data** — training, fine-tuning, RAG corpora, memory files | Poisoned documents implant backdoors or steer agent behaviour. A small number of poisoned RAG documents is sufficient. | Data zones classify every input by origin. Zone 3 content is spotlighted and tainted. Taint propagates through the delegation tree and never clears. Memory reads and writes pass a memory guard with provenance, scope, and expiry enforcement. |
| **Models** — weights, serialization, metadata | Unsafe formats like `pickle` execute code on load. Model metadata exploits can compromise the host. | AgentBOM-based admission with signed provenance. Model digests are pinned. The [specification](spec/architecture.md#build-and-release-integrity) requires SafeTensors for local models. |
| **Tools & registries** — MCP servers, A2A agents, plugins, package registries | "Rug pull" updates change tool behaviour after approval. Slopsquatting registers packages that LLMs hallucinate. Tool descriptions carry hidden instructions that agents trust implicitly. | Tool definitions pinned by digest (RFC 8785 JCS). Two-reviewer grants. Schema validation at admission. Version-pinned with hash verification. Runtime monitoring detects definition drift. Server instructions are pinned — the gateway serves the approved text, not the server's current text. |

Real-world incidents that informed this design:

| Incident | What happened | What it shows |
|----------|--------------|---------------|
| **Clinejection (Feb 2026)** | A prompt injection in a GitHub issue caused an AI triage bot to leak release credentials, leading to a compromised npm package — with the payload being another AI agent. | A prompt injection can cascade into a full supply-chain compromise. Triage agents must be isolated from publish credentials. |
| **LiteLLM (Mar 2026)** | A compromised CI scanner leaked the project's PyPI publishing token. Malicious versions carried a credential stealer. | A scanner is part of the supply chain. Long-lived publishing credentials are a single point of failure. |
| **LiteLLM (Oct 2026)** | A credential stealer was published to PyPI and container registries for two hours. The source tag was clean. | A release can be malicious while the source is clean. Admission must check *where* an artifact was built from, not just who signed it. |
| **Amazon Q extension (Jul 2025)** | A compromised VS Code extension for Amazon Q exposed user credentials and session tokens. | IDE agent extensions are part of the agent supply chain and require the same admission controls as server-side tools. |
| **mcp-remote RCE (CVE-2025-6514)** | A remote code execution vulnerability in a widely-used MCP transport library. | MCP servers inherit the full attack surface of their dependencies. Schema pinning alone is insufficient without dependency governance. |

> An organization that cannot answer "how would we detect and limit the impact of a compromised component in this agent's supply chain?" should mandate a signed [AgentBOM](https://github.com/aisecnomad/Nexus-Symbiote) for every production agent. The [EU AI Act](compliance.md), [NIST AI RMF](compliance.md), and [OWASP Agentic Top 10](compliance.md) are converging on this requirement.

---

## What TatarusGate Does Not Solve

| Gap | Why |
|-----|-----|
| **Manipulation of the model itself** | TatarusGate controls the boundary around the model. It cannot change the model's weights, training, or internal reasoning. Prompt injection defence is probabilistic — the deterministic controls (policy, approval, delegation) catch what inspection misses. |
| **Covert channels inside output that policy allows** | If policy permits an agent to write to a destination, the content of that write is bounded by inspection but not eliminated as a channel. Steganographic exfiltration in allowed output is not detected. |
| **Traffic that never reaches an enforcement point** | An agent that bypasses the gateway — through a misconfigured network policy, a local tool that doesn't go through middleware, or a SaaS grant that the discovery scanner hasn't found — is outside TatarusGate's control until discovered. Network policy and discovery scans reduce the gap; they do not close it. |

---

*This document covers the security model as designed. For deployment-specific controls, see [Deployment Guide](deployment.md). For compliance mappings and evidence, see [Compliance](compliance.md).*
