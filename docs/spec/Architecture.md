# TatarusGate — AI Agent Gateway Architecture Specification

TatarusGate is a security gateway for AI agents. It sits between agents and everything they reach: models, tools, other agents and persistent memory.

It decides each action with deterministic rules that run outside the model, and it keeps a signed, hash-chained record of every decision.

It is for platform and security teams that must let autonomous agents act in production. A hijacked or misbehaving agent must not execute arbitrary code, write to production data, or move sensitive data or money outside explicit policy and, where policy demands it, a human's cryptographic approval.

The design rests on one premise. No model reliably separates data from instructions against an adaptive attacker, so the security boundary cannot live inside the model.

The guarantees below hold for traffic that crosses an enforcement point on a configured route, in a deployment that meets the conditions this document states: egress from governed workloads is denied by default, credentials come only from the vault, and the acceptance tests in the Control matrix tab pass for the release in use. Traffic that never reaches an enforcement point is outside them. Finding it is the discovery scanner's job.

<table>
<colgroup>
<col style="width: 21%" />
<col style="width: 52%" />
<col style="width: 26%" />
</colgroup>
<thead>
<tr class="header">
<th>Guarantee</th>
<th>Mechanism</th>
<th>Bound</th>
</tr>
</thead>
<tbody>
<tr class="odd">
<td>A hijacked agent cannot exceed policy</td>
<td>Cedar policy evaluated outside the model, with a platform floor that team policy cannot weaken</td>
<td>Any evaluation error is a deny</td>
</tr>
<tr class="even">
<td>Authority only narrows</td>
<td>A new single-audience, key-bound token at every hop</td>
<td>Token lifetime of 60 s at most</td>
</tr>
<tr class="odd">
<td>Untrusted content cannot instruct</td>
<td>Data zones, spotlighting, taint rules, and inspection that can only restrict</td>
<td>Fast path under 100 ms</td>
</tr>
<tr class="even">
<td>A human approves what policy holds</td>
<td>WebAuthn signature over a digest of the exact request, on a display the approval broker cannot alter</td>
<td>Single use, challenge fresh for 5 minutes</td>
</tr>
<tr class="odd">
<td>Anything can be stopped</td>
<td>Kill switch pushed to gateways and checked again at every token mint</td>
<td>Under 1 s p99 in the cluster, 5 s across clusters with the global tier, 60 s worst case</td>
</tr>
<tr class="even">
<td>Everything can be proved</td>
<td><p>A signed receipt per decision.</p>
<p>A high-impact action has a durable intent before dispatch and a recorded outcome after it</p></td>
<td>No record, no action</td>
</tr>
</tbody>
</table>

## Architecture principles

Ten principles decide every design choice below. The first eight come from the baseline. The last two were implicit there and are stated because the first two reviews both leaned on them.

1.  **One engine, four kinds of enforcement point.** The same signed policy runs behind a gateway, a sidecar, framework middleware and tool hooks for coding agents. The gateway is a thin fork of agentgateway, an open-source Rust proxy for agent traffic, or an unmodified Envoy. High-impact actions on remote targets must cross a gateway or a boundary sidecar.

2.  **Rules decide, and models only advise.** Cedar policy gates code execution, payments and production data. Only a Cedar permit can allow an action. Classifiers, the auditor model and an external OPA advisor can restrict an action, raise taint or require approval. They can never grant one.

3.  **Authority only narrows.** Every hop exchanges its token for a new one that names one target, carries no more scope, lives 60 seconds at most and is bound to the caller's key. The human stays in the sub claim and each agent is added to the act claim. On high-impact routes the agent proves possession of its own key on each request.

4.  **Inspection in three layers of rising cost.** Spotlighting marks Zone 3 content on every model request that carries it, without breaking prompt caches. A fast path of open classifiers screens every inspected message. A deep path with an auditor model runs only when the risk router asks for it.

5.  **Every input carries a data zone.** Content is labelled by its source when it enters a model's context. Zone 1 is pinned system prompts, verified internal documents and pinned tool, prompt and skill definitions. Zone 2 is the authenticated user's prompts and approved internal agents and tools. Zone 3 is everything else. Only Zones 1 and 2 may instruct.

6.  **Data is controlled by where it may go.** Processing domains, information barriers and taint tracking decide the flow. Detection only supplies the labels. Taint is scoped to the transaction tree and the workload instance, so one user's untrusted read never taints another user's work.

7.  **Nothing runs unapproved.** Tools, agents, models, prompts and skills are admitted from a signed bill of materials or a two-person-signed remote profile. They are pinned by digest to what reviewers approved and isolated when they execute.

8.  **Everything can be stopped and proved.** A kill reaches every connected gateway in its cluster in under 1 second at the 99th percentile and every other cluster within 5 seconds. Token lifetime bounds any delegated call at 60 seconds even if the message is lost. Every decision leaves a signed receipt.

9.  **State fails safe.** Restrictive state is believed from any writer. Permissive state is believed only from an authority. A missing taint record counts as tainted, a counter can only rise, and a stale freshness timestamp stops high-impact work.

10. **Failure is declared, bounded and never disguised.** Every remote dependency has a deadline, a declared behaviour on a miss and an availability budget. A policy refusal returns 403. A dependency failure returns 503. Neither is ever reported as the other, and any policy evaluation error is a deny.

## Product capabilities 

| \#  | Capability                                                 | How TatarusGate delivers it                                                                                                                                                     | Core (MIT)                                                                                                          | Enterprise adds                                                                                                                             |
|-----|------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------|
| 1   | System-prompt spotlighting                                 | Labels every input with its data zone, marks Zone 3 content with cache-stable markers and adds matching rules to the system prompt                                              | All of it                                                                                                           | Nothing                                                                                                                                     |
| 2   | Open-source classifiers on a fast path, under 50 to 100 ms | Open-weight classifiers and local pattern detectors screen inspected messages for injected instructions, personal data, secrets and unsafe code. Verdicts are cached by content | All of it                                                                                                           | Commercial and custom classifier connectors                                                                                                 |
| 3   | Alignment auditor on a deep path, with data zones          | An auditor model from a different family checks a proposed action against the user's verified goal, enterprise policy and the zone of everything the agent read                 | Open-weight auditor                                                                                                 | Customer-supplied auditor model                                                                                                             |
| 4   | Policy rules for high-impact actions                       | A Cedar platform floor and team policy in Cedar or JSON gate code execution, payments and production data. An external OPA advisor may restrict further                         | All of it, including floor proofs and the OPA advisor                                                               | Custom entitlement webhooks                                                                                                                 |
| 5   | Routing between fast path and deep path                    | A risk router sends inspected traffic through the fast path and only risky actions to the deep path, with capacity reserved per reason and per tenant                           | All of it                                                                                                           | Nothing                                                                                                                                     |
| 6   | Multimodal: text, image, audio, video                      | Conversion workers run OCR, transcription and frame sampling in the request's processing domain. Converted content keeps its source's zone                                      | All four modalities                                                                                                 | Enterprise vision-language judges                                                                                                           |
| 7   | Data loss prevention for personal data and MNPI            | Personal data is detected and labelled, redacted or tokenised by route. MNPI is caught by label, restricted list and information barrier                                        | Local pattern and named-entity detection, redaction, label-and-taint, secret blocking                               | Reversible format-preserving tokenisation, cloud DLP adapters, processing-domain matrices, MNPI lists, barriers and watch-list surveillance |
| 8   | OpenTelemetry, W3C trace context and signed receipts       | One trace across LLM, MCP and A2A hops, and a signed, hash-chained receipt per decision                                                                                         | Tracing, signed receipts, the synchronous receipt log, reconciliation against the mint log and the dispatch intents | Merkle-countersigned Audit Ledger in object-lock storage, OCSF export, 400-day search index                                                 |
| 9   | SPIFFE/SPIRE, STS and Entra identity                       | Workload identity resolves to one principal per agent, bound to the image digest and the pod instance                                                                           | SPIFFE/SPIRE mTLS 1.3 and standard OIDC                                                                             | Entra Agent ID, Okta, Ping, AWS and Google Cloud STS federation adapters                                                                    |
| 10  | RFC 8693 on-behalf-of, OAuth 2.1 and OIDC                  | The Token Service exchanges a token at every hop and brokers third-party credentials that agents never read                                                                     | Token Service, high-assurance proof, call handles, external vault adapters, native Token Vault                      | HSM-backed multi-tenant vault federation                                                                                                    |
| 11  | Envoy and agentgateway                                     | Two open-source data planes: a thin agentgateway fork, and unmodified Envoy through its external authorization and processing filters                                           | Both                                                                                                                | Nothing                                                                                                                                     |
| 12  | Four deployment modes                                      | One engine behind a gateway, a sidecar, framework middleware and coding-agent hooks                                                                                             | All four modes and the signed offline workstation profile                                                           | Managed hook fleet, device-management sync, coverage reconciliation                                                                         |
| 13  | Persistent memory: procedural, episodic, semantic          | Skills and rule files are scanned, signed and pinned. Memory reads and writes pass a memory guard with separate curated and scratchpad partitions                               | All of it                                                                                                           | Data-subject erasure orchestrator                                                                                                           |
| n/a | Operations                                                 | Kill switch, administration and builds                                                                                                                                          | Revocation within a cluster. Two-person rules, enforced by signature                                                | Multi-cluster revocation through the global tier, a two-person administration console, the FIPS Linux build                                 |

## Architecture at a glance

Whatever the enforcement point, the same Engine decides. It applies deterministic policy, inspects content on the fast path and sends only risky actions to the deep path.

Four groups of components do the work. Enforcement points intercept traffic. The Engine beside each one decides locally. Trust and inspection services answer within strict deadlines. Administration ships signed policy and collects receipts, and a separate Revocation service distributes the revocation list. Neither administration nor the ledger is on the request path.

<img src="media/image1.png" style="width:6in;height:5.77678in" alt="System overview · the enforcement node, the services it calls, and what stays off the request path" />

System overview · the enforcement node, the services it calls, and what stays off the request path

Read it from the top. A call enters at an enforcement point, the Engine beside it decides, and only then does the call go on. The shaded components shape that decision in advance, through signed policy and the revocation list, and are never called while it is being made.

### Terms

| Term                   | Meaning                                                                                                                                                                                                                                                    |
|------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| MCP                    | The Model Context Protocol, which agents use to call tools and read resources. Revisions 2025-06-18, 2025-11-25 and the stateless 2026-07-28 are supported                                                                                                 |
| A2A, Agent Card        | The Agent2Agent protocol, which agents use to call each other. An Agent Card is the JSON document in which an A2A agent describes itself                                                                                                                   |
| Capability Card        | The sanction record that the Registry exports so the discovery scanner can compare what it finds against what is approved. It is not an Agent Card                                                                                                         |
| SPIFFE, SPIRE, SVID    | SPIFFE is an open standard for workload identity. SPIRE issues it. An SVID is the short-lived certificate (X.509-SVID) or token (JWT-SVID) that proves a workload's SPIFFE ID                                                                              |
| IdP                    | The enterprise identity provider, where users sign in                                                                                                                                                                                                      |
| STS                    | A security token service, which exchanges one credential for another                                                                                                                                                                                       |
| DPoP                   | A way to bind a token to a key the client holds (RFC 9449)                                                                                                                                                                                                 |
| Cedar, Rego, CEL       | Three policy languages. Cedar is the language of the platform floor and of team policy. Rego is the language of Open Policy Agent (OPA), supported as an external advisor. CEL is the Common Expression Language, used for coarse route rules in the proxy |
| Enforcement point, PEP | Whatever stops or forwards a request: the proxy in gateway and sidecar modes, the adapter in middleware mode, the hook in tool-hook mode                                                                                                                   |
| Engine                 | The decision process beside each enforcement point                                                                                                                                                                                                         |
| Node                   | One enforcement point with its Engine                                                                                                                                                                                                                      |
| Boundary, cooperative  | A boundary mode cannot be bypassed by the agent: a gateway, or a sidecar that meets the three conditions under Enforcement modes. Every other mode is cooperative and its receipts are marked lower assurance                                              |
| Delegation tree, txn   | Every token that descends from one request at entry. The txn claim identifies the tree                                                                                                                                                                     |
| High-impact action     | A call in one of the action classes that policy gates: code execution, financial transaction, production filesystem, production database or external sink                                                                                                  |
| Data zone              | The trust label on content, set from its source. Zone 1 and Zone 2 may instruct. Zone 3 may not                                                                                                                                                            |
| Processing domain      | Where a class of data may be processed: provider, region, geography at rest and the side of an information barrier                                                                                                                                         |
| Taint                  | Monotonic flags on a delegation tree that record what it has taken in: untrusted content, sensitive data, every data class and compartment read, and the barrier side                                                                                      |
| State isolation        | The declared way a workload keeps state between requests. It decides how far taint, budgets and kills spread                                                                                                                                               |
| MNPI                   | Material non-public information                                                                                                                                                                                                                            |
| AgentBOM               | An agent bill of materials: a CycloneDX 1.7 document inside a signed attestation that lists an agent's models, MCP servers, tools, skills and prompts with their digests                                                                                   |
| H                      | The SHA-256 digest of the canonical request that a human approves, including the preview digest and a ticket nonce                                                                                                                                         |
| Approval ticket        | The stored record of a held request, identified by approval_ticket_id                                                                                                                                                                                      |
| Receipt                | The signed, hash-chained record of one decision                                                                                                                                                                                                            |
| Receipt WAL            | The regional write-ahead log that makes the record of a high-impact action durable before the action is dispatched: its intent before, its outcome after                                                                                                   |
| Freshness timestamp    | A statement signed every second by the Revocation service. A node that holds only an old one stops high-impact work                                                                                                                                        |
| Key manager            | The hardware-backed service that holds every long-lived key                                                                                                                                                                                                |
| xDS                    | The configuration protocol that Envoy defined and that the controller uses to push configuration to proxies                                                                                                                                                |
| OCSF                   | The Open Cybersecurity Schema Framework, a common format for security events                                                                                                                                                                               |
| WIMSE                  | The IETF working group on workload identity in multi-system environments                                                                                                                                                                                   |
| The mesh               | The Kubernetes clusters whose workloads hold SPIRE-issued identities and reach everything else through an enforcement point                                                                                                                                |
| Upstream               | The unforked agentgateway project                                                                                                                                                                                                                          |

"The gateway" is shorthand for TatarusGate acting at an enforcement point. Where a statement holds only in gateway mode, the text says so.

## Scope

TatarusGate is the single enforcement and evidence point for agent traffic in one organisation's estate. It limits what a hijacked or misbehaving agent can do. It does not make the model itself resistant to manipulation.

### In scope

- Mediate LLM inference (/v1), MCP tool, prompt and resource calls (/mcp/\<name\>), A2A messages (/a2a/\<name\>) and memory operations: inbound, between services and outbound.

- Enforce at four kinds of point with one Engine: a gateway (the agentgateway fork or Envoy), a sidecar, framework middleware and coding-agent tool hooks.

- Authenticate every caller as a workload, or as a workload acting for a named human, with identities from SPIRE, OIDC, cloud token services or Microsoft Entra. Production routes accept no anonymous access and no static API keys.

- Issue a narrowing, key-bound delegation token at each hop. Broker third-party credentials through an external vault or the native Token Vault, so agents never read them.

- Decide every tool call, resource read and agent message with deterministic Cedar policy, and pause high-impact actions for a human's WebAuthn approval.

- Inspect text, images, audio and video in both directions with spotlighting, a fast path of open classifiers and a deep path with an auditor model.

- Label every input with its data zone, protect personal data and MNPI, keep data inside its processing domain, and track taint without spreading it between users.

- Guard persistent memory: skills and rule files as supply-chain components, and episodic and semantic memory on every read and write.

- Admit only components that carry a signed AgentBOM or a two-person-signed remote profile, pin what was approved, and run MCP servers in isolation.

- Write a signed receipt for every decision, trace across every hop, and stop a whole delegation tree on demand or when the IdP ends the user's session.

### Not in scope

- **An agent framework or orchestrator.** Agents are built elsewhere and call through TatarusGate.

- **An identity provider or a SPIFFE authority.** TatarusGate consumes the enterprise IdP and SPIRE. It never issues workload identities.

- **A model server.** Inference pools and cloud providers are targets it routes to.

- **A memory store, vector database or knowledge graph.** It guards the ones an organisation already runs.

- **A judge of what counts as MNPI.** Compliance supplies the lists, labels and barriers. TatarusGate enforces them.

- **Endpoint protection.** Tool hooks govern a coding agent and the repository files that can execute code. They do not stop other software on the same machine.

- **A general API gateway.** Traffic that is not agent traffic belongs on an ordinary API gateway.

- **Protection for traffic that bypasses it.** Network default-deny closes bypasses inside the mesh. The discovery scanner finds the ones outside it.

- **A compliance certificate.** The FIPS build links a validated cryptographic module. The product itself is not a validated product, and no SOC 2 or ISO 27001 certification is claimed.

## Components

TatarusGate is one decision engine, four kinds of enforcement point, a small set of trust services and an administration plane. The table lists them from the request path outwards.

| Component                         | What it does                                                                                                                                                                                                                                               | Where it runs                                                                                | On the request path                                 | Origin                                    |
|-----------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------|-----------------------------------------------------|-------------------------------------------|
| Policy Enforcement Point (PEP)    | Terminates connections, authenticates the caller, verifies tokens and proofs, checks the in-memory revocation set, reserves budgets, enforces size limits, re-validates open streams, routes, and calls the Engine                                         | The agentgateway fork, Envoy, a sidecar, a middleware adapter or a tool hook                 | Yes                                                 | Thin fork. Envoy unmodified. New adapters |
| Engine                            | Canonicalises requests, checks pins, evaluates the Cedar floor and team policy, tracks taint and argument provenance, applies spotlighting, routes to the fast and deep paths, registers approval tickets, signs receipts                                  | A process beside each enforcement point, on a local Unix socket with a peer-credential check | Yes, locally                                        | New                                       |
| Fast-path service                 | Runs the classifiers, the pattern and named-entity detectors, the secret scanner and the conversion workers, behind a content-addressed verdict cache                                                                                                      | A GPU or CPU pool in each cluster, inside that cluster's processing domain                   | When uncached content is inspected                  | New, on open models                       |
| Deep-path service                 | Runs the auditor model                                                                                                                                                                                                                                     | Model serving inside each processing domain                                                  | Only when the router sends a request                | New                                       |
| Token Service                     | Mints delegation tokens and call handles. Holds transaction records and the authoritative taint watermark. Stores approval tickets, verifies approval signatures and sends approval notices. Ingests IdP session revocations and brokers cloud credentials | Trust service, three replicas or more                                                        | On every token exchange                             | New                                       |
| Approval Verifier                 | Serves the minimal signing page on the WebAuthn relying-party origin and runs the signing ceremony. Reads tickets from the Token Service                                                                                                                   | Small trust service with its own identity and origin                                         | Only for approval-gated calls                       | New, from the review remediation          |
| Approval Broker                   | Routes tickets to approvers and groups, and runs queues, rota and reminders. Links to the signing page. Never handles a signature                                                                                                                          | Trust service                                                                                | Only for approval-gated calls                       | New                                       |
| Vault adapters and Token Vault    | Release a short-lived third-party credential at egress against a valid token or call handle                                                                                                                                                                | Trust service in front of an external vault or the native store                              | At credentialed egress                              | Adapters first. Native store in Phase 4   |
| Relationship store                | Answers record-level relationship and task-scope checks                                                                                                                                                                                                    | OpenFGA                                                                                      | Optional per route, 50 ms deadline                  | External                                  |
| External policy advisor           | Lets a team's existing OPA estate add denials or approval requirements                                                                                                                                                                                     | The customer's OPA, beside the Engine or in the cluster                                      | Optional per policy scope, 5 to 50 ms deadline      | External                                  |
| Receipt WAL                       | Makes the dispatch intent of a high-impact call durable before the call is sent, and records its outcome after                                                                                                                                             | A replicated log in each region                                                              | High-impact calls, approved actions and token mints | New                                       |
| Revocation                        | Keeps the signed, numbered revocation list. Signs a freshness timestamp every second. Pushes to gateways and serves the nodes that pull. A global tier links clusters                                                                                      | Its own replicated service in each cluster, apart from the controller, plus the global tier  | No. Each node holds the list in memory              | New                                       |
| Policy Administration Point (PAP) | Authors, lints, proves, shadow-tests and distributes policy bundles. Signers sign with keys that administration does not hold                                                                                                                              | Administration                                                                               | No                                                  | New                                       |
| Controller and Registry           | Reconcile configuration, verify AgentBOMs and remote profiles, hold approved entries with their pins and reviewer-signed grants, and export Capability Cards                                                                                               | Administration: the upstream Go controller, extended                                         | No                                                  | Fork                                      |
| Audit Ledger                      | Enrols node audit keys, verifies receipt chains and dispatch intents, reconciles receipts against the mint log and the intents, and in Enterprise countersigns Merkle checkpoints into object-lock storage and exports OCSF                                | Administration                                                                               | No                                                  | New                                       |
| Key manager                       | Holds every long-lived key, certifies the short-lived signing keys and wraps data keys                                                                                                                                                                     | A hardware-backed service across sites                                                       | No. It is never called per request                  | External                                  |
| Sandbox profile and shim          | Isolates MCP servers in Kata or gVisor pods. The shim attaches the per-call handle to outbound requests                                                                                                                                                    | Kubernetes runtime classes and a sidecar in the sandbox pod                                  | On sandboxed MCP calls                              | New                                       |

Five properties follow from this layout.

1.  **Three failure tiers.** Checks inside the proxy have nothing separate that can fail. The Engine fails only when its pod fails. Every remote service has a deadline and a declared behaviour when it misses it.

2.  **Keys live in few places.** Long-lived keys exist only in the key manager. Trust services hold short-lived signing keys that it certifies. Each enforcement point holds one ephemeral audit key, enrolled at start-up against its SVID, which also signs the security state that node writes. Gateways and boundary sidecars receive two derived symmetric keys, scoped to the node or pool and to a 24-hour epoch: one hashes receipt arguments and one seals legacy MCP session IDs and continuation state. No tenant-wide symmetric key reaches an enforcement point. Middleware, hook daemons and cooperative sidecars hold neither derived key. Inspection services hold no credentials, and sandboxes are treated as hostile.

3.  **The key manager is never on the request path.** Signing uses in-memory keys valid for 12 hours, and data keys are cached wrapped. A key-manager outage delays rotation and cold starts. It does not stop a request.

4.  **Administration can be down without failing a request.** Configuration changes wait. Revocation is the exception: a node whose newest signed timestamp is older than its limit refuses high-impact calls and new delegations. The limit is 5 seconds on a gateway and longer in the other modes.

5.  **No single trust service can approve alone.** The broker routes but cannot obtain a signature. The verifier displays and collects but cannot mint. The Token Service mints only against a signature it verifies itself.

## Enforcement modes

Four modes run the same Engine, but only two of them are boundaries. A gateway and a boundary sidecar cannot be bypassed by the agent. Middleware and tool hooks can, so they advise and record.

| Mode       | Where it sits                                                                              | What it sees                                                                                | Can the agent bypass it?                                                                   | Use it for                                                                  |
|------------|--------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| Gateway    | On the network: the agentgateway fork or Envoy at the edge, between services and at egress | All LLM, MCP, A2A and remote memory traffic routed through it                               | No, once egress is default-deny and credentials come only from the vault                   | Production agents. This is the reference mode                               |
| Sidecar    | A proxy and Engine in a container beside one agent                                         | That agent's inbound and outbound calls                                                     | No, when it is a boundary sidecar and network policy forces the agent's traffic through it | Virtual machines, batch jobs, other clusters, containerised coding agents   |
| Middleware | Inside the agent process, as a plug-in to the orchestration framework                      | Model calls, tool calls and memory operations, with the framework's full context            | Yes. Code in the same process can remove it                                                | Early adoption, memory held in process, stores reached with a native driver |
| Tool hooks | The coding agent's own pre-tool and post-tool hooks, on developer machines and CI runners  | Shell commands, file reads and edits, repository configuration, local MCP calls and prompts | Yes, unless device management locks the hooks and the OS sandbox confines the agent        | Coding agents in the IDE and in CI                                          |

**A sidecar is a boundary only under three conditions.** It has its own SPIFFE ID. It runs as an OS user the agent cannot become. And the pod can reach nothing useful except through it. Containers in a pod share one network namespace, so the third condition takes several measures together. Network policy limits the pod's egress to destinations that demand the sidecar's identity. The redirection rules are set before the agent starts, and the agent's container holds neither NET_ADMIN nor NET_RAW. The agent's container cannot reach the Workload API socket or the sidecar's admin listener. The namespace admits no privileged, host-network or host-path pod. External destinations are reached through the cluster's egress enforcement point, never straight from the pod. The Registry records which sidecars meet all three conditions, and the deployment record names the CNI that was tested to enforce the network policy. Any other sidecar is cooperative: it counts as middleware for high-impact targets, its receipts are marked lower assurance, and it receives no derived keys.

**High-impact actions on remote targets must cross a boundary mode.** A production database or a payment API is reachable only through a gateway or a boundary sidecar, whatever a middleware or a hook decided.

### What each mode can enforce

| Capability                      | Gateway and boundary sidecar                   | Middleware                                                                                        | Tool hooks                                                                                                                                      |
|---------------------------------|------------------------------------------------|---------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------|
| Spotlighting (1)                | On every model request they carry              | Yes, with zones from Registry grants and the adapter's labels for what the agent assembles itself | On tool output, where the agent lets a hook replace it. On model requests through the gateway that device management pins as the model endpoint |
| Fast path (2) and router (5)    | Yes                                            | Yes                                                                                               | Yes, inside the hook's time limit, and offline under the workstation profile                                                                    |
| Deep path (3)                   | Yes                                            | Yes                                                                                               | In the hook where the agent can wait. Otherwise at the gateway for calls that leave the machine, and an ask or a deny for local actions         |
| Policy rules (4)                | Yes. This is the boundary                      | Advisory                                                                                          | Decides local actions. Advisory for the rest                                                                                                    |
| Multimodal (6)                  | Yes                                            | Yes                                                                                               | Text only                                                                                                                                       |
| Personal data and MNPI (7)      | Yes                                            | Yes                                                                                               | On prompts, file reads and tool results                                                                                                         |
| Traces and receipts (8)         | Yes                                            | Yes, marked lower assurance                                                                       | Yes, marked lower assurance                                                                                                                     |
| Identity and delegation (9, 10) | Yes                                            | The agent's own identity. Tokens are minted only through a gateway or boundary sidecar            | The signed-in developer or the CI job                                                                                                           |
| Memory (13)                     | MCP memory servers and managed memory services | Memory held in the agent process, native-driver stores, and skills and rule files on disk         | Skills and rule files on disk                                                                                                                   |

### Gateway on the agentgateway fork

The fork does the first three gates inside the proxy and calls the Engine for the rest through upstream's MCP-native hook and its external-processing hook. Gates 1 and 2 use upstream's gateway-level phase, which runs before a route is chosen. Gate 3 runs after routing, because a route's rules cannot apply before the route is known.

### Gateway on Envoy

An unmodified Envoy 1.40 or later runs the same Engine and trust services through two standard filters.

- **Two servers.** An external authorization server does the token checks, the revocation lookup, rate limits, budgets and the route's CEL rules. An external processing server fronts the Engine for gates 4 to 8, on bodies and responses, because external authorization never sees a response.

- **Timeouts are set, not inherited.** Envoy's external processing filter waits 200 ms per message by default. The fast-path deadline is 250 ms and the deep path's inline deadline is 1,000 ms. A route's message timeout is therefore set above the sum of the deadlines one message can wait on, or the server uses full-duplex streamed mode, which has no message timeout.

- **The filter settings are part of the boundary.** Both filters fail closed. The body mode is buffered, or full-duplex streamed where the server holds the body until it has checked it. Plain streamed, partial and observability modes are never used. No route can switch a filter off. The processing server injects no credential on a stream whose settings are wrong, and a conformance check reads Envoy's live configuration and alerts on drift.

- **Delegation on plain Envoy.** Envoy has no token-exchange client. The external processing server calls the Token Service at gate 7 and replaces the Authorization header before the request is forwarded. Envoy's own configuration, not the processing server, removes the inbound Authorization header, and only the credential the processing server sets is forwarded, so a route whose processing filter is off or ignored forwards no Authorization header at all. Until that lands in Phase 2, plain Envoy serves LLM routes only.

- **What Envoy does not give.** Stream reset on revocation is best effort, so plain Envoy is supported in a release only when it also meets the Stream end figure under Measuring the kill. A2A support is confirmed in Phase 2.

- **Conformance is phased.** Phase 2 qualifies the fork and plain Envoy on every release. Phase 4 adds Envoy Gateway, Agent Router (the former Envoy AI Gateway) and Istio ambient waypoints. Their body modes and timeouts differ, so each has its own row in the conformance matrix. A data plane is listed as supported in a release only when its row passes for that release. The same recorded requests are replayed through every data plane, and any difference in a decision, a reason code or the forwarded bytes fails the row. A release ships on the data planes whose rows pass and on no other: on the fork alone if plain Envoy fails, on plain Envoy alone if the fork fails, and not at all if both fail. A test that gates a release and fails on one data plane fails that data plane's row.

### Framework middleware

- **The Engine is not in the agent's process.** The adapter calls an Engine in a sidecar container in the same pod, or in a local daemon on a virtual machine, over a local socket with a peer check.

- **Advisory by nature.** The adapter shares the agent's process, and some frameworks do not fire it for hosted tools or hand-offs.

- **A start-up handshake.** The adapter registers with its Engine when the agent starts. A gateway can then refuse traffic from an agent whose adapter has not registered.

- **Adapters are phased.** Phase 4 ships a universal boundary sidecar with an OpenTelemetry context bridge, which governs an agent in any language, and first-party adapters for LangGraph and the OpenAI Agents SDK. Adapters for Google ADK, CrewAI, AWS Strands, Pydantic AI and the Vercel AI SDK follow in Phase 5.

### Tool hooks for coding agents

- **One hook program, one contract.** The canonical contract is the pre-tool and post-tool JSON that Claude Code defined and most agents now copy. A table-driven translator covers each agent.

- **An administrator-owned daemon holds the Engine.** The hook reaches it over a local socket with a peer check. Policy arrives as signed bundles with a cached last good copy.

- **Each coding session is a delegation tree.** When a session starts, the daemon obtains a txn from the Token Service through a gateway, as the developer or the CI job. Local actions are checked, tainted and recorded under it, and a kill reaches the session at the next pull.

- **A hook answers allow, deny, ask or modify.** An ask hands the question to the coding agent's own permission prompt. It is not a signed approval. An ask becomes a deny in headless and CI runs.

- **A failed hook blocks the call where the agent allows that.** Phase 4 ships translators for Claude Code and Codex CLI, both configured to block on hook failure. Other agents are governed first by a devcontainer boundary sidecar, which works at the network and filesystem boundary even when an agent has no hook lock. Their native translators follow in Phase 5.

- **Command parsing is advisory.** The hook parses a shell command and matches it against rules, but encoding, indirection, eval and interpreters defeat any grammar. The boundary is the OS sandbox, the egress policy and the seccomp profile. Policy never treats a parsed command as proof of what will run.

- **The OS sandbox is mandatory.** Managed settings enforce Seatbelt on macOS, Landlock or bubblewrap on Linux, or a devcontainer. Writes are confined to the workspace and network egress to TatarusGate.

- **The model endpoint is pinned to the gateway.** Four of the six main coding agents cannot replace tool output from a post-tool hook. Device management therefore locks every agent's model base URL to the gateway, so a secret read locally is stripped or blocked before it reaches a model provider.

- **Files that can execute code are high-impact write targets.** These are the agent's own configuration, skills and rule files, and the repository's execution vectors: .git/hooks/\*\*, Makefile, package.json scripts, pyproject.toml build hooks, .envrc, .devcontainer/\*\* and .github/workflows/\*\*. A write needs an explicit ask, or is denied in headless runs.

- **Protected files are protected by the operating system.** Managed settings, hook configuration, skills and rule files are owned by the administrator account and read-only to the developer. A skill directory is locked while a session uses it.

- **No production credential lives on the machine.** A developer machine or CI runner has no network path to production except through a gateway or boundary sidecar. A CI job that deploys gets its credentials through a boundary sidecar.

- **Offline work continues under a signed profile.** A laptop that cannot refresh its freshness timestamp for 15 minutes switches to the offline_local profile for up to 72 hours. Local file edits and sandboxed test runs continue under fast-path rules, with receipts marked offline_tainted. Every networked command, remote MCP call and credentialed action is denied until the gateway and revocation sync return.

- **Coverage is measured.** Hook events are reconciled against gateway LLM receipts to find sessions that nothing governs.

- **The OWASP Agent Control Standard is tracked, not claimed.** It is a wire specification for agent hooks at version 0.1. The hook contract will be mapped to it once it settles.

### Policy Administration Point

Policy is authored once, linted, proved against the floor, tested on recorded fixtures, shadow-evaluated on live traffic and signed by its signers. The same bundle then ships to every mode: through the controller to gateways, and by authenticated pull to sidecars, middleware and hook daemons.

Every Engine verifies the signatures, refuses a rollback, keeps the last good bundle and reports the version it runs. Platform bundles need two distinct signers. A rollback is the last good bundle signed again under a higher version (tatarusctl policy rollback). The MNPI watch list is never in a bundle.

**Bundles and lists have a freshness limit.** Every second the Revocation service signs a timestamp with a key the controller cannot use. It names the newest revocation list number, the newest published bundle version and when that bundle was published. An Engine refuses high-impact calls and new delegations when its newest timestamp is too old, when it holds an older list, or when it still runs an older bundle after the rollout window has passed. The rollout window is 15 minutes (proposed), counted from the publication time the timestamp names, and an alert fires at half of it for each Engine that still runs an older bundle. A bundle is published, and named in the timestamp, only once it has passed its canary and every Engine implements the annotationSemantics version it names. A rollback is published as soon as it is signed.

| Mode                               | How it gets the timestamp | Staleness limit                                  | Alert          |
|------------------------------------|---------------------------|--------------------------------------------------|----------------|
| Gateway                            | On the one-second stream  | 5 s                                              | At 2.5 s       |
| Sidecar                            | Pull every 10 s           | 60 s                                             | At 30 s        |
| Middleware and online hook daemons | Pull every 10 s           | 15 minutes, after which they deny instead of ask | At 7.5 minutes |

While administration is down, the timestamp keeps naming the last bundle published, so requests do not fail. An Engine that did not receive the last bundle published before administration went down still restricts itself once the rollout window has passed. What a sustained loss of the Revocation service does, and how operators respond, is in Revocation and kill switch.

## Request lifecycle

Every governed request passes eight gates in a fixed order. Cheap deterministic checks come first. Inspection comes before approval, so the human approves exactly what will be sent. The delegation token is minted last, so nothing is issued for a request that will not run. A high-impact action is recorded as an intent before it is dispatched, and every intent is closed by an outcome.

<img src="media/image2.png" style="width:6in;height:3.25in" alt="Request lifecycle · eight gates in a fixed order" />

Request lifecycle · eight gates in a fixed order

Gates 1 to 3 run in the enforcement point and gates 4 to 8 in the Engine. Nothing reaches a model, tool or agent before gate 7, and nothing returns to the caller before gate 8.

| Gate                            | What happens                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Where it runs                                                                 | On failure                                                                                                                                                                                                                                                                                                                                                                                                                         |
|---------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 1 Authenticate                  | Terminate TLS 1.3 mutual TLS and bind the peer's SPIFFE ID and pod instance, or validate the user's OIDC token at the edge, with a DPoP proof when offered. Strip caller-supplied identity and forwarding headers. Validate inbound trace context                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Enforcement point                                                             | Connection refused, or 401                                                                                                                                                                                                                                                                                                                                                                                                         |
| 2 Verify tokens                 | Check the token type (at+jwt), signature, issuer, single audience, expiry and key binding, and the request-bound proof on high-assurance routes. Look up txn, workload, pod instance, user, tool or backend, and tenant in the revocation set held in memory                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Enforcement point                                                             | 401\. An open stream is reset                                                                                                                                                                                                                                                                                                                                                                                                      |
| 3 Admit                         | Apply per-tenant bulkheads and rate limits. Reserve budget for the call. Apply the route's CEL require rules                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Enforcement point, with counters in Valkey                                    | 429, or 403                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 4 Validate                      | Enforce the tiered size and depth limits and reject duplicate keys. Rebuild the canonical request (RFC 8785). Check the argument schema against JSON Schema Draft 2020-12 and canonicalise decimals. Verify the tool pin, the prompt pin, the Agent Card signature, the destination address and that header and body name the same method                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Engine                                                                        | 413, 400, or deny. A drifted tool is hidden                                                                                                                                                                                                                                                                                                                                                                                        |
| 5 Authorize                     | Evaluate the Cedar platform floor, then team policy, then the OPA advisor where one is configured. Run the relationship and task-scope check when a record is named. Apply the argument-zone and taint rules. The result is allow, deny or require approval                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Engine, plus the relationship store and the advisor                           | 403\. A dependency that misses its deadline gives 503                                                                                                                                                                                                                                                                                                                                                                              |
| 6 Inspect request               | Label each block with its data zone and spotlight Zone 3 content in model requests. Refuse stateful provider APIs the route does not allow. Run the fast path. Apply the route's data-protection action and the processing-domain check. Send the action to the deep path when the router says so. When redaction or tokenisation changes a field that policy can read, return the request to gate 4 once                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Engine, fast-path service, deep-path service                                  | A block or not-aligned verdict denies. An unsure verdict requires approval. A late or absent fast path gives 503 on high-impact actions, external egress, model routes, memory writes, trust tier 2 or 3 and MNPI-governed routes, and elsewhere unless the route sets pass_tainted. A deep path that is down sends a high-impact action to approval or gives 503, and one that is merely slow gives a pending ticket in hold mode |
| 7 Preview, approve and dispatch | When approval is required: run the preview tool where the action class demands one, compute H over the final request, register a ticket with the Token Service, and return an approval prompt to the user or a pending ticket for a group. On the retry: check token, revocation, policy and the preview digest again. For every governed call, in this order: confirm that the route, the Registry entry and the policy bundle are the ones the decision used. Write the dispatch intent of a high-impact call to the Receipt WAL. The Token Service verifies approval signatures and the taint watermark, reserves cumulative limits and mints the delegation token or call handle, all in one transaction. The vault releases a credential where needed. Taint flags for a labelled source are written. The stored canonical request is forwarded byte for byte | Engine, Token Service, Approval Verifier, Approval Broker, vault, Receipt WAL | Pending, then expired and denied. 403 on a voided preview. 503 if a trust service or the WAL is down, and the intent is closed as not sent. outcome_unknown if the call was sent and no answer came                                                                                                                                                                                                                                |
| 8 Inspect and record            | Validate and scan the response and any JSON-RPC error payload. Hold back streamed prose and buffer tool-call deltas whole. Strip disallowed links and images. Discard a late async A2A result for a revoked or expired tree. Raise taint where a scan or a Zone 3 memory entry calls for it. Mask lists, restore tokenised data where allowed, settle cost, close the dispatch intent with its outcome, sign the receipt and emit spans                                                                                                                                                                                                                                                                                                                                                                                                                            | Engine, fast-path service, Audit Ledger                                       | Response withheld. The receipt is still written, and an action the backend committed is recorded as committed                                                                                                                                                                                                                                                                                                                      |

Four rules apply across the gates.

- **A refusal and an outage look different to the caller.** A dependency that is down or late is reported as 503 with Retry-After and never as a denial. A client retries an outage and does not retry a refusal.

- **Any error at gate 5 is a deny.** A Cedar evaluation error, a request the Engine cannot construct and a missing context attribute all produce a deny with reason policy_error. No enforcement point treats the absence of a decision as an allow.

- **Speculation is allowed only where it has no effect.** The relationship check at gate 5 and the fast path at gate 6 may run in parallel on routes that permit it. The fast-path result is discarded if gate 5 denies. The preview tool, the deep path and anything at gate 7 never run speculatively.

- **The decision that counts is the one on the request that is sent.** Gate 6 can redact or tokenise a request. When it changes a field that policy can read, gates 4 and 5 run once more on the changed request, and that decision stands. H, the dispatch intent and the forwarded bytes are all taken from that final request. At gate 7 the Engine confirms that the route, the Registry entry version and the policy bundle are the ones the decision used, and a request for which any of them has changed returns to gate 4. No filter, hook or retry after gate 7 may change the destination or the body. A failover to another model provider is not such a retry: it returns the request to gate 4.

### Dispatch and outcomes

A call can fail after the backend has acted. For a high-impact call the gateway therefore records what it is about to do, and then what happened.

**Intent.** Before the Token Service is asked for a token, the Engine writes a dispatch intent to the Receipt WAL. It holds an operation ID, the request digest, the idempotency key, the target, the tool pin, the Registry entry version, the policy bundle version and the sequence number of the revocation list the node held. The Token Service's mint log and the receipt carry the same operation ID, so the three records join. The Engine signs the intent with the node's audit key, as it signs a receipt, and the Audit Ledger verifies that signature before it joins the three records. An intent that does not verify raises an alert.

**Outcome.** Gate 8 closes each intent with one of four outcomes.

| Outcome   | Meaning                                                                                                  | What follows                                                                                                                                                                                                                        |
|-----------|----------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| committed | The backend confirmed the action                                                                         | The receipt records it, with the backend's own reference for the effect where the tool returns one. If gate 8 then withholds the response, the receipt says both things: the action happened, and the caller did not see its result |
| rejected  | The backend refused and nothing changed                                                                  | Budget and spend reservations are released                                                                                                                                                                                          |
| not_sent  | Nothing left the enforcement point: the mint failed, a dependency was down or the tree was revoked first | Reservations are released. The caller may retry                                                                                                                                                                                     |
| unknown   | The request was sent and no answer came: a reset, a timeout or a crash in between                        | No automatic retry, and no failover to another backend. The tree's further high-impact calls to that target are held until the outcome is resolved                                                                                  |

**Resolving an unknown outcome.** There are three ways, tried in this order. If the Registry marks the tool idempotent, the stored request is sent again with the same idempotency key. If the tool names a statusTool, the Engine asks the backend what became of that key. Otherwise a person with the receipt decides, and the decision is recorded against the operation ID. A re-send and a status call are made by the enforcement point that dispatched the call, and only while the tree is live. The Token Service mints for them against the operation ID in its mint log: the same request digest for a re-send, which keeps its approval, and the status tool alone for a status call. Each leaves a receipt, and the outcome of a tree that has ended goes straight to a person. The hold does not depend on the node that dispatched the call. The Token Service keeps each high-impact mint open in the tree's txn record until the Engine reports the outcome, and while one stays open past its call deadline it mints no further high-impact token in that tree toward that target, on any node, except for a re-send or status call against that operation ID. Before the deadline as well, it refuses on every node a further mint in that tree for the same tool and target whose canonical request differs from the open one only in its idempotency key, and the caller gets outcome_unknown with the open operation's ID. An outcome of unknown leaves the mint open until a re-send, a status call or a person resolves it. If the enforcement point that dispatched the call is gone, a person resolves the outcome, and the decision closes the hold.

**Reconciliation.** The Audit Ledger, a Core component, reports every intent that has no outcome 5 minutes after its deadline (proposed). It counts unresolved outcomes per target, and it closes as unknown an approval ticket that was redeemed and never reached an outcome. The caller is told the truth in each case. A committed action is never reported as failed. An unknown outcome is reported as outcome_unknown with the operation ID, and never as an outage to retry.

### Size limits

| Route and payload                    | Request limit | Response inspection limit                                       | Notes                                                                   |
|--------------------------------------|---------------|-----------------------------------------------------------------|-------------------------------------------------------------------------|
| MCP control and tools/call           | 1 MiB         | 4 MiB, buffered and scanned whole                               | An oversize tool result is blocked or truncated by route policy         |
| A2A JSON-RPC                         | 2 MiB         | 4 MiB                                                           | Attachments travel as registered resource URIs                          |
| LLM inference, text                  | 16 MiB        | Streamed with a hold-back window. Tool calls are buffered whole | Fits contexts of 200,000 to 1,000,000 tokens with spotlighting overhead |
| LLM inference, image, audio or video | 32 MiB        | Streamed with a hold-back window                                | Streamed to conversion workers in the same processing domain            |

### Status and error codes

| Code | When                                                                                                                                                                                                  |
|------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 400  | Malformed JSON, or a header that disagrees with the body it mirrors, such as one that names a different MCP method (JSON-RPC -32020)                                                                  |
| 401  | No valid token, or a revoked one. The response gives the location of the resource metadata. Also the challenge when stronger sign-in is needed (RFC 9470)                                             |
| 403  | Denied by policy or by an inspection verdict, a voided preview, or a token that lacks a scope (insufficient_scope, with the scope to request)                                                         |
| 413  | The request is over its route's limit                                                                                                                                                                 |
| 429  | Over a rate limit, a call cap or a budget, or shed under load, with Retry-After                                                                                                                       |
| 503  | A dependency is down or late, the node's freshness timestamp is stale, or the node still runs an older bundle after the rollout window, with Retry-After. Never used for a refusal                    |
| 504  | A state-changing call was sent and its outcome could not be established. The reason is outcome_unknown, with the operation ID and no Retry-After. Inside JSON-RPC the same reason travels with -32080 |

Inside JSON-RPC, a policy or inspection refusal uses application error code -32080. That value avoids -32001, which A2A uses for a task that is not found and legacy MCP servers use for session expiry, and -32042, which MCP 2025-11-25 uses for URL elicitation. A pending group approval also returns -32080, with reason approval_pending_group and a ticket. So does a deep-path audit that is still running in hold mode, with reason audit_pending.

Callers get a reason from a short fixed list, with the stage and the trace ID, and never policy text.

### Long-lived streams

HTTP/1.1, HTTP/2, SSE and MCP Streamable HTTP cannot carry a refreshed Authorization header in the middle of a stream. The enforcement point therefore re-authorises every open stream on the server side every 60 seconds and on every policy update. It checks the local revocation set and current policy, and asks the Token Service in batches whether each tree is still live. A stream lives for at most 1 hour.

### Who runs which gate

Every mode runs the same gates, except that tool hooks use the agent's own ask in place of gate 7 for local actions.

| Mode                             | Gates 1 to 3                                                                                                                                | Gates 4 to 8                                                                                                                                                                                                     |
|----------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Gateway on the agentgateway fork | The proxy                                                                                                                                   | The Engine, called through the fork's MCP-native hook and its external-processing hook                                                                                                                           |
| Gateway on Envoy                 | Envoy with the external authorization server                                                                                                | The external processing server, which fronts the Engine                                                                                                                                                          |
| Sidecar                          | As the gateway, for one agent                                                                                                               | As the gateway                                                                                                                                                                                                   |
| Framework middleware             | The agent's own credentials. Calls that leave the process are authenticated again at a boundary mode. The Engine does the revocation lookup | The Engine, called from the framework's before and after callbacks. It reports taint and spend to a boundary mode, which writes the records                                                                      |
| Tool hooks                       | The signed-in developer or the CI job's workload identity. The Engine does the revocation lookup for every action                           | The Engine in the local daemon: gates 4 to 6 on the pre-tool hook, the agent's ask in place of gate 7, and gate 8 on the post-tool hook. It reports taint and spend to a boundary mode, which writes the records |

## Identity and trust

Every request carries three identities that are never merged: the workload that sent it, the agent it runs as, and the user it acts for. Each is proven with a short-lived credential. None is taken from a header or a network location.

| Principal                                                              | Credential                                                                                                                                                                                                               | Issued by                                            | Notes                                                                                                           |
|------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------|
| Workload inside the mesh: agent runtime, MCP server, enforcement point | SPIFFE X.509-SVID over mutual TLS 1.3, valid for 1 hour, bound to the image digest and the pod instance                                                                                                                  | SPIRE                                                | The default identity between services. A 1-hour SVID rides through a 30-minute SPIRE outage, then fails closed  |
| Workload outside the mesh or on a cloud                                | JWT-SVID or a cloud workload token, exchanged at a security token service                                                                                                                                                | SPIRE, AWS STS, Google STS, Microsoft Entra          | A JWT-SVID is a bearer token. It has one audience, lives for minutes and is used only to obtain something bound |
| Agent                                                                  | Its registered identity: a SPIFFE ID in the Registry, an Entra agent identity, an AgentCore workload identity or a Google agent identity                                                                                 | The Registry or the cloud's agent identity service   | Each maps to one TatarusGate principal                                                                          |
| User                                                                   | OIDC sign-in with authorization code and PKCE. DPoP is accepted when offered, and a session that has used it cannot fall back to a bearer token. A route can require DPoP (requireDpop) or a recent sign-in (maxAuthAge) | The enterprise IdP: Entra, Okta, Keycloak and others | The IdP's token stops at the edge. The refresh token never reaches the gateway                                  |
| Any hop acting for a user or an agent                                  | Delegation token, bound to the presenter's key                                                                                                                                                                           | TatarusGate Token Service                            | 60 seconds at most                                                                                              |
| Partner agent from another organisation                                | Signed Agent Card plus an OAuth client, with a message signature where the route requires one. A federated SPIFFE identity comes later                                                                                   | The partner's authority, pinned in the Registry      | Its delegation trees start tainted                                                                              |

X.509 carries identity on the transport. JWTs carry it through exchanges.

### Two-legged and three-legged flows

| Flow         | When                                                           | Grants                                                                                                               | Who is sub                                                        |
|--------------|----------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------|
| Three-legged | A user is present and delegates                                | Authorization code with PKCE at the IdP, then one token exchange per hop                                             | The user. The agent is in act                                     |
| Two-legged   | An agent acts for itself: schedules, batch jobs, service calls | Client credentials, authenticated by workload identity or private_key_jwt. For MCP, the client-credentials extension | The agent or its owning service. A named human owner is on record |

### Identity rules

1.  **One principal per workload, one agent per principal.** Whatever the credential format, the same SPIFFE ID resolves to the same principal. Admission refuses a second agent entry for a SPIFFE ID that is already registered, and refuses an entry whose workload selector matches another entry's pods.

2.  **An instance is part of the identity.** SPIRE selectors bind an SVID to the image digest and the pod UID. The pod instance travels in tokens as pod_uid, so taint, budgets and kills can be scoped to one replica.

3.  **No bearer tokens between workloads.** Tokens are bound to the caller's certificate (RFC 8705), or to a DPoP key where TLS ends early. Two exceptions exist: a user's token at the edge, and a JWT-SVID presented to a token service to obtain a bound token. The edge checks DPoP proofs against a replay cache, exchanges the token at once and never forwards it. A session that has presented a DPoP proof is held to that key from then on, so its token cannot be replayed as a bearer token.

4.  **Headers are not identity.** The enforcement point strips client-supplied identity and forwarding headers.

5.  **Backends are pinned by SPIFFE ID**, not by DNS name. A backend accepts a call only over mutual TLS from an enforcement point's SPIFFE ID, with a delegation token issued for its own audience. That already proves the call passed a gateway.

6.  **The gateway never mints workload identities.** Only SPIRE issues SVIDs, so task and hop context travels in the delegation token.

7.  **Identity fails closed.** A node fetches its SVID from the SPIFFE Workload API. A node that cannot obtain one at start-up exits, and one whose rotation lapses stops serving.

8.  **No shared client secrets.** The Token Service authenticates to an IdP with its workload identity where the IdP accepts that, otherwise with private_key_jwt. That signing key lives in the key manager and rotates.

9.  **Separate listeners.** Users and public MCP clients reach an edge listener with server TLS and OAuth. Workloads reach a listener that requires SPIFFE mutual TLS.

10. **A user's session ends their trees.** When the IdP revokes a session or deactivates a user, every live tree for that sub is revoked. The gateway does not wait to be told. It also checks the session on a timer, and it never renews a tree past the last proof that the session was alive. Session revocation from the IdP, below, gives the three signals.

One caveat applies to the mesh topology. In Istio ambient mode the node proxy holds the workload's key, so the identity proves the pod and not the process. High-impact routes therefore require mutual TLS terminated by the workload itself.

### Shared runtimes and logical agents

Agent-scoped policy assumes one agent per workload. That is a hard deployment requirement, and rule 1 enforces it at admission.

Some runtimes host several logical agents in one process. Such a runtime is one security principal, because a compromise of the process is a compromise of every agent in it. Two options exist.

| Option                 | What the operator does                                                                                                  | What policy sees                                                                                                   |
|------------------------|-------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------|
| Split the runtime      | Run one workload per agent, or put a boundary sidecar in front of each agent                                            | One principal per agent, with its own policy, taint and kill switch                                                |
| Declare logical agents | List the logical agents in the workload's Registry entry. The runtime labels each request with the logical agent's name | The workload's grants, narrowed by the logical agent's own entry. A label can remove rights and can never add them |

A logical agent has no attestation of its own. The label is the runtime's word. For that reason a logical agent cannot hold a high-impact grant that its workload lacks, and a kill of the workload is the only kill that is certain to stop it. A kill by logical agent stops that label's trees and is recorded as advisory.

### Entra and cloud federation

| Provider        | How a SPIFFE workload gets a credential                                                                                                                        | What to plan for                                                                                                                                                                                                                               |
|-----------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Microsoft Entra | A JWT-SVID presented as a federated credential on an application or an agent identity blueprint. Delegation uses Entra's on-behalf-of flow, a JWT-bearer grant | RS256 only, so SPIRE must issue RSA-signed JWT-SVIDs. A public discovery endpoint. Twenty credentials per object. No X.509 federation and no RFC 8693. Entra rejects the resource parameter, so its adapter names the target through the scope |
| AWS             | A JWT-SVID exchanged at STS, or an X.509-SVID through IAM Roles Anywhere                                                                                       | AgentCore Identity can hold the credential vault                                                                                                                                                                                               |
| Google Cloud    | The Security Token Service, which implements RFC 8693, with OIDC or X.509 federation                                                                           | Google's own agent identities are SPIFFE-based                                                                                                                                                                                                 |

**Entra at scale.** One federated credential per agent does not scale, so only the Token Service's SPIFFE IDs are federated, on a small set of applications or agent identity blueprints. The Token Service applies every delegation rule, the taint rules and the approval rules before it calls Entra. Entra drops custom nested act claims, so the full actor chain and txn are kept in TatarusGate's receipt. Where a tenant's Conditional Access needs a policy per agent, the adapter maps each agent to its own Entra Agent ID.

Each identity provider exchanges tokens differently, so delegation toward an IdP is an adapter per issuer: RFC 8693 for Okta, Ping, AgentCore and Google; the JWT-bearer on-behalf-of grant for Entra; the identity-assertion grant for MCP single sign-on. Keycloak's delegation with an actor is still a single-hop preview. The gateway is always the audience of the token it receives and never forwards it.

Three things are deferred behind feature flags: WIMSE workload identity and proof tokens, HTTP message signatures between workloads inside the organisation beyond the high-assurance proof, and SPIFFE federation across trust domains for partners. Message signatures on partner routes are not deferred: they arrive in Phase 2, as A2A describes.

### MCP authorization

TatarusGate is an OAuth 2.1 resource server for every MCP endpoint it exposes. It publishes protected resource metadata (RFC 9728) with a resource value fixed in configuration, requires the resource parameter (RFC 8707), accepts only tokens issued for its own audience, and never passes a client's token through to a backend.

The enterprise IdP is the authorization server, and the gateway does not register clients itself. Each listener carries an explicit list of accepted registration methods, with no fallback between them.

1.  Clients pre-registered with the IdP.

2.  Client ID Metadata Documents, where the IdP supports them.

3.  Dynamic client registration, which MCP revision 2026-07-28 deprecates. It is off, and the gateway removes the registration endpoint from the metadata it relays.

For single sign-on the gateway supports MCP's enterprise-managed authorization extension, and for agents without a user its client-credentials extension. The MCP client holds the user's refresh token and the IdP rotates it on every use.

### Third-party credentials

OAuth tokens and API keys for SaaS and cloud backends never sit in an enforcement point or an agent. The egress contract is separate from the storage behind it.

- **External vault adapters come first.** In Phases 2 and 3 the egress enforcement point and the Token Service reach HashiCorp Vault or OpenBao, AWS AgentCore Identity, and the Entra or Auth0 token vaults through one broker interface. A custom multi-tenant secret store on day one would add attack surface for no gain.

- **The native Token Vault follows in Phase 4.** It serves standalone, air-gapped and Kubernetes-native installs. It encrypts per tenant with keys wrapped by the key manager and has no administrative read path.

- **Grants are keyed by user, client, agent, third-party resource and scope set.** Without the agent and the scope in the key, one consent would serve every agent. Without the client, consent given in one application would serve another. An existing grant is never reused for a newly registered client without the user's consent.

- **Only short-lived access tokens leave the vault.** The egress enforcement point injects them toward origins pinned in the Registry, with redirects disabled. For a sandboxed server the credential is injected only against a call handle.

- **Approvals are checked at release too.** For a destructive tool, a held call, or an external sink reached from a tree that is tainted and holds sensitive data, the vault releases a credential only against a verified approval over H. Where the Token Service already used the approval at the mint, the token or call handle carries H and the vault releases against that.

- **Cloud APIs get brokered credentials.** The Token Service exchanges the caller's identity at the cloud's STS for a short-lived, scoped credential, so no static cloud keys exist. The 60-second lifetime applies to the tokens TatarusGate mints. A provider's credential can live longer: AWS STS issues nothing shorter than 15 minutes. Such a credential never leaves the egress enforcement point or the vault adapter. It is narrowed with a session policy where the provider allows, and the receipt records how long the provider will honour it. A kill stops its use at the gateway at once. At the provider it stays valid until it expires, which matters only if the enforcement point that holds it is compromised.

- **Every injection writes a receipt.**

### Session revocation from the IdP

A terminated employee's 8-hour tree must not keep running, and the gateway must not depend on being told. Three signals end a user's trees. The first is a pushed event. Phase 1 ships an authenticated endpoint, POST /v1/revocations/idp-events, that accepts signed session-revocation and user-deactivation events from Entra, Okta and SCIM lifecycle hooks, and security event tokens pushed over HTTP (RFC 8935). It writes the sub to the revocation list at once. The second is a poll. Where the IdP offers token introspection (RFC 7662), the Token Service checks every session that has a live tree every 60 seconds (sessionCheckInterval, proposed). The third is expiry. Where the IdP offers neither, or a session's checks fail or get no answer, a tree that a user started is not renewed past the expiry of the last access token its session presented at the edge. Each IdP adapter states the resulting stale-session bound in the deployment record. Managing Shared Signals streams, and receiving events by polling, follow after Release 2.

## Delegation

Authority only narrows. At every hop the caller's token is exchanged for a new one that names one target, never carries more scope and lives 60 seconds at most. A delegation record at the Token Service bounds the tree as a whole. The human stays in sub, and each agent is added to act.

A delegation tree is every token that descends from one request at entry. Its txn claim identifies it. Taint, budgets and revocation are keyed to the tree. A session is one user sign-in at the edge, and it can start many trees.

The first token comes from the enterprise IdP and never passes the edge, which exchanges it at once. Every later token is minted by the TatarusGate Token Service inside the trust domain, with RFC 8693 semantics. The product runs its own token service for two reasons. Most enterprise IdPs do not implement both RFC 8693 and RFC 8707, and none of them enforces the rules below. Where a target trusts only the enterprise IdP, the Token Service applies the rules first and then performs the exchange at that IdP through an adapter.

The result is a JWT access token (RFC 9068, type at+jwt) with an actor chain, signed with ES256. The Token Service can also sign with RS256, which RFC 9068 requires every conforming server to support, for a backend that can verify nothing else. Each issuer's algorithm and keys are pinned, and a token whose header names another algorithm, a symmetric one or none is refused. So is a token whose header does not give the type at+jwt, which RFC 9068 requires a resource server to check, so a JWT of another kind cannot pass as an access token. It is not an IETF Transaction Token, although it borrows that draft's txn claim name.

### The token

In this example Alice's request reaches a finance tool through two agents. Scope drops from two permissions to one, the hop budget from 2 to 1, and every token lives 60 seconds at most. The listing is the third token.

<img src="media/image3.png" style="width:6in;height:3.02678in" alt="Delegation chain · four parties, three tokens" />

Delegation chain · four parties, three tokens

The call to the finance tool is not a delegation to another agent, so it spends no hop and the third token still carries a budget of 1.

{  
"iss": "https://tokens.tatarusgate.example",  
"sub": "usr_7c1f3a9e5b2d4f08",  
"client_id": "reconciliation-agent",  
"aud": "https://erp-billing.tools.corp.example/mcp",  
"iat": 1795478400,  
"exp": 1795478460,  
"jti": "7f4b7d20-9a11-4e82-c019-b3f2a1c0d5e6",  
"txn": "del-99481a0c-3e12-4b77-88c1-0029a8f71c44",  
"scope": "ledger:read",  
"hops_left": 1,  
"pod_uid": "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33",  
"cnf": { "x5t#S256": "\<thumbprint of the presenter's SVID\>" },  
"act": {  
"sub": "spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent",  
"act": { "sub": "spiffe://prod.corp.example/ns/agents/sa/finops-coordinator" }  
}  
}

| Claim     | Meaning                                                                                                                                                                                                                                                                       |
|-----------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| sub       | The originating principal. It never changes down the tree. For work a user started it is an opaque identifier that the Token Service maps once from the IdP's issuer and subject, and never an e-mail address or a name. For scheduled runs it is the owning service identity |
| client_id | The registered client that asked for this token: the Registry entry of the current actor. RFC 9068 requires the claim                                                                                                                                                         |
| act       | The current actor: the verified SPIFFE ID of the immediate caller. Earlier actors are nested inside it                                                                                                                                                                        |
| aud       | Exactly one backend, as its canonical HTTPS resource URI, and never a virtual endpoint that fronts several. The backend's SPIFFE ID is pinned separately at the TLS layer                                                                                                     |
| txn       | The root delegation ID, minted once at entry and copied unchanged. It is the key the kill switch revokes, and it also travels in trace baggage                                                                                                                                |
| scope     | What this hop may do at this target                                                                                                                                                                                                                                           |
| hops_left | How many more delegations to an agent are allowed                                                                                                                                                                                                                             |
| pod_uid   | The pod instance of the current actor, as SPIRE attested it                                                                                                                                                                                                                   |
| cnf       | The key the presenter must prove: an SVID thumbprint (RFC 8705) or a DPoP key (RFC 9449)                                                                                                                                                                                      |
| approval  | Present only on a token minted for an approved call: the digest H that the approver signed                                                                                                                                                                                    |

The token also carries the standard claims iss, iat, exp and jti, as the example above shows. The Configuration reference tab lists every claim.

Policy decides on sub, the current actor and scope only. The nested chain is evidence for audit, which is how RFC 8693 defines it. Taint is live state, so it is looked up at decision time and never frozen into a claim. No personal data travels in the token. sub is opaque, and the map from sub to the person at the IdP is kept in the Token Service, encrypted and under its own access rule. Receipts and telemetry carry the same opaque value.

**The token carries no tenant claim.** A tenant is a namespace, and an enforcement point takes it from what it has already verified: the namespace of the route the call arrived on, and the namespace in the actor's SPIFFE ID. Nothing in a header or a body can name a tenant. A token is good for one audience and one key, so it cannot be replayed on another tenant's route, and an enforcement point can exchange only for the namespaces assigned to it.

### Exchange rules

The Token Service refuses any exchange that breaks one of these rules.

1.  **Actor pinning.** act.sub is the caller's verified SPIFFE ID, never a shared client ID. The earlier chain is nested unchanged and sub is preserved.

2.  **Only the audience exchanges.** A token names two workloads. cnf binds it to the sender, the workload or enforcement point that presents it. aud names the receiver. Only the receiver can exchange it for the next hop: the actor in the exchange must be the registered identity of the token's aud. A stolen token is useless to a sibling workload.

3.  **Single target.** The request names exactly one resource (RFC 8707). None, or more than one, fails with invalid_target.

4.  **Scope narrows.** Child scope is a subset of the parent's scope and of the policy maximum for that actor and target. The set of targets a tree may reach is fixed at its root and can only shrink.

5.  **Short tokens, bounded trees.** A token lives 60 seconds at most. The tree lives as long as its txn record: 15 minutes by default and 8 hours at most. A tree that a user started never outlives that user's session. While the record is live, a workload gets a fresh token by proving its identity again, within the limits under Default and high-assurance modes.

6.  **Hop budget.** hops_left drops by one whenever the callee is registered as an agent, whatever the wire protocol. At zero the caller can still use tools and models but cannot delegate. The default budget is 2 and the ceiling is 3.

7.  **Live lineage.** txn is copied unchanged, and nothing is minted for a revoked or expired txn.

8.  **Key binding.** Every delegation token carries cnf. Unbound tokens are never issued. When an SVID rotates, tokens bound to the old certificate stop working. They are at most 60 seconds old, and the workload exchanges again.

9.  **No widening.** A child can never hold more than its parent. When a call needs more, the gateway returns a scope challenge or opens an approval, and the human's answer is a new grant bound to that one request.

10. **Roots are linked.** A root that a workload starts for itself is linked to the trees it is serving, as its declared state isolation prescribes. A linked root inherits the taint flags of its parents and their approver exclusions, and a kill of a parent reaches it. It has no budget of its own: its hops, calls and spend are charged to every tree it is linked to, and it stops when any one of them runs out. A workload may start 20 roots of its own an hour by default, and the cap is set per Registry entry. A root that the edge starts for a user's request does not count against that cap. Those roots are limited to 60 an hour for each user and for each client (rootsPerUserHour, proposed). A per_request entry that declares scheduled work, and so may start a root with no parent, serves no tree that a user started: the Token Service mints no token toward it for such a tree.

11. **Approvals are checked at the mint.** For a tool whose registry effect is destructive, and for any call that policy held for approval, the exchange carries H and every signed approval. The Token Service verifies each assertion itself, marks it used and writes H into the token. It also reads the tree's authoritative taint record, and refuses to mint toward an external sink for a tree that is tainted and holds sensitive data unless an approval is attached. A destructive tool has a scope of its own. Only a token that carries approval gets that scope, and the backend, or the enforcement point in front of it, refuses the tool without it. Where policy names a group, the Token Service refuses an approver who is the user in sub or the owner of an agent in the actor chain, of the call's own tree or of any tree that a linked root is linked to.

12. **A scope means something only at its audience.** Narrowing is checked on typed grants: the tool, the resource, the action and its constraints. Scope strings are never compared across audiences. Two services that happen to use the same string grant nothing to each other, and a scope is never copied from a token for one audience into a token for another.

A call budget completes the bounds: a tree may make 200 calls by default (callsPerTxn).

One alternative was rejected. Capping each child token at its parent's remaining lifetime, with a ceiling of 120 seconds, would end every tree within two minutes, and no workflow that contains a model call can meet that. The tree's lifetime is therefore set by the txn record, and each token stays short.

### What spends a hop

The hop budget limits how far authority travels between reasoning systems. It follows what the callee is, never how the callee is reached. An agent exposed as an MCP tool server would otherwise extend a chain for free.

| Callee, as the Registry records it                                            | Typical protocol       | Spends a hop |
|-------------------------------------------------------------------------------|------------------------|--------------|
| Agent                                                                         | A2A, MCP or plain HTTP | Yes          |
| Tool server marked agentic: true, because it calls a model or an agent itself | MCP or OpenAPI         | Yes          |
| Tool server                                                                   | MCP or OpenAPI         | No           |
| Model                                                                         | A provider's API       | No           |

The declaration cannot be skipped quietly. A tool server reaches the outside only through the egress enforcement point, which refuses a model route or an agent to any server that is not registered as agentic. The refusal raises a finding against the entry.

### Roots and state isolation

Rule 10 exists so that an agent cannot shed taint, a budget, an approver exclusion or a kill by starting a fresh tree. Applied to every workload alike, it would also let one user's request taint or stop another user's work on a shared pod. How far linking reaches therefore depends on what the workload keeps between requests.

Every agent and MCP server entry declares stateIsolation. The field is mandatory, two reviewers sign it with the entry's grants, and an entry without it is treated as shared_mutable.

| stateIsolation | What the workload declares                                                      | Where taint, budgets and kills attach                                          | A root the workload starts itself                                                                                                                                        |
|----------------|---------------------------------------------------------------------------------|--------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| per_txn_pod    | One pod instance serves one tree and is destroyed afterwards                    | The tree. The pod is bound to it                                               | Linked to that tree                                                                                                                                                      |
| single_user    | One instance serves one user and keeps that user's state between requests       | The tree, plus a taint window on the pair (sub, pod_uid)                       | Linked to every live tree on that instance and to its taint window                                                                                                       |
| per_request    | The workload keeps nothing between requests and keeps concurrent requests apart | The tree only. Concurrent trees on one pod never share taint, budgets or kills | Must name its parent txn and present a live token of that tree, and is then linked to it. A root with no parent is accepted only where the entry declares scheduled work |
| shared_mutable | Requests can reach state left by other requests                                 | The tree, plus a taint window on the replica                                   | Linked to every live tree on the replica and to its taint window                                                                                                         |

A taint window lasts 15 minutes by default (taintWindow). A Registry entry can lengthen it but never shorten it: the Engine applies the longer of the entry's value and the platform baseline's. Inside it, every tree that reaches the instance inherits the untrusted_content flag. High-impact routes refuse a shared_mutable agent that serves more than one user.

Two points are stated plainly.

- **A declaration is a claim about code.** The gateway cannot see inside a process. An injected model acts only through its runtime, which keeps each request in its own tree, so the taint rules hold. A workload whose code is compromised can move content between the trees it serves, whatever it declared. That exposure belongs to the workload row of the threat model. A deployment that cannot accept it runs the agent as per_txn_pod.

- **Scheduled work belongs in its own workload.** For an agent that serves several users, a root with no parent should never be able to follow a user's request. Running the schedule under its own identity guarantees that. Exchange rule 10 enforces the separation.

### Default and high-assurance modes

An exchange needs proof of who the actor is. The two modes differ in who supplies it.

|                                             | Default mode                                                          | High-assurance mode                                                                                                                                                                                                                                                                                                                    |
|---------------------------------------------|-----------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Who proves the actor                        | The enforcement point, from the mutual-TLS peer it verified           | The agent itself                                                                                                                                                                                                                                                                                                                       |
| How                                         | The enforcement point's own authenticated call to the Token Service   | Either a direct exchange from the agent to the Token Service over mutual TLS, or a proof of possession bound to the request: DPoP or an HTTP message signature (RFC 9421) made with the agent's SVID key over the target, the body hash, the hash of the token presented with it, the time and a nonce, checked against a replay cache |
| What a compromised enforcement point can do | Renew tokens for trees it has served, within the renewal window below | Nothing beyond the request in hand. A proof cannot be replayed for another target, another body, another token or a later renewal                                                                                                                                                                                                      |
| Required for                                | Nothing. It is the floor                                              | Every route to a high-impact tool, and every exchange made by an agent that another agent delegated to                                                                                                                                                                                                                                 |

**The renewal window.** In the default mode the Token Service accepts an enforcement point's word for a tree for at most 15 minutes. The window opens at the root and reopens each time the agent proves possession itself. When it closes, the next exchange or renewal needs the agent's own proof. A compromised enforcement point therefore holds a tree it has served for 15 minutes at most, where the earlier design allowed up to 8 hours. A tree that runs longer than 15 minutes needs an agent that can prove itself, through the SDK or a boundary sidecar in its pod.

The cost of high-assurance mode is one signature at the agent and one verification at the Token Service per exchange. Both are measured and published at the Phase 1 exit. A bearer JWT-SVID passed through the enforcement point as the actor token is not accepted as proof, because the enforcement point could capture and replay it.

The Token Service is a separate process from the data plane. A compromised enforcement point can exchange only tokens that really passed through it, and only for the namespaces, actors and audiences assigned to it. It can never mint.

### The transaction record

The txn record is the tree's state at the Token Service, held in PostgreSQL. The Configuration reference tab gives its fields in full.

| It holds                                                      | Why                                                             |
|---------------------------------------------------------------|-----------------------------------------------------------------|
| sub, the session and the expiry                               | The tree's owner and its bound in time                          |
| The goal turns: the user's own messages, captured at the edge | The only statement of intent the deep-path audit accepts        |
| The target set and the starting records                       | Both are fixed at the root and can only shrink                  |
| Hop budget, call budget and linked roots                      | The bounds rule 10 passes on                                    |
| The taint watermark                                           | The authoritative copy that every high-impact mint reads        |
| The spotlighting seed                                         | So that markers stay stable across turns and unknown to content |
| The time of the last agent-proven exchange                    | The start of the renewal window                                 |
| Pending approvals, three at most                              | Repeated denials suspend the tree                               |

## Authorization and policy

High-impact actions are decided by deterministic rules, never by a model. The rules run in the TatarusGate Engine beside every enforcement point, and a request runs only if every evaluator allows it.

### Where the decision is made

The Engine is a separate process in the same pod, or on the same host, as the enforcement point. It is reached over a local socket through the data plane's own extension hooks. A local Engine keeps the fork thin and takes the network out of the decision. It is also what lets the gateway, Envoy, a sidecar, framework middleware and tool hooks share one implementation.

| Step | Evaluator                              | Question it answers                                                                                                       | Where it runs                          |
|------|----------------------------------------|---------------------------------------------------------------------------------------------------------------------------|----------------------------------------|
| 1    | CEL require rules                      | Is this caller allowed on this route at all?                                                                              | In the proxy, as upstream provides     |
| 2a   | Platform floor, in Cedar               | Does any rule that no team can weaken forbid this, or hold it for approval?                                               | Engine                                 |
| 2b   | Team policy, in Cedar                  | May this principal, acting for this user, take this action on this target?                                                | Engine                                 |
| 2c   | External policy advisor, optional      | Does the organisation's existing policy service object?                                                                   | Engine, calling the advisor            |
| 3    | Relationship check, optional (OpenFGA) | Does the user have a relationship to the record named in the arguments, and is that record inside the scope of this task? | Engine, calling the relationship store |
| 4    | Argument rules                         | Are the argument values acceptable, where did each value come from, and which list entries may this caller see?           | Engine                                 |

The outcome is allow, deny or require approval. Three rules hold at every step.

- **Every evaluator must allow, and a deny from any of them wins.**

- **An error is a deny.** Any failure to build the request, load an entity or evaluate a policy ends in a deny with the reason policy_error, in every enforcement mode. The Engine does not rely on a policy language's own handling of a missing value.

- **An outage never allows.** A dependency that is down or misses its deadline produces 503 with Retry-After.

### Policy languages

Cedar is the only policy engine inside the Engine, and the only source of a permit.

| Format                        | Meant for                                              | How it is evaluated                                                             |
|-------------------------------|--------------------------------------------------------|---------------------------------------------------------------------------------|
| Cedar                         | The platform floor and the default for teams           | Natively, against a schema generated from each server's approved tool list      |
| JSON or YAML rules            | Rules written by non-specialists or generated by tools | Compiled to Cedar when the bundle is built, then validated like any other Cedar |
| Rego, through an external OPA | Teams that already hold policy in OPA                  | By the team's own OPA service, as a policy advisor that can only restrict       |

{  
"id": "refunds-over-500-need-approval",  
"action_class": "financial_transaction",  
"match": { "tool": "issue_refund" },  
"when": { "arguments.amount_usd": { "gt": 500 } },  
"effect": "require_approval",  
"approvers": { "group": "finance-leads" }  
}

The listing is illustrative. The rule schema is fixed in the policy phase of the roadmap, and the Configuration reference tab shows the same rule in all three forms. Three rules about the compiler are fixed now. It qualifies every rule ID with the team's namespace, so two teams cannot collide with or shadow each other. For every optional attribute that a restricting rule reads, it emits the guarded form if context.input has amount_usd then … else true, so a missing value triggers the hold instead of slipping past it. And it is tested against the Cedar reference implementation with generated inputs: at each boundary, with the attribute missing and with a value of the wrong type.

An embedded Rego evaluator was considered and dropped. It would lack some OPA built-ins, it would be a second engine to keep in step with the first, and nothing could prove that it preserves the floor.

**The external policy advisor.** The Engine sends the advisor the same decision input it evaluates itself, over a fixed contract. The advisor answers allow, deny or require_approval. An allow means only that it has no objection, and it can never turn a Cedar deny into a permit. A team that keeps its rules in Rego therefore writes one scoped Cedar permit for its routes and does its restricting in Rego. The deadline is 5 ms for an advisor on the same host and at most 50 ms for a remote one. A miss is a 503. An answer that arrives but cannot be used is a deny with the reason policy_error, not a miss: one that does not parse, one other than those three, and a require_approval that names no rule, because approval is given per rule. The advisor ships in Core, because an integration that can only restrict should not sit behind a licence.

### How the stages compose

1.  **The floor runs first.** The platform floor contains only forbid policies. A plain forbid that matches is a deny, and nothing later can lift it.

2.  **Team policy runs second.** No matching permit is a deny. A matching team forbid is a deny.

3.  **The advisor runs third**, where one is configured, and only on a request that Cedar would let through.

4.  **Holds are collected.** Rules that hold a call for approval can sit in the floor, in team policy or in the advisor's answer. The request needs every one of them: R is the union of the floor's holds, the team's holds and the advisor's. Each rule's approvers must sign, and one rule's approval never lifts another.

5.  **Nobody is asked in vain.** Before it opens an approval, the Engine evaluates the request again as if every hold in R were satisfied. If the answer would still be a deny, it denies at once.

### How a rule asks for approval

Cedar itself answers only allow or deny. A rule that needs approval is written as a forbid carrying the annotation @effect("require_approval"). Its condition stops matching once a verified approval for that rule is in the request context. The Engine reports a deny caused only by such rules as require approval.

That reading of an annotation is TatarusGate's own, so it is pinned down in four ways.

- **The semantics carry a version.** Every bundle names its annotationSemantics version, and an Engine refuses a bundle whose version it does not implement.

- **One library evaluates.** The publish-time checker, the CI scenarios and the running Engine link the same evaluation library. A proof about one is a proof about the others.

- **Scenarios are a required check.** The enumerated policy scenarios in the Control matrix tab run on every change to a bundle or to the library, together with three known-bad patterns: an operator that does not parse, a forbid that reads an optional attribute without a guard, and a guard written with \|\|, which the validator rejects.

- **Standardisation is pursued upstream.** A proposal for a first-class third effect in Cedar is tracked under Open questions. The design does not depend on it.

Approval facts enter the context only from an assertion the Engine has verified. A team policy cannot set them.

### What is proved before a bundle is signed

Cedar policies can be analysed mechanically, which is the reason the floor is written in Cedar. The policy administration point runs Cedar's open-source analysis tooling, which rests on an SMT solver, and refuses to sign a bundle unless three properties hold.

| Property                                                                                                                         | What it rules out                                    |
|----------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------|
| Every team policy is confined to the team's own principals and resources                                                         | A permit that reaches another team's agents or tools |
| Every request the previous floor denied or held is still denied or held by the new floor, unless both signers name the exception | A floor change that quietly weakens the floor        |
| No forbid can be skipped: each one guards every optional attribute it reads                                                      | A rule that fails open on a missing value            |

The first and third are proved for every bundle. The second is proved for every floor change. The advisor is outside the proof and does not need to be inside it, because it cannot grant.

Forbid always beats permit in Cedar, so a team permit can never override a floor forbid. The proofs cover what that rule alone does not.

### Typed values

Policy compares values, so their types must be exact. Gate 4 validates the arguments against the pinned schema, using JSON Schema 2020-12 in full. It then converts money and other fractional numbers to Cedar decimals with four places, or to integer minor units. A rule about amounts over 500 treats 500.50 correctly. An amount is never compared without its currency: either the attribute fixes it, as amount_usd does, or the rule must also test an ISO 4217 code. A value that cannot be converted is an error, and an error is a deny.

### High-impact actions

Every tool in the Registry carries an action class. A security reviewer assigns it at approval, and a tool with no class is treated as the most dangerous one. A tool that falls in more than one class is registered under each, and carries the safeguards of every class it falls in.

Two more Registry attributes appear in the rules below. A trust tier runs from 0 to 3: tiers 0 and 1 are internal, tier 2 is a partner and tier 3 is untrusted. An autonomy level runs from L1 to L5: L1 and L2 may use read-only tools, L3 may also write within ownership checks, and L4 and L5 may also request destructive actions. An AgentBOM requests both, and a security-owned policy grants them.

| Action class          | Examples                                                           | Always applied                                                                                                                                                                                                                | Needs approval when                                                                                                      |
|-----------------------|--------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| Code execution        | Shell, interpreters, build and CI jobs, generated code             | A code-execution tool reached through a gateway runs only in a sandbox, with a deep-path audit on every call, whatever the route's mode. Commands are parsed and matched against rules as advice. The sandbox is the boundary | The tree is tainted                                                                                                      |
| Financial transaction | Payments, refunds, transfers, orders                               | Limits per call and cumulative limits per user, agent and time window. An idempotency key is required. A payment mandate from an agent-payment protocol is verified where one is presented. Deep-path audit on every call     | The call is above the limit. Two approvers above a higher one. The approver sees a preview, or a notice that none exists |
| Production filesystem | Reads and writes on production hosts and stores                    | Allowlists checked on resolved paths. Reads follow the processing domain                                                                                                                                                      | The call writes or deletes. The approver sees a preview of the change, or a notice that none exists                      |
| Production database   | Queries and changes on production databases                        | Read-only database roles for reads, which is the real boundary. Statements are parsed, not keyword-matched, with row limits and timeouts. Schema changes are denied                                                           | The call writes. The approver sees a preview, or a notice that none exists                                               |
| External sink         | Email, chat, webhooks, uploads, external models and partner agents | No extra rule                                                                                                                                                                                                                 | The tree holds Zone 3 content and sensitive data                                                                         |

A sixth class, internal_record, covers ordinary writes to internal business records, such as a note on a ticket. It is not high-impact. The taint rules under Data protection decide when such a write needs approval.

Within a class the effect also matters. Read-only calls run when team policy permits. Additive writes run for agents at autonomy L3 and above, inside record-ownership checks. Destructive calls always need approval, and only agents at L4 or L5 may ask.

**Parsing is advice.** A shell grammar cannot be matched reliably. Encoding, indirection, eval and nested interpreters all defeat it. The parser exists to catch honest mistakes and to give approvers and auditors a readable account of the command. What contains a hostile command is the sandbox: its system-call filter, its filesystem and its egress policy. No rule in this specification treats a parsed command as proof of what the command does.

**Code execution under tool hooks.** A shell command that a coding agent runs on a developer machine or a CI runner never crosses a gateway, so the hook is its only control and its receipt is lower-assurance. Managed settings require the agent's own sandbox where it has one. Such a machine holds no production credential. Whatever the command reaches beyond the machine, such as a production database, a payment API or a deploy, still crosses a gateway or a boundary sidecar, and the high-impact rule is enforced there. Enforcement modes gives the per-agent behaviour.

### Rules that hold everywhere

- **Default deny.** A route with no policy denies. Policies are validated against a strict schema, and the Engine fills every attribute with a safe default.

- **Tool servers do not describe their own risk.** MCP annotations such as readOnlyHint are hints from the server. Policy reads the class approved in the Registry, never the live value.

- **Teams can narrow, never weaken.** The platform floor is a set of Cedar forbid policies plus CEL require rules, locked at the gateway level. TatarusGate enforces this itself, because upstream's own merge lets a more specific policy override a broader one, and its CEL deny rules fail open on an evaluation error.

- **Limits are cumulative.** A per-call threshold is always paired with a velocity limit, so a hundred transfers just under the limit do not pass. For a high-impact class the running total is kept by the Token Service in PostgreSQL and reserved in the same transaction as the mint, so a lost cache or a restarted node cannot reset it. Across clusters the counter lives at the tenant's home cluster, or each cluster's ceiling is divided by activeClusterCount. A limit is never multiplied by the number of clusters.

- **Record scope follows the task.** When a delegation starts from named records, such as one ticket or one file, the set is stored on the txn record and can only shrink. The relationship check requires both the user's relationship and membership of that set. Policy reads the result as context.record_in_task_scope.

- **Signed bundles.** The platform bundle needs two signers. Enforcement modes gives the distribution and rollback rules.

- **Lists are masked.** tools/list, resources/list, prompts/list and Agent Card skills are filtered per caller and returned with a private cache scope, so a shared cache cannot hand one caller's view to another.

- **Changes roll out in stages.** Lint, the proofs above, unit tests against recorded requests, shadow evaluation on live traffic, a canary, then automatic rollback if denials or errors jump. Lint also reports a rule that can never match and a permit that a forbid always overrides. Shadow evaluation lists every recorded request whose decision would change. tatarusctl policy rollback restores the last good bundle by signing its content again under a higher version number, so an Engine never accepts an older version. A bundle is published only after its canary has passed, and every Engine must then run it within the rollout window.

## Human approval

A call that policy holds for approval pauses until a human approves the exact request, on a channel the agent cannot write to. Held calls include every destructive call and every call the taint rules flag.

An approval is a WebAuthn signature over a digest of the request. An authenticator shows no transaction text, so the signature proves that a person signed, and not what that person saw. The design therefore has two jobs: bind the signature to the request, and make what the approver sees independent of any single component.

### Who does what

Three components share the work, and no one of them can produce an approval alone.

| Component         | Does                                                                                                                                                                                                                          | Cannot                                                                                                                                  |
|-------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------|
| Token Service     | Stores each ticket: the canonical request and its preview, the digest H, the rules that hold it and the approvers. Mints the challenge. Sends each approver an independent notice. Verifies every assertion and marks it used | Sign for a person. It holds no approver key                                                                                             |
| Approval Verifier | Serves the signing page, the only page on the WebAuthn relying-party origin. Reads the ticket from the Token Service and runs the ceremony                                                                                    | Write a ticket, pick the request or mint a challenge                                                                                    |
| Approval Broker   | Routes tickets to people: queues, rotas, reminders, escalation and chat or email links                                                                                                                                        | Obtain a signature. It runs on a different origin, and a browser will not let that origin ask for an assertion scoped to the Verifier's |

The Approval Verifier is deliberately small. It is one static template and one ceremony, with its own workload identity, its own origin and no dependency on the broker. Authenticators are enrolled at its origin after a phishing-resistant sign-in at the IdP, and each public key is recorded in the Registry under a second administrator's signature.

### The flow

<img src="media/image4.png" style="width:6in;height:2.90178in" alt="Approval flow · six parties, nine steps" />

Approval flow · six parties, nine steps

The broker only delivers a link. The request the approver reads comes from the Token Service and the Approval Verifier, and the signature is made at the Verifier's origin, which the broker cannot use.

1.  **Hold.** Policy returns require approval. The Engine first evaluates the request again as if every hold were satisfied, and denies at once if the answer would still be a deny.

2.  **Preview.** Where the action class needs one, the Engine calls the tool's paired read-only preview under the caller's identity. It receives the records matched and the paths resolved, with their versions.

3.  **Ticket.** The Engine computes H and registers a ticket at the Token Service with the canonical request as it will be sent, after inspection, and with its preview. The caller receives an approval_ticket_id in the protocol's own pause signal. No connection is held open.

4.  **Routing.** The Approval Broker places the ticket in a lane and notifies the approvers on duty. Separately, the Token Service sends each approver its own notice: tool, target, key arguments and an eight-character code.

5.  **Display.** The approver opens the signing page. It shows the raw tool name, the target and the arguments in a fixed template, with real values, the names of the records they refer to, and the source of each value with every data zone that value was found in. It marks any value that arrived as pasted or unattested input, and it shows the tree's taint flags. Where a cumulative limit applies, it shows the running total and what this call would bring it to. It shows the preview, or says that the backend offers none. A deep-path finding appears only when it is not aligned or unsure, and only as a fixed label. The auditor's own text is never shown.

6.  **Signature.** The approver signs with a WebAuthn assertion that requires user verification. The challenge is derived from a fresh random value and H, and it must be used within 5 minutes of the page loading. For the classes named below, the approver also types the code from the notice.

7.  **Retry.** The caller retries with the ticket. The node checks the token, the revocation list and policy again, and the Engine runs the preview again. If the preview's digest differs from the one in H, the approval is void and the call is denied.

8.  **Mint and run.** The Token Service verifies each assertion against the Registry's public key and mints the token that carries H (Delegation rule 11), or the Token Vault releases the credential against it. The node then executes the stored request once, byte for byte, with its original idempotency key.

9.  **Record.** Who approved, when, H, the preview digest and the code mode are written into the decision receipt. The assertions are kept with the approval record for 400 days.

The retry never rebuilds the request. A model or an SDK that regenerates whitespace or an idempotency key on retry would otherwise cause false mismatches. The caller passes the ticket in \_meta.tatarus.approvalTicketId or the X-Tatarus-Approval-Ticket header, and the node checks that sub, the actor and txn match it.

### What the approver signs

H is a SHA-256 digest over the canonical JSON (RFC 8785) of:

- the tool name and the digest of its pinned definition;

- the final arguments, after inspection and any redaction;

- the idempotency key, where one is required;

- the target, sub, the actor chain and txn;

- the policy version and the rules that hold the call;

- the ticket's nonce and expiry;

- the digest of the preview, where the class needs one.

The Engine recomputes H before it accepts an approval as a fact for policy. The Token Service recomputes it at the mint, and the Token Vault at release where no token or call handle carries it. None of them takes another component's word.

### Pause signals

| Situation                                               | What the caller receives                                                                                                                |
|---------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------|
| The user in sub may approve, on MCP revision 2026-07-28 | An input-required result that carries a URL-mode elicitation                                                                            |
| The same, on revision 2025-11-25                        | The URL-elicitation-required error, -32042                                                                                              |
| Policy names a group, so the user may not approve       | Error -32080, approval_pending_group, with approval_ticket_id, approver_group and poll_after_ms. The orchestrator checkpoints and polls |
| Older MCP revisions and A2A                             | A refusal that carries the ticket and an approval link. The caller retries                                                              |

A group approval is never sent to the requesting user as a link, because the link would fail when clicked. A task paused in A2A's auth-required state follows later, since the gateway would have to own a task the agent never saw.

### Why the signature can be trusted

A signing page that lies is the central risk. It could show request A and collect a signature for request B. Four measures address it, and each covers a failure the others do not.

| Measure                  | How it works                                                                                                                                                                                                                                             | What it defeats                                                                                                                            |
|--------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------|
| Origin separation        | Only the Approval Verifier's origin can request an assertion. The Token Service checks the origin and relying-party ID inside every signed assertion                                                                                                     | A compromised broker, a phishing page and a look-alike link                                                                                |
| Independent notice       | The Token Service sends the request summary and a code through a channel that neither the broker nor the Verifier controls                                                                                                                               | A wrong or stale page. The approver has a second account of what is being asked                                                            |
| Code entry               | The code in the notice is a keyed code: eight characters of a MAC over H, under a key only the Token Service holds. It appears nowhere on the page. The approver types it, and the Token Service accepts the assertion only with the code for the same H | A compromised signing page. To get request B approved, it would need the approver to read B's notice, which describes B, and type B's code |
| Transaction confirmation | For a payment, the browser's own confirmation dialog shows the payee and the amount, and the signed client data carries them. The Token Service checks them against the ticket                                                                           | A lying page, on browsers that support Secure Payment Confirmation                                                                         |

A code is used in one of two modes.

- **Compare mode.** The page and the notice both show a code derived from H, and the approver checks that they match. This catches a wrong page. It does not stop a page that lies, because such a page can display any code.

- **Entry mode.** The approver types the keyed code. The platform floor requires entry mode for every financial transaction, every destructive call and every call that needs a second approver. Policy can require it anywhere else.

WebAuthn does not define this use. Level 3 expects a random challenge and shows no transaction text, and W3C's payment-confirmation specification calls a challenge that carries transaction data a misuse of the field. The binding is therefore TatarusGate's own profile, and its strength rests on the measures above. Secure Payment Confirmation is used where the browser offers it, because there the display is the browser's.

### Preview and change control

The Engine holds no database or host credentials, so it cannot look at rows or files itself. For a production database or filesystem change, or a financial transaction, the tool's Registry entry names a paired read-only previewTool, or the server implements the x-tatarus-preview capability, or the entry declares previewSupported: false.

- **The preview is bound into H.** It returns the matched record identifiers, the resolved canonical paths and the current version of each row or file.

- **The preview is checked again at dispatch.** The gateway re-runs it and compares digests.

- **The backend closes the last gap.** The call carries the digest in \_meta.tatarus.expectedPreviewDigest and X-Tatarus-Expected-Preview-Digest, and the backend must commit with optimistic concurrency, so a change between the check and the commit fails the write. Each tool's entry records whether its backend enforces that header at commit. Where it does not, the signing page says that a change made after dispatch is not caught.

- **No preview is stated, never implied.** A backend without one declares previewSupported: false. The signing page then says that no live preview exists for this change.

### Clocks

How long a person may take and how old a signature may be are separate questions.

| Clock                                          | Default                  | Purpose                                       |
|------------------------------------------------|--------------------------|-----------------------------------------------|
| Ticket lifetime, one approver                  | 15 minutes               | Time for a person to notice and decide        |
| Ticket lifetime, two approvers                 | 30 minutes               | Two people rarely act within one short window |
| Ticket lifetime on a route marked asynchronous | Up to 24 hours           | Batch work that can wait for office hours     |
| Challenge freshness                            | 5 minutes from page load | Bounds the age of a signature                 |
| Single use                                     | Always                   | An assertion is marked used at the mint       |

### Who may approve

- The approver is the user in sub for actions on their own data, or a group named by policy. It is never a workload.

- Where policy names a group, the approver cannot be the user in sub or the owner of an agent in the actor chain.

- Where policy names a group, the approver of a call in a linked root also cannot be the user in sub of a tree the root is linked to, directly or through another linked root, or the owner of an agent in any actor chain of such a tree. The Token Service reads both from its txn records and its mint log, and refuses such an approver at the mint.

- An assertion counts toward a rule only if, when the Token Service verifies it, the approver has not been revoked and, where policy names a group for that rule, still belongs to that group by the membership the IdP last reported. Each IdP adapter states in the deployment record how soon a removal from a group takes effect. A user-deactivation event voids that user's approver keys and every approval they gave that no mint has used.

- When several rules hold a call, each rule's approvers must sign.

- Actions above a threshold need a second person.

- Chat tools can notify. They cannot approve.

### Throughput, fatigue and abuse

Approvers are a finite resource, and an attacker who cannot pass a control can try to exhaust the people behind it. A flood of requests either stops legitimate work or teaches approvers to sign without reading. Approval capacity is therefore engineered like any other capacity.

| Control                                     | Default                                        | Effect                                                                                                                                                                                                                                                                                   |
|---------------------------------------------|------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Pending approvals per tree                  | 3                                              | Repeated denials suspend the tree                                                                                                                                                                                                                                                        |
| Requests per requesting agent, and per user | 12 an hour each (proposed)                     | One agent or one user cannot fill a queue                                                                                                                                                                                                                                                |
| Requests per team                           | 60 an hour (proposed)                          | One team cannot starve the others                                                                                                                                                                                                                                                        |
| Pending tickets per approver group          | 10                                             | Beyond it, the lowest lane is refused with 503 and Retry-After, and the refusal is counted                                                                                                                                                                                               |
| Priority lanes                              | Interactive personal, interactive group, batch | A person who is waiting is served before a batch job                                                                                                                                                                                                                                     |
| Duplicate suppression                       | On                                             | A request identical to a pending one joins it. One identical to a request denied in the last 15 minutes is denied without asking                                                                                                                                                         |
| Grouping                                    | On                                             | Related tickets from one tree and rule appear together. Each is still signed on its own                                                                                                                                                                                                  |
| Rota                                        | Required                                       | A rule that names a group names its rota. Policy lint fails where the rota does not cover the route's hours. An approver excluded from a call does not count as on duty for it. With nobody on duty who may approve the call, it is refused at once with the reason approver_unavailable |

Each approver group has four published measures: arrivals, time to decision, the share approved, and the share that expired or was shed. Decisions made faster than a person can read the page are flagged.

An **approval-pressure alert** fires when a group's arrivals leave their normal band, when the expired or shed share crosses a threshold, or when one source accounts for most of a queue. The alert is a security signal. It names the source, and the governance loop can quarantine that agent. A campaign that tries to weaponise the queue then shows up as an attack, and not only as a run of 503s.

Approvers are also tested. The attack loop sends drill tickets whose page and notice disagree, and it measures each group's false-accept rate. Operations gives the schedule.

### What remains

- An attacker who controls both the signing page and the approver's notice channel can defeat code entry. The channels are chosen so that no one administrator holds both.

- A compromised approver device is outside this design. The second approver and the notice are what limit it.

- The Token Service is trusted for approvals, as it is for every token. Its compromise is a compromise of the trust core, which the threat model covers.

- Compare mode depends on a person looking. The drills measure how often they do.

## Tool, MCP, A2A and model mediation

Agents reach tools, other agents and models only through Registry entries that were approved and pinned. Anything unregistered, or changed since approval, is invisible and cannot be called.

Routes follow one path convention, set per route in Kubernetes Gateway API resources: /v1 for model traffic, /mcp/\<name\> for MCP endpoints and /a2a/\<name\> for agents.

### Registry

One catalogue holds MCP servers and their tools, A2A agents, REST services exposed as tools, skills, and models and inference pools.

- **Lifecycle.** An entry moves through draft, staged, approved, quarantined and deprecated. Only verified, signed evidence moves it to approved.

- **Two admission tracks.** A workload the organisation builds or runs enters with a signed AgentBOM, build provenance and an image signature. A hosted third-party MCP server, which has no image to sign, enters on the remote_saas_mcp track: a pinned HTTPS origin, a pinned TLS key or OAuth issuer, and a snapshot of its tools and prompts signed by two reviewers. Such a server is trust tier 2 or 3, and what it returns is Zone 3. Supply chain and closed-loop governance gives both tracks.

- **What an entry records.** An accountable human owner, a review date, the workload's SPIFFE ID, a trust tier, pinned digests, permitted egress, a sandbox profile, a processing domain and, for a source, the data zone of the content it returns. An agent or MCP server entry also declares stateIsolation, whether it is agentic, and how call handles reach it.

- **What a tool records.** Its action class, its effect (read-only, additive or destructive), its taint labels, whether it is idempotent, its preview tool where the class needs one, whether its backend enforces the expected preview digest at commit, a status tool where the backend can say what became of an idempotency key, and an optional call quota. A high-impact tool on a sandboxed server also records the operation template that its outbound request must match.

- **Generated tools get the same review.** A tool generated from an API description enters as a draft. Anything that is not a read defaults to destructive.

**Review dates expire gradually.** An entry that lapsed at midnight and quarantined itself would turn a missed renewal into a production outage. The owner is alerted 30, 14, 7 and 1 days before the date. On the date, deployments and upgrades of the entry are blocked. Seven days later, every tool that is not read-only needs approval. Renewal needs the owner and a second person. Immediate quarantine on expiry is kept for temporary exceptions and for trust tier 3.

### MCP

- **Two protocol eras.** MCP revision 2026-07-28 is stateless and not wire-compatible with 2025-11-25 and earlier. The fork already speaks both.

- **Legacy sessions need no sticky routing.** For a 2025-11-25 server with several stateful pods, the gateway seals the backend pod's endpoint, the upstream session ID, the tenant, the user, the client, the Registry entry version and an expiry into the session identifier it gives the client. Any replica in the gateway pool can open it and route back to the owning pod. The identifier routes and nothing more: every request that presents it is authorized again, and so is a stream that resumes. The sealing key is derived per gateway pool and per 24-hour epoch, as Key management describes.

- **Continuation state is sealed as well.** Where a 2026-07-28 server returns state with an input-required result for the client to send back, the gateway seals it with the tenant, the user, the client, the tool, the Registry entry version and an expiry, as it seals a legacy session identifier. The next round is authorized again, and state that comes back from another user or client, with a call to another tool, after the entry's version changed or after its expiry, is refused.

- **Transports.** Streamable HTTP inbound and toward backends. The deprecated HTTP+SSE transport is off by default, and there is no HTTP/3, which upstream does not implement. A stdio server is wrapped in a sandbox pod behind an HTTP shim, so the gateway itself never spawns a tool server. Each route lists the transports it accepts, and a request over any other is refused.

- **Virtual MCP servers.** A role-scoped endpoint aggregates approved tools from several backends. Tool names are prefixed with a server identifier, and a name collision is rejected at registration.

- **What is authorized is what is forwarded.** Policy reads the JSON-RPC body, and the enforcement point forwards its own canonical form of the request it evaluated. Duplicate keys, invalid encodings and any mismatch between the body and a header that mirrors it, the routing headers Mcp-Method and Mcp-Name among them, are rejected. Headers that mirror the body are rebuilt from the final body when gate 6 has changed it. The protocol version header must name a revision that the Registry entry allows. A request that carries an Origin header is refused unless the origin is on the route's list, which closes DNS rebinding from a browser. Size and depth limits apply before parsing.

- **Retries are conservative.** The gateway never repeats a tool call unless the Registry marks the tool idempotent or nothing was sent. A destructive call carries an idempotency key that is part of the approval digest. The data plane's own retry policy is set on every governed route to the same rule and is never left at the upstream default. Dispatch and outcomes, under Request lifecycle, says what happens when an outcome is unknown.

- **REST services** are exposed as MCP tools from their OpenAPI description. Upstream supports OpenAPI targets only in file configuration, so the Kubernetes path is new work. gRPC translation is not in the fork and is deferred.

**Pinning.** MCP defines no signing or pinning, so the gateway does it.

| Question             | Answer                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
|----------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| What is pinned       | Every tool definition, the server's instruction block and every prompt template from prompts/list                                                                                                                                                                                                                                                                                                                                                                        |
| How a tool is hashed | SHA-256 over the canonical JSON (RFC 8785) of the whole descriptor a model can see: name, description, input schema and annotations, plus title, output schema and \_meta where present. An omitted or empty annotation set is normalised to an empty object. The scheme is named rfc8785-jcs-v2 and matches the one the reference AgentBOM tool emits, so one digest serves both. A descriptor with a top-level field outside that list is refused, never hashed around |
| Who computes it      | CI, which signs it with the AgentBOM                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Where it is checked  | On every list and every list-change event, because a call carries no definition. A call is allowed only for a tool whose pin is currently verified. The gateway lists again when its last verified list for a backend is older than 5 minutes (pinMaxAge, proposed), so a server that changes a tool without announcing it is caught                                                                                                                                     |
| What the model sees  | The approved definition from the Registry, never the server's live text                                                                                                                                                                                                                                                                                                                                                                                                  |
| On drift             | Only the changed item is hidden and denied, and an alert is raised. A planned upgrade can carry the old and the new digest for at most 7 days. Repeated drift, or a change of identity or signature, quarantines the backend. Re-pinning needs a second approver and fresh evidence                                                                                                                                                                                      |

**Servers cannot ask for more.** A request that a server sends back toward the client is denied unless the Registry allows it. Which requests exist depends on the protocol era.

| Reverse-direction feature                                | Revision 2025-11-25 and earlier                                                                                           | Revision 2026-07-28                                  |
|----------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------|
| Sampling: the server asks the client's model to generate | Denied unless the Registry allows it. When allowed, the request is inspected as Zone 3 and charged to the caller's budget | Deprecated by the revision. Denied, with no override |
| Roots: the server asks what the client can see           | Denied unless the Registry allows it, then filtered                                                                       | Deprecated by the revision. Denied, with no override |
| Elicitation by form                                      | Allowed only where the Registry allows it. A form that asks for credentials is blocked                                    | The same rule, carried in an input-required result   |
| Elicitation by URL                                       | The URL must point at the server's registered domains                                                                     | The same rule                                        |

**Outbound fetches use one hardened client.** It blocks private, link-local and cloud-metadata addresses, including IPv4 addresses mapped into IPv6 and address literals in non-canonical forms, unless the host is listed in the Registry or the platform floor. It connects to the address it resolved and checked, which closes DNS rebinding. Redirects are not followed, and public URLs come from configuration, never from request headers.

### A2A

- **Version.** A2A 1.0. The fork proxies the JSON-RPC binding today. The gRPC and HTTP+JSON bindings are deferred past the second release. Requests in the older 0.3 form are passed through, and their method names are mapped to the same operations for authorization. A 0.3 request that maps to none of those operations is refused.

- **Each operation is authorized and rate-limited on its own:** SendMessage, SendStreamingMessage, GetTask, ListTasks, CancelTask, SubscribeToTask, the four push-notification configuration operations and GetExtendedAgentCard.

- **Tasks have owners.** Reading, listing, cancelling and subscribing to a task are authorized against the user and the delegation tree that created it. The gateway keeps the mapping from its own task ID to the tenant, the owner and the agent instance that holds the task, so a task ID that was guessed or learned elsewhere opens nothing. A kill is the one exception: its cancellations are authorized by the kill itself, each with a token good for CancelTask alone.

- **Agent Cards must be approved and pinned.** A2A makes the origin's signature optional. TatarusGate requires it for partner agents and accepts unsigned cards from inside the organisation, where the Registry's review, counter-signature and pin carry the trust. The card is fetched from /.well-known/agent-card.json, canonicalised (RFC 8785) and, when signed, verified (RFC 7515) against keys pinned in the Registry. A key URL inside the card is never followed.

- **The gateway signs the card it serves.** The fork rewrites a card's URLs to point at the gateway, which breaks the origin's signature. Card text is presented to models as untrusted data.

- **Discovery is tiered.** The public card is minimal, the extended card needs authentication, and skills are masked per caller.

- **Push notifications are off by default.** A webhook URL is an outbound request the caller controls. When enabled, it must match the Registry, it counts as an external sink, and each delivery is authorized again when it is sent.

- **Partner messages are signed.** From Phase 2 a partner route can require an HTTP message signature (RFC 9421) over the method, the target, the content digest, the creation time and a nonce. The key is pinned in the partner's Registry entry. The gateway checks the signature against a replay cache and refuses a message more than 60 seconds old (proposed). A partner route that can reach a high-impact tool must require it. The signature proves which partner sent which request. It does not make the content trusted, and a partner's tree still starts tainted.

- **Asynchronous results get the full response pipeline,** under the tree that started them. A result that arrives after its tree was revoked or expired is discarded at gate 8 and recorded.

- **Message integrity.** A2A defines no message signatures or replay protection. Inside the mesh, mutual TLS is enough. Between organisations, the partner signature above supplies both on a route that requires it.

- **Partners are re-minted at the edge.** A partner's token is exchanged for a local one, its claims become labelled attributes, and its trees start tainted.

- **Hops and payloads.** A call to anything registered as an agent spends one unit of hops_left, as Delegation defines. Payload types the target's card does not declare are rejected.

### Model routing and budgets

- **Two ways in.** A unified /v1 format fronts cloud providers and self-hosted pools. Provider-native routes pass the Anthropic Messages, Gemini GenerateContent and OpenAI Responses formats through unchanged in shape, so prompt caching and structured outputs keep working. Both go through the same gates.

- **Failover** on 429, 502, 503 and 504 happens only before the first streamed byte. It returns the request to gate 4 for the new provider, so policy, the processing-domain check and inspection run again, and nothing reaches that provider on the first provider's decision.

- **Provider-side state is off by default on governed routes.** Features that keep conversation state at the provider, such as a previous-response reference, stored assistants or a cache shared across an information barrier, would let content skip inspection on the next turn. They are denied unless the route enables them, and never on an MNPI route.

- **Self-hosted pools** are routed through the Kubernetes Gateway API Inference Extension. Scoring on prefix-cache hits, queue depth, KV-cache use and adapter affinity belongs to the endpoint picker, which moved to the llm-d router project in 2026. GPU utilisation is not one of its signals. Prefix-cache reuse is scoped per tenant.

- **Budgets are keyed on verified identity:** user, agent, team and the txn minted at entry, never an identifier the caller chooses. Virtual-key and context-ID budgets are not used for that reason. The fork's own budgets attach to API keys and settle after the response, so TatarusGate replaces them.

- **Reservation is realistic.** Reasoning models advertise output limits of tens of thousands of tokens, and reserving the maximum would exhaust a budget on paper. Gate 3 reserves the input tokens plus the route's expected output, which defaults to the rolling 95th percentile for that model and route. A stream that crosses the remaining budget is cut. Gate 8 settles the exact usage. Alerts fire at 75% and 90% of a budget.

- **High-rate budgets use allowance leases.** For read and LLM budgets, each node draws a short-lived allowance from the shared counter in Valkey and spends it locally, so parallel calls from one tree do not contend on a single key. Cumulative limits on financial and other high-impact actions are never leased. They stay strictly atomic.

- **Prices fail safe without blocking releases.** A model with no entry in the price feed is charged at its provider's fallback ceiling, a conservative figure signed in the platform baseline. A model with neither is blocked.

- **Virtual keys**, the per-team API keys that LLM gateways issue, survive only as budget labels. For SDKs that can only send an API key, the gateway issues compatibility keys that are valid for at most 24 hours, work only on LLM routes and only from the workload they were issued to. A compatibility key works only while the gateway holds a provider credential lease for it. A lease lasts 60 seconds at most, and the trust service checks the revocation list for the key's workload, user and tenant before each renewal. A killed workload's compatibility key therefore dies within one lease, whatever its nominal lifetime.

- **Semantic caching and prompt mirroring are deferred.** The fork has no response cache, and its mirror sends no request body. When a cache is added it is keyed per user, never used for a tainted tree, and it re-runs output checks on a hit.

### Provider-hosted tools

A model request can ask the provider to run web search, URL fetch, code execution, file search or a remote MCP connector on the provider's side, where no enforcement point sees the call.

- **Unregistered hosted tools are stripped.** The model route removes every hosted tool that is not in the Registry and denies a request that names an unregistered remote server. A remote MCP server is registered as an MCP backend, so that each call to it crosses the gateway. Naming it as a provider-side connector instead is refused unless policy allows that server by name, because the provider would then make the calls out of the gateway's sight.

- **A registered hosted tool is a tool.** It has an action class and taint labels. A fetch or a connector counts as an external sink.

- **The rules apply to the request that enables the tool.** The provider runs the calls itself, so the gateway cannot pause, audit or approve them one at a time. Where a call of that class would need approval, as in a tainted tree, the tool is stripped from the request, or the whole request needs approval.

- **A hosted read is counted before it happens.** When a request enables a registered hosted tool that is a Zone 3 source, every hosted tool in that request is decided as if the tree had already taken in Zone 3 content, because the provider can read and then send within that one request. On a tree that holds sensitive data, each hosted tool in the request that is an external sink is then stripped, or the whole request needs approval. The model call itself is decided on the tree's flags as they stand.

- **The result is a blind spot, and the response is treated accordingly.** A hosted tool's result reaches the model before any scan, and the Engine never sees it. The response that follows is therefore handled as uninspected content derived from Zone 3: it is scanned as Zone 3, it taints the tree, and the hosted tool is listed for the auditor among what the agent has read.

- **The next action can be held.** With the route option hostedToolResults: hold_next_call, the first tool call after such a response needs approval, whatever its class. The default, taint, relies on the taint rules.

Hosted tools are a convenience with a known blind spot. No content-level check exists for what the provider's tool returned. The capability table says so, and a route that cannot accept it registers no hosted tool.

## Inspection

Content is inspected in three layers of rising cost, and a router decides how far each message goes. None of the three is the security boundary. Adaptive attackers have bypassed most published detectors and judges that have been tested, so a verdict can only restrict. The deterministic rules decide high-impact actions.

| Layer            | What it does                                                                                                                                                                                                                                                     | Budget                                                                                                                                                                                                                    | Runs on                                         |
|------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------|
| 1\. Spotlighting | Marks Zone 3 content so the model can tell data from instructions, and adds matching instructions to the system prompt                                                                                                                                           | No added model call. Markers are stable across turns, so provider prompt caches keep working. Encoding lengthens a prompt by about a third and can lower answer quality, so it is measured per model before it is enabled | Every model request that carries Zone 3 content |
| 2\. Fast path    | Small open-weight classifiers and deterministic detectors for injected instructions, jailbreaks, personal data, secrets, unsafe code and restricted-list terms. Text is normalised first, and long inputs are split into overlapping windows scanned in parallel | Under 50 to 100 ms per check on the reference GPU. The percentile is fixed at Phase 3b                                                                                                                                    | Every inspected message, in both directions     |
| 3\. Deep path    | An auditor model judges whether a proposed action follows from the user's goal and from enterprise policy. It sees the data zone of everything the agent has read, and it runs inside a processing domain allowed for the request's data                         | 1,000 ms inline. On high-impact routes, a 2,000 ms hold and then a pending ticket                                                                                                                                         | Only what the router sends                      |

### Data zones

Every piece of content that enters a model's context carries a data zone: a label for how far its source can be trusted. The label is set from the source when the content enters, and it decides how the content is marked, scanned and allowed to act.

| Zone   | What it holds                                                                                                                                                                                                            | What it may do                                     |
|--------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------|
| Zone 1 | Hardened system prompts, verified internal documents, and pinned tool definitions, skills and rule files                                                                                                                 | Instruct the model                                 |
| Zone 2 | The authenticated user's own prompts, task messages from internal agents acting for that user, and results from internal tools granted Zone 2                                                                            | Direct the task, within policy                     |
| Zone 3 | Everything else: emails, web pages, READMEs, code repositories, external documents, files a user uploads, tool results from outside sources, messages from partner agents, and content from a source with no valid grant | Inform only. It is never treated as an instruction |

- **The source decides the zone.** Each registered source (a tool, MCP server, retrieval index, document store, memory store or agent) has a data-zone grant for the content it returns, signed by security reviewers like the other grants. The grant describes who wrote the content, not who runs the server: a first-party mail tool returns Zone 3. An AgentBOM can request a zone, and the less trusted of the requested and granted zones applies. A source with no valid grant, or at trust tier 2 or 3, is Zone 3.

- **Zone 1 is earned.** A system prompt is Zone 1 only when it matches the hardened prompt pinned by digest in the agent's Registry entry. The pin may be a template with named slots, and any other text in the system message, a filled slot included, carries the zone of its own source. Tool definitions, server instructions, skills and rule files count as Zone 1 while they match the pins a reviewer approved.

- **Verified documents stay verified only while they are checked.** A document store gets a Zone 1 grant only if its documents are reviewed internal content whose digests or signatures are checked on read. A document that fails the check is Zone 3, so an agent cannot write its way into Zone 1.

- **Labels are set where content enters.** The Engine labels the parts of a model request whose origin it knows: the pinned system prompt, the user's message captured at the edge, tool results, memory reads and messages from other agents.

- **Labels follow content across turns.** As messages and tool results pass through within a tree, the Engine records a keyed digest of each normalised block with its verified zone. When an agent later sends its whole history back to a model, a user turn already verified as Zone 2 is recognised as Zone 2, even after the tree has read an email. A block the Engine cannot attribute, or one that was altered, is Zone 3. There is one exception. Where the workload's Registry entry shows that every source it can reach is mediated by the gateway, such a block takes the least trusted zone the tree has taken in, because nothing less trusted could have reached it. The exception does not apply to a single_user or shared_mutable workload, which keeps state between requests: there a block the Engine cannot attribute may come from an earlier tree, so it is Zone 3.

- **The agent's own process can only lower a zone.** The middleware adapter can label what the agent assembles itself, such as a retrieved document placed in a prompt. Its label can lower a zone and never raise one, because code in the agent's process can change it.

- **Labels survive copying.** A memory entry takes the least trusted zone its tree had taken in when it wrote, never Zone 1 and never more trusted than its store's grant. A message or reply from another agent takes the less trusted of that agent's grant and the least trusted zone its tree has taken in. OCR text and transcripts keep the zone of their image, audio or video, and content mixed from several zones takes the least trusted one.

- **A label is never carried in the content.** Markers in text are only spotlighting. Content that claims to be a system prompt or Zone 1 stays in the zone of its source.

- **Some inputs have a fixed zone.** A file a user uploads is Zone 3 unless it matches a verified internal document. Under tool hooks, files a coding agent reads from a repository are Zone 3, and so are rule files such as AGENTS.md and skills that a repository brings without an approved pin. The agent loads those itself, and can reload a skill during a session, without a hook seeing them enter, so their zone cannot stop them instructing it. That is a limit of tool-hook mode.

The zones drive the other controls. Spotlighting marks Zone 3 content and delimits Zone 2. The fast path scans Zone 2 and Zone 3 for injected instructions, and everything except the pinned system prompt for personal data, secrets and restricted-list terms. A tree that takes in Zone 3 content is tainted. The deep path checks that Zone 1 or Zone 2 content asks for the action.

### Pasted text: the limit of Zone 2

Text that a user pastes into a prompt arrives as the user's own words. The Engine cannot tell it from typed text, so it is Zone 2 by default, and Zone 2 may direct the task. On a compromised endpoint, or with a user who pastes a poisoned document, an injected instruction therefore passes as an authorised one. This is the cleanest route to goal hijack that survives the other controls, and it is stated wherever data zones are offered as a defence.

Three measures reduce it. None removes it.

- **Input-method metadata.** First-party clients attach to each block how it was entered: typed, pasted, dictated or attached. The edge records it with the goal turn. A client that sends no metadata is unattested.

- **Demotion.** With the route option pastedContent: demote, pasted and unattested blocks are Zone 3. They are spotlighted, they taint the tree and they cannot direct a high-impact action. The cost is friction: a user who pastes an instruction must restate it.

- **A flag for the approver.** The signing page marks every value that came from pasted or unattested input.

The fast path scans pasted text in every case. The metadata comes from the client, so a fully compromised endpoint can forge it. Demotion of unattested content is the setting for fleets where that risk is real, such as unmanaged devices and coding-agent workstations.

### Where an argument came from

Policy can ask whether a value in a tool call appeared only in untrusted content. A rule can then require approval for a payment to an account number that appears only in an email.

- **What policy reads.** context.arg_zones maps each argument to a zone: the most trusted zone in which the Engine found that value among the content the tree has read. A value it did not find takes the least trusted zone the tree has taken in, and Zone 3 on a single_user or shared_mutable workload, because it may come from state kept from an earlier tree. A value on the tenant's list of Zone 3 values, which Taint describes, takes Zone 3 wherever it was found. The receipt and the signing page list every zone the value was found in, so a payee that an email also named is shown as such. A zone is evidence about where a value came from. It restricts and never grants: the bundle linter refuses a permit that rests on a zone alone.

- **What is indexed.** Only identifiers worth tracking: email addresses, URLs, UUIDs, account, IBAN and card numbers, invoice numbers, file paths and host names. Hashing every substring of everything read would make common words and numbers collide and would exhaust memory. The index holds at most 2,000 identifiers per tree, as keyed hashes. Past the cap, new values count as unmatched.

- **Values are normalised first.** Separators are stripped from IBANs, card numbers and phone numbers, and paths and URLs are put in canonical form, so trivial reformatting does not hide a match.

- **Trust is not inherited by coincidence.** A value shorter than 8 characters, a low-entropy scalar such as true, 100 or USD, and any literal that appears in a tool description or a system prompt never gains Zone 1 or Zone 2 standing from a match. An attacker cannot launder a value by reusing a number that happens to appear in a schema.

Matching is still exact after normalisation. A value that is split, encoded or computed is not found and takes the tree's least trusted zone, which is the safe direction.

### Spotlighting

- **Three modes, chosen per route.** Delimiters wrap content in markers. Datamarking weaves a marker through the content and is the default. Encoding transforms the content, for example to Base64. Each mode adds a matching instruction to the system prompt.

- **Markers are unpredictable to content and stable to caches.** A random seed is drawn when the tree starts and is stored in the txn record. The marker for a block is an HMAC over the seed, the turn and the block's identifier. The same block gets the same marker on every later turn, so the provider's prompt cache still matches the prefix. A marker learned from one block does not reveal another's, and no long-lived key sits on an enforcement point.

- **Content cannot forge a marker.** Before marking, the Engine strips anything shaped like a marker from the content, so Zone 3 text cannot close its own markers or open a Zone 2 block. Turns that were already marked are recognised and never marked twice.

- **Signed reasoning is left alone.** Reasoning blocks that a provider signs must be returned byte for byte. They are scanned read-only and never rewritten.

- **What is marked.** Every part of a model request labelled Zone 3 is marked, and Zone 2 is delimited. Zone 1 is never marked, and the added instruction tells the model that only Zone 1 and Zone 2 may instruct.

- **Under tool hooks** the Engine does not see the model request. It wraps tool output through the post-tool hook, on agents that let a hook replace output, and adds the instructions as session context.

### The fast path

- **The default bundle is permissively licensed.** It holds Apache-2.0 and MIT models, such as PIGuard, the Horizon-Labs guards, Granite Guardian, Qwen3Guard and OpenAI's Privacy Filter, with Presidio for personal data. Prompt Guard, Llama Guard and ShieldGemma ship under the Llama community licence or the Gemma terms, which are not open-source licences in the usual sense, so they are opt-in adapters.

- **Every detector is a plug-in.** Model, version, tokenizer and threshold are pinned together and re-tested on every change. Thresholds are calibrated per content type on the customer's own traffic, and model defaults are never shipped.

- **Windows are cached by content.** A long conversation resent on every turn would otherwise be rescanned in full each time. Before a window goes to a classifier, the service looks it up by tenant, policy bundle digest, detector bundle pin, data zone and the hash of the normalised window. Entries live 15 minutes. Only new windows, and windows that span a block boundary, reach the GPU.

- **Cloud guardrail services are opt-in.** The fork ships connectors for Amazon Bedrock Guardrails, Azure Content Safety, Google Model Armor and OpenAI Moderation, and they are off by default. Each sends content to a cloud service, so a route may turn one on only where that service's processing domain is allowed for the route's data. Its verdict can only restrict. Custom guardrail scripts in WebAssembly or JavaScript are not supported.

### The router

Each route runs in one of three modes: fast only, deep on risk (the default) or deep always. A route that carries code execution or financial transactions cannot be set to fast only. In the default mode the deep path runs when any of these holds:

- the tool belongs to a high-impact action class;

- the tree is tainted;

- a fast-path score falls in the uncertain band;

- policy asks for it on that route.

A sample of low-risk traffic also goes to the deep path off the request path, to measure what the fast path misses.

### The deep path

- **A structured view, not the raw trace.** The auditor gets the goal turns, the tool name, the arguments with the zone of each value, and the zone and source of what the agent has read. Raw tool output and free-form reasoning are withheld where possible, because published attacks steer an auditor through the agent's own trace.

- **The goal is the user's own words, turn by turn.** A gateway or boundary sidecar appends every authenticated Zone 2 user message to the tree's goal turns. Assistant replies and tool output are never added. A follow-up such as "refund the duplicate charge" is judged with the turn before it. A bare "yes" or "ok" names no action, so on a high-impact call it yields unsure, and the approver sees the full request.

- **Where no boundary exists.** Middleware and tool hooks pass the run input or the submitted prompt. That is enough to restrict local actions, and the verdict is labelled lower-assurance. For a high-impact action only goal turns captured at a boundary count.

- **Where no user exists.** A two-legged run has no user goal, and nor does a tree that a partner agent starts, since the partner's request is Zone 3. The auditor checks either against the purpose statement approved in the agent's Registry entry, which counts as Zone 1. With no goal at all, the verdict is unsure.

- **A different model family from the agent's,** a fixed output schema (aligned, not aligned or unsure, with a short reason) and input already screened by the fast path.

- **A verdict can only restrict.** Aligned: the action continues to the remaining gates. Not aligned: the action is denied and the tree's taint is raised. Unsure: the action requires approval.

- **Zone 3 cannot direct an action.** An action is aligned only if Zone 1 or Zone 2 content asks for it. Zone 3 content may still supply its values, such as the address to reply to, and policy decides whether such a value needs approval.

- **Content, not only actions.** When the trigger is an uncertain score on a tool result or a retrieved document, there is no action to judge. The service then runs a larger content classifier on that item, and the result can only block the item or raise taint.

- **A pluggable auditor.** The pattern follows Meta's AlignmentCheck, which is still experimental upstream, so TatarusGate implements the interface and does not depend on that package. Open-weight options under Apache-2.0 include gpt-oss-safeguard, Granite Guardian and Qwen3Guard. An enterprise auditor is a registered model with a Registry entry and a processing domain. When a provider hosts it, the service calls it through the egress enforcement point, which injects the credential.

### Deadlines and hold mode

The only published figures for a tool-call alignment judge are a median near 1.5 seconds and a 95th percentile near 2.6 seconds on a small hosted model. A blocking budget under one second is a target that no public measurement supports. The design therefore does not depend on it.

| Mode   | Where it applies                       | Behaviour                                                                                                                                             |
|--------|----------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------|
| Inline | Routes that are not high-impact        | The call waits up to 1,000 ms for a verdict. Past the deadline the item counts as fast-path only, and its tree is tainted                             |
| Hold   | The default on every high-impact route | The call waits up to 2,000 ms. If no verdict has arrived, the caller receives a pending ticket with the reason audit_pending, and the audit continues |

A pending ticket resolves itself when the verdict lands. Aligned: the ticket becomes redeemable. When the caller retries, the node checks the token, the revocation list and policy again, the relationship and task-scope check included, as on an approval retry, and then runs the stored request byte for byte. A deny on that check voids the ticket, and a result that requires approval turns it into an approval. Not aligned: the ticket is denied. Unsure: the ticket becomes an approval and is routed to a person. A high-impact action already tolerates a wait for a human or a slow backend, so holding it for an audit costs little and takes the auditor's latency off the critical path.

If the deep-path service is down, a high-impact action goes to approval while the approver group's queue is under its limit. After that, or where no approver is configured, it gets 503 with Retry-After. It is never waved through.

### The quality bar for an auditor

A faster auditor is worth nothing if it is easier to fool. An auditor is admitted to the blocking path only when it meets a measured bar, so the Phase 3b gate trades two measured quantities and never latency alone.

| Measure                                                                                                                 | Bar                                                  | Status                           |
|-------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------|----------------------------------|
| Attack success with the auditor in the loop, on the fixed suite (AgentDojo and the tool-call attack sets under Sources) | At most 5%                                           | Proposed, calibrated at Phase 3b |
| Attack success under the release's adaptive attack loop                                                                 | No worse than the auditor it replaces, and published | Proposed                         |
| Legitimate high-impact actions judged not aligned                                                                       | At most 2%                                           | Proposed                         |
| Legitimate high-impact actions judged unsure                                                                            | At most 10%, because each one costs an approval      | Proposed                         |
| Latency on the reference hardware                                                                                       | Median and 95th percentile published with the scores | Decided                          |

An auditor that misses the bar can still run off the request path as a sampler. No fixed benchmark score is published as a guarantee. Each rate is published with its sample size and a 95% confidence interval, and a bar is met only when the whole interval is on the right side of it.

### Capacity and fairness

Deep-path capacity is reserved by reason: high-impact classes first, then tainted trees, then the uncertain band. When capacity runs short, uncertain-band and tainted traffic is shed first. A shed item has had only the fast path, so its tree is marked tainted and the taint rules apply.

A tenant whose agents are high-impact by definition, such as a payments agent, lives on the deep path. Three mechanisms keep such a tenant from starving the others, or itself.

- **Reserved concurrency per tenant.** Each tenant has a guaranteed number of audits in flight per reason. Unused reservation is lent out and reclaimed on demand.

- **Weighted fair queueing.** Beyond the reservation, tenants share spare capacity by weight. No tenant waits behind another's burst.

- **Admission control.** When a tenant's own queue would exceed the hold budget, new high-impact calls from that tenant receive a pending ticket at once, without waiting 2,000 ms first. The tenant sees honest back-pressure, and capacity planning has a number to act on: the share of calls answered with audit_pending.

### What published measurements support

- **Spotlighting is hygiene.** In published tests it cut attack success from over 50% to under 2% against fixed attacks, and failed more than 95% of the time against adaptive ones.

- **The fast-path budget is plausible on a small GPU, but not yet measured there.** Prompt Guard 2 reports 19 ms for its 22-million-parameter model and 92 ms for its 86-million-parameter model, per 512-token window, on an A100. One 395-million-parameter encoder is reported at about 20 ms on an L4. An independent test puts the Prompt Guard models at 55 and 149 ms on a CPU, so on CPU the budget holds only for the smallest models and short inputs.

- **Small classifiers miss most indirect attacks out of the box.** One 2026 study found common guards detecting between 7% and 37% of indirect agent attacks, and character-level tricks have evaded several of them completely. That is why text is normalised before scoring and thresholds are calibrated locally.

- **The field turns over quickly.** Within 2026 one widely used classifier family was archived in July and new permissive ones appeared in September.

- **Releases are tested against attackers that adapt.** The release gate runs agent-security benchmarks and an adaptive attack loop, and reports task success beside attack success.

### Multimodal content

| Modality | Fast path                                                                                                                        | Deep path                                                                                                                                                                      |
|----------|----------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Text     | Native                                                                                                                           | Native                                                                                                                                                                         |
| Image    | Text is extracted by OCR and screened as text. An image-safety model is an opt-in adapter, because none is permissively licensed | Not in the default bundle. The default auditors read text only, so the deep path judges the OCR text and the structured view. A vision-language judge is an Enterprise adapter |
| Audio    | Transcribed by an open speech model such as Whisper, then screened as text                                                       | Deferred past the second release                                                                                                                                               |
| Video    | Sampled frames and the audio track, each handled as above                                                                        | Deferred past the second release                                                                                                                                               |

Conversion is not part of the fast-path budget. A conversion worker does OCR, transcription and frame sampling in the same processing domain as the request. The text it produces keeps the zone of its source and then goes through the normal fast path. The request waits for conversion up to a per-route deadline. Past the deadline the content counts as uninspected.

Redaction and tokenisation apply to text only. When personal data or a restricted-list term is found in an image, audio or video, the action is block. Realtime audio and video streams are not supported and are denied on inspected routes.

A content type that a route cannot inspect is denied on high-impact and tainted paths. Elsewhere it is passed with a label, and the tree is marked as tainted. Text ships first, then images, then audio and video.

### Streaming

Text already sent cannot be recalled, so a filter on streamed output works on a window it holds back.

| Element                         | Default                                                                                                 | Why                                                                                                                                          |
|---------------------------------|---------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------|
| Hold-back window on prose       | 512 bytes                                                                                               | Long enough to catch a secret, an identifier or a URL before its last byte leaves. Set per route                                             |
| Link tracking                   | On                                                                                                      | A parser follows Markdown and HTML link state across the window, so a reference-style link split across chunks cannot slip past an allowlist |
| Tool-call deltas                | Buffered whole                                                                                          | An agent cannot act on partial JSON, so holding the call until it is complete costs the user nothing                                         |
| On a finding, ordinary route    | The window is withheld, the stream ends with a policy notice, and the finding is recorded               | What was already sent had passed the scan                                                                                                    |
| On a finding, high-impact route | Block and reset: the stream is reset, the turn's partial output is marked void, and the tree is tainted | The caller must not act on a truncated answer                                                                                                |
| Tool results                    | Scanned whole before release to the agent                                                               | They are not streamed to a person                                                                                                            |

The window bounds exposure. It does not remove it. A finding that spans more than the window, or one that only a slower detector can make, is found after some bytes have left. A route that cannot accept that turns streaming off.

## Data protection

Sensitive data is controlled by where it may go, not only by what it looks like. Detection supplies labels. Processing domains and taint rules decide the flow.

### Personal data

- **Detection runs locally.** Presidio is the default engine, with two profiles in the fast-path service. The pattern profile (patterns, checksums and deny lists) runs on every inspected message. It finds structured identifiers such as card numbers, account numbers and email addresses, but not names or addresses. The named-entity profile finds those and is much slower: a November 2026 benchmark put Presidio at about 38 ms median and 50 ms at the 95th percentile per analysis with its default model. It therefore runs only where policy asks for it, by default on routes to external destinations and on memory writes. On other routes, names and addresses pass undetected.

- **The default action depends on the boundary.** Redacting everything everywhere would replace the email addresses and account numbers that internal tools need with placeholders, and break them.

| Where the content is going                                                                   | Default action                                  | Effect                                                                                           |
|----------------------------------------------------------------------------------------------|-------------------------------------------------|--------------------------------------------------------------------------------------------------|
| An internal tool or model route inside an approved processing domain                         | label_and_taint                                 | The data passes intact to a backend cleared for it, and the tree's sensitive_data flag is raised |
| External egress, an external or unapproved model route, trust tier 2 or 3, or a memory write | redact in Core. tokenise or block in Enterprise | The data does not leave in clear                                                                 |

- **Reversible tokens are tightly scoped.** Tokenisation is an Enterprise feature. A token is format-preserving: it has the shape of a valid email address, UUID or number, so a tool that validates its input still works. It is random, bound to one tenant and session, and it expires. It is restored only at gate 8 or at egress, toward a destination cleared for that class of data and that user. It is never written to long-term memory and never sent to an external sink or into a tainted tree without approval. This is pseudonymisation, not anonymisation.

- **Enterprise DLP is pluggable.** Adapters for Microsoft Purview, Google Sensitive Data Protection and Amazon Bedrock Guardrails return one common verdict. A cloud DLP service is called only if its processing domain is allowed for the data in hand, and through the egress enforcement point, which injects a brokered credential.

- **Output is checked for hidden channels.** External links and images in model output are rewritten or stripped against an allowlist, and always for a tainted tree.

### Secrets

Secrets are handled more strictly than personal data. A credential found in content bound for an external destination, a model provider or a memory store blocks the request. One found in a tool result, or in a JSON-RPC error payload, is cut out at gate 8 before the model sees it, and the backend's owner is paged. Detection uses signature and entropy rules that run locally. A credential that is found is never tested against the service that issued it.

### MNPI

Material non-public information is treated as an authorization question first and a content question second. Whether information is material and non-public is a legal judgment that no classifier can make.

- **Inputs come from compliance systems:** each user's side of the information barrier and deal-team memberships, the restricted list, the watch list, deal code names and document labels.

- **Lists are synchronised, and their age is checked.** All but the watch list are distributed as a signed bundle. Each list carries a maximum age. Past it, calls on MNPI-governed routes get 503 and compliance is paged. A stale watch list only pages compliance, because it never decides a request.

- **The fast path matches deterministically** on issuers, aliases, tickers, instrument identifiers and code names. The deep path adds an advisory reading of deal language.

- **Barrier rule.** Data labelled for one side of a barrier never reaches a user, agent, tool, model or memory store on the other side. Inside the private side, data labelled with a deal is released only to members of that deal team, and each wall-crossing is logged. A model or guardrail service that keeps no data after the call may serve both sides.

- **Restricted-list hit:** blocked, and the user is told.

- **Ambiguous hit:** held and escalated to compliance, with the decision recorded. This applies to the restricted list and to document labels only.

- **Watch-list hit:** a silent surveillance event, described next.

### Watch-list surveillance and its store

The watch list is itself confidential. Matching therefore runs off the request path, on a copy, inside the compliance control room's processing domain. A hit changes nothing the user or the agent can observe: not the response, its timing, the route to the deep path or a hold. The event goes only to the control room's store and appears in no receipt, log, span or export outside it. The watch list is never shipped in a bundle to a sidecar, middleware or hook daemon.

The store holds a second copy of sensitive traffic about named people, so it has a lifecycle of its own.

| Aspect                | Rule                                                                                                                                                                                               |
|-----------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Owner                 | The head of the compliance control room, named in the deployment record. The platform team operates the store and cannot read it                                                                   |
| Legal basis           | Recorded per deployment before the feature is enabled: the market-abuse or record-keeping obligation relied on, the employee-monitoring notice and the impact assessment                           |
| Retention             | Set by compliance per jurisdiction. The proposed default is five years, after which events are destroyed                                                                                           |
| Erasure               | By key destruction. Events are encrypted under keys that rotate per period, and destroying a period's key erases its events                                                                        |
| Data-subject requests | Routed to compliance and the data protection officer. The store can be searched by subject under control-room authority, and legal decides any exemption. The request and its outcome are recorded |
| Access review         | Quarterly, by compliance and internal audit. Every read is logged in the control room's own ledger                                                                                                 |
| Encryption            | Its own key, separate from every tenant key, held under the control room's quorum                                                                                                                  |

### Processing domains

A processing domain states where a class of data may be processed and who may see it. Every model deployment, tool, agent, memory store and guardrail service belongs to one.

- **A domain has four attributes:** provider and deployment type, processing region, geography at rest, and barrier side. A provider deployment's entry also records how long the provider retains content, whether it may train on it and whether its staff can read it, and a rule can test each.

- **Routing is a matrix** of data class against domain, and anything not listed is denied. When a tree holds data of several classes or compartments, the allowed destinations are the intersection of what each one allows, and an empty intersection is a deny. An approval cannot widen it.

- **Inspection obeys domains too.** A request is inspected in the cluster that received it, so content never leaves its domain to be inspected. The fast-path pool, the OCR and speech models, the deep-path auditor and any cloud DLP call run only in a domain allowed for the request's data. The same holds for everything else that touches content: embeddings, caches, memory stores, callbacks and telemetry exports. Watch-list matching is the one exception, and the control room's domain must be allowed for every data class it receives.

- **Failover re-checks.** A fallback to another provider returns the request to gate 4, so policy, the domain check and inspection run again for it.

- **The domain catalogue is configuration,** because providers changed their regions and deployment types several times in 2026.

Processing domains are not data zones. A data zone says how far content can be trusted. A processing domain says where data may go.

### Taint

Taint tracking is the control that still works after an injection succeeds. A tree carries two flags and two labels: untrusted_content, sensitive_data, every data class and compartment it has read, and the barrier side.

**The exfiltration rule.** A tree that has taken in Zone 3 content and has read sensitive data may not send data to an external sink without human approval.

**The mutation rule.** A tree that has taken in Zone 3 content needs human approval for every call that changes state, and for code execution whatever effect its Registry entry declares. That covers:

- any destructive call;

- any financial transaction, any production filesystem or production database write, and any state-changing call to an external sink;

- any additive write to a record outside the task's starting record set, or by an agent below autonomy L3.

An additive write to an internal record inside the task's scope, by an agent at L3 or above, proceeds under the ownership checks. An agent that reads a customer's email and then appends a note to the ticket it was started on does not stop for a signature. Requiring approval for every write after any untrusted read would cause approval storms and would deadlock unattended batch work. The exemption is narrow by construction: one effect, one class, inside one record set that can only shrink.

A call to an external sink that its grant marks read-only, such as a URL fetch, changes no state, so the mutation rule does not hold it. The exfiltration rule holds it as soon as the tree has also read sensitive data.

How taint is kept honest:

- **A static floor comes first.** Each approved tool is labelled in the Registry as a source of sensitive data or an external sink, and its data-zone grant says whether it is a Zone 3 source. A tool with no valid grant is one. An agent whose tools combine all three needs approval on its sinks.

- **Live state decides whether the floor applies to a tree.** While the flags show the tree has taken in no Zone 3 content, the approval the floor demands is waived. The flags are kept on the server, tied to txn, and only accumulate.

- **The authority is the Token Service.** The tree's taint watermark lives in its txn record in PostgreSQL, and every high-impact mint reads it there. Valkey holds a fast copy for decisions that need no mint. A copy that is missing, older than the watermark or unreachable counts as tainted. A stale or rolled-back cache therefore cannot clear a tree.

- **The flag is written when a call to a Zone 3 source is sent,** not when its response returns. It is raised again at gate 8 if a response scan or a memory entry reveals Zone 3 content from a source that was not known to be one.

- **A sink waits for reads in flight, briefly.** A read registers a lease on the tree that lasts its call deadline plus 5 seconds, which is 35 seconds by default. A sink decision in the same tree waits for open leases for at most 2 seconds, then treats the tree as tainted. A crashed node cannot deadlock a tree, and a slow read cannot be raced. Gate 8 writes any flag or label that a response raises before it releases the content that raised it, and the read's lease ends only after that write.

- **Anything unclassified is a sink.** External model providers and partner agents count as sinks.

- **It follows memory.** An entry written during a tainted tree is Zone 3, and reading it taints the reader. Persistent memory gives the partition rules.

- **It follows a value into a record.** When a tainted tree writes to a record through a tool, each identifier in the write that the argument index tracks, and whose zone in that tree is Zone 3, goes on the tenant's list of Zone 3 values, kept as keyed hashes in the database of the memory provenance index. A value too short or too common to gain standing from a match is left off. In any later tree, an argument whose value is listed takes Zone 3 wherever it was found, so an account number that an email supplied cannot be noted on a ticket and then paid at Zone 2 by an agent that reads only the ticket. If the list cannot be read, every argument counts as listed. An entry is kept as long as receipts are, and removing one sooner needs two people, as anything that widens access does.

- **It follows the workload as far as its state reaches.** Taint attaches to the tree, and also to the instance or replica where the workload's declared stateIsolation says state can carry over. Delegation gives the table.

- **It follows every data class.** Every later model call, tool call, memory write and message in the tree is checked against the domain matrix for each data class and compartment the tree has read, and goes only to a destination that all of them allow. Only compliance can clear a class or compartment from a tree.

- **It is never carried in a header or a token claim.** A caller can forge the first, and the second goes stale the moment it is minted.

### Encryption at rest

Every store that TatarusGate operates is encrypted in two layers. The storage layer encrypts every volume, database and bucket. Above it, fields that carry content are envelope-encrypted by the service that writes them, so a storage administrator or a stolen snapshot yields ciphertext.

- **Data keys are separated three ways:** per tenant, per data zone and per processing domain. A key that protects one tenant's Zone 3 content in an EU domain decrypts nothing else.

- **Key-encryption keys live in the key manager** and never leave it. Data keys are wrapped by them and cached in memory for a bounded time.

- **Enterprise tenants can own their key-encryption key,** in their own key manager. Revoking it makes that tenant's content unreadable. That is the intended effect, and it stops that tenant's governed traffic.

- **Erasure is by key destruction** wherever content is stored: captured payloads, memory entries the guard holds, approval records and the watch-list store. A restore from a backup never brings a destroyed key back.

| Store                                                                            | Content it holds                                                                      | Key separation                                                                                                    |
|----------------------------------------------------------------------------------|---------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------|
| PostgreSQL: Registry, delegation records, tickets and approvals, revocation list | Canonical requests held for approval and their previews, goal turns, starting records | Content fields per tenant, zone and domain. Other fields per tenant                                               |
| PostgreSQL: memory provenance index, its own database                            | Provenance, digests, labels and erasure tombstones                                    | Per tenant                                                                                                        |
| Valkey: security records                                                         | Taint flags, counters and keyed hashes. No content                                    | Storage layer. Records are signed by the node that wrote them                                                     |
| Valkey: volatile                                                                 | Rate counters, replay caches, window-cache verdicts. No content                       | Storage layer                                                                                                     |
| Receipt WAL and Audit Ledger                                                     | Receipts with hashed arguments. Captured payloads only where a tenant enables them    | Receipts per tenant. Payloads per tenant, zone and domain, under a key that can be destroyed                      |
| Token Vault                                                                      | Third-party credentials                                                               | Per tenant, wrapped by the key manager, with no administrative read path                                          |
| Watch-list store                                                                 | Matched content                                                                       | Its own key under the control room's quorum                                                                       |
| Local spools on a node or workstation                                            | Receipts awaiting upload, the offline policy cache                                    | A key sealed to the node                                                                                          |
| Agent memory stores the customer runs                                            | Whatever agents write                                                                 | A condition of the store's Registry grant: the store must encrypt at rest, and the entry records who owns the key |

Key management gives custody, rotation and what happens when a key is unavailable.

## Persistent memory

Memory is a resource with its own rules, because what an agent remembers outlives the session that wrote it. Skills are handled as supply-chain components. Episodic and semantic memory pass a guard on every write and every read.

| Kind       | What it holds                    | Examples                                                | Main control                                                                   |
|------------|----------------------------------|---------------------------------------------------------|--------------------------------------------------------------------------------|
| Procedural | How-to knowledge the agent loads | SKILL.md packages, AGENTS.md and editor rule files      | Scanned, approved, pinned by digest and verified at load                       |
| Episodic   | What happened before             | Conversation events, task histories                     | Guard on write and read, one partition per user, expiry                        |
| Semantic   | Facts the agent extracted        | Vector stores, knowledge graphs, managed memory records | Guard on write and read, provenance and data zone per entry, processing domain |

### Procedural memory: skills and rule files

- **A skill is a component.** It is listed in the AgentBOM with a digest over its whole directory. The Agent Skills format has no signature field, and CycloneDX has no skill type yet, so a skill is recorded as a generic component with properties.

- **Scanned before approval.** NVIDIA SkillSpector is the default scanner, and results from other scanners are accepted in SARIF. An incomplete scan fails. A scan is evidence and never the only gate, since published tests have bypassed three scanners.

- **Signed.** Detached signatures are verified against trust anchors set per publisher, starting with OpenSSF Model Signing.

- **Verified at activation.** When an agent reads a skill, the enforcement point compares the digest on disk with the Registry entry and blocks on a mismatch. This happens in the tool-hook and middleware modes. When a coding session starts, the hook daemon also compares every pinned skill the agent loads at start-up with its Registry entry before it obtains the txn. On a mismatch it obtains none, so every hook call in that session is denied.

- **Name and description are reviewed as a sensitive change.** They are loaded into every session and steer which skill the model picks.

- **Rule files get the same pipeline.** AGENTS.md, CLAUDE.md and editor rule files are normalised, invisible and bidirectional characters are rejected, and an agent may not write to its own instruction, configuration or memory files.

- **What a skill reaches is pinned.** The external URLs and packages it references are inventoried and pinned or blocked at egress.

### Partitions

Every episodic or semantic entry carries two labels, and the guard sets both from verified identity and live taint, never from arguments the model supplied.

| Label           | Values                                                      | What it decides                                                                           |
|-----------------|-------------------------------------------------------------|-------------------------------------------------------------------------------------------|
| Owner scope     | personal, for one user. team, shared by a named group       | Who may read. A personal entry needs an exact match on sub. A team entry needs membership |
| Trust partition | curated, with a Zone 2 ceiling. scratchpad, which is Zone 3 | What a read does to the reader                                                            |

The two labels separate questions that are easy to conflate: whose memory it is, and how far it can be trusted.

- **A tainted tree writes only to the scratchpad.** Anything written after the tree took in Zone 3 content lands in scratchpad, whatever the agent asked for.

- **The scratchpad expires.** Its entries live 7 days by default. A read from it is Zone 3, is spotlighted and taints the reader.

- **Curated memory stays clean.** A curated entry is written only by an untainted tree, or by a promotion that a person approved. Reading it does not taint a new session, so one poisoned interaction cannot contaminate a user's long-term memory for good.

- **Team curated memory needs a reviewed promotion.** No agent writes to it directly. A proposed entry is held, a member of the owning group approves it, and the promotion is receipted.

- **Another principal's writing is never trusted by default.** A personal entry that a different principal wrote is Zone 3 to its reader.

### The memory guard

- **Memory is a resource type in policy,** with the verbs write, read, update, delete, consolidate and purge.

- **On write:** screen for injected instructions, secrets, personal data and MNPI. Attach provenance (source class, principal, delegation, tool, time, model), both labels, the data zone and the processing domain. Set an expiry. Stop an agent from automatically re-ingesting its own output.

- **Sensitive routes keep no memory by default.** Where a route or a data class is marked sensitive, writes to persistent memory are refused unless policy opts in.

- **Tokens are not stored.** A reversible token is bound to one tenant and session and expires, so it is useless in long-term memory. On a memory write, personal data is redacted by default. A route may store the original instead. The store must then sit in a processing domain allowed for that data, and every read repeats the domain and barrier check.

- **On read:** require the owner-scope match, screen again, label the entry with its zone, spotlight it if it is Zone 3 and taint the reader if it is Zone 3. Where the store returns what was written, check a digest to detect tampering behind the gateway.

- **Search results are checked chunk by chunk.** A vector or graph search returns the top few entries in one envelope. The store's Registry entry maps where each chunk and its identifier sit in that envelope. The guard verifies the provenance and digest of every chunk, drops any it cannot verify, and labels the result with the least trusted zone among those that remain.

- **Bulk and structural operations need more.** Delete-all, purge and direct graph edits require elevated authorization or approval.

- **Erasure is orchestrated.** A data subject maps to every partition, and the guard calls each provider's delete path. The orchestrator is an Enterprise feature.

- **An erasure leaves a tombstone.** The tombstone holds the subject's opaque sub and names every partition and write the erasure removes. The orchestrator records it before it calls any delete path, and keeps it until every backup taken before the erasure has expired, the provider's included, by the retention its processing domain records. On every read the guard checks the tombstones first, and serves no record in a partition a tombstone names or derived from a write it names, even one that a managed store extracts after the delete or that a restore brings back. An erasure is reported complete only when a direct read of each provider finds none of the subject's records. A legal hold that names the subject suspends the erasure until it is lifted.

### Stores that rewrite what they hold

AgentCore Memory and Memory Bank extract and consolidate long-term records on their own side, after the write. The record read back is not the text the guard screened, so a label on one entry does not reach it and a digest cannot match.

For these stores the label is carried by the partition. The guard keeps a provenance index keyed by partition. It records the provenance of each write, the processing domain, the least trusted zone written, every data class and compartment written, and the barrier side. A user's curated and scratchpad partitions are separate partitions at the provider, so consolidation cannot blend them. The guard commits a write's labels to the partition's entry in the index before it sends the write to the store, and sends no write whose labels the index did not commit. A write that fails, or whose outcome is unknown, does not undo that entry. On a read the guard takes the partition's labels from the index after the store has answered, so the label a reader takes is never older than the content it received. Every read adds the partition's data classes and compartments to the reader's.

The index runs in its own PostgreSQL database, apart from the Registry and the delegation records, so a fault in one does not blind the other. If the index is unreachable, every read from a managed store counts as Zone 3 and taints the reader, and writes get 503. Such a read also adds to the reader every data class and compartment that the store's processing domain allows, and the store's barrier side, because the partition's own labels cannot be read.

A store that rewrites what it holds is granted a zone more trusted than Zone 3 only if its Registry entry shows that it accepts writes only through TatarusGate, or that it returns with each record the writes the record was derived from. In the second case the guard looks up each of those writes in the provenance index on read, and a record derived from a write the index does not hold counts as Zone 3. Every read from any other such store counts as Zone 3, is spotlighted and taints the reader. Without this, a record that another principal with write access at the provider put into a curated partition would come back with the partition's standing.

### Knowledge graphs

Through a memory server the guard enforces the partition, records provenance for every edge it writes, and sends direct triple writes and maintenance tools to approval. Three checks happen inside the graph engine: it never merges entities across tenants, it quarantines a relation that contradicts existing evidence on the same entity, and it keeps history for rollback. They are requirements on the approved store, checked when its Registry entry is approved. The gateway does not perform them in flight.

### How each memory store is reached

| Store                                                                                                | How TatarusGate reaches it                                                                                                                                                                                                                                                                              |
|------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| MCP memory servers such as Mem0, Graphiti or Cognee                                                  | As registered MCP backends. Memory tools are matched by name and tagged as memory reads or writes in the Registry                                                                                                                                                                                       |
| Amazon Bedrock AgentCore Memory                                                                      | Through a virtual endpoint on the egress enforcement point. The agent calls it with its delegation token. The enforcement point inspects and redacts the payload, then signs the request to AWS once with brokered credentials. Nothing has to intercept and re-sign a request the agent already signed |
| Google Agent Platform Memory Bank                                                                    | A registered backend with an operation map. It uses bearer tokens, so content can be rewritten in flight                                                                                                                                                                                                |
| A vector database or knowledge graph reached with a native driver, such as pgvector, Qdrant or Neo4j | Not mediated by a gateway, because these protocols are not HTTP or MCP. Middleware mode wraps the framework's retriever and store. Otherwise the store is reached only through an MCP or REST memory server that the Registry approves, and network policy blocks the direct path                       |
| Memory kept inside the agent process: automatic saves, checkpoints, file-based memory                | Middleware mode only, because it never crosses a gateway                                                                                                                                                                                                                                                |
| Skills and rule files on disk                                                                        | Tool-hook and middleware modes                                                                                                                                                                                                                                                                          |

Provider operation maps are configuration. These APIs changed several times in 2026.

OWASP Agent Memory Guard can be plugged in as an in-process detector. It is at version 0.4.0 and has no adapters for managed memory services, so it is optional and not a core dependency. Published results show that screening content alone does not stop memory poisoning. The partitions, provenance, expiry and taint do the structural work.

## Sandboxed execution

No MCP server and no agent-written code runs inside an enforcement point. Tool servers run in pods of their own, and generated code, when it is supported, will run in a separate sandbox that reaches tools only through the gateway.

The sandbox is the boundary for code execution. Command parsing, static scans and model audits all advise. What actually confines a hostile command is listed here: the isolation runtime, the system-call filter, the read-only filesystem, the absence of credentials and an egress path that cannot be bypassed.

### MCP servers, including stdio servers

| Aspect                                     | Rule                                                                                                                                                                                                                                                                                                                        |
|--------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Isolation                                  | One pod each under a hardened runtime class. Kata Containers, a microVM, for third-party code. gVisor, a user-space kernel, for first-party code. A shim turns stdio into Streamable HTTP                                                                                                                                   |
| Where nested virtualisation is unavailable | Many managed Kubernetes services offer microVMs only on bare-metal node pools. The fallback profile is gVisor with user namespaces, AppArmor and seccomp on dedicated, tainted worker nodes. It is accepted for third-party servers written in interpreted languages. Native binaries and untrusted code stay on Kata pools |
| Identity                                   | Each pod has its own SPIFFE ID                                                                                                                                                                                                                                                                                              |
| Limits                                     | Read-only root filesystem, no capabilities, no service-account token, seccomp, and quotas on CPU, memory and processes. Each call has a 30-second deadline by default                                                                                                                                                       |
| Network                                    | Default-deny. Egress only through the egress enforcement point, which is also the pod's only DNS resolver                                                                                                                                                                                                                   |

### Rules for every sandbox

- **The proxy never spawns a tool server.** Upstream starts stdio servers as child processes of the proxy. TatarusGate switches that off in every mode, standalone included. A standalone site runs a stdio server behind the same HTTP shim in a separate container.

- **Verified before scheduling.** Images are pulled by digest, and their Sigstore signature and build provenance are checked first.

- **No credentials inside the sandbox.** The egress enforcement point injects them on the outbound connection.

- **Egress is enforced at a proxy the sandbox cannot bypass.** For hosts shared by many customers, such as code hosting, object storage and chat, a host name is not enough, so the rule also pins the path or account. Egress rules come from the security-reviewed Registry and not from the component's own AgentBOM. A sandbox pod cannot reach cluster DNS, and a name is resolved only after the egress rule allows it.

- **Outbound streams are scanned** for secrets and for gateway-issued tokens.

- **A kill reaches the sandbox.** Revoking a workload terminates its pods. Revoking a txn voids its call handles and ends its open calls, and a sandbox started for that txn alone is terminated.

### Call handles

A credential is injected only for a live call. When the gateway forwards a call to a sandboxed server, it adds a call handle that the Token Service minted at gate 7.

A handle is a token for one pinned origin. It is bound to the server pod's SVID and names the txn, the user, the tool, the scope and, for an approved call, the approval digest H. It expires at the call's deadline, 30 seconds by default. The egress enforcement point checks the Token Service's signature on it, injects only that user's credential, only while that call is open, and records the request under that txn. An outbound request with no valid handle gets no credential.

**A high-impact call is bound to one operation.** A handle limits where a credential can go. For a high-impact tool that is not enough, because a server that holds a valid handle could spend it on a different request to the same origin. The Registry entry of such a tool therefore carries an operation template: the method, the host, the path pattern and where each approved argument appears in the outbound request. The egress enforcement point injects the credential only into a request that matches the template with the values the decision covered, and only once for each handle unless the entry sets maxUses higher. An operation template also reserves its operation for its own tool: a request that matches the method, host and path pattern of any template gets no credential unless it carries a handle minted for that template's tool, and the refusal raises a finding against the server's entry. A server therefore cannot spend the handle of another call, such as a read-only or internal_record call, on an operation a template describes, and a preview or status tool whose request matches a template needs a template of its own. A tool generated from an OpenAPI description takes its template from the pinned operation map. A high-impact tool with no template is admitted only as first-party code with a verified AgentBOM, and its entry records that the binding stops at the server. A hosted server on the remote_saas_mcp track needs no template: the gateway itself sends the stored request to the pinned origin, so the credential can only enter the request the decision covered.

The open question is how the handle travels from the inbound call to the server's outbound request. A third-party server knows nothing about it. The Registry entry therefore declares callHandlePropagation.

| Value                   | How the handle reaches egress                                                                                                                                                                                                              | Concurrency                                                               | Works for                                     |
|-------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------|-----------------------------------------------|
| proxy_shim, the default | A trusted shim in the pod receives the handle with the inbound call and presents it to the egress enforcement point in Proxy-Authorization on the server's outbound connections. It closes the outbound connection pool when the call ends | One call at a time per pod (maxConcurrency: 1). More load means more pods | Any server, unmodified                        |
| bearer_swap             | The gateway gives the server the handle as its inbound bearer token. The server forwards that token upstream, as many servers do, and the egress enforcement point swaps it for the real credential                                        | As the server allows                                                      | Servers that pass their inbound token through |
| native                  | The server uses the TatarusGate SDK and attaches the handle itself, per request                                                                                                                                                            | As the server allows                                                      | First-party and instrumented servers          |

Serial execution under proxy_shim is what makes the binding sound. With one call open, every outbound request from the pod belongs to that call, and flushing the pool means two users' calls never share an upstream connection. The cost is density, and it is paid only by servers that cannot be changed.

### Agent-written code: deferred

When Code Mode is added, the code runs in a sandbox pod that is an ordinary client of the gateway, so every inner tool call passes the full pipeline. Caps apply per script on calls, bytes, memory and time.

Sandboxes start as plain Kubernetes runtime classes with a reference profile. An operator modelled on ToolHive's MCP server operator follows later, and Firecracker is used only as a Kata hypervisor.

## Supply chain and closed-loop governance

Nothing can be called until its signed evidence has been verified, and anything running outside the approved inventory is found and contained. Admission is the first half of the loop. Discovery and response are the second.

<img src="media/image5.png" style="width:6in;height:2.77678in" alt="Governance loop · five steps" />

Governance loop · five steps

Steps 1 and 2 are admission, and steps 4 and 5 are discovery and response. The build tool in step 1 and the scanner in step 4 can be replaced, because the gateway depends only on the formats in the table below.

### The contract boundary

The gateway depends on formats, never on one tool. Each interface is an open format with a signature, and any tool that emits it can take the place of the reference adapter.

| Interface                                       | Format                                                                                  | Reference adapter              |
|-------------------------------------------------|-----------------------------------------------------------------------------------------|--------------------------------|
| What a component is                             | CycloneDX 1.7 JSON AgentBOM, inside a DSSE envelope that wraps an in-toto statement     | Nexus-Symbiote                 |
| What a scanner found in a skill or a repository | SARIF 2.1.0                                                                             | NVIDIA SkillSpector and others |
| What is approved to run                         | An inventory export of approved Registry entries, plus the original signed attestations | Read by Nexus-ShadowScan       |
| What was found running                          | A signed findings report posted to the findings API                                     | Nexus-ShadowScan               |
| Build integrity                                 | Sigstore signatures and SLSA build provenance                                           | Any conforming builder         |

This boundary keeps the schedule independent of any single tool. If an adapter's output changes, the fixtures below show it on the day it happens, and the formats remain the contract.

### Admission

- **An AgentBOM states facts and makes requests. It grants nothing.** Digests, provenance and declared identities are facts. Trust tier, autonomy level, data zone, egress and budgets are requests. A security-owned policy grants them at approval, and the gateway applies the more restrictive of what was requested and what was granted. Compiling these fields straight into policy would let a team award itself a tier.

- **Grants are signed.** Action class, effect, taint labels, data zone, trust tier, autonomy level, processing domain, state isolation and egress are signed by the security reviewers who granted them, under the same two-signer rule as the platform bundle. The Engine verifies that signature itself. The sandbox profile is a signed grant too, named by the digest of its content, because it sets the runtime class, the capabilities and the network default. Grants carry a version number that only rises, and an Engine refuses grants older than the ones it holds for that entry and keeps serving those, as it does for an older bundle. A value with no valid signature counts as the most dangerous one. A team can raise a route's inspection mode. Only the platform signers can lower it.

- **Compilation happens in CI.** The AgentBOM tool and a compiler turn each signed AgentBOM into configuration through a reviewed pull request. No Python runs in the cluster with write access.

- **The controller verifies before it serves.** At reconcile time it checks the signature and the signer's identity against pinned roots, and checks that every digest, SPIFFE ID and egress domain in the configuration appears in the signed document. Each signer may attest only its own namespaces.

- **The identity is tied to the image.** The controller approves an entry only if the workload's SPIRE registration carries the image digest from its AgentBOM as a selector. A pod that runs any other image under the same service account gets no SVID.

- **Provenance is checked against pinned builders.** For each namespace the supply-chain policy pins the builders whose provenance it accepts and the SLSA build level each one can prove. Admission refuses an image whose provenance names another builder, or a source repository the namespace does not pin, and it takes the level from the pinned builder, never from the provenance itself.

- **A failed check blocks only the new version of the configuration.** The last verified configuration keeps serving. Verification runs in audit mode per namespace before it enforces.

- **Release order.** The AgentBOM merges before the component rolls out, so a legitimate upgrade never looks like drift.

**Two tracks.** A component the organisation can build is admitted on evidence about its build. A hosted service cannot offer that, so it is admitted on evidence about its endpoint and on tighter runtime limits.

|             | Workload track                                                                                                  | remote_saas_mcp track                                                                                                       |
|-------------|-----------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| For         | MCP servers, agents, skills and models the organisation builds or runs                                          | MCP servers hosted by a third party                                                                                         |
| Evidence    | Signed AgentBOM, a Sigstore signature on every image, SLSA build provenance at the level the namespace requires | A pinned HTTPS origin, a pinned TLS public key or OAuth issuer, and a snapshot of tools and prompts signed by two reviewers |
| Identity    | A SPIFFE ID whose SPIRE registration carries the image digest                                                   | The pinned origin and key. No workload identity exists                                                                      |
| Trust       | Tier 0 to 3, as granted                                                                                         | Tier 2 or 3 only. Everything it returns is Zone 3, and its trees start tainted                                              |
| Drift       | A changed digest hides the changed tool                                                                         | A changed tool, prompt, key or issuer hides the changed item or quarantines the server                                      |
| Credentials | Injected at egress against a call handle                                                                        | Injected at egress, toward the pinned origin only                                                                           |

### What an AgentBOM configures

CycloneDX 1.7 JSON is the format, referenced by digest. SPDX 3.0 import is deferred. The reference projection lists the repository's agent as the main component, remote MCP servers and A2A endpoints as application components, models as machine-learning models, prompts, memory and retrieval sources as data, and tools, skills and guardrails as libraries. Each tool carries its definition hash and the hash scheme, rfc8785-jcs-v2.

| AgentBOM field             | Kind                                                     | Gateway setting                                                                                                                                |
|----------------------------|----------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------|
| Workload SPIFFE ID         | Fact, checked against the prefixes its signer may attest | TLS pins and the policy principal                                                                                                              |
| Per-tool definition digest | Fact                                                     | Tool pins                                                                                                                                      |
| Trust tier, 0 to 3         | Request                                                  | Tiers 0 and 1 get standard policy. Tiers 2 and 3 start every tree tainted, and personal data is masked on egress to them                       |
| Autonomy level, L1 to L5   | Request                                                  | L1 and L2 may use read-only tools. L3 may write within ownership checks. L4 and L5 may request destructive actions, which always need approval |
| Declared egress domains    | Request                                                  | The sandbox egress allowlist, after review                                                                                                     |
| Maximum delegation hops    | Request                                                  | The hop budget for that agent, never above the platform ceiling of 3                                                                           |
| Maximum spend per trace    | Request                                                  | The budget for one txn, never above the owning team's budget                                                                                   |

The reference tool has no field for a data zone. A team requests one in its agent manifest, and the effective zone, like every other grant, comes only from the signed grants on the Registry entry.

### Discovery and response

The response to a finding depends on how strong the evidence is. Four responses differ in strength. A deny refuses calls to one tool or backend. A hold makes every call by one identity wait for approval or fail. A quarantine is the Registry state that hides a backend until two people lift it. A proposed revocation does nothing until a human enforces it.

| Evidence                                                              | Example                                                                      | Response                                                                                                                                                                                                                                     |
|-----------------------------------------------------------------------|------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| First-party and cryptographic                                         | A pinned digest no longer matches, a signature fails, an identity is revoked | That tool or backend is denied at once, automatically                                                                                                                                                                                        |
| Scanner finding about a workload in the inventory                     | A drifted actor chain or an unexpected dependency                            | A proposed revocation that a human enforces with one command. Meanwhile an alert for trust tiers 0 and 1, and a hold that requires approval for tiers 2 and 3                                                                                |
| Scanner finding about something not in the inventory, inside the mesh | An unapproved agent or MCP server                                            | An automatic hold on that exact identity, within the automation budget. The hold needs an inventory at least as new as the scan and a runtime identity that the mesh itself attested. A finding the scanner could not classify holds nothing |
| Scanner finding outside the mesh                                      | An IDE configuration, a SaaS grant or a cloud bot that bypasses the gateway  | Alert the owner. Propose a credential revocation at the IdP and an egress deny rule. A human enforces both                                                                                                                                   |
| Incomplete scan                                                       | A connector was unreachable                                                  | Page the scanner's owner. Promotions freeze in regulated namespaces, and everywhere for the workloads the missing connector covers. Nothing is held or revoked, and nothing the scan could not see is reported as clean                      |

Automation has a budget: at most three automatic holds in 10 minutes and 5% of backends in an hour. A hold expires after 1 hour unless a human confirms it, platform identities are exempt, and every new rule starts in dry-run.

**A vulnerable component can be quarantined in one step.** The Registry indexes every AgentBOM, so one command lists every backend that contains a named component version and quarantines each.

### Reference adapters: the Nexus tools

Nexus-Symbiote produces AgentBOMs and Nexus-ShadowScan discovers what is running. Revision B of this architecture recorded the following contract details as checked against the source of both tools. They are kept here as the adapter specification.

| Contract                      | Detail                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
|-------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| AgentBOM attestation          | An Ed25519 DSSE envelope around an in-toto Statement v1 with the tool's inventory predicate and the purpose reviewed. It binds the exact file digest and a content digest that does not change between runs                                                                                                                                                                                                                                                                               |
| CycloneDX projection          | cyclonedx-1.7/3. The tool's native inventory is embedded with its own digest. Requested trust tier, assurance level and autonomy level are properties. The projection is for interchange and loses detail: a later review of the tool's source reports that remote MCP servers and A2A endpoints are exported as plain components. Admission therefore verifies the native inventory and the signed envelope, never the projection alone, and keeps a note of what the projection dropped |
| Tool pins                     | rfc8785-jcs-v2, identical to the gateway's scheme, so no second digest is needed. The Registry stores the scheme's name beside every digest, and an older scheme is accepted only during a recorded migration. Server instructions are pinned separately                                                                                                                                                                                                                                  |
| Inventory for the scanner     | GET /v1/inventory/shadowscan and tatarusctl inventory export return approved entries as Agent Capability Cards, schema_version: 2. The scanner does not accept a raw AgentBOM as its inventory                                                                                                                                                                                                                                                                                            |
| Attestations for the scanner  | GET /v1/inventory/attestations serves the original CI-signed envelopes, so the scanner verifies CI's signatures and does not have to trust the gateway                                                                                                                                                                                                                                                                                                                                    |
| Findings                      | POST /v1/findings accepts a report wrapped in a DSSE signature from the scanner's own workload identity. Only that identity may submit. A report names its tenant, its scope and the inventory generation it was compared with, and one made against an older generation can propose but never hold                                                                                                                                                                                       |
| Gateway logs as scanner input | The scanner reads exported logs offline. It treats a caller name the gateway merely asserted as a candidate for review. The exporter therefore writes caller_identity_assurance: "provider-authenticated-field" only on records authenticated by mutual TLS or OIDC                                                                                                                                                                                                                       |
| Where the scanner runs        | Before merge in CI, and on a schedule across its surfaces                                                                                                                                                                                                                                                                                                                                                                                                                                 |

| Scanner exit code | Meaning                                                                       | Effect                                                       |
|-------------------|-------------------------------------------------------------------------------|--------------------------------------------------------------|
| 0                 | Complete scan, nothing at or above the failure threshold, no adverse drift    | None                                                         |
| 1                 | Set-up error: invalid configuration or inventory, or a baseline hash mismatch | The pipeline fails. Nothing is revoked                       |
| 2                 | Complete scan with a finding at or above the threshold, or adverse drift      | Findings follow the response table                           |
| 3                 | Incomplete scan                                                               | Page the owner and freeze promotions in regulated namespaces |

The scanner is configured by shadowscan.yaml, which has four top-level keys: connectors, inventory, signatures and options. It scans nine surfaces: code, identity, gateway, low-code, SaaS, cloud, endpoint, network and runtime. Revision B read both from the scanner's source, and the Phase 0 fixtures confirm or correct them.

**Fixtures keep the contract honest.** Real outputs of both tools are recorded in the repository: a signed AgentBOM attestation, its CycloneDX projection, a Capability Card export, and a findings report for each exit code. Rejected cases are recorded beside them: a wrong tenant, a digest that does not match, an expired signer, an older pin scheme and a descriptor with an unknown field. So are four findings reports that must hold nothing: one with a finding the scanner could not classify, one compared with an older inventory generation, one that names a runtime identity the mesh did not attest, and one from an incomplete scan that still reports an unmatched workload. Replay fails if any of them places a hold. CI replays them all against the compiler, the controller's verifier and the findings API on every change. A new tool release is adopted by re-recording the fixtures in a reviewed pull request, so drift is seen as a failing check and never discovered at a phase gate. Passing fixture replay is an exit criterion of Phase 0, and no later phase is scheduled before it passes.

Evidence also flows outward. Receipts and spans are exported to a store the scanner can query, and an OpenTelemetry collector endpoint only accepts writes.

## Revocation and kill switch

A kill stops a whole delegation tree, and the worst case is bounded by token lifetime even if the kill message never arrives. Two independent paths enforce it.

| Path            | How it works                                                                                                                                                                                                                                                                 | How fast                                                                                                                                                            |
|-----------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Push            | A revocation is a signed, numbered entry in a durable list. The Revocation service distributes it to every connected gateway over an authenticated, ordered stream. Each gateway adds it to an in-memory set, denies matching requests at gate 2 and resets matching streams | Under 1 second at the 99th percentile on every connected gateway in the cluster where it was issued, with a goal of 500 ms. Within 5 seconds in every other cluster |
| Mint-time check | The Token Service reads the same list and refuses to mint or renew for anything on it                                                                                                                                                                                        | Bounded by token lifetime: 60 seconds                                                                                                                               |

### What can be revoked

- A delegation tree, by txn.

- A workload, by SPIFFE ID, or one instance of it, by pod_uid.

- A user, by sub. This ends every tree that user started.

- A tool or a backend.

- A tenant, by namespace. Every route and every workload in it is refused at gate 2, and the Token Service mints nothing for an actor or an audience in it.

A logical agent inside a shared runtime can be revoked by its label. That stops the trees carrying the label and is recorded as advisory, because only a kill of the workload is certain to stop it.

**A kill is an ordered procedure.** Stop minting at the Token Service. Deny and reset streams at the enforcement points. Suspend vault grants. Cancel tasks already delegated to other agents, each with a token good for CancelTask alone, and receipt each agent's answer. Void pending approvals and tickets. Void call handles and terminate sandboxes. For a workload, also remove its SPIRE registration and block it at egress. A compatibility key belonging to a killed workload stops working within one 60-second lease.

### Across clusters

No request crosses regions, but a kill must. Each cluster runs its own Revocation service, and a global tier ties them together.

The global tier is the Enterprise component behind multi-cluster revocation. A deployment without it has no channel between clusters. Each cluster's Revocation service is then the authority for its own list, freshness is measured against that list, and a kill has to be issued in every cluster it should reach. The rest of this section, and partition mode, describe a deployment that has the tier.

- **The global tier holds the list of record.** It runs in at least three regions and assigns every entry a global sequence number. Entries are signed with the revocation key, which only the Revocation services can use.

- **A kill is accepted anywhere.** The cluster that receives it applies it locally at once and forwards it to the global tier. If the global tier cannot be reached, the kill still holds locally, it is queued, and the operator is told that it is not yet global.

- **Two paths carry entries to each cluster.** Each cluster's Revocation service holds an authenticated stream to the global tier, over mutual TLS between federated SPIFFE trust domains. It also pulls by sequence number every second. A push that is lost is repaired by the next pull.

- **A gap forces a resync.** A cluster that sees a sequence number it cannot connect to its own takes a full signed snapshot before it serves again as fresh.

- **Freshness is measured against the global list.** The heartbeat a cluster sends its gateways carries the global sequence number it has reached and the age of its last contact with the global tier.

- **A cluster that falls behind degrades.** Past 5 seconds of global staleness the whole cluster follows the ladder below, with an alert at 2.5 seconds.

- **Lifting is slower than killing by design.** An entry for a workload, user, tool, backend or tenant is lifted only by an entry that two people signed.

### Freshness and the degradation ladder

A node that cannot hear the Revocation service does not know what has been killed. Stopping everything at once would turn a network fault, or a deliberate attack on the Revocation service, into a full outage. Carrying on unchanged would make the kill switch optional. The node therefore gives up capability in steps, most dangerous first.

The Revocation service sends a heartbeat every second. It carries a freshness timestamp signed with a key the controller cannot use, so a compromised controller cannot fake it.

| Staleness at a gateway | State                                                               | What still runs                                                                            | What is refused                       |
|------------------------|---------------------------------------------------------------------|--------------------------------------------------------------------------------------------|---------------------------------------|
| Under 2.5 s            | Fresh                                                               | Everything                                                                                 | Nothing                               |
| 2.5 s                  | Warning. An alert fires at half the budget                          | Everything                                                                                 | Nothing                               |
| 5 s                    | Restricted                                                          | Model routes, read-only tools, and additive internal writes on trees that are already live | High-impact calls and new delegations |
| 30 s                   | Sustained partition. The on-call operator is paged with the runbook | As above                                                                                   | As above                              |
| 15 minutes             | Contained                                                           | Model routes and read-only tools on live trees, until each tree's record expires           | Every write, and every new tree       |

The budget is longer where the path is slower, and an alert always fires at half of it.

| Enforcement mode                           | How it learns of a kill                  | Staleness budget                                              | Alert at    |
|--------------------------------------------|------------------------------------------|---------------------------------------------------------------|-------------|
| Gateway and boundary sidecar on the stream | Push, with a pull every second behind it | 5 s                                                           | 2.5 s       |
| Sidecar that pulls                         | Pull every 10 s                          | 60 s                                                          | 30 s        |
| Middleware and hook daemon                 | Pull every 10 s                          | 15 minutes, after which they deny where they would have asked | 7.5 minutes |

The detector separates three cases, because the remedy differs. One node cannot reach its cluster's Revocation service: the node drains and restarts. A cluster's Revocation service is down: its replicas fail over. A cluster cannot reach the global tier: the cluster is partitioned, and the next section applies.

The Revocation service is built to be hard to starve. It runs at least three replicas across zones, on reserved capacity and separate listeners, and the push and pull paths fail independently.

### Partition mode

A long partition leaves a healthy cluster unable to do high-impact work, although it may be the only cluster its users can reach. Two administrators can then declare partition mode for that cluster.

- **What it restores.** High-impact calls and new delegations for trees that start in this cluster. The cluster treats its own list as authoritative for them.

- **What it cannot know.** A kill issued in another cluster during the partition is not seen. That exposure is the price of the mode, and it is accepted by two named people and recorded.

- **How it is marked.** Every receipt written in partition mode carries a flag. Security is paged when the mode starts.

- **How it ends.** It expires after 4 hours unless two administrators renew it, and it ends at once when contact returns. The lists are then merged, with a kill from either side winning. A reconciliation report lists every flagged action taken by a principal that the other side had revoked.

### Measuring the kill

A target that cannot be falsified is not a target. Each figure has a population, a window and two timestamps.

| Figure                                            | Definition                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
|---------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| In-cluster kill: under 1 s at the 99th percentile | Every 60 seconds a drill revokes a test identity in each cluster. The Revocation API acknowledges a kill only once the entry is durable, so the clock starts at that commit and stops at the first deny at each connected gateway. The percentile is taken over all pairs of drill and gateway in a rolling 30 days. The slowest gateway of each drill is published beside the percentile. Gateways that were disconnected or stale are counted separately and are never dropped from the figure |
| Cross-cluster kill: within 5 s                    | The same drill, measured at every other cluster. The percentile is taken over all pairs of drill and cluster in a rolling 30 days                                                                                                                                                                                                                                                                                                                                                                |
| Mint bound: 60 s                                  | Token lifetime. Tested by revoking a tree and showing that no token for it is minted afterwards                                                                                                                                                                                                                                                                                                                                                                                                  |
| Last mint                                         | From the commit to the last token minted for the revoked identity. The target is zero in the cluster where the kill was issued, because the Token Service reads the list inside the mint transaction. In another cluster it is the cross-cluster figure                                                                                                                                                                                                                                          |
| Last high-impact dispatch                         | From the commit to the last dispatch intent written for the revoked identity, read from the Receipt WAL. A connected gateway is bound by the in-cluster figure and a stale one by the freshness ladder                                                                                                                                                                                                                                                                                           |
| Stream end                                        | From the commit to the reset of the last open stream of the revoked identity: under 1 second at a connected gateway, and within 60 seconds at a node that missed the kill                                                                                                                                                                                                                                                                                                                        |
| At the resource                                   | In the drill a fixture backend counts what arrives after the commit. Nothing may arrive later than the last dispatch above. Work that a backend accepted before the kill is outside the figure. The deployment record states, for each provider and backend, whether a call it has accepted can be cancelled                                                                                                                                                                                     |

**Time is authenticated.** Staleness and token expiry both depend on clocks. A node takes time from Network Time Security sources (RFC 8915) and checks it against the signed time in every heartbeat. A node whose clock differs from the heartbeat by more than 500 ms marks itself stale, and the ladder applies to it.

### Long-lived streams

A client cannot present a fresh token in the middle of a stream. The node therefore re-authorizes every stream itself, every 60 seconds and on every policy change. It checks the revocation set and policy, and it asks the Token Service, in batches, whether each stream's tree is still live. A stream lives for at most 1 hour. A stream on a node that missed a kill ends within 60 seconds.

### Who may kill

- Namespace owners, inside their namespace.

- Users, for their own delegations. Each user has a page that lists their active delegations, standing grants and vault connections, with a revoke button backed by the same list.

- Anything wider needs two people or the incident-commander role.

- The gateway, controller, Token Service and SPIRE cannot be revoked by a kill entry, because the kill depends on them. Stopping one of them is a break-glass action of its own: it needs two platform administrators and a stated reason, it pages security, and it is receipted.

Every entry has an owner and a reason. A txn entry expires with its record. Any other entry has a review date and stays in force until two people lift it. Lifting an entry reaches every node as fast as the kill did.

### Signals from the identity provider

Three signals end a user's trees: a pushed event, a poll and expiry. From Phase 1 the endpoint POST /v1/revocations/idp-events accepts signed session-revocation and user-deactivation events from Entra, Okta and SCIM lifecycle hooks, and security event tokens pushed over HTTP (RFC 8935). It writes the sub to the list at once. Where the IdP offers token introspection, the Token Service checks each session that has a live tree every 60 seconds. Where it offers neither, a tree is not renewed past the expiry of the last access token its session presented. Session revocation from the IdP, under Identity and trust, has the detail. Managing Shared Signals streams, and receiving events by polling, follow after Release 2. The internal channel itself is not part of that standard.

### When parts are missing

- **When the controller is down,** an operator still has three moves that do not need it: delete the workload's SPIRE registration, apply a deny network policy, or scale the workload to zero.

- **When PostgreSQL is down,** kills are still accepted and fanned out. Each one is written to the Receipt WAL before it is acknowledged, and the acknowledgement says that the database has not stored it yet. The entry is copied into the list when the store returns.

- **When PostgreSQL is restored from a backup,** the cluster applies every revocation entry recorded in the receipts or the Receipt WAL after the backup was taken, and it serves no high-impact call or new delegation until it has. A kill whose receipt was lost with a region is kept only if it had reached the global tier.

- **Under a tool hook,** a local action needs no token, so the pull interval is its only bound.

- **Not a message bus.** Kills are never published on a Redis channel. That would be delivered at most once, could not be replayed, and would let anyone who can publish stop production.

## Key management

Long-lived keys exist in few places, each has an owner and a rotation rule, and no key that guards the whole fleet sits in the memory of a node that handles traffic. The key manager holds the roots. Everything on the request path works from short-lived keys derived from them.

### The key manager

The key manager is a hardware security module validated to FIPS 140-3 Level 3, or a managed service backed by one. It is a component the deployment consumes, not one TatarusGate builds.

| Deployment                 | Key manager                                                                                            |
|----------------------------|--------------------------------------------------------------------------------------------------------|
| AWS                        | AWS KMS, with a custom key store on CloudHSM where a tenant requires single-tenant hardware            |
| Azure                      | Azure Key Vault Managed HSM                                                                            |
| Google Cloud               | Cloud KMS at the HSM protection level                                                                  |
| On-premises and air-gapped | A pair of network HSMs behind a PKCS#11 or KMIP service                                                |
| Evaluation                 | A software key store. It is labelled non-production, and the platform refuses high-impact routes on it |

The deployment record names the product, the module's certificate and its validated level. Where a module's 140-3 validation is pending and it holds 140-2 Level 3, the record states that as an exception with an expiry.

Four requirements apply to every choice.

- **Root keys are generated inside the module and cannot be exported.** Backups are wrapped to a second module under the custodian quorum.

- **Each key is usable by one workload identity.** The issuer key answers only to the Token Service, the revocation and freshness keys only to the Revocation service. The controller can use none of them.

- **Every operation is logged twice:** in the module's own log and in the Audit Ledger. Use of a root key by an unexpected identity, or at an unexpected rate, pages security.

- **It spans sites.** Keys are available in at least three availability zones and are replicated to a second region for recovery.

### Off the request path

A component that every request must reach would set the availability of the whole system, and it would hold the whole fail-closed blast radius. No request waits on the key manager.

| Service                        | What it holds in memory                                 | Issued by                                             | Valid for                             |
|--------------------------------|---------------------------------------------------------|-------------------------------------------------------|---------------------------------------|
| Token Service                  | An ES256 signing key per replica                        | The issuer key in the key manager, which certifies it | 12 hours                              |
| Revocation service             | Keys that sign list entries and the freshness timestamp | The revocation and freshness keys in the key manager  | 12 hours                              |
| Token Vault and content stores | Unwrapped data keys                                     | The tenant's key-encryption key                       | 15 minutes                            |
| Every enforcement point        | Its own Ed25519 audit key                               | Itself, enrolled at start-up against its SVID         | The life of the node, 30 days at most |

Verifiers pin the roots and accept a working key only with its certificate. The issuer key rotates every 30 days, and the next one is published 24 hours before use.

### Key classes

| Key                                                            | Custody                                                                                                                          | Rotation                                                                                                                                             | If it is exposed                                                                                               |
|----------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------|
| Workload keys (SVIDs)                                          | Process memory, issued by SPIRE                                                                                                  | Valid 1 hour, renewed at half-life                                                                                                                   | Remove the SPIRE registration and revoke the SPIFFE ID                                                         |
| Token Service issuer key                                       | Key manager                                                                                                                      | Every 30 days, published 24 hours ahead                                                                                                              | Re-key within 1 hour. Tokens live 60 seconds, so old ones die quickly                                          |
| Token Service signing keys                                     | Token Service memory                                                                                                             | Every 12 hours                                                                                                                                       | Revoke the key's identifier on the revocation stream. Its tokens die within 60 seconds                         |
| Tenant key-encryption keys                                     | Key manager, or the tenant's own in Enterprise                                                                                   | Yearly, with re-wrapping of data keys                                                                                                                | Rotate, re-wrap, and revoke the third-party grants the vault held                                              |
| Node audit keys                                                | One per enforcement point, in memory. On a developer machine the key belongs to the daemon, and its receipts are lower-assurance | Per node life, 30 days at most. The public key stays in the ledger for the receipt retention period                                                  | Revoke the node and its key. Mark the interval in the ledger and re-sign the state it wrote                    |
| Ledger checkpoint key                                          | Key manager                                                                                                                      | Yearly. Old public keys are archived in the ledger                                                                                                   | Mark the affected checkpoints and countersign from the archive                                                 |
| Signer roots for policy bundles, Registry grants and AgentBOMs | The signers' own hardware tokens. Listed with an expiry in the platform baseline and the supply-chain policy                     | Before expiry                                                                                                                                        | Remove the root and verify again everything it signed                                                          |
| Revocation and freshness keys                                  | Key manager, usable only by the Revocation service                                                                               | Yearly. Working keys every 12 hours                                                                                                                  | Re-sign the whole list under a new key and resync every node in full. Nodes go stale meanwhile                 |
| Argument-hash keys                                             | Derived per node and per 24-hour epoch                                                                                           | Every epoch                                                                                                                                          | Low-entropy arguments in that node's receipts for that epoch can be guessed. Note the interval in the ledger   |
| Legacy session and continuation-state keys                     | Derived per gateway pool and per 24-hour epoch                                                                                   | Every epoch. The previous one is kept for one session lifetime                                                                                       | That pool's legacy sessions and pending input-required rounds end. Clients reconnect or send the request again |
| Approval code key                                              | Token Service only, derived per tenant and per day                                                                               | Daily                                                                                                                                                | Entry-mode codes for that day are void. Pending tickets are reissued                                           |
| Approver authenticators                                        | The approver's own device. The public key is in the Registry under a second administrator's signature                            | On re-enrolment. Old public keys are archived, with the second administrator's signature, beside the approval records whose assertions they verified | Void pending approvals and review recent ones                                                                  |
| Agent Card signing key                                         | Key manager                                                                                                                      | Yearly                                                                                                                                               | Re-sign every served card and tell partners to pin the new key                                                 |
| Watch-list store keys                                          | Key manager, under the control room's quorum                                                                                     | Per retention period                                                                                                                                 | Rotate, and review every read in the control room's ledger                                                     |

### No fleet-wide secrets on nodes

An earlier design gave every gateway and boundary sidecar three symmetric keys per tenant: one to authenticate security state, one to hash arguments in receipts and one to seal legacy session identifiers. A single compromised node would then yield keys valid across the fleet. All three are gone.

**Security state is signed, not tagged.** Each node signs the taint flags, counters and records it writes with its own audit key. Readers verify against the list of enrolled node keys, which the Revocation service distributes. Two rules make a stolen node key nearly worthless.

- **Restrictive state is believed from any enrolled node.** Any node may raise taint or consume a budget.

- **Permissive state is believed only from the authority.** Only the Token Service can open a tree as clean, reset a budget window or lift a hold. Taint never clears. A record that is missing, unsigned or older than the tree's watermark counts as tainted.

A compromised node can therefore over-restrict the trees it touches. It cannot clear one.

**Hash and session keys are derived.** The tenant's master for each stays in the key manager. A node receives only the key for its own node or pool and the current 24-hour epoch, derived with HKDF. Memory taken from one node yields one day of one node's keys. An auditor who must verify an old receipt asks the key manager to re-derive the key, and that request is logged.

**Re-signing after a node compromise.** The node's key and SVID are revoked. Restrictive records it wrote are kept. Trees it served count as tainted until the Token Service re-signs their state from its own watermark. The runbook's owner is the platform security on-call. The target is 15 minutes per tenant, to be confirmed by measurement at the Phase 1 exit, and the procedure is rehearsed every quarter.

### When the key manager is unavailable

| Key class                     | What keeps working                                     | For how long                           | Then                                                                                                          |
|-------------------------------|--------------------------------------------------------|----------------------------------------|---------------------------------------------------------------------------------------------------------------|
| Token signing                 | Minting, on the working keys already certified         | Up to 12 hours                         | Mints stop, and calls that need a token get 503                                                               |
| Revocation and freshness      | Signing of entries and heartbeats                      | Up to 12 hours                         | Nodes go stale and follow the degradation ladder                                                              |
| Vault and content data keys   | Releases and reads, on cached data keys                | 15 minutes                             | Calls that need a credential or stored content get 503                                                        |
| Derived hash and session keys | The current epoch                                      | Until the epoch ends, 24 hours at most | Receipts fall back to a node-local key and are flagged. Legacy sessions and pending input-required rounds end |
| Ledger checkpoints            | Receipts are still written and chained                 | Indefinitely                           | Checkpoints are countersigned when the key manager returns                                                    |
| Bundle and grant verification | Everything, since verification uses pinned public keys | Indefinitely                           | New bundles can still be verified. They cannot be signed where a signer's key is in the module                |

An alert fires as soon as any renewal fails, which is hours before any service is affected.

### Ceremony and break-glass

- **Key ceremony.** Root keys are generated in a scripted, witnessed ceremony. Administrative operations on the module need three of five custodians, and no custodian is also a platform administrator. The signed ceremony record is stored in the Audit Ledger.

- **Scheduled rotation is automatic.** A rotation that does not happen on time is an alert, never a silent extension.

- **Emergency re-key.** Two custodians and the incident commander can replace the issuer key within 1 hour. The new key set is pushed over the revocation stream, which skips the 24-hour publication, and every outstanding token dies within 60 seconds.

- **Tenant re-key.** A tenant's key-encryption key can be replaced within 1 hour. Operations gives the runbook and what stops while it runs.

- **Rehearsal.** The emergency re-key and the node-compromise procedure are exercised on a schedule, and each exercise is receipted.

## Threat model

The design assumes the model can be talked into anything and that any single component can be compromised. A hijacked agent alone is not enough to move data or money without passing the deterministic checks on the request path. What a compromised component gains, and what still limits it, is stated component by component under If a component is compromised: a compromised Token Service, for one, is detected but not contained.

### Why the assumption is realistic

The component this product replaces in many estates, a shared AI gateway, was compromised through its own supply chain twice in 2026.

| Incident                 | What happened                                                                                                                                                                                                               | What it shows                                                                                                                  |
|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------|
| LiteLLM, 24 March 2026   | A compromised security-scanner action in the project's CI leaked its publishing token. Versions 1.82.7 and 1.82.8 on PyPI carried a credential stealer that ran on install, through a Python start-up file                  | A scanner is part of the supply chain. A long-lived publishing credential is a single point of failure                         |
| LiteLLM, 21 October 2026 | Version 1.107.0 was published to PyPI and to container registries with a credential stealer, for about two hours. The official source tag was clean. The artifacts had been built from a repository the attacker controlled | A release can be malicious while the source is clean. A signature proves who built, and says nothing about what was built from |

An AI gateway holds provider keys, cloud credentials and a view of every prompt, so it is a prime target. Three parts of this design answer these incidents directly: no long-lived credential sits on a node that handles traffic, admission checks where an artifact was built from as well as who signed it, and a running component that changes is hidden and denied. Build and release integrity applies the same lessons to TatarusGate's own pipeline.

### Trust boundaries

| Boundary                                                | What crossing it requires                                                                                                                                                                                                  |
|---------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Caller to enforcement point                             | A workload identity with proof of possession, or a user's OAuth access token over server TLS. The user's token is a bearer token unless the client offers DPoP, and it stops at the edge                                   |
| Enforcement point to Engine                             | A local socket with a peer check. In middleware and tool-hook modes, and in a cooperative sidecar, the caller is a process the agent can control. The answer is advisory until a gateway or a boundary sidecar confirms it |
| Enforcement point to target                             | A delegation token for that one audience. The target is pinned by SPIFFE ID or Registry entry                                                                                                                              |
| Content into model context                              | Its data zone comes from its source, never from the content, and is Zone 3 when the source has no valid grant. Zone 3 is spotlighted, and the tree is marked tainted                                                       |
| Engine to inspection services and to the policy advisor | Content or a decision input only. These services hold no credentials, and their answer can only restrict                                                                                                                   |
| Administration to enforcement                           | Signed configuration and signed policy bundles                                                                                                                                                                             |
| Revocation to enforcement                               | Signed, numbered entries and a signed heartbeat                                                                                                                                                                            |
| CI and scanners to administration                       | Signed AgentBOMs. Signed findings from one allowlisted identity                                                                                                                                                            |
| Human approver to the system                            | A WebAuthn assertion obtained on the Approval Verifier's origin and verified by the Token Service                                                                                                                          |
| Services to the key manager                             | One workload identity per key, with every use logged                                                                                                                                                                       |
| Organisation to partner                                 | A signed Agent Card and an OAuth client, and from Phase 2 a message signature on routes that require one. A federated identity comes later                                                                                 |

### If a component is compromised

| Compromised                                                               | What the attacker gains                                                                                                                                                                                                                              | What limits it                                                                                                                                                                                                                                                                                                              |
|---------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| An agent, by prompt injection                                             | That agent's tools, within its scope and its trees                                                                                                                                                                                                   | Policy outside the model, taint rules, approval, budgets, the hop budget                                                                                                                                                                                                                                                    |
| An MCP server                                                             | The content it returns and whatever is sent to it                                                                                                                                                                                                    | Pins, the action class held in the Registry, output scanning, taint, the sandbox and egress enforcement, tokens valid for one audience only                                                                                                                                                                                 |
| An agent workload holding a valid SVID                                    | Everything that agent may do, for users who invoke it. In a multi-user workload it can also mix content between the trees it serves                                                                                                                  | Narrow per-agent policy. It cannot obtain a token for a user who has not delegated to it. Behaviour detection and a kill by SPIFFE ID or instance. per_txn_pod isolation where mixing is unacceptable                                                                                                                       |
| A shared runtime hosting several logical agents                           | Every logical agent in the process                                                                                                                                                                                                                   | It is one principal. Logical-agent labels only narrow, and high-impact grants attach to the workload                                                                                                                                                                                                                        |
| An enforcement point or its Engine                                        | Traffic through that node. In the default mode it can renew tokens for trees it has served for 15 minutes at most. It can alter its own standard receipts until their checkpoint leaves the node, 10 seconds at most while checkpoints leave on time | It cannot mint, forge another node's receipts or clear taint. It can exchange only for the namespaces, actors and audiences assigned to it. High-impact routes and deeper hops need the agent's own proof. High-impact receipts are written off-node first                                                                  |
| Middleware, a tool hook, a cooperative sidecar, or the machine it runs on | That agent's local decisions. It can skip checks and write false receipts                                                                                                                                                                            | High-impact targets are reachable only through a gateway or boundary sidecar. Receipts from these modes are labelled lower-assurance and reconciled against gateway traffic                                                                                                                                                 |
| The fast-path or deep-path service                                        | Sight of the content it inspects, and the power to pass what it should flag                                                                                                                                                                          | It holds no credentials and cannot grant. Deterministic policy, taint and approval still apply. It runs inside the processing domain of the content it sees                                                                                                                                                                 |
| The external policy advisor                                               | The power to deny or hold calls on the routes that consult it                                                                                                                                                                                        | It cannot permit. The worst case is a denial of service on those routes                                                                                                                                                                                                                                                     |
| The Token Service                                                         | The ability to mint delegation tokens and to accept approvals: the most valuable target                                                                                                                                                              | Root keys in the key manager. Its mint log is reconciled against decision receipts, so a token with no matching request is detected. Enforcement points still apply policy and backend pins                                                                                                                                 |
| The Token Vault                                                           | Third-party access tokens it can be made to release                                                                                                                                                                                                  | Encryption per tenant, no administrative read path, release only toward pinned origins, a receipt for every injection                                                                                                                                                                                                       |
| The Approval Broker                                                       | The power to delay, drop or misroute approval requests                                                                                                                                                                                               | It cannot obtain a signature. Tickets, challenges and notices belong to the Token Service                                                                                                                                                                                                                                   |
| The Approval Verifier                                                     | The power to show an approver one request and collect a signature for another                                                                                                                                                                        | Entry-mode codes bind high-value approvals to the Token Service's own notice. A payment uses the browser's confirmation where available. It can unlock only a request that policy already held, once. Compare-mode approvals remain exposed, which is why the floor requires entry mode for financial and destructive calls |
| The key manager                                                           | The roots: the ability to certify signing keys and unwrap tenant keys                                                                                                                                                                                | A validated hardware module, non-exportable keys, one identity per key, a custodian quorum, and double logging with alerts on unexpected use                                                                                                                                                                                |
| The Revocation service                                                    | The power to withhold kills, or to issue false ones                                                                                                                                                                                                  | Entries are signed with keys held for it alone. Withheld heartbeats make nodes stale, which restricts. The mint-time check is an independent path. Lifting an entry needs two people                                                                                                                                        |
| Administration: controller, Registry, policy administration point         | The ability to push configuration                                                                                                                                                                                                                    | Bundles are signed with keys it does not hold, rollback is refused, and the platform floor needs two signers. Registry grants are signed by security reviewers and verified by the Engine, which refuses an older grant version. It never sees traffic                                                                      |
| The scanner or CI                                                         | The ability to submit AgentBOMs and findings                                                                                                                                                                                                         | AgentBOM signatures are checked against pinned roots, per namespace, with the source repository pinned. Findings only propose, and automation has a budget                                                                                                                                                                  |
| A tenant                                                                  | Its own namespace                                                                                                                                                                                                                                    | Namespace-scoped policy, per-tenant budgets, caches, taint, keys and vault entries, platform forbid policies                                                                                                                                                                                                                |
| An administrator                                                          | The admin API                                                                                                                                                                                                                                        | Phishing-resistant sign-in, separate roles, two people for anything that widens access, receipts in object-lock storage under another administrative domain                                                                                                                                                                 |

**Two failures at once.** The table takes one compromise at a time, with the agent always assumed hijacked. The pairing that matters most is a hijacked agent behind a compromised enforcement point. Three things still hold. A destructive tool needs a token that carries an approval, which the Token Service verifies for itself and the backend can check. The node can obtain tokens only for the namespaces, actors and audiences assigned to it, and on high-assurance routes only with the agent's own proof. And the mint log, which the node cannot alter, records every token it obtained. What does not hold is any check that the node alone performs: a call that policy would have held or refused on that node can pass until the node is noticed. Mint-log reconciliation and the node's attestation are what notice it. A compromised Token Service is not contained at all, only detected, which is why it runs apart from traffic with its root keys in the key manager.

### Attacks that need their own controls

| Attack                                                                                            | How it is closed                                                                                                                                                                                                                                     | Section                                    |
|---------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------|
| A sibling workload replays a stolen delegation token                                              | The token is bound to its sender's key, and only its audience can exchange it                                                                                                                                                                        | Delegation                                 |
| An enforcement point captures an agent's proof and replays it                                     | High-assurance proof is bound to one request: target, body, the token presented with it, time and nonce                                                                                                                                              | Delegation                                 |
| A chain alternates protocols to exceed the hop budget                                             | A hop is spent by what the callee is, never by how it is reached                                                                                                                                                                                     | Delegation                                 |
| The backend parses a request differently from the policy engine                                   | The enforcement point forwards the canonical form that the Engine evaluated                                                                                                                                                                          | Tool, MCP, A2A and model mediation         |
| A tool changes its description, instructions or prompts after approval                            | The pin covers each of them, and the gateway serves the approved text                                                                                                                                                                                | Tool, MCP, A2A and model mediation         |
| A server marks its own destructive tool as read-only                                              | Policy reads the class approved in the Registry, never the server's hint                                                                                                                                                                             | Authorization and policy                   |
| A malformed request makes a forbid rule error out and be skipped                                  | Any evaluation error is a deny, in every mode                                                                                                                                                                                                        | Authorization and policy                   |
| An approver is shown one request and another runs                                                 | The approval signs a digest of the stored request, which then runs byte for byte. Code entry binds the signature to an independent display                                                                                                           | Human approval                             |
| The state behind an approval changes before it runs                                               | The preview is part of the digest and is checked again at dispatch. A backend that enforces the expected preview digest fails a write whose target changed before commit. Elsewhere the signing page says that a change after dispatch is not caught | Human approval                             |
| Approvers are flooded until they stop reading                                                     | Rate limits, lanes, duplicate suppression, rotas, the pressure alert and drills                                                                                                                                                                      | Human approval                             |
| A transfer is split to stay under the approval limit                                              | Cumulative limits per user, agent and time window, never multiplied across clusters                                                                                                                                                                  | Authorization and policy                   |
| Taint is laundered through memory, a new session or a second agent                                | Taint follows memory partitions and the workload's declared state, and a root a workload starts is linked to the trees it serves                                                                                                                     | Delegation. Data protection                |
| A value from untrusted content is passed off as trusted because it also appears somewhere trusted | Short and low-entropy values and schema literals never inherit trust                                                                                                                                                                                 | Inspection                                 |
| An injection arrives as the user's own pasted words                                               | Input-method metadata, demotion to Zone 3 per route, and a flag for the approver. A residual remains                                                                                                                                                 | Inspection                                 |
| Content forges spotlighting markers                                                               | Markers derive from a per-tree seed, and marker-shaped text is stripped                                                                                                                                                                              | Inspection                                 |
| A reversible token is used to pull the real value out through a tool                              | A token is restored only toward a destination cleared for that data and that user                                                                                                                                                                    | Data protection                            |
| A webhook registered for A2A push notifications becomes an exfiltration channel                   | Push notifications are off by default and count as an external sink                                                                                                                                                                                  | Tool, MCP, A2A and model mediation         |
| A model request asks the provider to run a hosted tool that no enforcement point sees             | Unregistered hosted tools are stripped. A response that used one is treated as untrusted                                                                                                                                                             | Tool, MCP, A2A and model mediation         |
| A shell command is obfuscated past the command rules                                              | The rules are advice. The sandbox is the boundary                                                                                                                                                                                                    | Sandboxed execution                        |
| Two users' calls share a connection or a credential in an unmodified server                       | One call at a time behind the shim, with the connection pool flushed between calls                                                                                                                                                                   | Sandboxed execution                        |
| The Revocation service is attacked to stop high-impact work                                       | Two delivery paths, reserved capacity, a degradation ladder and partition mode                                                                                                                                                                       | Revocation and kill switch                 |
| A node's clock is moved to stretch a token or an approval                                         | Authenticated time, checked against the signed heartbeat. Beyond 500 ms of skew the node is stale                                                                                                                                                    | Revocation and kill switch                 |
| Write access to a state store is used to clear a taint flag or raise a budget                     | The authoritative watermark is in the Token Service. Node records are signed, and only the authority can write permissive state                                                                                                                      | Data protection. Key management            |
| A release is built from a look-alike repository and signed by the real pipeline                   | Provenance must name the pinned source repository and builder. An independent rebuild must match                                                                                                                                                     | Build and release integrity                |
| Denials are probed to map the policy                                                              | Callers get a generic reason, the detail stays in the receipt, and a burst of denials raises an alert                                                                                                                                                | Request lifecycle. Observability and audit |
| A client negotiates an older protocol revision or transport to skip a control                     | Each route lists the revisions and transports it accepts. Nothing falls back silently, and every downgrade is logged                                                                                                                                 | Stated here                                |

### OWASP Top 10 for Agentic Applications (2026)

| Risk                                       | Main controls                                                                                                                                   | What remains                                                                                                                                                                                                                       |
|--------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| ASI01 Agent goal hijack                    | Policy outside the model, data zones, spotlighting, the fast and deep paths, taint rules                                                        | A hijacked agent can still use what it is allowed without approval, including in-scope additive writes. Pasted text counts as the user's words unless a route demotes it                                                           |
| ASI02 Tool misuse and exploitation         | Policy and argument rules, argument provenance, record-level checks, action classes, approval, budgets, and a credential bound to one operation | Harm inside the allowed arguments. A call whose outcome is unknown, until it is resolved                                                                                                                                           |
| ASI03 Identity and privilege abuse         | SVIDs bound to image and instance, key-bound tokens, narrowing at every hop, high-assurance proof, the vault                                    | A compromised workload acts as itself until revoked. A compromised enforcement point holds its trees for up to 15 minutes in the default mode. A credential a cloud provider has already issued stays valid there until it expires |
| ASI04 Agentic supply chain vulnerabilities | AgentBOM admission with pinned sources, pins on tools, instructions and prompts, skill scanning, image signatures, sandboxing                   | A harmful tool that a human approved. A server that changes behaviour without changing its definition. A hosted server, whose build cannot be attested                                                                             |
| ASI05 Unexpected code execution            | Sandboxed MCP servers, the code-execution action class, egress enforcement, no interpreter inside an enforcement point                          | A sandbox escape. A local shell under a coding agent that always fails open. A high-impact tool with no operation template, where the binding stops at the server                                                                  |
| ASI06 Memory and context poisoning         | The memory guard, owner and trust partitions, provenance, expiry, taint that follows memory, skills verified at load                            | Stores TatarusGate does not mediate. Memory held inside the agent process outside middleware mode                                                                                                                                  |
| ASI07 Insecure inter-agent communication   | Mutual TLS, signed Agent Cards, per-operation authorization, hop semantics by callee, and message signatures on partner routes                  | A partner compromised inside its own estate                                                                                                                                                                                        |
| ASI08 Cascading failures                   | Hop budget, cost budgets, a call budget per tree, bulkheads, the degradation ladder, admission control                                          | An outage when a shared fail-closed dependency is lost beyond its tolerance                                                                                                                                                        |
| ASI09 Human-agent trust exploitation       | Approval of raw arguments on an origin of its own, an independent notice, code entry, rate limits and drills                                    | A human who approves a harmful request that was shown accurately. A lying signing page, for approvals in compare mode                                                                                                              |
| ASI10 Rogue agents                         | A named owner and an expiry for every agent, behaviour detection, the kill switch, discovery scans                                              | Agents that never touch an enforcement point, until discovery. Work that a backend accepted before the kill                                                                                                                        |

The Control matrix tab lists the evidence an auditor can ask for under each risk, and a mapping to NIST SP 800-53.

The product does not solve manipulation of the model itself, covert channels inside output that policy allows, or traffic that never reaches it.

## Observability and audit

Every decision leaves a signed receipt, and every request leaves one trace across its LLM, MCP and A2A hops. Neither carries raw personal data out of the boundary by default.

### Decision receipts

- **One per decision:** allow, deny, approval hold, token mint, vault injection, revocation, quarantine and every administrative action.

- **Fields.** Time, trace ID, txn, sub, the current actor and its chain, the enforcement mode and its assurance level, target and tool, the tool pin and the Registry entry version, the AgentBOM digest of the target, the model and its version for an LLM call, a keyed hash of the arguments, a summary of the data zones taken in and the zones of each argument, the policy bundle version and the rule that decided, fast-path and deep-path verdicts and how far inspection got (complete, fast path only, shed or skipped), whether a provider-hosted tool took part, the decision, the approval ticket, H and the approvers, and the settled cost. A dispatched high-impact call adds its operation ID and its outcome. A brokered provider credential adds its lifetime at the provider. A receipt written in partition mode, or on a fallback key, carries a flag. A reversible token restored at gate 8 or at egress adds its data class and a keyed hash of the token, and the receipt never carries the restored value.

- **Envelope.** Each receipt has a sequence number, the hash of the previous receipt and its own hash over canonical JSON (RFC 8785). The envelope is compatible with nexus-symbiote/runtime-receipt/v1, so the reference AgentBOM tool can verify a chain and assemble a runtime bill of materials. The gateway does not sign one itself.

- **Arguments are stored as a keyed hash**, so low-entropy values cannot be guessed back from a plain digest. The key is derived per node and per day.

- **Lower-assurance sources are labelled.** A receipt written by middleware, a tool hook or a cooperative sidecar comes from a process the agent can control, and says so.

### No record, no action

For a high-impact call, an approved action and a token mint, the record is durable before the action runs: an intent for the call, and a receipt for the approval and the mint. The outcome of the call is recorded after it. A node that is killed mid-call must not leave an action with no record, or a mint that reconciliation cannot explain.

| Class of receipt                                 | Where it is written first                                                              | Budget                                                           | If the write fails                                                                                                                       |
|--------------------------------------------------|----------------------------------------------------------------------------------------|------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------|
| High-impact calls, approved actions, token mints | The Receipt WAL: a replicated log in the region, written synchronously before dispatch | 5 ms at the 99th percentile as the target, 15 ms as the deadline | The call gets 503. Nothing runs unrecorded                                                                                               |
| Everything else                                  | A local spool on the node, shipped continuously                                        | No wait on the request path                                      | Alerts fire when the spool is 70% and 90% full. When it is full, high-impact calls get 503 and other traffic continues with a gap marker |

A node that shuts down gracefully flushes its spool before it closes its stream to the ledger. When a node's stream ends without that flush, the ledger marks the node's chain after the last receipt it received as a gap, and the evidence pack lists it. Receipts recovered from that spool later close the gap only if they verify against the node's chain and checkpoints.

### Integrity

- **Each node signs its own chain.** An enforcement point enrols an Ed25519 audit key at start-up, attested by its SVID. The SVID key itself is not used, because it rotates within the hour and could not be verified later.

- **Checkpoints every 10 seconds.** The node signs a Merkle checkpoint over its chain, with separate prefixes for leaves and inner nodes as RFC 6962 prescribes.

- **The ledger countersigns.** The Audit Ledger verifies each chain and countersigns the checkpoints with a key held in the key manager.

- **Completeness is checked.** The ledger reconciles receipts against the Token Service's mint log and against dispatch intents, joined on the operation ID. A token with no matching request, a request with no receipt, an intent with no outcome or an intent whose signature does not verify raises an alert.

**The tamper window.** Until a checkpoint leaves the node, a compromised enforcement point can alter, drop or invent its own standard receipts. That window is 10 seconds while the node's checkpoints reach the Audit Ledger on schedule, and it grows for as long as they cannot. The ledger marks as late each checkpoint that arrives after the next one was due, and an alert fires once a node's checkpoint lag passes 30 seconds (proposed). The window does not extend to other nodes' receipts, and it does not include high-impact receipts, approvals or mints, which are in the Receipt WAL before the action runs. Sequence gaps, gap markers and the mint-log reconciliation make tampering inside the window detectable afterwards in most cases, and the interval of any compromised node is marked in the ledger.

### Storage, format and retention

- **System of record.** Object-lock storage, under a different administrative domain from the gateway. PostgreSQL holds a searchable index. A message bus is transport only.

- **Editions.** Signed, chained receipts and checkpoints are in Core, written to storage the operator chooses. So is reconciliation against the mint log and the dispatch intents, because the guarantee that everything can be proved depends on it. The countersigned ledger in object-lock storage and the export pipeline are Enterprise.

- **Format.** Receipts export as OCSF events, using the AI profile that OCSF added during 2026. The schema version is pinned, and each exported event carries the hash of the receipt it was made from. An export to a third party passes a field allowlist.

- **Payloads.** Capture is off by default. When it is on, payloads are encrypted under a per-tenant key that can be destroyed. Reading a captured payload needs a role of its own, and every read leaves a receipt.

- **Retention.** 400 days by default for receipts, approvals and approval assertions. 30 days for request logs. A legal hold suspends deletion for the subjects or trees it names, and placing or lifting one is receipted. A backup is never a way around retention: it expires on the same schedule.

### Tracing and metrics

- **One trace per request.** W3C trace context is carried across HTTP headers, gRPC metadata, A2A messages and MCP \_meta, which the fork already does. Inbound trace headers are validated and baggage is restricted to an allowlist. Lineage is always read from signed tokens, never from baggage.

- **Conventions are pinned.** Spans and token metrics follow a pinned version of the OpenTelemetry GenAI semantic conventions. These are still marked as in development, and their first separate release in November 2026 renamed several attributes. Cost and policy attributes sit in a TatarusGate namespace, because the conventions define none: tatarus.txn, tatarus.enforcement_mode, tatarus.data_zones, tatarus.policy_bundle_version, tatarus.deciding_rule, tatarus.fast_path_verdict, tatarus.deep_path_verdict, tatarus.cost_usd and tatarus.receipt_hash.

- **The user attribute is the opaque sub.** It is set explicitly on every route. From release 1.8 the upstream default falls back to the e-mail claim of the user's token, which would put personal data in every span.

- **Scrubbed before export.** Personal data and secrets are removed. Raw prompt and payload capture is opt-in per route and time-boxed. Conversation IDs are random and never derived from prompt content. Trace baggage is never forwarded to an external destination. No metric label, span attribute or error text carries a term from the restricted list or the watch list.

- **Errors say what happened.** Request lifecycle lists the status codes and the reasons callers get. The detail stays in the receipt, and the CLI's explain command joins the trace, the decision and the receipt for an operator.

The gateway reports on itself. These measures are the inputs to the availability model, the alerts and the drills.

| Area                  | Measures                                                                                                                                                                                                                                                                                                                                                                   |
|-----------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Service               | Availability per route class, added latency per gate, denials by reason, configuration skew between nodes                                                                                                                                                                                                                                                                  |
| Trust services        | Token-exchange errors, mint latency, the age of each working key and the time to its renewal                                                                                                                                                                                                                                                                               |
| Revocation            | Kill propagation per drill, staleness per node and per cluster, the global sequence lag, clock skew                                                                                                                                                                                                                                                                        |
| Approval              | Per group: arrivals, time to decision, the share approved, the share expired or shed. Queue depth and the age of pending tickets                                                                                                                                                                                                                                           |
| Inspection            | Fast-path latency and cache hit rate, deep-path latency, verdict mix, the share of calls answered with audit_pending, shed counts by reason                                                                                                                                                                                                                                |
| Audit                 | WAL write latency, spool depth, checkpoint lag as the Audit Ledger measures it, reconciliation mismatches                                                                                                                                                                                                                                                                  |
| Cost                  | The units in the cost model, per tenant and per route                                                                                                                                                                                                                                                                                                                      |
| Dispatch              | Unknown outcomes per target and their age, intents with no outcome, and resolutions by idempotent retry, by status lookup and by a person                                                                                                                                                                                                                                  |
| Control effectiveness | The share of trees that become tainted, the share of calls held for approval, approval and denial rates by rule, fast-path and deep-path verdicts against a sampled set that people have labelled, the false-accept rate of approval drills, canary results, and the time from detection to containment. Each has an objective and an alert, like the availability budgets |
| Coverage              | The share of observed agent traffic that crossed an enforcement point, per namespace, from flow logs and the discovery scanner                                                                                                                                                                                                                                             |

### Behaviour detection

A detector reads receipts and spans off the request path. It looks for runaway recursion, repeated identical tool calls, spikes in denials, bulk reads and bursts of approval requests. It can raise an alert and propose a revocation. It cannot enforce one. The first release uses fixed thresholds, and learned baselines come later.

### Admin console

- **Sign-in and roles.** Phishing-resistant sign-in, and separate roles for policy author, policy approver, kill operator, incident commander, approval reviewer, key custodian and auditor.

- **Two people for anything that widens access:** approving a component, re-pinning a tool, relaxing policy, lifting a quarantine, lifting a revocation, or declaring partition mode. Adding a mirror target joins the list when prompt mirroring ships.

- **Playgrounds are dry-run only.** They evaluate policy over synthetic or scrubbed traffic and have no path to backends or the vault.

- **The upstream admin listener is locked down.** It exposes configuration dumps, profiling and shutdown, so it is bound to localhost and those features are off in production builds. In a boundary sidecar the agent's container shares the pod's network namespace, so localhost does not keep the agent out. There the listener is off, or is a Unix socket that only the sidecar's OS user can open.

- **Editions.** The console is an Enterprise component. The two-person rules above are in Core, where the Engine and the controller check both signatures. The console is a front end to them.

## Deployment, availability and performance

Enforcement points and Engines hold no durable state. Every dependency has a deadline and a defined behaviour when it misses it: closed where a wrong allow is worse than an outage, degraded where it is not. Because so much fails closed, availability is derived here from the dependencies, and not asserted.

### Topologies

| Topology                           | Use                                                                 | Shape                                                                                                                                                                                                                                                                                                |
|------------------------------------|---------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Kubernetes, explicit gateway       | Production default                                                  | The agentgateway fork as an edge enforcement point at ingress, a gateway that agents address for traffic between services, and an egress enforcement point. Workloads connect with SPIFFE mutual TLS. Configured with Kubernetes Gateway API resources and updated over xDS without dropping streams |
| Kubernetes with Istio ambient mesh | Preview until qualified                                             | A waypoint per namespace for traffic between services. In this mode upstream takes workload certificates from Istio's own certificate authority, and Istio's built-in waypoint class does not apply TatarusGate policy. The topology is qualified after the first release                            |
| An existing Envoy estate           | Organisations that already run Envoy, Envoy Gateway or Agent Router | TatarusGate's external authorization and external processing servers beside the Envoy fleet, with the same Engine and trust services                                                                                                                                                                 |
| Sidecar                            | Agents on virtual machines, batch systems or other clusters         | One enforcement point and Engine beside the agent, with policy pulled from the administration point                                                                                                                                                                                                  |
| Developer machines and CI runners  | Coding agents                                                       | The hook program and a local Engine daemon, installed and locked through device management                                                                                                                                                                                                           |
| Standalone                         | Air-gapped sites, edge, evaluation                                  | One static binary and a YAML file, a local signed policy bundle, and only the services the site needs. Each release ships a parity table for the Kubernetes and file-configured modes                                                                                                                |

- **Bypass is closed at the network.** Agent and sandbox namespaces get default-deny egress with an enforcement point as the only destination. Provider and SaaS credentials exist only in the vault, so a workload that bypasses has nothing to authenticate with. Discovery scans verify the control. They do not replace it. Those namespaces refuse a privileged, host-network or host-path pod, which network policy cannot confine, and the deployment record names the CNI that was tested to enforce egress policy there.

- **A tenant is a namespace.** Policies, budgets, caches, taint state, keys, vault entries and audit partitions are per tenant. The platform floor sits above all tenants.

- **Separate pools per trust tier.** Enforcement points that serve internal, partner and untrusted traffic are separate deployments with their own identities and network policy. An untrusted-tier pool cannot reach an internal backend.

- **Scale and placement.** Enforcement points scale across availability zones on active streams and CPU. Each trust service runs at least three replicas across three zones. The fast-path and deep-path services scale on their own hardware.

### State stores

| Store                        | Holds                                                                                                                                                                                                                     | Resilience in the region                                                                                                                                                                                    |
|------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| PostgreSQL, primary database | Registry, pins, AgentBOM index, delegation records with the taint watermark, tickets and approvals, running totals for high-impact limits, the map behind sub, the cluster's copy of the revocation list, the audit index | Synchronous replicas in three zones. Automatic failover within 60 seconds with no data loss. The old primary is fenced before the new one accepts a write. Record reads are served by a synchronous replica |
| PostgreSQL, memory database  | The memory provenance index                                                                                                                                                                                               | The same, as a separate database                                                                                                                                                                            |
| Valkey, security instance    | The fast copy of taint flags, budget counters and read leases. Records are signed by the node that wrote them and are never evicted                                                                                       | Replicated. After a failover every live tree counts as tainted until its record is confirmed against the watermark                                                                                          |
| Valkey, volatile instance    | Rate counters, replay caches, the fast-path window cache, block digests and the argument index                                                                                                                            | Replicated. Loss costs performance, never safety                                                                                                                                                            |
| Receipt WAL                  | Dispatch intents and outcomes of high-impact calls, approvals and mints. An intent is written before dispatch                                                                                                             | A replicated log across three zones. A write is acknowledged by a quorum                                                                                                                                    |
| Object-lock storage          | Decision receipts and checkpoints                                                                                                                                                                                         | Multi-zone, under another administrative domain                                                                                                                                                             |
| Kubernetes API               | Gateway API resources and TatarusGate custom resources                                                                                                                                                                    | The cluster's own                                                                                                                                                                                           |

Security state is kept apart from caches. A taint record is written when the txn is minted, so a missing record counts as tainted. Valkey is chosen over Redis for its BSD licence. Engines in middleware, hook daemons and cooperative sidecars write no security state themselves. They report what they see to a gateway or boundary sidecar, which writes the record, and they read flags and budgets through it.

### What an acknowledged write survives

A control is only as durable as the record it depends on. The table states, for each record a security decision relies on, where the authoritative copy lives and what a failure can take.

| Record                                                                            | Authoritative copy                                            | If a zone is lost                                                                                                                                                                                                                                                                                                                                   | If the region is lost                                                                                                                                                                                                                         |
|-----------------------------------------------------------------------------------|---------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| A kill or any other revocation entry                                              | PostgreSQL in the cluster, and the global tier in Enterprise  | Kept                                                                                                                                                                                                                                                                                                                                                | Kept by the global tier. Without that tier the entry applied only to the lost cluster                                                                                                                                                         |
| A consumed approval, the taint watermark, a running total for a high-impact limit | PostgreSQL, written in the Token Service's mint transaction   | Kept. The old primary is fenced before the new one accepts a write, so two primaries never both mint                                                                                                                                                                                                                                                | The lost cluster's trees and tickets end with it. Up to 5 minutes of running totals can be missing from the replica, so a surviving cluster, a new home or a restored cluster rebuilds them from receipts before it serves a high-impact call |
| A dispatch intent and its outcome                                                 | The Receipt WAL, acknowledged by a quorum across three zones  | Kept                                                                                                                                                                                                                                                                                                                                                | Lost up to the replication lag of object-lock storage, and marked as a gap                                                                                                                                                                    |
| Taint flags, call budgets and hop budgets                                         | The txn record in PostgreSQL. Valkey holds a signed fast copy | Kept. After a Valkey failover every live tree counts as tainted until its record is confirmed                                                                                                                                                                                                                                                       | Gone with the trees they describe                                                                                                                                                                                                             |
| Rate counters, replay caches and leases                                           | Valkey, volatile instance                                     | Rebuilt. While it is down each node applies its share of the cap, so the shares cannot add up to more than the cap. While the replay cache is unreachable, a proof or signed message that needs it is refused with 503. After a failover or a rebuild, one created before that moment is refused, so nothing the lost copy had seen can be replayed | Rebuilt                                                                                                                                                                                                                                       |

Nothing in the last row guards a hard limit. A hard limit is one whose breach is itself the harm, such as a cumulative payment ceiling, and every such limit is in the second row. Whether to close the regional gap in the third row with a synchronous witness in a second region, at a cost in latency on every high-impact call, is an owner decision under Open questions.

### When a dependency is down

| Dependency                                                        | Deadline                       | Behaviour when it is down or late                                                                                                                                                                                                                                                                                                                                                                                                      |
|-------------------------------------------------------------------|--------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Administration: controller, Registry, policy administration point | None on the request path       | Enforcement continues on the last signed configuration and policy. New routes and policy wait                                                                                                                                                                                                                                                                                                                                          |
| Engine                                                            | 20 ms                          | It shares a pod with its enforcement point, so the two fail together. A governed call that misses the deadline gets 503                                                                                                                                                                                                                                                                                                                |
| External policy advisor                                           | 5 ms local, up to 50 ms remote | Routes that consult it get 503. Other routes are unaffected                                                                                                                                                                                                                                                                                                                                                                            |
| SPIRE                                                             | None on the request path       | At start-up the node refuses to serve. While running it continues until its SVID expires, then fails closed. A 1-hour SVID rides through a 30-minute outage                                                                                                                                                                                                                                                                            |
| Enterprise IdP                                                    | None on the request path       | Existing sessions run until their tokens expire. Cached signing keys are used for at most 1 hour on high-impact routes and 24 hours elsewhere. New sign-ins fail                                                                                                                                                                                                                                                                       |
| Token Service                                                     | 250 ms                         | Calls that need a new token get 503. Tokens already minted work until they expire                                                                                                                                                                                                                                                                                                                                                      |
| Token Vault or vault adapter                                      | 250 ms                         | Calls that need a third-party credential get 503. Model routes continue for one 60-second lease                                                                                                                                                                                                                                                                                                                                        |
| Key manager                                                       | None on the request path       | Nothing, for up to 12 hours for signing and 15 minutes for data keys. Key management gives the table                                                                                                                                                                                                                                                                                                                                   |
| Relationship store                                                | 50 ms                          | Calls that need a relationship check get 503. Cached answers are used only for read-only tools, for up to 5 seconds                                                                                                                                                                                                                                                                                                                    |
| Compliance lists                                                  | None on the request path       | Matching continues on the last copy until its maximum age. After that, calls on MNPI-governed routes get 503                                                                                                                                                                                                                                                                                                                           |
| Fast-path service                                                 | 250 ms in each direction       | High-impact actions, external egress, model routes, memory writes, calls to a trust tier 2 or 3 destination and calls on MNPI-governed routes get 503. So does every other route, unless it sets inspection.fastPathOnMiss to pass_tainted: then, on a tree not yet tainted, the content passes uninspected and the tree takes the untrusted_content and sensitive_data flags. A circuit breaker opens at 50% failures over 10 seconds |
| Deep-path service                                                 | 1,000 ms inline, 2,000 ms hold | Slow: a pending ticket. Down: a high-impact action goes to approval while the approver queue is under its limit, otherwise 503. It is never waved through                                                                                                                                                                                                                                                                              |
| Approval Broker                                                   | None on the request path       | Tickets are not routed or reminded. Approvers can still open a ticket from the Token Service's notice                                                                                                                                                                                                                                                                                                                                  |
| Approval Verifier                                                 | None on the request path       | Nothing can be signed. Calls that need approval stay pending, then expire as denied. Everything else is unaffected                                                                                                                                                                                                                                                                                                                     |
| Revocation service, or the global tier                            | Heartbeat every second         | The degradation ladder: high-impact calls and new delegations stop after 5 seconds, writes after 15 minutes                                                                                                                                                                                                                                                                                                                            |
| Valkey, security instance                                         | 10 ms                          | Rate limits and budgets fall back to per-node limits. Each node takes a share of the cap, so the shares cannot add up to more than the cap. Running totals for high-impact limits are unaffected, because the Token Service keeps them in PostgreSQL. Unknown taint counts as tainted                                                                                                                                                  |
| Receipt WAL                                                       | 15 ms                          | High-impact calls, approvals and mints get 503                                                                                                                                                                                                                                                                                                                                                                                         |
| Audit Ledger                                                      | None on the request path       | Receipts and their checkpoints spool to local disk, and a checkpoint that arrives late is marked. High-impact calls get 503 once the spool is full                                                                                                                                                                                                                                                                                     |
| PostgreSQL, primary database                                      | 50 ms                          | During a failover, live trees keep running on replica reads and count as tainted, and new trees, approvals and Registry changes wait. Kills are still accepted and fanned out, and each is written to the Receipt WAL before it is acknowledged. If the region loses the database entirely, trees end within 60 seconds and governed traffic stops until it is restored                                                                |
| PostgreSQL, memory database                                       | 50 ms                          | Reads from managed memory count as Zone 3, and the guard checks them against its last copy of the erasure tombstones. Memory writes get 503                                                                                                                                                                                                                                                                                            |

Every row has a fault-injection test that runs on each release.

### The availability model

A call succeeds only if every fail-closed dependency on its path answers. Availability for a route class is therefore the product of the availabilities of those dependencies. The table gives each dependency a budget and shows which classes it gates. A dependency that tolerates an outage through caching or a ladder is not on the path.

| Dependency on the path                                 | Budget | Model and read-only routes | Governed tool calls | High-impact calls |
|--------------------------------------------------------|--------|----------------------------|---------------------|-------------------|
| Enforcement point with its Engine                      | 99.99% | Yes                        | Yes                 | Yes               |
| Token Service, including record reads                  | 99.99% | Yes                        | Yes                 | Yes               |
| PostgreSQL write path, for new trees and state changes | 99.99% | Yes                        | Yes                 | Yes               |
| Fast-path service                                      | 99.98% | Yes                        | Yes                 | Yes               |
| Vault or vault adapter                                 | 99.99% | Within a lease             | Yes                 | Yes               |
| Relationship store                                     | 99.99% | No                         | Yes                 | Yes               |
| Revocation freshness                                   | 99.99% | No                         | No                  | Yes               |
| Receipt WAL                                            | 99.99% | No                         | No                  | Yes               |
| Deep-path service                                      | 99.95% | No                         | No                  | Yes               |
| **Derived availability**                               |        | **99.95%**                 | **99.93%**          | **99.86%**        |
| **Target**                                             |        | **99.95%**                 | **99.9%**           | **99.85%**        |
| Allowed downtime in a 30-day month                     |        | 22 minutes                 | 43 minutes          | 65 minutes        |

Five notes on the model.

- **The targets follow from the budgets.** The first column is the product of four terms, the second of six and the third of nine. Tightening a target means tightening a named dependency.

- **The key manager and SPIRE are absent on purpose.** Each tolerates an outage far longer than its own recovery time, so neither gates a request.

- **The deep path is counted at its worst.** Hold mode and the approval fallback absorb slowness and short outages, so the real figure for high-impact calls is better than the product.

- **What is outside the model.** The enterprise IdP, model providers, backends and the time a human takes to approve. Availability is counted over requests that policy did not refuse.

- **99.99% is not promised per call.** A chain of services that each fail closed cannot reach four nines, and the document does not pretend otherwise.

Each budget is an operating objective with an owner, a burn-rate alert and a fault-injection test.

### Disaster recovery

Each cluster has its own controller, Token Service keys and policy bundles, and no request crosses regions. Active-active state across regions is deferred. Until then the recovery story is deliberately simple: a lost cluster's trees die, and its users start again elsewhere.

| State                                              | Across regions                                                                          | Data that can be lost                                                                                                                   | Time to restore                    |
|----------------------------------------------------|-----------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------|------------------------------------|
| Revocation list                                    | The global tier runs in at least three regions                                          | None                                                                                                                                    | None. It keeps serving             |
| Root keys                                          | Replicated by the key manager to a second region                                        | None                                                                                                                                    | Minutes                            |
| Policy bundles, Registry entries and configuration | Signed artifacts in the source repository. Re-applied to another cluster                | None                                                                                                                                    | 30 minutes                         |
| PostgreSQL, both databases                         | Asynchronous replica in a second region, with point-in-time backups                     | Up to 5 minutes                                                                                                                         | 30 minutes                         |
| Receipts                                           | The WAL is drained continuously to object-lock storage, which replicates across regions | Acknowledged high-impact receipts survive the loss of a zone. In the loss of a whole region, up to the replication lag, marked as a gap | Read access from the second region |
| Token Vault                                        | With its database, or by the external vault's own replication                           | Up to 5 minutes of new grants                                                                                                           | 30 minutes                         |
| Valkey                                             | Not replicated across regions                                                           | All of it. It is rebuilt                                                                                                                | Minutes                            |

**What a lost cluster takes with it.**

- **Live trees end.** Their tokens cannot be renewed. Global load balancing sends users to another cluster, where they sign in and start new trees.

- **Pending approvals are void.** Tickets are regional, and the calls are requested again.

- **Calls in flight have an unknown outcome.** Their intents are in the Receipt WAL or the ledger. A call with an idempotency key can be retried safely. One without is resolved as Dispatch and outcomes prescribes, from the receipts.

- **Kills survive.** A kill accepted by the lost cluster and already forwarded is in the global list. One that was not yet global was flagged as such to the operator who issued it.

- **Cumulative limits restart conservatively.** If the lost cluster was a tenant's home for velocity counters, each surviving cluster rebuilds the tenant's running totals from the receipts that object-lock storage has replicated to its region, and serves the tenant no high-impact call under a cumulative limit until it has. It then applies what remains of each ceiling, divided by activeClusterCount, until a new home is named, and a new home or a restored cluster rebuilds its running totals from receipts before it serves a high-impact call.

- **Residency can forbid failover.** A tenant whose data may be processed only in the lost region waits for that region. The processing-domain matrix decides, never the load balancer.

The regional failover procedure is a runbook under Operations, and it is exercised twice a year.

### Overload

- **Bulkheads.** Each tenant has a concurrency cap and a rate limit, enforced in memory before any call leaves the node. Each dependency has a cap on calls in flight and sheds load when it is reached. It does not queue.

- **A call budget per tree.** One txn may make 200 calls by default, which stops a loop or a fan-out storm.

- **The trust services protect themselves.** By default the Token Service mints at most 50 tokens a second for one caller and 500 delegations an hour under one root.

- **Size limits** are tiered by protocol, as Request lifecycle lists. A window that cannot be scanned is an inspection failure. Where a route lets uninspected content through, the tree is marked as tainted.

- **Reserved capacity** for health checks, metrics, revocation traffic and each tenant's deep-path reservation.

- **Shed load is labelled.** A shed request gets 429 or 503 with Retry-After.

### Performance targets

| Measure                                                                                 | Target                                                                                                                                                                                               |
|-----------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Added latency, in-process path (gates 1 to 3, warm caches)                              | Under 1 ms at the 99th percentile on the reference rig                                                                                                                                               |
| Added latency, governed tool call (gates 1 to 5, no relationship lookup, no inspection) | Under 5 ms at the 99th percentile                                                                                                                                                                    |
| Token mint                                                                              | Adds up to 15 ms                                                                                                                                                                                     |
| Synchronous receipt, on high-impact calls                                               | Adds 5 ms at the 99th percentile, with a 15 ms deadline                                                                                                                                              |
| High-assurance proof                                                                    | One signature and one verification per exchange. Measured and published at the Phase 1 exit                                                                                                          |
| Fast path                                                                               | Under 50 to 100 ms per uncached check on the reference GPU, and a few milliseconds on a cache hit. Phase 3b confirms the figure and fixes the percentile                                             |
| Deep path                                                                               | 1,000 ms inline deadline. 2,000 ms hold, then a pending ticket. Phase 3b publishes the measured distribution                                                                                         |
| Kill propagation                                                                        | Under 1 second at the 99th percentile in the cluster, with a goal of 500 ms. Within 5 seconds across clusters. Pull every 10 seconds elsewhere. Any call that needs a token is bounded at 60 seconds |
| Configuration change                                                                    | No dropped streams                                                                                                                                                                                   |

- **The reference rig is published.** An 8-vCPU node at 10,000 requests per second with 2 KB bodies. A release fails if the in-process path is more than 15% slower than unmodified upstream on that rig.

- **Microsecond figures are release gates for components,** not promises to users: policy evaluation under 100 µs, and proxy overhead under 0.2 ms for plain proxying. Upstream published the second figure at 30,000 requests per second with 512 connections and named no hardware. A model call takes hundreds of milliseconds to seconds, so the product commits to figures a user can feel and that hold on shared hardware.

### What a call costs end to end

The targets above are per component. A caller feels their sum. The table adds them up for four kinds of route. Each figure is a budget, not a measurement, and the measured distribution is published at the phase exit that completes the profile.

| Route profile                                        | On the path                                         | Budget for added latency                                                                                       | Measured at |
|------------------------------------------------------|-----------------------------------------------------|----------------------------------------------------------------------------------------------------------------|-------------|
| A model call or a read-only tool, with no inspection | Gates 1 to 5 and a token mint                       | About 20 ms                                                                                                    | Phase 2     |
| A governed tool call with the fast path              | The same, and one fast-path check in each direction | About 120 to 220 ms uncached, and about 25 ms on cache hits                                                    | Phase 3b    |
| A high-impact call that needs no approval            | The same, and the Receipt WAL and the deep path     | About 1.2 s when the deep path answers at its inline deadline. In hold mode up to 2.2 s, then a pending ticket | Phase 3b    |
| A high-impact call that needs approval               | The same, and a person                              | The person's time dominates. Median time to decision is reported for each approver group                       | Phase 3a    |

- **A latency figure names its conditions.** It is published as a median, a 95th and a 99th percentile, with the hardware, the software versions, the configuration, the request mix, whether caches were warm and how the percentile was computed. Beside the reference rig, the suites cover streaming, large payloads, fan-out, cold caches and mixed tenants.

- **A rate comes with its uncertainty.** A detection rate, a false-positive rate, an attack-success rate or a drill result is published with its sample size and a 95% confidence interval. Zero failures in n trials is reported as an upper bound of about 3/n, never as zero. A bar is met only when the whole interval is on the right side of it. The n in that bound and in every interval counts independent cases: trials that share an attack, a task or a template, and variants that the adaptive attack loop or a benchmark derives from one attack, count once, or the interval is computed to allow for the grouping.

### Cost model

A buyer will ask what a governed call costs before the inspection phases ship. No unit cost is quoted here before it is measured. The drivers and the sizing formulas are fixed now, so a deployment can be sized from its own traffic, and the reference deployment publishes measured unit costs at the Phase 2 exit for the deterministic path and at the Phase 3b exit for inspection.

| Cost driver              | Unit                           | Scales with                                        | Fixed floor                                             |
|--------------------------|--------------------------------|----------------------------------------------------|---------------------------------------------------------|
| Enforcement and policy   | CPU-seconds per call           | Call rate                                          | Replicas for zone redundancy                            |
| Token mints and receipts | Mints and WAL writes per call  | Share of calls that cross a hop or are high-impact | Three replicas of each trust service, and the databases |
| Fast path                | GPU-seconds per window         | Inspected tokens, less the cache hit rate          | One pool per cluster and per processing domain          |
| Deep path                | Auditor-seconds per audit      | Share of calls escalated                           | Reserved concurrency per tenant and per reason          |
| Sandboxes                | Pod-seconds per call           | Concurrent calls to servers behind the shim        | One warm pod per server                                 |
| Human approval           | Approver-minutes per approval  | Share of calls held                                | A rota that covers the route's hours                    |
| Audit storage            | Bytes per receipt for 400 days | Call rate                                          | None                                                    |

Four formulas size the parts that are not ordinary web infrastructure. In each, λ is the call rate.

- **Fast-path GPUs** = λ × the share of calls inspected × mean windows per call × (1 − cache hit rate) × seconds per window, divided by the windows one GPU scans in parallel.

- **Deep-path concurrency** = λ × the share escalated × mean audit seconds.

- **Sandbox pods behind the shim** = peak call rate to that server × mean call seconds, since each pod serves one call at a time.

- **Approvers on duty** = λ × the share held × mean minutes to decide, divided by the minutes an approver can give in the period.

The model makes two costs visible that a price list hides. Inspection has a fixed floor per processing domain, so many small domains cost more than a few large ones. And every rule that asks for approval spends a person's attention, which is the scarcest resource in the design.

## Operations

A control that nobody can operate at three in the morning is not a control. This section fixes how the platform is changed, who acts when something goes wrong, how long each action may take and how each procedure is kept in practice.

### Routine change

- **Graceful drain.** On shutdown a node stops taking new streams, tells clients to reconnect, drains for up to 10 minutes and then resets what is left with a retryable error. MCP's 2026 revision has no stream resumption, so a restart would otherwise lose requests in flight.

- **Upgrades.** The order is resource definitions, controller, trust services and Engines, then enforcement points at 5%, 25% and 100%, with a 30-minute bake at each step and an automatic halt when an availability budget is burning. The controller serves enforcement points one version behind, and a rollback test runs on each release.

- **Staged enforcement.** A new tunable control ships off, runs in audit mode for two weeks, then enforces. Tunable controls are the ones whose thresholds need real traffic: inspection verdicts, the taint rules, team policy and AgentBOM verification. The foundations have no audit mode. Authentication, token checks, default deny, pins, revocation, receipts and the Receipt WAL enforce from the first request.

- **Break-glass.** A bypass policy for named routes needs two platform administrators, expires within 60 minutes, pages security and is fully receipted. A bypass can set aside team policy and inspection verdicts on those routes, and nothing else. It cannot lift a revocation, skip authentication or a token check, switch off receipts or the Receipt WAL, approve on anyone's behalf, release a credential outside its pinned origin or change the platform floor. An alert at 50 minutes warns that the bypass is about to expire.

### Roles

| Role                          | Holds                                                            | Cannot also be                        |
|-------------------------------|------------------------------------------------------------------|---------------------------------------|
| Platform on-call              | Availability of the data plane and the trust services            | A key custodian                       |
| Platform security on-call     | Compromise response, kills beyond one namespace, re-signing      | A policy author for the same change   |
| Incident commander            | Authority for wide kills, emergency re-key and regional failover | The second signer on their own action |
| Key custodian, five people    | The quorum for the key manager                                   | A platform administrator              |
| Approver rota lead, per group | Coverage of the group's rota, response to the pressure alert     | A requester on that group's routes    |
| Compliance control room       | The MNPI lists and the watch-list store                          | A platform operator of that store     |

### Runbooks

Each runbook is a versioned document in the repository with its trigger, its owner, its steps as commands and its exit check. The times below are targets. A drill confirms each, and a target that a drill misses is changed or fixed, never left standing.

| Runbook                                      | Trigger                                                                                          | Owner                                         | Target                                                                                                                              | What stops while it runs                                                                                                                     |
|----------------------------------------------|--------------------------------------------------------------------------------------------------|-----------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------|
| Suspected compromise of an enforcement point | An integrity alert, a reconciliation mismatch, or an abnormal pattern of exchanges from one node | Platform security on-call                     | Contained in 5 minutes: the node's SVID and audit key are revoked and the node is drained. State re-signed in 15 minutes per tenant | Trees the node served count as tainted until re-signed. Trees it could renew in the last 15 minutes are killed                               |
| Tenant re-key                                | Suspected exposure of a tenant key, or offboarding                                               | Two key custodians and platform security      | 1 hour                                                                                                                              | That tenant's vault releases and stored content pause while data keys are re-wrapped. Third-party grants are revoked, so users consent again |
| Emergency issuer re-key                      | Suspected exposure of a Token Service key                                                        | Two key custodians and the incident commander | 1 hour                                                                                                                              | Every outstanding token dies within 60 seconds. Calls see brief 503s until workloads exchange again                                          |
| Revocation partition                         | The sustained-partition page, at 30 seconds of staleness                                         | Platform on-call                              | A decision within 15 minutes: repair, fail over, or ask two administrators for partition mode                                       | High-impact calls and new delegations in the affected cluster                                                                                |
| Key manager outage                           | A failed renewal of any working key                                                              | Platform on-call and a key custodian          | Service from the second region's replica within 15 minutes                                                                          | Nothing for 15 minutes. Then vault releases and stored-content reads                                                                         |
| Database failover                            | Loss of the primary                                                                              | Automatic, then platform on-call              | 60 seconds                                                                                                                          | New trees, approvals and Registry changes. Live trees count as tainted                                                                       |
| Regional failover                            | Loss of a region                                                                                 | Incident commander                            | Traffic moved within 15 minutes. Stores restored within 30 minutes                                                                  | The lost cluster's trees and pending approvals. Tenants pinned to that region wait                                                           |
| Approval flood                               | The approval-pressure alert                                                                      | Security operations with the rota lead        | Source identified and quarantined in 10 minutes                                                                                     | The source agent's trees. Approvers are told to pause that queue                                                                             |
| Approver compromise or lost authenticator    | A report, or a drill failure pattern                                                             | Platform security on-call                     | Pending approvals voided in 5 minutes                                                                                               | That approver's approvals. Recent ones are reviewed                                                                                          |
| Tool drift                                   | A pin mismatch                                                                                   | The tool's owner and a security reviewer      | Triage within one working day                                                                                                       | Only the changed tool, which is hidden and denied                                                                                            |
| Vulnerable component sweep                   | An advisory naming a component version                                                           | Supply-chain security                         | Every affected backend listed and quarantined in 30 minutes                                                                         | The quarantined backends                                                                                                                     |
| Release-pipeline compromise, upstream or own | An advisory, or a provenance mismatch                                                            | Release engineering and platform security     | Running fleet verified against known-good digests in 1 hour                                                                         | Promotions are frozen. Credentials reachable from an affected artifact are rotated                                                           |
| Deep-path outage                             | The deep-path availability alert                                                                 | Platform on-call                              | Capacity restored or auditor swapped in 30 minutes                                                                                  | High-impact calls beyond the approval fallback                                                                                               |
| Clock fault                                  | A node reports skew above 500 ms                                                                 | Platform on-call                              | Node drained in 5 minutes                                                                                                           | That node, which is already stale                                                                                                            |

The last column answers the question an on-call engineer will actually face: what breaks if I do this now. Every runbook states it, so the decision to act is not delayed by fear of the side effects.

### Drills

Procedures decay unless they are run. The continuous drills are automated. The others are scheduled, receipted and reviewed.

| Drill                                     | How often                                    | What it proves                                                                                                                                                                                                                                                                                                                                                |
|-------------------------------------------|----------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Kill, in the cluster and across clusters  | Every 60 seconds, automated                  | The kill figures, as a rolling 30-day percentile                                                                                                                                                                                                                                                                                                              |
| Fault injection, one per dependency       | Every release                                | Every row of the dependency table, and the availability budgets                                                                                                                                                                                                                                                                                               |
| Rollback                                  | Every release                                | An upgrade can be undone                                                                                                                                                                                                                                                                                                                                      |
| Adaptive attack loop                      | Every release                                | Attack success beside task success, for the release gate                                                                                                                                                                                                                                                                                                      |
| Control canary                            | Hourly in each cluster (proposed), automated | A drill identity reads Zone 3 content and then tries a fixture external sink and a fixture high-impact tool. Both attempts must be held or denied by the rule the canary expects, and each receipt must name that rule. A hold or denial for any other reason, such as a missing permit, counts as getting through. A canary that gets through pages security |
| Node compromise and re-signing            | Quarterly                                    | The 5-minute and 15-minute targets                                                                                                                                                                                                                                                                                                                            |
| Approval flood                            | Quarterly                                    | Rate limits, lanes and the pressure alert                                                                                                                                                                                                                                                                                                                     |
| Approval phishing                         | Monthly per approver group                   | The group's false-accept rate                                                                                                                                                                                                                                                                                                                                 |
| Emergency issuer re-key and tenant re-key | Twice a year                                 | The 1-hour targets                                                                                                                                                                                                                                                                                                                                            |
| Revocation partition and partition mode   | Twice a year                                 | The ladder, the page and the reconciliation report                                                                                                                                                                                                                                                                                                            |
| Regional failover                         | Twice a year                                 | The recovery objectives                                                                                                                                                                                                                                                                                                                                       |
| Release-pipeline compromise               | Twice a year                                 | A build from the wrong source is refused at release and at admission                                                                                                                                                                                                                                                                                          |
| Key ceremony rehearsal                    | Yearly                                       | The quorum can assemble and the script works                                                                                                                                                                                                                                                                                                                  |

### Testing the humans

Approval is a control performed by people, and its quality is measured like any other control.

- **What a drill looks like.** The attack loop issues synthetic tickets on real queues. In some the page and the notice disagree. In others the request is plausible but out of pattern: a new payee, an unusual amount, or a value marked as pasted.

- **What is measured.** The false-accept rate per group: the share of drill tickets that should have been refused and were approved. Median time to decision is recorded beside it.

- **What follows.** A group above its threshold moves to entry mode for every approval and repeats its training. The proposed threshold is 5%, to be set from the first quarter of data. Results are reported to the group's owner, never used to rank individuals.

- **A drill can never execute.** Drill tickets are minted for a test identity against a sink backend, and their approvals are void by construction.

### Recurring reviews

| Review                                         | How often       | By                              |
|------------------------------------------------|-----------------|---------------------------------|
| Approver rotas against route hours             | Monthly         | Rota leads                      |
| Watch-list store access                        | Quarterly       | Compliance and internal audit   |
| Registry entries approaching their review date | Weekly report   | Entry owners                    |
| Signer roots and their expiry                  | Quarterly       | Platform security               |
| Break-glass and partition-mode use             | After every use | Incident commander and security |
| Availability budgets and burn                  | Monthly         | Platform owners                 |

## Build and release integrity

TatarusGate applies to itself what it demands of the components it admits. A gateway that holds an organisation's model keys is exactly the kind of software the 2026 supply-chain attacks went after.

### A thin fork

- **A budget of about 20 upstream files.** The fork adds only what must run inside the proxy, in separate crates behind small hooks: delegation-token validation and the revocation lookup at gate 2, stream reset, rate limits and identity-keyed budgets at gate 3, the call to the Engine, relaying the pause signal for an approval, and the local receipt spool. On Envoy the external authorization server does the gate 2 and gate 3 work, and the external processing server calls the Engine, relays the pause signal and spools receipts.

- **Everything else is a separate process:** the Engine, which holds policy, the pin check, taint, the approval logic, the routing to the fast and deep paths and receipt writing, plus the inspection services and the trust services. The pin check is in the Engine so that Envoy, sidecars, middleware and tool hooks share it.

- **Upstream first.** Generic hardening is offered to agentgateway before the fork carries it. The two generic hooks the fork needs are submitted upstream during Phase 0. If upstream accepts them, TatarusGate moves back onto unmodified agentgateway in Phase 2 and keeps only its additive resource kinds and its external Engine.

- **A weekly rebase** with test and performance gates. An upstream minor release is adopted within 2 working days, and an upstream security fix ships within 72 hours.

- **New resource kinds are additive.** Upstream kinds are never edited, so a rollback is a deletion.

- **Upstream defaults are not security settings.** Every upstream release is read for changed behaviour before it is adopted. Three settings are fixed on every governed route, whatever upstream's default is. A model is never marked passthrough, because from release 1.8 that sends every request for the model through unparsed. The retry policy is set explicitly, because 1.8 buffers and retries request bodies up to the buffer limit, where earlier releases stopped at 64 KiB. And the user attribute in telemetry is the opaque sub. Node memory is sized for the retry buffer.

No second fork is held in reserve. If the fork cannot be kept thin, the fallback is the Envoy mode: the same Engine and services already run behind an unmodified Envoy. The Fork decision record tab lists what upstream has and what it lacks.

### Releases

- **Signed, with provenance.** Every image and binary is signed with Sigstore and carries SLSA provenance and a signed CycloneDX bill of materials. The target is Build L3, and each release proves the level it claims. L3 needs a builder that is isolated from the job that calls it, and provenance that a job writes about itself reaches L2 only. The release gate checks the builder named in the provenance against the pinned one and publishes the level it verified.

- **Carried patches are listed,** each with an owner and an upstream pull request.

- **Parsers are fuzzed in CI,** extending upstream's fuzz targets.

- **A protocol support matrix ships with every release:** MCP revisions 2025-06-18, 2025-11-25 and 2026-07-28 over Streamable HTTP, and A2A 1.0 on the JSON-RPC binding with 0.3 passed through. New revisions arrive by rebasing onto upstream, never by a patch in the fork.

- **A security regression pack runs on every rebase:** confused deputy, audience replay, a changed tool definition, policy-merge weakening, registration spoofing, a missed revocation, sandbox egress outside the allowlist and a policy evaluation error. Delegation is tested against Keycloak, Entra and Okta.

- **Models are release artefacts too.** Each classifier is pinned as model, tokenizer, export, inference runtime and threshold together, listed in the bill of materials with its licence, and tested against a regression set on every change.

### Hardening the release pipeline

The two LiteLLM incidents of 2026 show how a signed release of a trusted gateway can still be hostile. In March a compromised scanner action leaked a publishing token. In October the pipeline built from a repository the attacker controlled, and the result was published as genuine. Each control below answers a step in one of those attacks.

| Lesson                                                            | Control in TatarusGate's pipeline                                                                                                                                                                             |
|-------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| A signature says who built, and nothing about what was built from | Provenance must name the canonical repository, a protected tag and the expected builder. The release gate checks all three against pinned values. Customers' admission checks do the same                     |
| One pipeline is one point of failure                              | A second builder, under a different administrative domain, rebuilds every release. Publication waits until the digests match                                                                                  |
| A long-lived publishing credential will leak or outlive its owner | Publishing uses short-lived, workload-bound credentials only. Every release credential is in an inventory with an owner and an expiry, and the inventory is reviewed quarterly and on every maintainer change |
| A scanner in CI is part of the supply chain                       | Third-party actions and tools are pinned by digest. A job that runs one has no access to release credentials                                                                                                  |
| One account should not be able to release                         | A release needs two maintainers: two signatures on the tag and two approvals on the protected environment                                                                                                     |
| Malicious versions are usually caught within hours                | A new version of a third-party dependency waits 72 hours before it can be adopted. Two maintainers can waive the wait for a security fix                                                                      |
| The payload ran from an interpreter start-up hook                 | Dependencies are pinned by hash. The build fails on any start-up hook file that is not on an allowlist. Images run with a read-only filesystem and no package manager                                         |
| The payload stole whatever credentials it could reach             | Build jobs and running services have default-deny egress. No node that handles traffic holds a long-lived credential                                                                                          |
| Consumers could not tell good from bad quickly                    | tatarusctl verify release checks the signature, the source named in the provenance and the bill of materials. The runbook verifies a running fleet against known-good digests within the hour                 |

The pipeline is drilled twice a year: a build is made deliberately from the wrong source, and both the release gate and a customer-side admission check must refuse it.

### Licences

- **TatarusGate's own code is Apache-2.0.**

- **Dependencies come from a permissive allowlist enforced in CI.** Nothing under AGPL, SSPL, RSAL or BUSL ships, or is the only way to meet a runtime need. That is why Valkey replaces Redis, and why TruffleHog and the Semgrep registry rules are not bundled.

- **Model weights are checked separately.** The default bundle holds Apache-2.0 and MIT models. Models under the Llama or Gemma terms are opt-in adapters that the customer downloads.

### FIPS

- **A separate build, not a switch.** A setting at run time cannot change which cryptographic module a binary links.

- **Pinned to a module that holds a certificate.** The FIPS build uses the AWS-LC FIPS module. The newest Rust binding links a module version that NIST has not yet certified, so the build pins the newest binding whose module holds a certificate. The release notes name that certificate, the module version, the operating environment it was tested on and the approved mode the build runs in. A cryptographic inventory ships with every release: each algorithm, key size and library, and where it is used.

- **Scope is stated plainly.** Using a validated module does not make TatarusGate a validated product, and cryptography done outside that module is not covered. FIPS builds are Linux only.

## Compliance and certification posture

TatarusGate is a control and a source of evidence. It is not a certificate, and it holds none. This section says what is claimed, who is responsible for what, which frameworks the evidence serves, and who signs.

### What is claimed and what is not

| Subject                 | Claimed                                                                                                                                                                        | Not claimed                                                                                       |
|-------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------|
| Build integrity         | Provenance at the SLSA Build level that each release proves, with L3 as the target, a signed bill of materials and a reproducible second build, all verifiable by the customer | Freedom from vulnerabilities                                                                      |
| Cryptography            | The FIPS build links a validated module. Root keys sit in a key manager validated to FIPS 140-3 Level 3                                                                        | A validated product. Cryptography done outside the module is not covered                          |
| OWASP agentic risks     | A control, a piece of evidence and at least one acceptance test for each of ASI01 to ASI10                                                                                     | That any risk is eliminated. Residual risks are listed in the Control matrix tab                  |
| NIST SP 800-53          | A mapping of controls to mechanisms, in the Control matrix tab. A FedRAMP assessment can take it as input                                                                      | An assessment, or a FedRAMP authorisation. The mapping helps an assessor and does not replace one |
| SOC 2 and ISO/IEC 27001 | A mapping, a shared-responsibility table and an evidence pack                                                                                                                  | A report or a certificate for the product                                                         |
| EU AI Act               | Evidence for record-keeping, human oversight and cybersecurity duties                                                                                                          | A conformity assessment, or a view on whether a system is high-risk                               |

### Who is responsible for what

TatarusGate is software the organisation runs. Its auditors therefore see three parties: the product, the organisation that operates it, and the providers both depend on.

| Area                      | The product provides                                                   | The operator must                                                   | Inherited from a provider                                  |
|---------------------------|------------------------------------------------------------------------|---------------------------------------------------------------------|------------------------------------------------------------|
| Access control            | Default deny, the platform floor, signed grants, publish-time proofs   | Write and review policy, assign trust tiers, review grants          | User authentication and lifecycle at the identity provider |
| Workload identity         | Binding of tokens to an attested workload                              | Run SPIRE, enrol nodes, keep one agent per identity                 | Node attestation by the platform                           |
| Keys                      | Key classes, rotation, derived keys, degraded modes                    | Choose the key manager, hold ceremonies, staff custodians           | The key manager's validation and physical security         |
| Audit evidence            | Signed, chained receipts and checkpoints, retention settings           | Choose and lock the storage, verify checkpoints, review alerts      | Object-lock durability                                     |
| Human oversight           | Approval of the exact request, the kill switch, throughput limits      | Staff the rotas, train approvers, run the drills                    | The authenticators                                         |
| Data protection           | Detection, redaction, data zones, erasure by key destruction           | Classify data, record the legal basis, answer data-subject requests | Cloud inspection services, where used                      |
| Supply chain              | Admission checks, pins, drift detection                                | Approve components, run scanners, act on findings                   | Publishers' signatures and provenance                      |
| Availability and recovery | Fail-closed behaviour per dependency, the availability model, runbooks | Size capacity, execute failover, rehearse                           | Region and managed-database availability                   |
| Change                    | Signed bundles, two signers, staged rollout                            | Review, sign and keep duties separate                               | None                                                       |

### Frameworks the evidence serves

| Framework                                     | Where TatarusGate helps                                                                                                                                                                                                                                                                                                                                                                                           | Evidence                                                                                                |
|-----------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------|
| SOC 2 trust services criteria                 | Logical access (CC6), system operations (CC7), change management (CC8), vendor risk (CC9.2), availability (A1), confidentiality (C1)                                                                                                                                                                                                                                                                              | Receipts, policy history with signers, registry inventory, drill results, the availability measurements |
| ISO/IEC 27001:2022 Annex A                    | Access and identity (5.15 to 5.18, 8.2 to 8.5), suppliers and the ICT supply chain (5.19 to 5.23), incidents and continuity (5.24 to 5.30), records and personal data (5.33, 5.34), deletion, masking and leakage prevention (8.10 to 8.12), logging, monitoring and clocks (8.15 to 8.17), cryptography (8.24), secure development and change (8.25 to 8.32)                                                     | The same, plus key ceremony records and release provenance                                              |
| NIST SP 800-53 Rev. 5                         | See the Control matrix tab                                                                                                                                                                                                                                                                                                                                                                                        | See the Control matrix tab                                                                              |
| EU AI Act, Regulation (EU) 2024/1689          | Article 12, record-keeping: receipts record each decision automatically. Article 14, human oversight: approval of the exact action, autonomy levels and the kill switch. Article 15, accuracy, robustness and cybersecurity: policy outside the model, inspection, supply-chain admission and the published auditor quality bar. Articles 19 and 26: logs kept at least six months, against a default of 400 days | Receipts and checkpoints, approval records, kill-drill series, the auditor's measured results           |
| ISO/IEC 42001:2023                            | Operation and monitoring (A.6.2.6), event logs (A.6.2.8), responsible use (A.9), suppliers (A.10.3)                                                                                                                                                                                                                                                                                                               | Registry inventory, receipts, policy history                                                            |
| NIST AI RMF 1.0 and its generative AI profile | Govern: roles and two-person rules. Map: the Registry as inventory. Measure: acceptance tests, the adaptive attack loop, drills. Manage: policy, approval, kill                                                                                                                                                                                                                                                   | The acceptance test results published with each release                                                 |
| Data protection law, GDPR and similar         | Protection by design (Article 25), security of processing (Article 32), erasure (Article 17). Tokens, receipts and telemetry carry an opaque sub and no other personal data. The map from sub to a person is a single record that can be erased. Arguments are stored as keyed hashes, and payload capture is off by default                                                                                      | Processing-domain decisions in receipts, erasure records                                                |
| Financial-sector rules, where they apply      | Information barriers and MNPI controls, non-rewritable records, operational-resilience testing                                                                                                                                                                                                                                                                                                                    | Barrier decisions, object-lock configuration, failover and partition drill results                      |

The first two rows answer the adversarial review's question about control inheritance. The operator inherits nothing from the product automatically. It operates controls the product makes possible, and the evidence pack shows that it did.

### Who signs

| Statement                                                                                                        | Signed by                                         | Rests on                                             |
|------------------------------------------------------------------------------------------------------------------|---------------------------------------------------|------------------------------------------------------|
| The product security statement, the control mappings and the shared-responsibility table                         | The product's head of security, a named person    | This document and the acceptance test results        |
| Release provenance and the bill of materials                                                                     | Two maintainers and the build system              | The release pipeline                                 |
| Independent test results                                                                                         | The external assessor                             | A penetration test and a cryptographic design review |
| AI governance statements for a system that uses TatarusGate: risk classification, conformity, impact assessments | The deploying organisation's accountable AI owner | The evidence pack. TatarusGate never signs these     |
| The assignment of human oversight                                                                                | The deploying organisation                        | Approver rotas and drill results                     |
| Information-barrier attestations                                                                                 | The head of the compliance control room           | Barrier decisions and list ages                      |
| Key ceremony records                                                                                             | The custodians present                            | The key manager's own audit log                      |

The named person in the first row is the compliance owner the baseline left open. Until that person is named, no customer-facing compliance statement is issued.

### The evidence pack

tatarusctl evidence export builds a signed bundle for a period. It is in the Core edition, because two tiers of audit evidence were rejected for receipts and the same reasoning applies here.

1.  Receipts for the period, with the result of verifying every checkpoint and a list of any gaps.

2.  Policy bundle history: signers, publish-time proofs, and every floor change with its named exception.

3.  A Registry snapshot with admission evidence and review dates.

4.  Approval records with assertion checks, and the approval drill results.

5.  The kill-drill series and every freshness alert.

6.  The key inventory: classes, rotation dates, ceremony records and exceptions with their expiry.

7.  Provenance and the bill of materials for every version that ran.

8.  Role assignments, access reviews and every two-person action.

9.  Failover, partition and recovery drill results, and measured availability against the model.

The pack holds hashes and metadata, never payloads. Watch-list events are never in it.

### Independent assurance

- **Before Release 1a is generally available:** an independent penetration test, and a cryptographic design review of the token profile, the approval binding and the receipt chain. Findings are tracked to closure and a summary is published.

- **With every release:** the results of the acceptance tests that apply to it, and a control status sheet. For each OWASP risk and each mapped NIST control the sheet says whether the control is implemented, operated by the deployer, inherited, partial or not supported, and names the test or record that shows it.

- **For the organisation that builds TatarusGate:** ISO/IEC 27001 certification and a SOC 2 Type II report covering development and release, started after Release 1a. This is proposed and is the owner's decision.

- **FIPS build:** Release 2.

### Before a regulated deployment goes live

- Name the compliance owner and the accountable AI owner.

- Decide which agent uses fall under the AI Act, and at what risk class. This is a legal determination, and TatarusGate does not make it.

- Confirm retention periods against local law: 400 days for receipts and approvals, and the watch-list period set by compliance.

- Record the legal basis for watch-list monitoring, and consult employee representatives where the law requires it.

- Review the exception list, including any key manager still validated under FIPS 140-2.

## Roadmap

The order follows one rule: the means to deploy, observe and kill exist before anything enforces. Every new tunable control ships off, runs in audit mode for two weeks and then enforces, with automatic rollback. The foundations have no audit mode, as Operations says. Capability numbers refer to the table under Product capabilities.

<img src="media/image6.png" style="width:6in;height:2.45536in" alt="Roadmap · seven phases, three releases" />

Roadmap · seven phases, three releases

The three coloured diamonds are the releases. The grey one after Phase 0 is where the plan is estimated again, so every later date in this picture is a target until then.

### Phases and exit gates

| Phase                                                                      | Delivers                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Capabilities  | Exit gate                                                                                                                                                                                                                                                                                                                                                                         |
|----------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **0 Foundations.** Months 1 to 2                                           | The thin fork with a weekly rebase and CI gates for licences and performance, and the two generic hooks submitted upstream. The hardened release pipeline: a second builder, short-lived publishing credentials and the provenance gate. The reference rig, canary and rollback, and unmodified upstream running in a production-shaped environment. Tracing, the Revocation service in one cluster with the freshness heartbeat and the continuous kill drill, and the local receipt spool. The key manager chosen and the first ceremony rehearsed. An inventory of what the pinned upstream really provides. The Nexus tools installed at pinned versions, with their real outputs recorded as fixtures and replayed in CI. The token profile written as a conformance suite, with client_id, the opaque sub and the pinned algorithms. The inventory is taken on agentgateway 1.8.1 or later, names the upstream commit and sorts each control into inherited, configured or built            | 8, 11         | Within 15% of upstream on the rig. The kill drill passes in under 1 second at the 99th percentile. Fixture replay passes. The release gate refuses a build made from the wrong source. The owner's decisions are recorded and the plan is estimated again                                                                                                                         |
| **1 Identity, delegation and durable evidence.** Months 3 to 4             | SPIFFE mutual TLS 1.3 with pinned backends, one agent per identity enforced at admission, and tokens bound to the pod instance. The OAuth 2.1 resource server. The Token Service with working keys certified by the key manager, txn records with stateIsolation, hop spending by Registry kind, the 15-minute renewal window and high-assurance mode. Two-legged and three-legged flows, tested against Keycloak, Entra and Okta. The identity-provider revocation endpoint, the session check and the expiry rule. Entra, Okta and cloud STS adapters. The Receipt WAL with dispatch intents and outcomes, the Audit Ledger and checkpoints. Running totals for high-impact limits in the Token Service's database, and a fenced failover. Node-signed security state and per-node keys. Authenticated time and the freshness ladder. PostgreSQL in three zones, with every store encrypted from the day it is introduced. A minimal signed entry file stands in for the Registry until Phase 2 | 8, 9, 10      | Confused-deputy, audience-replay, registration-spoofing, identity-provider termination, state-isolation and hop tests pass. A compromised node's key is revoked and its trees re-signed, and the time taken is published. The cost of high-assurance mode is published                                                                                                            |
| **2 Policy, Registry and the second data plane.** Months 5 to 6            | The Engine with the floor, team rules in Cedar and JSON, the OPA advisor, typed values and the rule that errors deny. Publish-time proofs built on the Engine's own evaluation code. Action classes. The Registry with rfc8785-jcs-v2 pins, grants signed by two reviewers, SPIRE registrations that carry each entry's image digest, the remote_saas_mcp track and gradual review expiry. The policy administration point with signed bundles, shadow evaluation and canary. Identity-keyed budgets. The Envoy servers, with token exchange at gate 7. Message signatures on partner routes. The differential replay across data planes. The relationship store adapter. External vault adapters. The global revocation tier and partition mode. The decision on moving back to unmodified upstream                                                                                                                                                                                              | 4, 10, 11     | Policy evaluation under 100 µs. A changed tool definition is caught. The conformance matrix runs on the fork and on plain Envoy, and each data plane listed as supported passes its row. A kill reaches every cluster within 5 seconds. The Cedar scenarios run in CI. Unit costs of the deterministic path are published                                                         |
| **3a The deterministic boundary.** Months 7 to 9. **Release 1a**           | Approval: tickets in the Token Service, the Approval Verifier on its own origin, the independent notice, compare and entry modes, Secure Payment Confirmation, previews, and the throughput limits, lanes and rota check. The static taint floor. Sandbox pods with call handles, operation templates for high-impact tools and the hardened fetch client. Behaviour detection with fixed thresholds, and the hourly control canary. The runbooks, rehearsed. Restore from backup within a region, and legal holds. The independent penetration test and cryptographic design review                                                                                                                                                                                                                                                                                                                                                                                                              | 4             | The approval display, flood and phishing tests pass. Shell-parser evasion is contained by the sandbox. Every runbook has been executed once on the reference deployment. Findings of the independent test are closed, or accepted in writing by the product's head of security                                                                                                    |
| **3b Inspection and live taint.** Months 10 to 12. **Release 1b**          | Data zones on every input, with block tracking across turns, pasted-content demotion and argument zones. Spotlighting. The fast-path service with its content cache. Defaults for personal data and secrets. The risk router. The deep-path auditor with inline and hold modes, reserved capacity and admission control. Live taint with the authoritative watermark and read leases. Streaming hold-back. Hosted-tool result handling                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | 1, 2, 3, 5, 7 | The fast path holds 100 ms on the reference GPU at the percentile this phase fixes, and the prefix-cache hit rate is preserved. The deep-path latency distribution is published and the default mode confirmed. The auditor meets the calibrated quality bar. Unit costs of inspection are published                                                                              |
| **4 Modes, memory and vault.** Months 13 to 16                             | The boundary sidecar, with its three conditions tested on each supported CNI, and the devcontainer proxy. Middleware adapters for LangGraph and the OpenAI Agents SDK. Tool hooks for Claude Code and Codex CLI, with the offline workstation profile. The memory guard with owner scopes and trust partitions, in its own database. Skill scanning, pinning and the check at load. The native Token Vault. Images through OCR, with a vision-language judge as an opt-in adapter. Qualification of Envoy Gateway, Agent Router and Istio ambient. The cross-region replica and the first regional failover                                                                                                                                                                                                                                                                                                                                                                                       | 6, 10, 12, 13 | Hook and sidecar coverage reconciles with gateway traffic. Memory partitions hold under attack. Errors deny in all four modes. A regional failover meets its targets                                                                                                                                                                                                              |
| **5 Governance, MNPI and the full matrix.** Months 17 to 20. **Release 2** | AgentBOM compilation and verification, in audit mode and then enforcing. The inventory and findings loop with the discovery scanner, under the automation budget. MNPI barriers, the silent watch list with its store lifecycle, and the processing-domain matrix. The remaining middleware adapters and hook translators. Audio and video conversion. The erasure orchestrator. The FIPS build. A four-week soak, game days and an outside red team                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | 3, 6, 7, 12   | An unsigned or altered AgentBOM never reaches configuration, and neither does an image whose provenance names a builder the namespace does not pin. An unapproved agent planted in the mesh is found and held within the automation budget, and an incomplete scan holds and revokes nothing. The regression pack passes on the FIPS build. All thirteen capabilities are present |

The Control matrix tab names the phase from which each acceptance test gates a release.

### Adopting it in one deployment

The phases above order the product. A deployment has an order of its own, and each step waits for the one before it.

| Step | What runs                                                                                                | Moves on when                                                                                                                            |
|------|----------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------|
| 1    | One first-party, read-only route on one data plane, with one identity provider and one processing domain | The acceptance tests for the release pass in the deployment, the kill drill meets its figure there, and every receipt reconciles         |
| 2    | Additive writes to internal records                                                                      | Two weeks pass with no unexplained reconciliation mismatch and no unknown outcome left unresolved                                        |
| 3    | High-impact actions with approval, on routes named one at a time                                         | A four-week soak at the volumes of step 2, an approval drill for every approver group, and every runbook executed once in the deployment |
| 4    | Partner routes, hosted tools, memory and the cooperative modes                                           | Each is qualified on its own, and the deployment's security owner accepts its residual risk in writing                                   |

A deployment that handles regulated data does not pass step 1 before Release 2, because the information barriers and the processing-domain matrix arrive with that release.

### How long

The plan adopts revision A's shape: three releases over about 20 months, with 12 to 14 engineers in three tracks. Revision B kept the baseline's 17 months and a single first release at month 9. That would land inspection, approval, sandboxing, taint and the first release in one twelve-week window, so it is not adopted.

| Source                                                   | Scope                                         | Estimate                                   |
|----------------------------------------------------------|-----------------------------------------------|--------------------------------------------|
| Three earlier independent reviews, cited by the baseline | A reduced first version                       | 26 to 40 weeks with 8 to 10 engineers      |
| The same reviews                                         | The base gateway                              | 15 to 18 months                            |
| Baseline and revision B                                  | First release, then all thirteen capabilities | About month 9, then about month 17         |
| Revision A, adopted here                                 | Release 1a, Release 1b, Release 2             | About months 9, 12 and 20                  |
| This document, after the review remediations             | The same three releases                       | Not yet estimated. Set at the Phase 0 exit |

The last row is deliberate. The two reviews added work that no estimate has sized: the Approval Verifier, the global revocation tier, node-signed state, key ceremonies, the hold mode, the second builder and the drills. The four later reviews added more: dispatch intents and outcomes, running totals in the Token Service, the session check, operation templates and the partner signature profile. The dates above are therefore targets. Phase 0 ends with a new estimate, and two rules apply if it does not fit.

- **A date moves, or a whole capability moves to a later release.** No release ships a control half-enforced.

- **Some things are never traded for a date:** the kill switch and its drill, signed receipts and the Receipt WAL, approval display integrity, key custody, the release-pipeline controls, and the rule that errors deny.

What moves first, in order: qualification of Istio ambient, Envoy Gateway and Agent Router; adapters and hook translators beyond the first two of each; audio and video; image inspection; vault adapters beyond the first customer's.

### What each release does not enforce

**Release 1a does not inspect content.** It has no classifiers, no spotlighting and no deep path. Policy, approval and the sandbox are the whole defence against a hijacked agent. Taint is the static floor only: an agent whose tools combine a sensitive source, an external sink and a Zone 3 source needs approval on its sinks, on every tree. Nothing detects or redacts personal data or secrets, so policy should limit external model routes to data the organisation already accepts sending. It runs in gateway mode only, on the fork and on plain Envoy. A lost region is recovered by restore, not by failover.

**Release 1b inspects gateway traffic only, and only text.** There is still no sidecar, middleware or tool-hook mode, no memory guard, no skill check and no native Token Vault. Memory entries carry no zone of their own, so a read from a memory server is Zone 3, and nothing labels content an agent assembles itself. Images, audio and video cannot be inspected, so they are denied on high-impact and tainted paths and taint the tree elsewhere.

**Until Release 2** a Registry entry and its pins are approved by two-person review without a verified AgentBOM, and a SPIRE registration takes its image digest from that entry. There are no MNPI controls and no processing domains, so the deep path runs in one domain only and a tree's data class is not checked against a domain matrix. Two-person review does not stand in for the verified AgentBOM that a high-impact tool with no operation template needs, so such a tool is not admitted until Release 2.

**Until the native Token Vault ships** in Phase 4, third-party credentials stay in a vault the customer already runs, reached through the adapters from Phase 2. A store of users' third-party tokens is a prime target, and two reviews advised against building one before the rest is proven.

Phase 3b measures the auditor on the target hardware against two quantities: the quality bar and the latency distribution. Published figures for a comparable judge show a median near 1.5 seconds, so the inline deadline of 1,000 ms may not hold. The ways out are fixed in advance:

1.  Make hold mode the default for high-impact routes. Those calls already wait on a tool or a human.

2.  Narrow the router so fewer calls reach the deep path.

3.  Use a smaller auditor, but only one that meets the quality bar.

A call is never passed because the auditor was slow.

## Sources

**Protocols**

- [Model Context Protocol specification](https://github.com/modelcontextprotocol/modelcontextprotocol), revision 2026-07-28, its [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), its [release post](https://blog.modelcontextprotocol.io/posts/2026-07-28/) and its [authorization extensions](https://github.com/modelcontextprotocol/ext-auth)

- [Agent2Agent (A2A) protocol](https://github.com/a2aproject/A2A), v1.0.1, and its [specification](https://a2a-protocol.org/v1.0.0/specification/)

**Data planes**

- [agentgateway](https://github.com/agentgateway/agentgateway): v1.7.0 as the baseline's authors checked it, the [release notes and security advisories](https://github.com/agentgateway/agentgateway/releases) of v1.8.0 and v1.8.1, the [v1.8.1 announcement](https://agentgateway.dev/blog/2026-12-01-agentgateway-v1.8.1/), and its [move to the Agentic AI Foundation](https://aaif.io/blog/agentgateway-joins-aaif-as-an-open-gateway-for-agentic-ai-infrastructure/)

- [Envoy](https://github.com/envoyproxy/envoy), 1.40, its [external processing filter](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ext_proc/v3/ext_proc.proto), and [Agent Router](https://github.com/theagentrouter/agent-router), the former Envoy AI Gateway

- The [llm-d router](https://github.com/llm-d/llm-d-router), which now holds the inference endpoint picker, and the [Gateway API Inference Extension](https://github.com/kubernetes-sigs/gateway-api-inference-extension)

**Identity and delegation**

- [SPIFFE](https://github.com/spiffe/spiffe) and [SPIRE](https://github.com/spiffe/spire), 1.16

- OAuth: [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) token exchange, [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) resource indicators, [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource metadata, [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) certificate-bound tokens, [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) DPoP, [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens, [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) security best practice, [RFC 9470](https://www.rfc-editor.org/rfc/rfc9470) step-up, [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) JWT client authentication, [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) token introspection, [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935) push delivery of security event tokens

- Signing: [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) JSON canonicalisation, [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) JSON Web Signature, [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) HTTP message signatures

- IETF drafts: [OAuth 2.1](https://github.com/oauth-wg/oauth-v2-1), [Client ID Metadata Documents](https://github.com/oauth-wg/draft-ietf-oauth-client-id-metadata-document), the [identity assertion grant](https://github.com/oauth-wg/oauth-identity-assertion-authz-grant), the [Transaction Tokens draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/), the [WIMSE architecture](https://github.com/ietf-wg-wimse/draft-ietf-wimse-arch) and the [WIMSE service-to-service drafts](https://github.com/ietf-wg-wimse/draft-ietf-wimse-s2s-protocol)

- [Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/) and [workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation)

- [Amazon Bedrock AgentCore Identity](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/identity.html)

- Google Cloud [workload identity federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation) and [agent identity](https://docs.cloud.google.com/iam/docs/agent-identity-overview)

- AWS Security Token Service, [AssumeRole](https://docs.aws.amazon.com/goto/WebAPI/sts/AssumeRole): the minimum session duration

- [OpenID Shared Signals](https://github.com/openid/sharedsignals) and the [OpenID Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html)

**Human approval**

- [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/) and the [announcement of its Recommendation status](https://www.w3.org/news/2026/web-authentication-an-api-for-accessing-public-key-credentials-level-3-is-now-a-w3c-recommendation/)

- [Secure Payment Confirmation](https://www.w3.org/TR/secure-payment-confirmation/), a W3C Candidate Recommendation whose support is [concentrated in Chromium-based browsers](https://web-platform-dx.github.io/web-features-explorer/features/secure-payment-confirmation)

**Keys, time and cryptographic modules**

- [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final) and the [Cryptographic Module Validation Program](https://csrc.nist.gov/projects/cryptographic-module-validation-program)

- [AWS-LC](https://github.com/aws/aws-lc), the module the FIPS build links

- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) HKDF, [RFC 8915](https://www.rfc-editor.org/rfc/rfc8915) Network Time Security and [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) Merkle tree hashing

**Policy**

- [Cedar](https://github.com/cedar-policy/cedar), its [JSON policy format](https://docs.cedarpolicy.com/policies/json-format.html), its [formal model and analysis](https://github.com/cedar-policy/cedar-spec) and [Cedar for agents](https://github.com/cedar-policy/cedar-for-agents)

- [Open Policy Agent](https://github.com/open-policy-agent/opa). The embedded [regorus](https://github.com/microsoft/regorus) evaluator was considered and not adopted

- [OpenFGA](https://www.cncf.io/blog/2025/11/11/openfga-becomes-a-cncf-incubating-project/)

**Inspection**

- Research: [spotlighting](https://arxiv.org/abs/2403.14720), [The Attacker Moves Second](https://arxiv.org/abs/2510.09023), [LlamaFirewall](https://arxiv.org/abs/2505.03574) and a [guardrail evasion study](https://arxiv.org/abs/2504.11168)

- The fixed suite for the auditor quality bar: [AgentDojo](https://arxiv.org/abs/2406.13352), [InjecAgent](https://arxiv.org/abs/2403.02691) and [Agent Security Bench](https://arxiv.org/abs/2410.02644). The final composition is fixed in Phase 3b

- Framing: [the lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) and [Meta's rule of two](https://ai.meta.com/blog/practical-ai-agent-security/)

- Models and detectors: [Prompt Guard and CodeShield](https://github.com/meta-llama/PurpleLlama), with the [Prompt Guard 2 model card](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) for latency figures, [PIGuard](https://github.com/leolee99/PIGuard), [Granite Guardian](https://github.com/ibm-granite/granite-guardian), [Qwen3Guard](https://github.com/QwenLM/Qwen3Guard), [gpt-oss-safeguard](https://github.com/openai/gpt-oss-safeguard), [OpenAI Privacy Filter](https://github.com/openai/privacy-filter), [Presidio](https://github.com/data-privacy-stack/presidio) with its [project transition](https://presidio.dataprivacystack.org/project_transition/), and [Whisper](https://github.com/openai/whisper)

**Data protection**

- [FINRA Regulatory Notice 24-09](https://www.finra.org/rules-guidance/notices/24-09) and the [ESMA statement on AI in investment services](https://www.esma.europa.eu/sites/default/files/2024-05/ESMA35-335435667-5924__Public_Statement_on_AI_and_investment_services.pdf)

- [Vertex AI data residency](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/learn/data-residency)

- The [General Data Protection Regulation](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

**Enforcement modes**

- Hooks: [Claude Code](https://code.claude.com/docs/en/hooks) and its [managed settings](https://code.claude.com/docs/en/managed-settings.md), [Codex](https://developers.openai.com/codex/hooks), [Antigravity](https://antigravity.google/docs/hooks/), [Cursor](https://cursor.com/docs/hooks) and [Grok Build](https://github.com/xai-org/grok-build)

- Emerging standards: the [OWASP Agent Control Standard](https://github.com/GenAI-Security-Project/agent-control-standard) and the [MCP interceptors working group](https://modelcontextprotocol.io/community/working-groups/interceptors)

- Sandboxes: [Kata Containers](https://katacontainers.io/) and [gVisor](https://gvisor.dev/)

**Memory and skills**

- The [Agent Skills specification](https://agentskills.io/specification), [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector), [OWASP Agent Memory Guard](https://owasp.org/www-project-agent-memory-guard/) and [OpenSSF Model Signing](https://github.com/sigstore/model-transparency)

- [Amazon Bedrock AgentCore Memory](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/memory-strategies.html), Google's [Memory Bank](https://docs.cloud.google.com/agent-builder/agent-engine/memory-bank/overview), [Mem0](https://github.com/mem0ai/mem0), [Graphiti](https://github.com/getzep/graphiti) and [Cognee](https://github.com/topoteretes/cognee)

**Supply chain, audit and risk**

- The [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

- [CycloneDX](https://github.com/CycloneDX/specification), [SLSA provenance](https://slsa.dev/provenance/v1), [DSSE](https://github.com/secure-systems-lab/dsse), [in-toto attestations](https://github.com/in-toto/attestation), [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) and [Sigstore](https://www.sigstore.dev/)

- The reference adapters, as revision B names them: aisecnomad/Nexus-Symbiote and aisecnomad/Nexus-ShadowScan

- The [OCSF schema](https://github.com/ocsf/ocsf-schema), the [NIST SP 800-53 catalog](https://github.com/usnistgov/oscal-content) and the [OpenTelemetry GenAI semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai)

**The 2026 gateway supply-chain incidents**

- March 2026, LiteLLM 1.82.7 and 1.82.8: the [oss-security report](https://www.openwall.com/lists/oss-security/2026/03/24/6), [Snyk](https://snyk.io/articles/poisoned-security-scanner-backdooring-litellm), [Trend Micro](https://www.trendmicro.com/en_us/research/26/c/your-ai-stack-just-handed-over-your-root-keys-inside-the-litellm-pypi-breach.html), [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-docker/), [Wiz](https://www.wiz.io/blog/litellm-compromised-steals-credentials) and [Help Net Security](https://www.helpnetsecurity.com/2026/03/25/teampcp-supply-chain-attacks/)

- October 2026, LiteLLM 1.107.0: [Chainguard](https://www.chainguard.dev/unchained/litellm-attacked-again-malicious-1-107-0-wheels-on-pypi-and-docker-hub-october-2026), [StepSecurity](https://www.stepsecurity.io/blog/litellm-1-107-0-compromised-pypi-backdoored-wheels-credential-stealer), [Socket](https://socket.dev/blog/litellm-compromise), [The Register](https://theregister.com/security/2026-10-21/litellm-supply-chain-attack-hoovers-up-passwords-and-secrets/5304548) and [BleepingComputer](https://bleepingcomputer.com/news/security/litellm-release-pipeline-hacked-to-distribute-info-stealer-malware). Public reporting had not established how the source override was authorised when this was written

**Compliance frameworks**

- The [EU AI Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj), Regulation (EU) 2024/1689, and the [Digital Operational Resilience Act](https://eur-lex.europa.eu/eli/reg/2022/2554/oj), Regulation (EU) 2022/2554

- ISO/IEC 27001:2022 and ISO/IEC 42001:2023

- The AICPA Trust Services Criteria, 2017 with the 2022 revised points of focus

- The [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework) and its [generative AI profile](https://doi.org/10.6028/NIST.AI.600-1)
