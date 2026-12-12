# Deployment, Operations & Availability

> **Pre-Release 1a.** No Helm chart or production runbook bundle published yet. See [Kernel Status](kernel/status.md). These are target topologies. The [Release 1a contract](release-contract.md) covers only the stock Envoy path on one cluster. The fork and sidecar remain experimental.

For the engineer who deploys, operates, and gets paged for TatarusGate. See also [Architecture](architecture.md) and [Roadmap](roadmap.md).

---

## Deployment Topologies

| Topology | Where It Runs | Shape | Use Case |
|----------|--------------|-------|----------|
| **Kubernetes, explicit gateway** | Production default | agentgateway fork at ingress, a gateway between services, and an egress enforcement point. SPIFFE mTLS. Configured via Kubernetes Gateway API resources, updated over xDS without dropping streams. | Production Kubernetes clusters |
| **Kubernetes + Istio ambient** | Preview until qualified | A waypoint per namespace. Upstream takes workload certs from Istio's CA; Istio's built-in waypoint class does not apply TatarusGate policy. Qualified after first release. | Organisations already on Istio ambient |
| **Existing Envoy estate** | Beside the Envoy fleet | TatarusGate's external authorization and external processing servers, with the same Engine and trust services | Organisations running Envoy, Envoy Gateway, or Agent Router |
| **Sidecar** | VMs, batch, other clusters | One enforcement point and Engine beside the agent, with policy pulled from the administration point | Agents outside Kubernetes |
| **Developer machines / CI** | Workstations, CI runners | Hook program + local Engine daemon, installed and locked through device management | Coding agents (Claude Code and Codex CLI first; others follow) |
| **Standalone** | Air-gapped, edge, evaluation | One static binary + a YAML file, a local signed policy bundle, and only the services the site needs. Each release is specified to ship a parity table for Kubernetes and file-configured modes. | Air-gapped sites, edge deployments, evaluation |

### Topology by agent archetype

Different agent architectures present different control surfaces. The topology maps to four common archetypes:

| Archetype | Primary enforcement | Key controls | Why |
|-----------|-------------------|--------------|-----|
| **RAG assistant** | Gateway | Data zones, spotlighting, taint, fast-path inspection | Use the verified source and signed grant to assign a zone. Treat content without a valid source grant as Zone 3. Spotlighting and taint tracking limit how the agent can use it. |
| **Browser / computer-use agent** | Gateway + boundary sidecar | Sandbox, egress enforcement, action classes, human approval | The agent can reach arbitrary URLs and interact with live systems. Egress default-deny and sandbox isolation bound the blast radius. |
| **Coding agent (IDE / CI)** | Advisory hook + gateway or boundary sidecar | Tool pins, code-execution action class, hop budget, kill switch | A hook can advise and record. Require remote high-impact actions to cross a gateway or a sidecar that meets the boundary conditions in the [specification](spec/architecture.md). |
| **Multi-agent orchestrator** | Gateway | Delegation tokens, hop budget, per-tree taint, kill by tree | Each delegation narrows authority. The [hop budget](spec/architecture.md#what-spends-a-hop) has a default of 2 hops and a ceiling of 3. Calls to agents and agentic tool servers spend a hop. |

---

## Network Security

Bypass is closed at the network layer, not by convention.

- **Default-deny egress.** Agent and sandbox namespaces get a default-deny network policy with the enforcement point as the only allowed destination.
- **No ambient credentials.** Provider and SaaS credentials exist only in the Token Vault. A workload that bypasses the gateway has nothing to authenticate with.
- **Privileged pods refused.** Agent and sandbox namespaces refuse privileged, host-network, and host-path pods — network policy cannot confine these.
- **CNI tested.** The deployment record names the CNI that was tested to enforce egress policy. Discovery scans verify the control; they do not replace it.

---

## Multi-Tenancy

A tenant is a Kubernetes namespace. Everything is scoped per tenant:

- Policies, budgets, caches, taint state
- Keys, vault entries, audit partitions
- Registry entries and AgentBOM inventory

The **platform floor** sits above all tenants — forbid-only rules that no team policy can override, signed by two platform signers.

**Trust tier separation.** Enforcement points serving internal, partner, and untrusted traffic are separate deployments with their own identities and network policies. An untrusted-tier pool cannot reach an internal backend.

---

## Scale and Placement

- **Enforcement points** scale horizontally on active streams and CPU, across availability zones.
- **Trust services** (Token Service, Revocation service) run at least 3 replicas across 3 availability zones.
- **Fast-path and deep-path** inspection services scale on their own dedicated hardware (GPUs for fast-path classifiers).

---

## State Stores

| Store | Holds | Resilience |
|-------|-------|------------|
| **PostgreSQL, primary** | Registry, pins, AgentBOM index, delegation records with taint watermark, tickets, approvals, running totals for high-impact limits, revocation list copy, audit index | Synchronous replicas in 3 zones. Auto failover <60 s with no data loss. Old primary fenced before new one accepts writes. Record reads served by sync replica. |
| **PostgreSQL, memory** | Memory provenance index | Same as above, separate database |
| **Valkey, security instance** | Taint flags, budget counters, read leases | Replicated. Records are signed by the writing node and never evicted. After failover, every live tree counts as tainted until confirmed against the watermark. |
| **Valkey, volatile instance** | Rate counters, replay caches, fast-path window cache, block digests, argument index | Replicated. Loss costs performance, never safety. |
| **Receipt WAL** | Dispatch intents and outcomes of high-impact calls, approvals, mints | Replicated log across 3 zones. Writes acknowledged by quorum. An intent is written before dispatch. |
| **Object-lock storage** | Decision receipts and checkpoints | Multi-zone, under a **different administrative domain** from the gateway |
| **Kubernetes API** | Gateway API resources, TatarusGate CRDs | Cluster's own etcd |

> Valkey is used instead of Redis for its BSD licence. Security state (Valkey security) is kept apart from caches (Valkey volatile). Engines in middleware, hook daemons, and cooperative sidecars write no security state themselves — they report to a gateway or boundary sidecar, which writes the record.

---

## Availability Model

Availability is **derived from dependencies**, not asserted. A call succeeds only if every fail-closed dependency on its path answers.

### Dependency Budgets

| Dependency | Budget | Model / Read-Only | Governed Tools | High-Impact |
|-----------|--------|-------------------|----------------|-------------|
| Enforcement point + Engine | 99.99% | Yes | Yes | Yes |
| Token Service (incl. record reads) | 99.99% | Yes | Yes | Yes |
| PostgreSQL write path | 99.99% | Yes | Yes | Yes |
| Fast-path service | 99.98% | Yes | Yes | Yes |
| Vault / vault adapter | 99.99% | Within a 60 s lease (excluded from product) | Yes | Yes |
| Relationship store | 99.99% | No | Yes | Yes |
| Revocation freshness | 99.99% | No | No | Yes |
| Receipt WAL | 99.99% | No | No | Yes |
| Deep-path service | 99.95% | No | No | Yes |

### Derived Availability

| Route Class | Product Formula (Independent) | Derived | Target SLA | Allowed Downtime per 30 Days (from Target SLA, 43,200 min) |
|------------|-------------------------------|---------|------------|------------------------------------------------------------|
| Model / read-only | `0.9999^3 * 0.9998` (Vault rides 60 s lease) | 99.95% (`99.9500%`) | **99.95%** | ~22 minutes (exact: 21.6 min) |
| Governed tool calls | `0.9999^5 * 0.9998` | 99.93% (`99.9300%`) | **99.9%** | ~43 minutes (exact: 43.2 min; Derived = 30.2 min) |
| High-impact calls | `0.9999^7 * 0.9998 * 0.9995` | 99.86% (`99.8600%`) | **99.85%** | ~65 minutes (exact: 64.8 min; Derived = 60.5 min) |

**Notes:**
- **Model / read-only excludes Vault lease outages** because model routes ride through one 60 s cached lease (`Vault / vault adapter`), yielding `0.9999^3 * 0.9998 = 99.9500%` (including Vault synchronously would give `99.9400%`).
- **Allowed Downtime is computed from the rounded Target SLA**, not the raw Derived product, leaving operational headroom above the independent-failure product.
- **External exclusions:** Upstream model providers, third-party SaaS backends, enterprise IdPs, key manager, and SPIRE are absent from the product — key manager and SPIRE tolerate outages longer than their recovery times, while external providers have their own SLAs.
- **Deep path is counted at its worst.** Hold mode and the approval fallback absorb slowness and short outages, so the real high-impact figure is better than the product.
- **99.99% is not promised per call.** A chain of fail-closed services cannot reach four nines; the document does not pretend otherwise.
- Each budget is an operating objective with an **owner**, a **burn-rate alert**, and a **fault-injection test**.

---

## Dependency Failure Behaviour

Every dependency has a deadline and a defined behaviour when it misses it. Each row is specified to have a fault-injection test that runs on every release. None exists yet.

| Dependency | Deadline | When Down |
|-----------|----------|-----------|
| **Administration** (controller, Registry, policy admin) | None on request path | Enforcement continues on last signed config and policy. New routes and policy changes wait. |
| **Engine** | 20 ms | Shares a pod with its enforcement point — both fail together. Governed calls get 503. |
| **External policy advisor** | 5 ms local, 50 ms remote | Routes that consult it get 503. Other routes unaffected. |
| **SPIRE** | None on request path | At start-up, the node refuses to serve. While running, continues until SVID expires (1-hour SVID rides through 30-min outage), then fails closed. |
| **Enterprise IdP** | None on request path | Existing sessions run until tokens expire. Cached signing keys used for 1 hour (high-impact) or 24 hours (elsewhere). New sign-ins fail. |
| **Token Service** | 250 ms | Calls needing a new token get 503. Already-minted tokens work until they expire. |
| **Token Vault / adapter** | 250 ms | Calls needing a third-party credential get 503. Model routes continue for one 60 s lease. |
| **Key manager** | None on request path | Nothing, for up to 12 hours (signing) or 15 minutes (data keys). See [Key Management](architecture.md). |
| **Relationship store** | 50 ms | Calls needing a relationship check get 503. Cached answers used for read-only tools only, up to 5 s. |
| **Compliance lists** | None on request path | Matching continues on last copy until max age. After that, MNPI-governed routes get 503. |
| **Fast-path service** | 250 ms each direction | High-impact, external egress, model routes, memory writes, trust tier 2/3, and MNPI routes get 503. Other routes: 503 unless `inspection.fastPathOnMiss: pass_tainted` — then uninspected content passes and the tree takes taint flags. Circuit breaker at 50% failures over 10 s. |
| **Deep-path service** | 1,000 ms inline, 2,000 ms hold | Slow: pending ticket. Down: high-impact goes to approval while approver queue is under limit, otherwise 503. Never waved through. |
| **Approval Broker** | None on request path | Tickets not routed or reminded. Approvers can still open a ticket from the Token Service's notice. |
| **Approval Verifier** | None on request path | Nothing can be signed. Calls needing approval stay pending, then expire as denied. Everything else unaffected. |
| **Revocation service** | Heartbeat every 1 s | **Degradation ladder** (see below). High-impact calls and new delegations stop after 5 s, writes after 15 min. |
| **Valkey, security** | 10 ms | Rate limits and budgets fall to per-node limits (shares sum to cap). Running totals for high-impact limits unaffected (kept in PostgreSQL). Unknown taint counts as tainted. |
| **Receipt WAL** | 15 ms | High-impact calls, approvals, and mints get 503. |
| **Audit Ledger** | None on request path | Receipts and checkpoints spool to local disk. Late checkpoints are marked. High-impact calls get 503 once spool is full. |
| **PostgreSQL, primary** | 50 ms | During failover: live trees continue on replica reads, count as tainted; new trees, approvals, and Registry changes wait. Kills still accepted (written to Receipt WAL). Full region loss: trees end within 60 s, governed traffic stops until restored. |
| **PostgreSQL, memory** | 50 ms | Reads from managed memory count as Zone 3. Memory writes get 503. |

### Revocation Freshness and the Degradation Ladder

A node that cannot hear the Revocation service does not know what has been killed. Stopping everything would turn a network fault into a full outage. Carrying on unchanged would make the kill switch optional. The node gives up capability in steps, most dangerous first.

| Staleness | State | What Still Runs | What Is Refused |
|-----------|-------|----------------|----------------|
| < 2.5 s | **Fresh** | Everything | Nothing |
| 2.5 s | **Warning** (alert fires) | Everything | Nothing |
| 5 s | **Restricted** | Internal reads and additive internal writes on already-live trees, including eligible model routes | High-impact calls, destructive writes, new trees and new delegations |
| 30 s | **Sustained partition** (on-call paged) | As above | As above |
| 15 min | **Contained** | Internal reads on already-live trees, until each tree's record expires | High-impact calls, every write, new trees and new delegations |

The gateway uses the Registry's recorded action classes and effects for tools and models. Only targets whose sole class is `internal_record` are eligible in restricted, sustained-partition and contained states. An external model route is high-impact even if its recorded effect is read-only. [Ledger decision V17](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449374896)

**Staleness budgets by enforcement mode:**

| Mode | How It Learns of a Kill | Budget | Alert At |
|------|------------------------|--------|----------|
| Gateway / boundary sidecar | Push + pull every 1 s | 5 s | 2.5 s |
| Sidecar (pull) | Pull every 10 s | 60 s | 30 s |
| Middleware / hook daemon | Pull every 10 s | 15 min | 7.5 min |

---

## Performance Targets

| Measure | Target |
|---------|--------|
| Added latency, in-process path (gates 1-3, warm caches) | < 1 ms at p99 |
| Added latency, governed tool call (gates 1-5, no inspection) | < 5 ms at p99 |
| Token mint | Adds up to 15 ms |
| Synchronous receipt (high-impact calls) | +5 ms at p99, 15 ms deadline |
| Fast path | 50-100 ms per uncached check on reference GPU; few ms on cache hit |
| Deep path | 1,000 ms inline deadline; 2,000 ms hold, then pending ticket |
| Kill propagation | < 1 s at p99 in-cluster (goal 500 ms); within 5 s cross-cluster |
| Configuration change | No dropped streams |

**Reference rig:** 8 vCPU, 10,000 requests/second, 2 KB bodies. A release fails if the in-process path is more than 15% slower than unmodified upstream on this rig.

**End-to-end latency budgets:**

| Route Profile | Components on Path | Budget |
|--------------|-------------------|--------|
| Model call / read-only tool, no inspection | Gates 1-5 + token mint | ~20 ms |
| Governed tool with fast path | Above + fast-path check each direction | ~120-220 ms uncached, ~25 ms on cache hit |
| High-impact, no approval | Above + Receipt WAL + deep path | ~1.2 s at deep-path inline deadline |
| High-impact, with approval | Above + a human | Person's time dominates |

---

## Cost Model

No unit cost is quoted before measurement. The drivers and sizing formulas are fixed so a deployment can be sized from its own traffic.

### Cost Drivers

| Driver | Unit | Scales With | Fixed Floor |
|--------|------|-------------|-------------|
| Enforcement + policy | CPU-seconds / call | Call rate | Replicas for zone redundancy |
| Token mints + receipts | Mints + WAL writes / call | Share crossing a hop or high-impact | 3 replicas of each trust service + databases |
| Fast path | GPU-seconds / window | Inspected tokens, less cache hit rate | One pool per cluster per processing domain |
| Deep path | Auditor-seconds / audit | Share of calls escalated | Reserved concurrency per tenant per reason |
| Sandboxes | Pod-seconds / call | Concurrent calls to servers behind the shim | One warm pod per server |
| Human approval | Approver-minutes / approval | Share of calls held | A rota covering the route's hours |
| Audit storage | Bytes / receipt for 400 days | Call rate | None |

### Sizing Formulas

Where **lambda** is the call rate:

- **Fast-path GPUs** = lambda x share_inspected x mean_windows_per_call x (1 - cache_hit_rate) x seconds_per_window / windows_per_GPU
- **Deep-path concurrency** = lambda x share_escalated x mean_audit_seconds
- **Sandbox pods (behind shim)** = peak_call_rate_to_server x mean_call_seconds (one call at a time per pod)
- **Approvers on duty** = lambda x share_held x mean_minutes_to_decide / approver_minutes_available

> Two costs that a price list hides: inspection has a fixed floor per processing domain (many small domains cost more than few large ones), and every approval rule spends a person's attention — the scarcest resource in the design.

---

## Operations

### Routine Change

| Procedure | Detail |
|-----------|--------|
| **Graceful drain** | On shutdown, a node stops taking new streams, tells clients to reconnect, drains for up to 10 minutes, then resets remaining with a retryable error. |
| **Upgrade order** | Resource definitions → controller → trust services + Engines → enforcement points at **5% → 25% → 100%**, with a 30-minute bake at each step and automatic halt when an availability budget is burning. The controller serves enforcement points one version behind. A rollback test runs on each release. |
| **Envoy configuration audit** | On an existing Envoy estate, audit each Envoy's running configuration (`tatarus_envoy::audit_envoy_config`) after every change to it, and before its first governed request. It is the only check on the `ext_proc` header and trailer processing modes: Envoy reports only the body modes on a stream, so the per-stream audit takes the other two on the adapter's word. |
| **Staged enforcement** | A new tunable control ships off → audit mode for 2 weeks → enforces. Tunable: inspection verdicts, taint rules, team policy, AgentBOM verification. **Foundations have no audit mode:** authentication, token checks, default deny, pins, revocation, receipts, and the Receipt WAL enforce from the first request. |
| **Break-glass** | Two platform administrators. Expires within 60 minutes. Pages security. Can set aside team policy and inspection verdicts on named routes. **Cannot:** lift a revocation, skip authentication or token check, switch off receipts or the Receipt WAL, approve on anyone's behalf, release a credential outside its pinned origin, or change the platform floor. Alert at 50 minutes. |

### Roles

| Role | Responsibility | Separation |
|------|---------------|-----------|
| **Platform on-call** | Availability of data plane and trust services | Cannot be a key custodian |
| **Platform security on-call** | Compromise response, wide kills, re-signing | Cannot be a policy author for the same change |
| **Incident commander** | Wide kills, emergency re-key, regional failover | Cannot be second signer on own action |
| **Key custodian** (5 people, quorum of 3) | Key manager operations | Cannot be a platform administrator |
| **Approver rota lead** (per group) | Rota coverage, pressure alert response | Cannot be a requester on that group's routes |
| **Compliance control room** | MNPI lists, watch-list store | Cannot be a platform operator of that store |

---

## Runbooks

Each runbook will be a versioned document in the repository with its trigger, owner, steps as commands, and exit check. None has been written yet. The times below are targets — a drill confirms each, and a missed target is changed or fixed, never left standing.

| Runbook | Trigger | Owner | Target | What Stops |
|---------|---------|-------|--------|-----------|
| **Suspected node compromise** | Integrity alert, reconciliation mismatch, abnormal exchange pattern | Platform security | Contained in 5 min (SVID + audit key revoked, node drained). State re-signed in 15 min/tenant. | Trees the node served count as tainted. Trees it could renew in last 15 min are killed. |
| **Tenant re-key** | Suspected key exposure, offboarding | 2 key custodians + platform security | 1 hour | Tenant's vault releases and stored content pause during re-wrap. Third-party grants revoked. |
| **Emergency issuer re-key** | Suspected Token Service key exposure | 2 key custodians + incident commander | 1 hour | Every outstanding token dies within 60 s. Brief 503s until workloads re-exchange. |
| **Revocation partition** | Sustained-partition page (30 s staleness) | Platform on-call | Decision in 15 min: repair, failover, or partition mode (requires 2 admins) | High-impact calls and new delegations in affected cluster |
| **Key manager outage** | Failed renewal of any working key | Platform on-call + key custodian | Service from second region's replica within 15 min | Nothing for 15 min, then vault releases and stored-content reads |
| **Database failover** | Loss of primary | Automatic → platform on-call | 60 seconds | New trees, approvals, Registry changes. Live trees count as tainted. |
| **Regional failover** | Loss of a region | Incident commander | Traffic moved in 15 min; stores restored in 30 min | Lost cluster's trees and pending approvals. Residency-pinned tenants wait. |
| **Approval flood** | Approval-pressure alert | Security ops + rota lead | Source identified and quarantined in 10 min | Source agent's trees. Approvers told to pause that queue. |
| **Approver compromise / lost authenticator** | Report or drill failure pattern | Platform security | Pending approvals voided in 5 min | That approver's approvals. Recent ones reviewed. |
| **Tool drift** | Pin mismatch | Tool owner + security reviewer | Triage within 1 working day | Only the changed tool (hidden and denied) |
| **Vulnerable component sweep** | Advisory naming a component version | Supply-chain security | Every affected backend listed and quarantined in 30 min | Quarantined backends |
| **Release-pipeline compromise** | Advisory or provenance mismatch | Release engineering + platform security | Running fleet verified against known-good digests in 1 hour | Promotions frozen. Credentials reachable from affected artifact rotated. |
| **Deep-path outage** | Deep-path availability alert | Platform on-call | Capacity restored or auditor swapped in 30 min | High-impact calls beyond the approval fallback |
| **Clock fault** | Node reports skew > 500 ms | Platform on-call | Node drained in 5 min | That node (already stale) |

**Every runbook's last column answers the question the on-call engineer actually faces at 3 AM: what breaks if I do this now.**

---

## Drills

Procedures decay unless they are run.

| Drill | Frequency | What It Proves |
|-------|-----------|---------------|
| **Kill** (in-cluster + cross-cluster) | Every 60 seconds, automated | Kill figures as a rolling 30-day percentile |
| **Fault injection** (one per dependency) | Every release | Every row of the dependency table, and the availability budgets |
| **Rollback** | Every release | An upgrade can be undone |
| **Adaptive attack loop** | Every release | Attack success beside task success, for the release gate |
| **Control canary** | Hourly per cluster (proposed), automated | A drill identity reads Zone 3 content, then tries a fixture external sink and a fixture high-impact tool. Both must be held or denied by the expected rule. Getting through for any other reason pages security. |
| **Node compromise + re-signing** | Quarterly | The 5-minute and 15-minute targets |
| **Approval flood** | Quarterly | Rate limits, lanes, and the pressure alert |
| **Approval phishing** | Monthly per approver group | The group's false-accept rate |
| **Emergency issuer re-key + tenant re-key** | Twice a year | The 1-hour targets |
| **Revocation partition + partition mode** | Twice a year | The ladder, the page, and the reconciliation report |
| **Regional failover** | Twice a year | The recovery objectives |
| **Release-pipeline compromise** | Twice a year | A build from the wrong source is refused at release and at admission |
| **Key ceremony rehearsal** | Yearly | The quorum can assemble and the script works |

### Testing the Humans

Approval is a control performed by people, and its quality is measured like any other control.

- **Drill tickets** are synthetic, issued on real queues. Some show a signing page that disagrees with the notice. Others have plausible but out-of-pattern requests.
- **False-accept rate** per group: the share of drill tickets that should have been refused and were approved. Median time-to-decision is recorded.
- **Threshold:** proposed 5%, set from first quarter of data. A group above threshold moves to entry mode and repeats training.
- **A drill can never execute.** Drill tickets target a test identity against a sink backend; their approvals are void by construction.

---

## Disaster Recovery

Each cluster has its own controller, Token Service keys, and policy bundles. No request crosses regions. Active-active state across regions is deferred. The recovery story is deliberately simple: a lost cluster's trees die, and its users start elsewhere.

### Cross-Region Replication

| State | Across Regions | Data That Can Be Lost | Time to Restore |
|-------|---------------|----------------------|----------------|
| **Revocation list** | Global tier in 3+ regions | None | None — keeps serving |
| **Root keys** | Replicated by key manager to second region | None | Minutes |
| **Policy bundles, Registry, config** | Signed artifacts in source repo; re-applied to another cluster | None | 30 minutes |
| **PostgreSQL** (both databases) | Async replica in second region + point-in-time backups | Up to 5 minutes | 30 minutes |
| **Receipts** | WAL drains continuously to object-lock storage, which replicates across regions | Acknowledged high-impact receipts survive zone loss. Region loss: up to replication lag, marked as gap. | Read access from second region |
| **Token Vault** | With its database, or by external vault's own replication | Up to 5 min of new grants | 30 minutes |
| **Valkey** | Not replicated across regions | All of it | Minutes (rebuilt) |

### What a Lost Cluster Takes With It

- **Live trees end.** Tokens cannot be renewed. Users sign in at another cluster and start new trees.
- **Pending approvals are void.** Tickets are regional; calls are requested again.
- **Calls in flight have unknown outcome.** Intents are in the Receipt WAL or ledger. Calls with an idempotency key can be retried safely; others are resolved from receipts.
- **Kills survive.** A kill already forwarded to the global tier is in the global list. One not yet global was flagged as such to the operator.
- **Cumulative limits restart conservatively.** Each surviving cluster rebuilds running totals from receipts in object-lock storage before serving high-impact calls under a cumulative limit.
- **Residency can forbid failover.** A tenant whose data may be processed only in the lost region waits for that region. The processing-domain matrix decides, never the load balancer.

The regional failover procedure is a runbook exercised twice a year.

---

## Overload Protection

| Control | Detail |
|---------|--------|
| **Bulkheads** | Each tenant has a concurrency cap and rate limit, enforced in memory before any call leaves the node. Each dependency has a cap on calls in flight; it sheds load when reached (no queuing). |
| **Call budget per tree** | One txn may make 200 calls by default. Stops loops and fan-out storms. |
| **Trust service self-protection** | Token Service: 50 tokens/second per caller, 500 delegations/hour per root (defaults). |
| **Size limits** | Tiered by protocol. A window that cannot be scanned is an inspection failure. Where uninspected content is allowed through, the tree takes taint. |
| **Reserved capacity** | For health checks, metrics, revocation traffic, and each tenant's deep-path reservation. |
| **Labelled shed** | A shed request gets `429` or `503` with `Retry-After`. |

---

*See also: [Architecture](architecture.md) | [Security Model](security-model.md) | [Roadmap](roadmap.md)*
