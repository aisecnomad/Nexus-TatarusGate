# Deployment, Operations & Availability

> **Pre-Release 1a** targets stock Envoy on one cluster handling buffered MCP `tools/call` requests. The [release contract](release-contract.md) defines the deployment criteria. All three engineering builds are unsigned and unqualified. The `agentgateway` fork, sidecar, middleware, hooks and global revocation tier remain experimental. See [Kernel Status](kernel/status.md) and [Deviations](kernel/deviations.md).

| Build | Installation and operating guide |
| --- | --- |
| [Composite Helm chart](../deploy/helm/tatarusgate/README.md) | The single consolidated Helm chart runs distroless stock Envoy in its own `Deployment` Pod separated from the `processor` StatefulSet, with distinct ServiceAccounts/UIDs, Calico NetworkPolicy enforcement, and time-bounded `bootstrap.notAfter` provisioning. |
| [Per-service images](how-to/install-pre-release-1a.md) | The [engineering workflow](../.github/workflows/engineering-distribution.yml) builds per-service distroless images, Debian packages, dual-image Trivy scans, and packages `deploy/helm/tatarusgate`. |
| [Commissioned build](../deploy/distribution/README.md) | Pairs the unified distroless [distribution](../deploy/distribution/README.md) with the [composite chart](../deploy/helm/tatarusgate/README.md). Its image holds the five programs of the per-service build. Runs the [three-node Calico isolation and read exercise](../deploy/rehearsal/commission/README.md) in `drill.example`. |

Use the matching chart, configuration and image digests from a single build. Supply identities, signed inputs and trust roots separately. The [engineering workflow](../.github/workflows/engineering-distribution.yml) also bundles a [floor verification example](../deploy/distribution/policy/engineering/README.md) for the separate `floor-verification.invalid` domain. Its public roots apply only to that offline check.

This guide is for platform engineers and SREs who deploy, size, and get paged for TatarusGate. For component design, see [Architecture](architecture.md); for compromise analysis, see [Security Model](security-model.md).

---

## Deployment topologies

```mermaid
flowchart TB
    subgraph AgentNS["Agent & Sandbox Namespace (Default-Deny Egress · No Ambient Creds)"]
        AG["Agent Pod (SPIFFE SVID)"]
        SB["MCP Sandbox Pod (Egress Locked)"]
    end

    subgraph EdgePool["Enforcement Pool (3 AZs · Separate Pools by Trust Tier)"]
        PEP["Envoy / Gateway + Engine"]
    end

    subgraph TrustPool["Trust & Inspection Services (3 AZs)"]
        TS["Token Service (3+ replicas)"]
        RS["Revocation Service (3+ replicas · Reserved)"]
        TV["Token Vault"]
        FP["Fast-Path GPU Pool / Deep-Path Auditor"]
    end

    subgraph Stores["State Stores (3 AZs)"]
        PG["PostgreSQL Primary + 2 Sync Replicas"]
        VS["Valkey Security (Signed · No Evict)"]
        VV["Valkey Volatile (Cache)"]
        WAL["Receipt WAL (3-AZ Quorum)"]
    end

    subgraph SeparateDomain["Separate Administrative Domain"]
        OLS["Object-Lock Storage (Receipts & Checkpoints)"]
        KMS["FIPS 140-3 L3 HSM / KMS"]
    end

    AG -->|"mTLS"| PEP
    PEP --> TS
    PEP --> RS
    PEP --> TV
    PEP --> FP
    PEP --> WAL
    PEP --> SB
    TS --> PG
    PEP --> VS
    PEP --> VV
    WAL --> OLS
    TS --> KMS
```

| Topology | Maturity | Shape | Best for |
|----------|----------|-------|----------|
| **Existing Envoy estate** | **Release 1a path** | TatarusGate `ext_authz` + `ext_proc` servers beside Envoy, Envoy Gateway, or Agent Router | Production Envoy estates; Release 1a qualification |
| **Kubernetes, explicit gateway** | Target default (fork experimental) | Thin `agentgateway` fork at ingress/east-west/egress with SPIFFE mTLS, Gateway API, zero-drop xDS | Dedicated Kubernetes AI clusters |
| **Kubernetes + Istio ambient** | Preview (post-R1a) | Waypoint per namespace using Istio CA workload certs (Istio's built-in waypoint does not run TatarusGate policy) | Estates already standardized on Istio ambient |
| **Sidecar** | Experimental | PEP + Engine beside each agent, pulling signed policy from PAP | VMs, batch jobs, non-Kubernetes clusters |
| **Workstations / CI** | Planned (Phase 4) | Local hook program + locked Engine daemon via MDM | Coding agents (Claude Code, Codex CLI) |
| **Standalone** | Planned | Single static binary + YAML + signed local policy bundle (ships with Kubernetes parity table) | Air-gapped sites, edge, evaluation |

### Topology by agent archetype

Every production agent requires four invariant controls — **Agent Identity with RFC 8693 OBO**, **Context Guardrails**, **Default-Deny Egress**, and **Observability** — plus archetype-specific enforcement tailored to its threat surface:

| Archetype | Primary enforcement | Key controls | Operational specifics |
|-----------|-------------------|--------------|-----------------------|
| **RAG assistant** | Gateway | RFC 8693 OBO retrieval, data zones, spotlighting, taint, L7 egress | Closes the vector-store **Confused Deputy** by querying with the caller's delegated identity (never a broad index service account); use L7 tenant-restriction egress (`s3:ResourceAccount` / TLS SNI) and strict UI CSP against client-side Markdown image exfiltration; no execution sandbox needed while strictly read-only |
| **Browser / computer-use agent** | Browser harness (CDP PEP) + boundary sidecar / microVM | Ephemeral microVM sandbox, default-deny egress, origin/verb/field policy, human approval, kill switch | Raw `click(x, y)` carries no tool schema, so the PEP moves into the browser harness (unless wrapped as a managed browser tool); enforce ephemeral per-task profiles (zero persistent user sessions), block credential/payment autofill, and redact DOM/screenshots **before** they enter model context |
| **Coding agent (IDE / CI)** | Centrally managed hook + gateway or boundary sidecar | Tool pins, `code_execution` class, disposable sandbox, hop budget, kill switch | **IDE-resident:** push signed hooks via MDM (never trust repo-editable `.clauderc`/`.cursorrules`) and strip ambient developer SSH/env secrets. **CI-resident:** forbid write access to `.github/workflows/*` and enforce per-job short-lived OIDC only. Remote high-impact calls must cross a non-bypassable gateway or boundary sidecar ([Specification](spec/architecture.md)) |
| **Multi-agent orchestrator** | Gateway (full 10-component ACP) | Delegation tokens, hop budget, per-tree taint, signed shared memory, AgentBOM, kill by tree | Authority narrows per hop; [hop budget](spec/architecture.md#what-spends-a-hop) has a default of 2 hops and a ceiling of 3 (agents and `agentic: true` tool servers spend a hop). Treat shared vector/graph memory as an untrusted boundary (scan on read and write; sign entries with producing SVID) |

**Archetype drift triggers (mandatory Agent Card & Registry re-review):**

- **Orchestration change** that raises effective autonomy even without adding tools.
- **RAG assistant gains a write tool, code interpreter, or shell** → moves at minimum to Coding profile; sandbox becomes mandatory.
- **Agent gains browser or computer-use control** → ephemeral browser-session and CDP-level policy rules apply.
- **Agent gains sub-agent spawning or A2A invocation** → moves to Multi-Agent Orchestrator; full control plane applies.

---

## Network security

Bypass must be closed at the network layer, never by convention. These prerequisites are **Assumed** environmental controls owned by the cluster operator:

- **Default-deny egress:** Agent and sandbox namespaces allow egress **only** to the enforcement point.
- **Zero ambient credentials:** Model provider and SaaS credentials live solely in the Token Vault; a workload bypassing the gateway holds nothing to authenticate with.
- **No privileged pods:** Admission denies `privileged`, `hostNetwork`, and `hostPath` in agent/sandbox namespaces (network policy cannot confine them).
- **Verified CNI:** The deployment record names the CNI tested to enforce egress policy. Discovery scans detect drift; they do not replace network enforcement.

---

## Multi-tenancy and placement

- **Namespace isolation:** One Kubernetes namespace = one tenant. Policies, budgets, caches, taint state, keys, vault entries, audit partitions, and AgentBOM inventories are strictly namespace-scoped.
- **Platform floor:** Forbid-only rules signed by two platform signers sit above all tenants and cannot be relaxed by any team bundle.
- **Trust-tier pools:** Separate enforcement pools (distinct SPIFFE identities and network policies) serve internal (Tiers 0–1), partner (Tier 2), and untrusted (Tier 3) traffic so an untrusted pool cannot reach internal backends.
- **Zone redundancy:** Run enforcement points horizontally across AZs; run Token Service and Revocation Service with ≥ 3 replicas across 3 AZs; place fast-path classifiers on dedicated GPU nodes.

---

## State stores

| Store | Data held | Resilience & failover behavior |
|-------|-----------|-------------------------------|
| **PostgreSQL (primary)** | Registry, pins, AgentBOMs, delegation records + taint watermark, tickets, approvals, cumulative totals, revocation copy, audit index | 3-AZ sync replicas; fenced auto-failover < 60 s (zero RPO). During failover live trees count as tainted; new trees/approvals wait. |
| **PostgreSQL (memory)** | Memory provenance index | 3-AZ sync replicas (separate DB). Down = reads become Zone 3, writes return `503`. |
| **Valkey (security)** | Signed taint flags, budget counters, read leases (never evicted) | Replicated. After failover every live tree counts as tainted until watermark confirmation. |
| **Valkey (volatile)** | Rate counters, replay caches, fast-path window cache | Replicated. Loss degrades performance only, never safety. |
| **Receipt WAL** | High-impact dispatch intents, outcomes, approvals, mints | 3-AZ quorum log; intent written before dispatch. Down = `503`. |
| **Object-lock storage** | Decision receipts and Merkle checkpoints | Multi-zone under a **separate administrative domain** from the gateway. |
| **Kubernetes API** | Gateway API resources and TatarusGate CRDs | Cluster etcd. |

> **Note:** Valkey is used over Redis for its BSD licence. Security state and volatile caches must never share an instance. Advisory engines (middleware, hooks, cooperative sidecars) never write security state directly — gateways write authoritative records.

---

## Availability model

TatarusGate derives availability mathematically from fail-closed dependencies instead of asserting arbitrary nines. A request succeeds only if every fail-closed dependency on its path answers within deadline.

### Dependency budgets (targets)

| Dependency | Budget | Model / Read-Only | Governed Tools | High-Impact |
|-----------|:------:|:-----------------:|:--------------:|:-----------:|
| Enforcement point + Engine | 99.99% | Yes | Yes | Yes |
| Token Service (incl. record reads) | 99.99% | Yes | Yes | Yes |
| PostgreSQL write path | 99.99% | Yes | Yes | Yes |
| Fast-path service | 99.98% | Yes | Yes | Yes |
| Vault / vault adapter | 99.99% | Rides 60 s lease | Yes | Yes |
| Relationship store | 99.99% | No | Yes | Yes |
| Revocation freshness | 99.99% | No | No | Yes |
| Receipt WAL | 99.99% | No | No | Yes |
| Deep-path service | 99.95% | No | No | Yes |

### Derived route availability

| Route class | Independent product formula | Derived | Target SLA | Monthly error budget (30 d = 43,200 min) |
|------------|-----------------------------|:-------:|:----------:|------------------------------------------|
| **Model / read-only** | `0.9999^3 * 0.9998` | 99.9500% | **99.95%** | ~22 min (21.6 min) |
| **Governed tool calls** | `0.9999^5 * 0.9998` | 99.9300% | **99.9%** | ~43 min (43.2 min; derived 30.2 min) |
| **High-impact calls** | `0.9999^7 * 0.9998 * 0.9995` | 99.8600% | **99.85%** | ~65 min (64.8 min; derived 60.5 min) |

- **99.99% is never promised per call:** A serial chain of fail-closed dependencies cannot reach four nines.
- External providers (models, SaaS, IdP, HSM/KMS, SPIRE) are excluded because they carry independent SLAs or ride cached leases.
- Every dependency budget is specified to have an owner, a burn-rate alert, and a per-release fault-injection test (fault-injection suite not built yet).

---

## Dependency failure behaviour

Every dependency defines a strict deadline and explicit failure mode. *(Fault-injection verification per row is planned for release qualification; none runs yet.)*

| Dependency | Deadline | Mode | Caller observes / system behavior when down |
|-----------|----------|------|---------------------------------------------|
| **Admin plane** (Controller, Registry, PAP) | Off path | Cached | Continues on last signed config/policy; updates wait |
| **Engine** | 20 ms | **Fail-closed** | Co-located with PEP; governed calls return `503` |
| **External OPA advisor** | 5 ms local / 50 ms remote | **Fail-closed** | Consulted routes return `503`; other routes unaffected |
| **SPIRE** | Off path | Cached → **Fail-closed** | Refuses startup; running nodes ride 1 h SVID (~30 min outage), then fail closed |
| **Enterprise IdP** | Off path | Cached → **Fail-closed** | Active sessions finish; cached JWKs hold 1 h (high-impact) or 24 h (other); new sign-ins fail |
| **Token Service** | 250 ms | **Fail-closed** | New mints/exchanges return `503`; already-minted tokens run to expiry (≤ 60 s) |
| **Token Vault / adapter** | 250 ms | **Fail-closed** | Credentialed tool calls return `503`; model routes ride 60 s lease |
| **Key manager (HSM/KMS)** | Off path | Cached → **Fail-closed** | Rides up to 12 h (signing keys) or 15 min (data keys) ([Key Management](architecture.md#key-management)) |
| **Relationship store (OpenFGA)** | 50 ms | **Fail-closed** | Relationship-checked calls return `503`; read-only tools may use ≤ 5 s cache |
| **Compliance / MNPI lists** | Off path | Cached → **Fail-closed** | Uses last copy until max age, then MNPI routes return `503` |
| **Fast-path service** | 250 ms/dir | **Fail-closed** *(opt-in taint)* | Protected routes (high-impact, external egress, models, memory writes, tier 2–3, MNPI) return `503`. Other routes return `503` unless `inspection.fastPathOnMiss: pass_tainted` (sets `untrusted_content` + `sensitive_data`). Circuit breaker: 50% errors over 10 s |
| **Deep-path service** | 1,000 ms inline / 2,000 ms hold | **Fail-closed** | Slow → pending ticket. Down → high-impact routes fall back to human approval while queue permits, else `503`. Never waved through |
| **Approval Broker** | Off path | Degrades | No routing/reminders; approvers open tickets directly from Token Service notice |
| **Approval Verifier** | Off path | **Fail-closed** | Approvals cannot be signed → pending calls expire denied; other calls unaffected |
| **Revocation service** | 1 s heartbeat | **Degradation ladder** | Writes and high-impact calls stop at 5 s (see below) |
| **Valkey (security)** | 10 ms | Degrades safe | Falls back to per-node rate shares; high-impact totals safe in PostgreSQL; unknown taint = tainted |
| **Receipt WAL** | 15 ms | **Fail-closed** | High-impact calls, approvals, and mints return `503` |
| **Audit Ledger** | Off path | Spool → **Fail-closed** | Spools locally; late checkpoints flagged; high-impact returns `503` when spool fills |
| **PostgreSQL (primary)** | 50 ms | Degrades → **Fail-closed** | Failover: live trees read sync replica and count as tainted; kills still accepted into WAL; new trees/approvals wait. Region loss: trees end in ≤ 60 s |
| **PostgreSQL (memory)** | 50 ms | **Fail-closed** | Managed memory reads downgraded to Zone 3; memory writes return `503` |

---

## Revocation freshness and the degradation ladder

When a node loses the signed 1 s heartbeat from the Revocation Service, it cannot tell what was killed. Rather than failing wide open or halting all reads immediately, it sheds risk in steps:

```mermaid
stateDiagram-v2
    [*] --> Fresh: Heartbeat < 2.5 s
    Fresh --> Warning: 2.5 s (Alert fires)
    Warning --> Restricted: 5 s (Stop writes / high-impact / new trees)
    Restricted --> SustainedPartition: 30 s (Page on-call)
    SustainedPartition --> Contained: 15 min (Reads on live trees only)
    Contained --> Fresh: Verified heartbeat restored
    Restricted --> Fresh: Verified heartbeat restored
    Warning --> Fresh: Verified heartbeat restored
```

> **Warning: Release 1a strict rule ([D16](kernel/deviations.md)).** In `tatarus-pep` today (`Freshness::permits_without_stale_writes`, verified in [`fail_closed.rs`](../crates/tatarus-pep/tests/fail_closed.rs)), **no write of any kind** is forwarded once a node reaches **5 s staleness** — only internal reads on already-live trees continue. The specification target below (`Freshness::permits`, pinned in [`freshness.rs`](../crates/tatarus-revocation/tests/freshness.rs)) allows additive internal writes on live trees until 15 minutes; Release 1a has no partition mode and no override.

| Staleness | State | Specification target: allowed | Specification target: refused |
|-----------|-------|-------------------------------|-------------------------------|
| `< 2.5 s` | **Fresh** | Everything | Nothing |
| `2.5 s` | **Warning** *(alert)* | Everything | Nothing |
| `5 s` | **Restricted** | Internal reads & additive `internal_record` writes on live trees *(Release 1a `D16`: reads only)* | High-impact calls, destructive writes, new trees, new delegations |
| `30 s` | **Sustained partition** *(page)* | Same as Restricted | Same as Restricted |
| `15 min` | **Contained** | `internal_record` reads on live trees until token expiry | High-impact calls, every write, new trees, new delegations |

Only targets whose sole Registry class is `internal_record` remain eligible while degraded; external model routes are high-impact even when read-only ([ledger decision V17](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449374896)).

**Staleness budgets by mode:**

| Enforcement mode | Delivery | Staleness budget | Alert at |
|------------------|----------|------------------|----------|
| **Gateway / boundary sidecar** | Push + 1 s pull | `5 s` | `2.5 s` |
| **Sidecar (pull-only)** | 10 s pull | `60 s` | `30 s` |
| **Middleware / hook daemon** | 10 s pull | `15 min` | `7.5 min` |

---

## Performance targets and sizing

> **Unmeasured on reference rig ([RC-10](release-contract.md#rc-10-latency-is-gated-on-the-deployed-route)).** All numbers below are **design targets** for an 8-vCPU, 10,000 req/s, 2 KB body reference rig (release gate: in-process path ≤ 15% slower than unmodified upstream). Shared-runner component timings are in [Measurements](kernel/measurements.md).

| Stage / route profile | Target budget |
|----------------------|---------------|
| **In-process path (Gates 1–3, warm cache)** | `< 1 ms` p99 |
| **Governed tool call (Gates 1–5, no inspection)** | `< 5 ms` p99 |
| **Token mint** | `≤ 15 ms` |
| **Synchronous Receipt WAL write** | `+5 ms` p99 (`15 ms` deadline) |
| **Fast-path inspection** | `50–100 ms` uncached on reference GPU; few ms cached |
| **Deep-path inspection** | `1,000 ms` inline; `2,000 ms` hold → pending ticket |
| **Kill propagation** | `< 1 s` p99 in-cluster (goal `500 ms`); `≤ 5 s` cross-cluster |
| **End-to-end: model / read-only (no inspection)** | `~20 ms` |
| **End-to-end: governed tool + fast path** | `~120–220 ms` uncached / `~25 ms` cached |
| **End-to-end: high-impact + WAL + deep path** | `~1.2 s` (inline deadline) |
| **End-to-end: high-impact + human approval** | Human response time dominates |

### Cost drivers and sizing formulas

Where `lambda` is call rate (calls/sec):

- **Fast-path GPUs:** `lambda * share_inspected * mean_windows_per_call * (1 - cache_hit_rate) * seconds_per_window / windows_per_GPU` *(fixed floor: 1 pool per cluster per processing domain)*
- **Deep-path concurrency:** `lambda * share_escalated * mean_audit_seconds` *(fixed floor: reserved per-tenant concurrency)*
- **Sandbox pods (behind shim):** `peak_call_rate_to_server * mean_call_seconds` *(1 call at a time per pod; 1 warm pod/server)*
- **Approvers on duty:** `lambda * share_held * mean_minutes_to_decide / approver_minutes_available` *(fixed floor: active rota covering route hours)*
- **Audit storage:** `bytes_per_receipt * call_rate * 400 days`

> **Hidden costs:** Splitting traffic into many small processing domains multiplies GPU pool floors, and every new approval rule spends human attention — the scarcest resource in the system.

---

## Operations

### Routine change and guardrails

| Procedure | Rule |
|-----------|------|
| **Graceful drain** | Stop accepting new streams → signal reconnect → drain ≤ 10 min → reset remainder with retryable error |
| **Upgrade order** | CRDs → Controller → Trust services + Engines → Enforcement points at **5% → 25% → 100%** (30 min bake each; auto-halt on error-budget burn; controller serves N-1 PEPs) |
| **Envoy config audit** | Run `tatarus_envoy::audit_envoy_config` after every Envoy config change and before first governed traffic (only check on `ext_proc` header/trailer modes, since per-stream metadata reports body modes only) |
| **Staged rollout** | Tunable controls (inspection verdicts, taint rules, team policy, AgentBOM verification) roll `off → 2-week audit → enforce`. **Foundations have no audit mode:** auth, token checks, default deny, pins, revocation, receipts, and Receipt WAL enforce from request 1. |

### Break-glass boundaries

> **Warning: Strict two-admin break-glass (max 60 min, pages security, alerts at 50 min).**
> - **Permitted:** Temporarily bypass team policy or inspection verdicts on named routes.
> - **Impossible (hard-blocked):** Lifting a revocation, skipping auth or token checks, disabling receipts or the Receipt WAL, approving on someone's behalf, releasing credentials off pinned origins, or altering the platform floor.

### Separation of duties

| Role | Responsibility | Cannot also hold |
|------|---------------|------------------|
| **Platform on-call** | Data plane & trust-service availability | Key custodian |
| **Platform security on-call** | Compromise response, wide kills, re-signing | Policy author for same change |
| **Incident commander** | Wide kills, emergency re-key, regional failover | Second signer on own action |
| **Key custodian** (5 total, quorum 3) | HSM/KMS ceremonies | Platform administrator |
| **Approver rota lead** | Rota coverage, pressure-alert response | Requester on that group's routes |
| **Compliance control room** | MNPI lists, watch-list store | Platform operator of that store |

---

## Runbooks

All runbooks live under `docs/how-to/` (master index: [`docs/how-to/runbooks.md`](how-to/runbooks.md)). Target times below are unverified on a reference deployment until drilled. The final column answers the 03:00 question: **what breaks if I execute this now.**

| Runbook | Trigger | Owner | Target | What stops while running |
|---------|---------|-------|--------|--------------------------|
| [Node compromise](how-to/recover-node-state.md) | Integrity alert, reconciliation mismatch, abnormal exchanges | Platform security | Contain 5 min; re-sign 15 min/tenant | Affected trees tainted; trees renewable in last 15 min killed |
| [Tenant re-key](how-to/rekey-a-tenant.md) | Suspected key exposure, offboarding | 2 custodians + platform security | 1 h | Tenant vault releases & stored content pause; third-party grants revoked |
| [Emergency issuer re-key](how-to/emergency-issuer-rekey.md) | Token Service key exposure | 2 custodians + IC | 1 h | All tokens under old key die ≤ 60 s; brief `503`s during re-exchange |
| [Revocation partition](how-to/revocation-partition.md) | 30 s staleness page | Platform on-call | 15 min decision (repair / failover / 2-admin partition mode) | Writes, high-impact calls, and new delegations in affected cluster |
| [Key manager outage](how-to/key-manager-outage.md) | Failed working-key renewal | Platform on-call + custodian | 15 min failover to 2nd region | None for 15 min, then vault releases & stored-content reads |
| [Database failover](how-to/database-failover.md) | Primary loss | Auto → platform on-call | 60 s | New trees, approvals, Registry changes; live trees tainted |
| [Regional failover](how-to/regional-failover.md) | Region loss | Incident commander | 15 min traffic / 30 min stores | Lost cluster's trees & pending approvals; residency-pinned tenants wait |
| [Restore from backup](how-to/restore-from-backup.md) | Primary + replicas lost | Platform on-call + IC | Replay + totals rebuild | High-impact calls halted until revocation replay & cumulative totals rebuild |
| [Approval flood](how-to/approval-flood.md) | Pressure alert | Security ops + rota lead | 10 min quarantine | Source agent's trees; approvers pause that queue |
| [Approver compromise](how-to/approver-compromise.md) | Report or drill anomaly | Platform security | 5 min void pending | That approver's pending approvals; recent ones audited |
| [Tool drift](how-to/tool-drift.md) | Pin mismatch | Tool owner + reviewer | 1 working day | Changed tool hidden and denied |
| [Vulnerable component sweep](how-to/vulnerable-component-sweep.md) | CVE / advisory | Supply-chain security | 30 min quarantine | Affected backends quarantined |
| [Release-pipeline compromise](how-to/release-pipeline-compromise.md) | Advisory or provenance mismatch | Release eng + platform security | 1 h fleet digest check | Promotions frozen; reachable credentials rotated |
| [Deep-path outage](how-to/deep-path-outage.md) | Deep-path availability alert | Platform on-call | 30 min restore/swap | High-impact calls beyond approval fallback |
| [Clock fault](how-to/clock-fault.md) | Node skew > 500 ms | Platform on-call | 5 min drain | Affected node (already stale) |
| [Legal holds](how-to/legal-holds.md) | Legal hold request/lift | Platform security | Before next retention run | Retention deletion for named subjects/trees |

---

## Drills (planned cadence)

| Drill | Cadence | What it validates |
|-------|---------|-------------------|
| **Kill latency** (in-cluster + cross-cluster) | Every 60 s (automated) | Rolling 30-day p99 kill figures |
| **Control canary** ([guide](how-to/control-canary.md)) | Hourly/cluster (proposed) | Drill identity ingests Zone 3 → attempts external sink & high-impact tool → must be held/denied by expected rule |
| **Fault injection / Rollback / Adaptive attack** | Every release | Every failure-matrix row, clean rollback, attack vs. task success gate |
| **Approval phishing** ([guide](how-to/run-approver-drills.md)) | Monthly / approver group | Synthetic non-executing tickets measure false-accept rate (proposed 5% threshold → triggers entry mode + retraining) |
| **Node compromise / Approval flood** | Quarterly | 5 min / 15 min containment targets; rate limits & pressure alert |
| **Re-keys / Revocation partition / Regional failover / Pipeline compromise** | Twice yearly | 1 h re-key, degradation ladder, RPO/RTO, provenance refusal |
| **Key ceremony** ([guide](key-ceremony.md)) | Yearly | 3-of-5 custodian quorum & scripts |

---

## Disaster recovery and overload protection

Each cluster runs its own controller, Token Service keys, and signed policy bundles. Requests never cross regions (active-active deferred).

| State | Cross-region posture | Potential loss | Recovery |
|-------|---------------------|----------------|----------|
| **Revocation list** | Global tier (3+ regions) | None | Keeps serving |
| **Root keys** | Replicated by HSM/KMS | None | Minutes |
| **Bundles, Registry, config** | Signed artifacts in Git | None | Re-apply (~30 min) |
| **PostgreSQL (both DBs)** | Async replica + PITR backups | ≤ 5 min | ~30 min |
| **Receipts** | WAL → multi-region object-lock | Replication lag (marked as gap) | Readable in 2nd region |
| **Token Vault** | DB or external vault replication | ≤ 5 min new grants | ~30 min |
| **Valkey** | Regional only | All cached state | Minutes (rebuilt) |

**When a cluster is lost:** Live trees end (users re-authenticate elsewhere); pending approvals void; in-flight calls resolve via idempotency keys or Receipt WAL; global kills survive; surviving clusters rebuild cumulative limits conservatively from object-lock receipts before serving high-impact calls; residency-pinned tenants wait rather than failing over out of region.

### Gateway concurrency limits

Each processor replica limits the requests it handles concurrently. The Helm chart uses the binary defaults. A busy single-tenant installation now reaches its tenant limit at 64 requests, even when the processor has idle workers.

| Processor option | Default | Scope |
| --- | --- | --- |
| `--max-in-flight` | 256 | Entire process |
| `--max-in-flight-per-tenant` | One quarter of the worker limit, rounded up | Verified caller SPIFFE namespace |
| `--max-in-flight-per-tree` | The smaller of 16 and the tenant limit | Delegation tree within that namespace |

Set positive limits with the tree limit at or below the tenant limit and the tenant limit at or below the worker limit. A caller over its limit receives HTTP 429 with `Retry-After` before consuming route capacity. The processor releases the caller's place when the request path ends, including refusal and timeout. Calls waiting for a backend response no longer occupy that place. Route rates and the global pool remain shared. See [GW1](kernel/known-limits.md#tatarus-extproc-server).

The design also specifies a default cap of 200 calls per tree, Token Service rates of 50 tokens per second per caller and 500 delegations per hour per root, tiered protocol size limits, and reserved capacity for health checks, revocation and deep-path inspection.

---

*Related: [Architecture](architecture.md) · [Security Model](security-model.md) · [Runbooks Index](how-to/runbooks.md) · [Roadmap](roadmap.md)*
