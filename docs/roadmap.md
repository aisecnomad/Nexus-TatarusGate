# Roadmap

Three releases over seven phases. The order follows one rule: **the means to deploy, observe, and kill exist before anything enforces.**

Every new tunable control ships off, runs in audit mode for two weeks, then enforces — with automatic rollback if availability budgets burn. The foundations have no audit mode: authentication, token checks, default deny, pins, revocation, receipts, and the Receipt WAL enforce from the first request.

> Capability numbers follow the specification's [Product capabilities](spec/architecture.md#product-capabilities) table. The README's [Core Capabilities](../README.md#core-capabilities) table groups the same scope differently and numbers its rows on its own.

---

## Current Status (`main@202b2b2`)

> **These figures are not progress toward a release.** They count libraries merged, and a merged library is not a control. Per [ADR 0027](adr/0027-release-1a-is-one-qualified-path.md), progress toward Release 1a is the number of claims in the [release contract](release-contract.md) that have been shown on the deployed path. That number is 0 of 10. The phases below remain the build order.

> Per Coordination Merge Ledger Rule 5, **code/library delivery** on `main` is tracked separately from **operational exit gates** (live 8-vCPU/3-AZ rigs, clusters, and independent reviews). See [`docs/traceability/coverage.md`](traceability/coverage.md) (`58.8%` component-level upper bound across 3,889 requirements) and [`docs/traceability/evidence.md`](traceability/evidence.md) (`342` requirements with test-backed entries).

| Phase | Code / Library Status on `main` | Operational Exit Gate | Detailed Ledger |
|-------|---------------------------------|-----------------------|-----------------|
| **Phase 0** | ~85% built (thin fork + V21 `MPL-2.0` replacement, CI gates, revocation service & local/kind drills, spool, fixtures, token conformance) | Open (8-vCPU rig, 30-day drill, upstream hooks, HSM ceremony, re-estimation) | [Phase 0](phase-0.md) |
| **Phase 1** | **100% of libraries merged (`17/17`)** (`tatarus-token`, `tatarus-token-service`, `tatarus-exchange-proof`, `tatarus-edge-auth`, `tatarus-federation`, `tatarus-idp-*`, `tatarus-wal`, `tatarus-audit-ledger`, `tatarus-state-store`, `tatarus-node-state`) | Open (networked service binaries, live 3-AZ DB/SPIRE, rig costs) | [Phase 1](phase-1.md) |
| **Phase 2** | **100% of libraries merged (`13/13`)** (`tatarus-engine`, `tatarus-policy`, `tatarus-pap`, `tatarus-registry`, `tatarus-envoy`, `tatarus-egress`, `tatarus-dataplane-diff`, `tatarus-relationship`, `tatarus-vault`, `tatarus-revocation-global`, Go `controller/`) | Open (`RMP-066` Cedar CI active; Cedar `<= 600 µs` on the reference rig, live wire diff & 3-region kill open) | [Phase 2](phase-2.md) |
| **Phase 3a (Release 1a)** | ~25% (`tatarus-approval` WebAuthn/lanes/rotas kernel + static taint merged) | Open (Approval Verifier origin, sandbox/shim, behaviour detector, runbooks, pentest) | Below |
| **Phase 3b (Release 1b)** | ~55% (`tatarus-inspection` deterministic zones, spotlighting, PII/secrets/injection scanners, risk router, streaming hold-back merged) | Open (GPU fast-path & deep-path auditor inference, live taint watermark, hosted-tool handling) | Below |
| **Phase 4–5 (Release 2)** | ~0–5% (deterministic MNPI scanner primitive + FIPS-ready `aws-lc-rs` hook) | Open (sidecar/middleware/hooks, memory guard, native vault, AgentBOM compiler, discovery loop, MNPI barriers, FIPS build) | Below |

---

## Phases and Releases

```
  Phase 0        Phase 1        Phase 2        Phase 3a       Phase 3b       Phase 4        Phase 5
 Foundations   Identity &     Policy &      Deterministic   Inspection    Modes, Memory  Governance
              Delegation     Registry       Boundary       & Live Taint   & Vault        & MNPI
  Months 1-2   Months 3-4    Months 5-6    Months 7-9     Months 10-12  Months 13-16   Months 17-20
                                               ◆                ◆                            ◆
                                            Release 1a      Release 1b                   Release 2
```

The grey diamond after Phase 0 is where the plan is re-estimated. Every later date is a target until then. The [working estimate and decision record](how-to/phase-0-exit-plan.md) lists the assumptions to confirm at that review.

---

## Phase 0 — Foundations

**Months 1–2** | Capabilities: 8, 11

The base platform: a thin fork that can be deployed, observed, killed, and rolled back — before any policy enforces.

### Delivers

- Thin agentgateway fork with weekly rebase, CI gates for licences and performance, and two generic hooks submitted upstream
- Hardened release pipeline: second builder under a different administrative domain, short-lived publishing credentials, provenance gate that checks source repository and builder against pinned values
- Reference performance rig, canary, and rollback test on every release
- Unmodified upstream running in a production-shaped environment
- OpenTelemetry tracing with pinned GenAI semantic conventions
- Revocation service in one cluster with freshness heartbeat and continuous kill drill (every 60 seconds)
- Local receipt spool on each enforcement point
- Key manager chosen and first ceremony rehearsed
- Inventory of what the pinned upstream really provides (control-by-control: inherited, configured, or built)
- Nexus-Symbiote and Nexus-ShadowScan installed at pinned versions; real outputs recorded as fixtures and replayed in CI
- Token profile written as a conformance suite (client_id, opaque sub, pinned algorithms)

### Exit Gate

| Criterion | Target |
|-----------|--------|
| Performance vs. upstream | Within 15% on the reference rig |
| Kill drill | <1 s at the 99th percentile |
| Fixture replay | Passes for all recorded cases, including rejected cases |
| Release gate | Refuses a build made from the wrong source |
| Owner decisions | Recorded |
| Plan | Re-estimated with the new work from reviews |

---

## Phase 1 — Identity, Delegation, and Durable Evidence

**Months 3–4** | Capabilities: 8, 9, 10

Cryptographic identity and delegation — every call carries proof of who sent it, who it acts for, and how far it may go.

### Delivers

- SPIFFE mutual TLS 1.3 with pinned backends, one agent per identity enforced at admission
- Tokens bound to the pod instance
- OAuth 2.1 resource server
- Token Service with working keys certified by the key manager: txn records with `stateIsolation`, hop spending by Registry kind, 15-minute renewal window, high-assurance mode
- Two-legged and three-legged flows tested against Keycloak, Entra, and Okta
- Identity-provider revocation endpoint, session check, and expiry rule
- Entra, Okta, and cloud STS adapters
- Receipt WAL with dispatch intents and outcomes
- Audit Ledger with Merkle checkpoints (RFC 6962)
- Running totals for high-impact limits in the Token Service's database, with fenced failover
- Node-signed security state with per-node derived keys
- Authenticated time (RFC 8915) and the freshness degradation ladder
- PostgreSQL in three zones, every store encrypted from the day it is introduced
- Minimal signed entry file standing in for the Registry until Phase 2

### Exit Gate

| Criterion | Target |
|-----------|--------|
| Confused-deputy test | Passes |
| Audience-replay test | Passes |
| Registration-spoofing test | Passes |
| Identity-provider termination test | Passes |
| State-isolation test | Passes |
| Hop-budget test | Passes |
| Node compromise re-signing | Time published (target: 15 min per tenant) |
| High-assurance mode cost | Published |

---

## Phase 2 — Policy, Registry, and the Second Data Plane

**Months 5–6** | Capabilities: 4, 10, 11

Deterministic policy evaluation and the component registry — the control plane that decides what may happen.

### Delivers

- Engine with the platform floor (forbid-only, two signers), team rules in Cedar and JSON, and the OPA advisor (restrict-only)
- Publish-time proofs built on the Engine's own evaluation code
- Action classes (code execution, financial, production filesystem/database, external sink)
- Registry with rfc8785-jcs-v2 tool pins, grants signed by two security reviewers, SPIRE registrations carrying each entry's image digest, the `remote_saas_mcp` track, and gradual review expiry
- Policy administration point with signed bundles, shadow evaluation, and canary
- Identity-keyed budgets
- Envoy external authorization and external processing servers, with token exchange at gate 7
- Message signatures on partner routes (RFC 9421)
- Differential replay across both data planes
- Relationship store adapter
- External vault adapters
- Global revocation tier and partition mode
- Decision on moving back to unmodified upstream

### Exit Gate

| Criterion | Target |
|-----------|--------|
| Policy evaluation latency | ≤600 µs ([ADR 0028](adr/0028-policy-evaluation-target.md)) |
| Changed tool definition | Caught by pin check |
| Conformance matrix | Passes on fork and on plain Envoy |
| Cross-cluster kill | Reaches every cluster within 5 s |
| Cedar scenarios | Run in CI |
| Deterministic path unit costs | Published |

---

## Phase 3a — The Deterministic Boundary

**Months 7–9** | Capabilities: 4 | **Release 1a**

Human oversight and sandboxed execution — the controls that bound a hijacked agent even without content inspection.

### Delivers

- Human approval: tickets in the Token Service, Approval Verifier on its own origin, independent notice, compare mode and code-entry mode, Secure Payment Confirmation, previews, throughput limits, lanes, and rota check
- Static taint floor
- Sandbox pods with call handles, operation templates for high-impact tools, and the hardened fetch client
- Behaviour detection with fixed thresholds
- Hourly control canary in each cluster
- All runbooks rehearsed on the reference deployment
- Restore from backup within a region, and legal holds
- Independent penetration test and cryptographic design review

### Exit Gate

| Criterion | Target |
|-----------|--------|
| Approval display test | Passes |
| Approval flood test | Passes |
| Approval phishing test | Group false-accept rate under threshold |
| Shell-parser evasion | Contained by the sandbox |
| Runbooks | Every runbook executed once |
| Independent test findings | Closed or accepted in writing by the product's head of security |

---

## Phase 3b — Inspection and Live Taint

**Months 10–12** | Capabilities: 1, 2, 3, 5, 7 | **Release 1b**

Content inspection and taint tracking — the system sees what flows through it and labels it.

### Delivers

- Data zones on every input, with block tracking across turns, pasted-content demotion, and argument zones
- Spotlighting with per-tree cache-stable markers
- Fast-path service with content cache; defaults for personal data and secrets
- Risk router
- Deep-path auditor with inline and hold modes, reserved capacity, and admission control
- Live taint with the authoritative watermark and read leases
- Streaming hold-back
- Hosted-tool result handling

### Exit Gate

| Criterion | Target |
|-----------|--------|
| Fast-path latency | <100 ms on the reference GPU at the percentile this phase fixes |
| Prefix-cache hit rate | Preserved |
| Deep-path latency | Distribution published; default mode confirmed |
| Auditor quality | Meets the calibrated bar (AgentDojo, InjecAgent, Agent Security Bench) |
| Inspection unit costs | Published |

---

## Phase 4 — Modes, Memory, and Vault

**Months 13–16** | Capabilities: 6, 10, 12, 13

Full enforcement mode coverage and the memory guard — TatarusGate reaches agents wherever they run.

### Delivers

- Boundary sidecar, with its three conditions tested on each supported CNI, and the devcontainer proxy
- Middleware adapters for LangGraph and the OpenAI Agents SDK
- Tool hooks for Claude Code and Codex CLI, with the offline workstation profile
- Memory guard with owner scopes and trust partitions, in its own database
- Skill scanning, pinning, and check-at-load
- Native Token Vault
- Image inspection through OCR, with a vision-language judge as an opt-in adapter
- Qualification of Envoy Gateway, Agent Router, and Istio ambient
- Cross-region replica and the first regional failover

### Exit Gate

| Criterion | Target |
|-----------|--------|
| Coverage reconciliation | Hook and sidecar traffic reconciles with gateway traffic |
| Memory partitions | Hold under adversarial attack |
| Errors deny | In all four enforcement modes |
| Regional failover | Meets recovery targets |

---

## Phase 5 — Governance, MNPI, and the Full Matrix

**Months 17–20** | Capabilities: 3, 6, 7, 12 | **Release 2**

Closed-loop supply-chain governance and financial-services controls — the full capability set.

### Delivers

- AgentBOM compilation and verification, in audit mode then enforcing
- Inventory and findings loop with the discovery scanner, under the automation budget
- MNPI barriers, silent watch list with its store lifecycle, and the processing-domain matrix
- Remaining middleware adapters and hook translators
- Audio and video conversion
- Erasure orchestrator
- FIPS build (AWS-LC module, separate binary)
- Four-week soak, game days, and an outside red team

### Exit Gate

| Criterion | Target |
|-----------|--------|
| Unsigned/altered AgentBOM | Never reaches configuration |
| Image with wrong-source provenance | Refused at admission |
| Unapproved agent in the mesh | Found and held within automation budget |
| Incomplete scan | Holds and revokes nothing |
| FIPS regression pack | Passes |
| All 13 capabilities | Present |

---

## What Each Release Does NOT Enforce

Knowing what a release lacks matters as much as knowing what it delivers.

### Release 1a (after Phase 3a)

Release 1a is one qualified path ([ADR 0027](adr/0027-release-1a-is-one-qualified-path.md)): one cluster, one trust domain, stock Envoy, buffered MCP `tools/call`, and a first-party connector with one internal read and one reversible write. What it promises is the [release contract](release-contract.md).

- **No content inspection.** No classifiers, no spotlighting, no deep path
- **No PII/secret detection or redaction.** Policy should limit external model routes to data the organisation already accepts sending
- **No taint tracking beyond the static floor.** An agent whose tools combine a sensitive source, an external sink, and a Zone 3 source needs approval on its sinks for every tree
- **Gateway mode only, on stock Envoy.** The agentgateway fork is experimental until the path is qualified; no streaming, no arbitrary or provider-hosted tools, no sidecar, middleware, or hook enforcement
- **No partition mode.** A write is refused once the node has lost its heartbeat for 5 seconds, with no override
- **Restore-based recovery only.** No cross-region failover; a lost region is recovered by restore

### Release 1b (after Phase 3b)

- **Gateway traffic only, text only.** No sidecar, middleware, or tool-hook mode
- **No memory guard.** Memory entries carry no zone; reads from a memory server are Zone 3
- **No native Token Vault.** Third-party credentials stay in the customer's existing vault via adapters
- **No skill scanning.** Skills are not checked at load
- **Images, audio, and video** are denied on high-impact and tainted paths; they taint the tree elsewhere

### Until Release 2

- **No verified AgentBOM.** Registry entries and pins are approved by two-person review without a signed AgentBOM. SPIRE registrations take the image digest from that entry
- **No MNPI controls.** No information barriers, no processing domains; the deep path runs in one domain only
- **No high-impact tools without operation templates.** Such tools are not admitted until Release 2 provides the verified AgentBOM they require

---

## Adopting TatarusGate in a Deployment

The product phases order what ships. A deployment has its own order — each step waits for the one before it.

| Step | What Runs | Moves On When |
|------|-----------|---------------|
| **1** | One first-party, read-only route on one data plane, with one identity provider and one processing domain | Acceptance tests pass in the deployment, kill drill meets its figure, every receipt reconciles |
| **2** | Additive writes to internal records | Two weeks pass with no unexplained reconciliation mismatch and no unknown outcome left unresolved |
| **3** | High-impact actions with approval, on routes named one at a time | A four-week soak, an approval drill for every approver group, and every runbook executed once in the deployment |
| **4** | Partner routes, hosted tools, memory, and cooperative modes | Each qualified on its own; the deployment's security owner accepts its residual risk in writing |

A deployment that handles regulated data does not pass Step 1 before Release 2 — the information barriers and processing-domain matrix arrive with that release.

---

## Timeline and Estimates

| Source | Scope | Estimate |
|--------|-------|----------|
| Three earlier independent reviews | A reduced first version | 26–40 weeks, 8–10 engineers |
| The same reviews | The base gateway | 15–18 months |
| Baseline and revision B | First release, then all 13 capabilities | ~Month 9, then ~Month 17 |
| Revision A (adopted) | Release 1a → 1b → 2 | ~Months 9, 12, 20 |
| **This plan, after review remediations** | **The same three releases** | **Re-estimated at the Phase 0 exit** |

The last row is deliberate. Reviews added work that no estimate has sized: the Approval Verifier, global revocation tier, node-signed state, key ceremonies, hold mode, the second builder, drills, dispatch intents, operation templates, and the partner signature profile.

**Two rules apply if the estimate does not fit:**

1. A date moves, or a whole capability moves to a later release. No release ships a control half-enforced.
2. Some things are never traded for a date:
   - The kill switch and its drill
   - Signed receipts and the Receipt WAL
   - Approval display integrity
   - Key custody
   - Release-pipeline controls
   - The rule that errors deny

**What moves first** (in order): qualification of Istio ambient / Envoy Gateway / Agent Router; adapters and hook translators beyond the first two of each; audio and video; image inspection; vault adapters beyond the first customer's.

### Team Shape

Three tracks, 12–14 engineers:

- **Data plane and enforcement** — the fork, Envoy integration, sidecars, middleware, hooks
- **Trust services and policy** — Token Service, delegation, Cedar engine, approval, registry
- **Inspection, audit, and governance** — fast path, deep path, receipts, AgentBOMs, scanner integration

---

*See [Architecture](architecture.md) for the full system design and [Security Model](security-model.md) for the threat analysis behind these choices.*
