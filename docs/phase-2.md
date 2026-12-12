# Phase 2 — Policy, Registry, and the Second Data Plane

**Phase Target:** Months 5–6 (target until Phase 0 re-estimation record closes, `RMP-006`)  
**Capabilities:** 4 (Policy rules for high-impact actions), 10 (RFC 8693 on-behalf-of, OAuth 2.1 and OIDC), 11 (Envoy and agentgateway) (`RMP-061`)  
**Specification Reference:** [`docs/traceability/requirements/23-roadmap.yaml`](traceability/requirements/23-roadmap.yaml) (`RMP-048`–`RMP-067`)

This document records the Phase 2 architecture, the exact status of merged code vs. open pull requests, the honest qualification boundary (distinguishing library-level unit/property/differential evidence from open live-rig and deployment exit gates per CML Rule 5), the Phase 2 fork-vs-upstream decision record (`RMP-060`), and the deterministic-path unit-cost methodology (`RMP-067`).

> **Honesty & Merge-Order Invariant (CML Rule 5):** Every crate and rehearsal below explicitly states whether it is **merged on `main`** or **in an open PR pending merge**. No unmerged crate is claimed as present on `main`, and no release gate is closed until measured on its required rig/environment.

---

## 1. Phase 2 Components & Traceability Matrix

> **Snapshot (`main@202b2b2`):** All **13 Phase 2 deliverables** — including finalized Round 13 decisions **V21** (`#150` at `0fdda1d`), **V24** (`#105` at `93419c1`, superseded `#96` closed), **V25** (`#115` at `d203e08` + `#118` at `fd556a2`), and **V26** (`#116` at `603ca80`) — are **merged on `main`** (**342 requirements with traceability evidence**; no Phase 2 vote holds remain open). Only live-rig/cluster deployment exit gates and the reference-rig reading of Cedar latency against `<= 600 µs` ([ADR 0028](adr/0028-policy-evaluation-target.md)) remain open.

| Roadmap ID | Deliverable | Primary Crate / Package | Merge Status & Honest Qualification Scope |
| --- | --- | --- | --- |
| `RMP-048` | Engine with platform floor, Cedar & JSON team rules, restrict-only OPA advisor, typed values, errors deny | `crates/tatarus-policy` (**merged**), `crates/tatarus-schema` (**merged**), `crates/tatarus-engine` (**merged, PR #106 at `b61457a6`**) | Core policy, schema, and unified `tatarus-engine` library & conformance/`proptest` suites are merged on `main`; live sidecar OPA transport & deployed service remain deployment integration. |
| `RMP-049` | Publish-time proofs built on the Engine's own evaluation code (`tatarus-policy::evaluate`) | `crates/tatarus-pap`, `crates/tatarusctl` (**merged, Round 13 V24 PR #105 at `93419c1`**; superseded `#96` closed) | Proofs 1–3 + lint + `tatarusctl policy {rollback, verify}` are merged and passing in CI on `main`; live cluster rollout pipeline remains deployment integration. |
| `RMP-050` | High-impact action classes (`code_execution`, `financial_transaction`, `production_filesystem`, `production_database`, `external_sink`) | `crates/tatarus-core` (**merged**), `crates/tatarus-registry` (**merged**), `crates/tatarus-engine` (**merged, PR #106 at `b61457a6`**) | Core types, Registry validation, and `EngineDecisionRecord` emission are merged on `main`; signed WAL persistence wires at deployment integration. |
| `RMP-051` | Registry (`rfc8785-jcs-v2` pins, two-reviewer grants, SPIRE `k8s:container-image` digest registrations, `remote_saas_mcp` track, gradual review expiry) | `crates/tatarus-registry` (**merged**, incl. **PR #141 at `428f0188`** for `remote_saas_mcp`, SPIRE `k8s:container-image:<repo>@sha256:<hex>` emission, and gradual review expiry `MED-021..027`), `controller/pkg/reconcile` (**merged, PR #102**) | Full Rust Registry library (`rfc8785-jcs-v2` pins, two-reviewer grants, `remote_saas_mcp`, SPIRE container-image digest registrations, gradual review expiry) and Go stdlib off-path reconciler (`-race`, zero third-party Go deps) are merged on `main`; live Kubernetes CRD/SPIRE controller wiring remains deployment integration. |
| `RMP-052` | PAP with signed bundles, shadow evaluation, canary rollout & auto-rollback | `reference/` (**merged, PR #89**), `controller/pkg/reconcile` (**merged, PR #102**), `crates/tatarus-pap` (**merged, Round 13 V24 PR #105 at `93419c1`**) | Reference shadow replay, Go reconciler canary rollback, and two-signer DSSE PAP bundles with durable `VersionGuard` & sanitized shadow diff are merged on `main`; live cluster rollout integration remains deployment work. |
| `RMP-053` | Identity-keyed multi-tenant budgets | `crates/tatarus-engine` (`BudgetLedger`, **merged, PR #106 at `b61457a6`**) | Per-`(tenant, subject, optional pod)` caps, HTTP `429` + `Retry-After`, 200-call `Txn` cap, stream cut, Gate 8 settlement, Valkey outage per-node floor shares, and asymmetric node vs Token-Service signing are merged on `main`; live Valkey/PostgreSQL storage adapters remain deployment integration. |
| `RMP-054` | Unmodified Envoy 1.40+ `ext_authz` + `ext_proc` servers with Gate 7 token exchange | `crates/tatarus-envoy` (**merged, PR #91 at `5427b595`**), stock Envoy 1.40.2 wire rehearsal (**merged, PR #131 at `3fd2c4e2`**) | Envoy 1.40+ fail-closed config/stream auditor, `ext_authz`, `ext_proc` Gate 7 token exchange & Gate 8 response mediation, and stock Envoy 1.40.2 mTLS/buffered-exchange wire rehearsal are merged on `main`; live production Envoy deployment remains deployment integration. |
| `RMP-055` | Partner-route cryptographic message signatures & SSRF-hardened pinned-origin egress | `crates/tatarus-egress` (**merged, PR #104 at `4e47fe72`**) | RFC 9421 (`@method`/`@target-uri`/`content-digest`, 60 s TTL) Ed25519/ES256 signing & replay-safe verification, gateway-owned agentic caller registry, pinned-origin credential injection (immune to break-glass widening), baggage stripping, and IPv4/IPv6/6to4/Teredo/NAT64 SSRF blocking are merged on `main`; live reverse-proxy & network policy wiring remain deployment integration. |
| `RMP-056` | Differential replay across data planes (fork vs unmodified Envoy) | `crates/tatarus-envoy/tests/differential_replay.rs` (**merged, PR #91 at `5427b595`**), `crates/tatarus-dataplane-diff` (**merged, PR #123 at `2e82f041`**) | In-process cross-data-plane differential replay matrices (`tatarus-envoy` 13 scenarios and `tatarus-dataplane-diff` 16 vectors across 12 observable fields) are merged on `main`; live paired wire replay through both deployed proxy containers remains open. |
| `RMP-057` | Relationship store (OpenFGA/ReBAC) adapter | `crates/tatarus-relationship` (**merged, PR #98 at `107fcc31`**) | 50 ms deadline, `503` + `Retry-After` fail-closed outage, `Effect::ReadOnly` `<= 5 s` outage cache, cycle/depth/node-bounded evaluator, and conjunction with `TaskScope` are merged on `main`; live OpenFGA transport remains deployment integration. |
| `RMP-058` | External vault adapters & egress credential broker | `crates/tatarus-vault` (**merged, PR #101 at `6cb3ded0`**; superseded Draft PR #100 closed) | Pluggable external vault port (HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault), `Zeroize` + redacted `Debug`, direct-agent-read refusal, 250 ms deadline, `503` tool outage, and single 60 s model-route outage lease are merged on `main`; live external vault SDK/HTTP adapters remain deployment integration. |
| `RMP-059` | Enterprise global revocation tier & two-person partition mode | `crates/tatarus-revocation-global` (**merged, PR #109 at `fc806d92`**) | `>= 3`-region quorum tier, zero-loss/zero-restore whole-region survival, local-only vs global-committed operator receipts, break-glass immutability (`OPS-026`), two-person signed partition mode (`OBS-161`), and freshness-graded admission (a cluster cut off from the tier follows the degradation ladder on the age of its last full sync, one that never synced admits nothing, and partition mode restores only trees that start in the cluster) are merged on `main`; live multi-region cluster transport remains deployment integration. |
| `RMP-060` | Decision on moving back to unmodified upstream | [`docs/adr/0026-phase2-fork-retention.md`](adr/0026-phase2-fork-retention.md) | **Accepted (`ADR 0026`):** retain thin fork (`19` paths `<= 20` budget, weekly rebase; V21 `MPL-2.0` replacements merged in PR `#150` at `0fdda1d`) while upstream hook PRs and remaining non-MPL binary-distribution licence items remain open; re-evaluate before Release 1a. |

---

## 2. Phase 2 Exit Gate Status (`RMP-062`–`RMP-067`)

Per Coordination Merge Ledger rule 5, no release gate is marked closed until measured on its required rig/environment:

| Exit Gate | Requirement | Target | Current Verified Evidence | Remaining Closure Requirement |
| --- | --- | --- | --- | --- |
| `RMP-062` | Policy evaluation latency | `<= 600 µs` ([ADR 0028](adr/0028-policy-evaluation-target.md); `< 100 µs` before 2026-12-10) | Paired 20,000-decision release measurements in `PR #114` (`tatarus-policy`, `docs/kernel/measurements.md`, **merged**) reduced median latency on 24/24 lines. Three shared-container runs on 2026-12-10 put **all 16 small/typical lines at or under `600 µs` at the 99th percentile**, the worst (typical bundle, refund held for approval) at 584.1, 534.2 and 484.1 µs; the large bundle reads 1.2 to 2.7 ms. (`tatarus-engine`'s `--release` test merged in `PR #106` at `b61457a6` exercises only a single synthetic rule, not production-scale policy sets per `docs/spec/architecture.md:2153`.) | **Open:** Measure and archive percentiles `<= 600 µs` on the 8-vCPU reference rig with the full production policy set. |
| `RMP-063` | Changed tool definition caught | Pin mismatch refused | `tatarus-registry` (`rfc8785-jcs-v2`), `tatarus-mcp`, `tatarus-pep`, and combined gateway pin-mismatch gate in `tatarus-dataplane-diff` (**merged, PR #123 at `2e82f041`**) reject any mutated description, schema, or unsupported member (`ADR-0019`) on `main`. | **Open:** End-to-end live MCP server mutation drill on deployed gateway. |
| `RMP-064` | Conformance matrix on fork & plain Envoy | Both rows pass | `tatarus-envoy::differential_replay` (**merged, PR #91 at `5427b595`**, 13 scenarios), `tatarus-dataplane-diff` (**merged, PR #123 at `2e82f041`**, 16 vectors), and stock Envoy 1.40.2 wire baseline (**merged, PR #131 at `3fd2c4e2`**) are merged and passing in CI on `main`. | **Open:** Run paired live wire traffic replay against deployed `agentgateway` fork and Envoy 1.40+ containers with independent backend observation. |
| `RMP-065` | Cross-cluster kill propagation | `<= 5 s` | `tatarus-revocation-global` (**merged, PR #109 at `fc806d92`**) enforces the 5,000 ms ceiling and 60 s rolling 30-day drill percentiles in unit/property tests on `main`. | **Open:** Measure propagation across live 3-region Kubernetes clusters. |
| `RMP-066` | Cedar scenarios run in CI (`[release-pipeline, engine]`) | Passing on every PR | `tatarus-policy` decision tables/JSON compiler tests, `tatarus-engine` conformance suites (**merged, PR #106 at `b61457a6`**), `tatarus-pap` publish-time proof & rollback tests (**merged, PR #105 at `93419c1`**), and `tatarus-dataplane-diff` full Cedar CI scenarios (**merged, PR #123 at `2e82f041`**) run and pass in `Verified CI` (`Rust` lane) on every PR on `main`. | **CI gate active on `main`:** Full `[release-pipeline, engine]` Cedar scenario & PAP proof suites gate every PR; live cluster bundle rollout tests attach at deployment integration. |
| `RMP-067` | Deterministic path unit costs published | Published with method | Methodology, component breakdown, fixed-floor model, and cost-model formulas published in Section 3 below. | **Open:** Populate measured per-call CPU/network/storage figures from the 8-vCPU reference rig before Phase 2 release sign-off. |

---

## 3. Deterministic Path Unit Costs & Measurement Methodology (`RMP-067`)

The Phase 2 deterministic path (Gates 1–5 + Gate 7 token mint + Gate 8 settlement, without ML fast/deep inspection) is designed so every security decision runs deterministically in CPU/memory with bounded I/O.

See the [12 December local measurements](kernel/deterministic-cost-2026-12-12.md) for hook CPU, policy latency, receipt sizes and observed backend calls. The dedicated rig and full-path measurements remain open.

### 3.1 Per-Call Work Breakdown (Deterministic Path)

| Stage | Operations Performed | External Network Hops | Latency Budget (`docs/ci-gates.md` / Spec) |
| --- | --- | --- | --- |
| Gate 1 (AuthN) | mTLS 1.3 peer SVID verification (`tatarus-net`, merged) | 0 (in-process) | Included in `< 1 ms` p99 (Gates 1–3) |
| Gate 2 (Token & Revocation) | `at+jwt` (`ES256` per `tatarus-token` V25) / edge token verification + `Ed25519`-signed local in-memory revocation replica & heartbeat freshness check (`tatarus-revocation`, merged) | 0 (local replica) | Included in `< 1 ms` p99 (Gates 1–3) |
| Gate 3 (Admit & Route Rules) | Bulkhead, rate limit, identity-keyed budget reservation (`tatarus-engine`, merged PR #106 at `b61457a6` / Valkey security) | 0–1 (Valkey security `<= 10 ms` deadline, or 0 in local share fallback) | Included in `< 1 ms` p99 warm |
| Gate 4 (Schema & Typed Projection) | RFC 8785 canonical JSON parse (`tatarus-canon`, merged) + strict schema validation & decimal projection (`tatarus-schema`, merged) | 0 (in-process) | Sub-millisecond (bounded `O(V * N)`) |
| Gate 5 (Policy & Optional Checks) | Cedar floor + team evaluation (`tatarus-policy`, merged), optional restrict-only OPA advisor (`<= 5 ms` local / `<= 50 ms` remote; `tatarus-engine` merged PR #106, `tatarus-pap` merged PR #105 at `93419c1`), optional OpenFGA check (`<= 50 ms`, `tatarus-relationship` merged PR #98 at `107fcc31`) | 0 (Cedar only), +1 if OPA advisor enabled, +1 if ReBAC enabled | Cedar `<= 600 µs` target (`RMP-062`, ADR 0028; at or under it on small/typical lines on a shared container, not measured on the reference rig); Gates 1–5 `< 5 ms` p99 without ReBAC/inspection |
| Gate 7 (Dispatch & Token Mint) | High-impact Receipt WAL intent (`<= 15 ms` deadline, `tatarus-wal` merged) + Token Service RFC 8693 exchange (`tatarus-exchange-proof`, `tatarus-token` merged PR #115 at `d203e08`, `tatarus-token-service` merged PR #118 at `fd556a2`) + optional external vault lookup (`<= 250 ms` deadline, `tatarus-vault` merged PR #101 at `6cb3ded0`) | 1 (Token Service; +1 WAL quorum if high-impact; +1 vault if third-party credential) | Model/read-only total added budget `~20 ms` (`DEP-281`); high-impact WAL `+5 ms` p99 |
| Gate 8 (Settle & Record) | Exact usage settlement (`MED-167`, `tatarus-engine` merged PR #106 at `b61457a6`), response scrubbing, signed receipt append to local spool / WAL outcome | 0 (local spool) or 1 (async ledger flush) | Non-blocking on read-only; synchronous outcome on high-impact |

### 3.2 Cost-Model Formulas & Fixed Infrastructure Floors (`docs/spec/architecture.md:2158-2169`)

When the 8-vCPU reference rig (`10,000 req/s`, `2 KiB` bodies, warm caches, pinned Rust `1.100.0` `--release`) executes the Phase 2 benchmark suite, unit costs are published per 1,000,000 governed calls in four buckets (variable per-call costs plus mandatory fixed floors):

1. **Compute (`CPU-seconds / 1M calls`)**:
   - Measured via `cargo test --release` microbenchmarks (`tatarus-pep::cost`, `tatarus-policy::latency`) + `perf stat` / cgroup CPU accounting on the reference rig for:
     - `C_read_only`: Gates 1–5 (Cedar only, no ReBAC, no vault, no WAL intent).
     - `C_governed_tool`: Gates 1–5 + Token Service mint + local receipt spool.
     - `C_high_impact`: Gates 1–5 + Token Service atomic PostgreSQL mint (`tatarus-state-store`, merged PR #111) + synchronous Receipt WAL intent & outcome (`tatarus-wal`, merged).
2. **State & 400-Day Evidence Storage (`bytes / 1M calls` × 400-day retention)**:
   - Illustrative/unmeasured sizing estimates (to be replaced with reference-rig measurements): signed canonical receipt payload (`~600–1,200 bytes` compressed in object-lock storage, illustrative estimate) retained across the mandatory **400-day retention floor** (`docs/spec/architecture.md:2158-2169`), plus Receipt WAL intent/outcome pair (`~1.5 KiB` per high-impact call, illustrative estimate), plus PostgreSQL mint row updates (`0` new rows on counter update; 1 row per unique consumed approval ticket).
3. **Fixed Availability Floors (independent of request volume, `docs/spec/architecture.md:2158-2169`)**:
   - **3-replica Receipt WAL** across 3 availability zones (quorum `2 of 3`),
   - **3-zone encrypted PostgreSQL** for Token Service running totals & fenced failover (`RMP-041`),
   - **Separated Valkey instances** (security Valkey vs. volatile replay Valkey, `DEP-063`), and
   - **Dedicated KMS/HSM custody** for root keys (`RootKeyClass::*`).
4. **Egress & Sidecar RPCs (`calls / 1M governed calls`)**:
   - `0` external vault calls on uncredentialed routes (`ARCH-179`); `0` ReBAC calls on routes without record-level checks (`ARCH-183`, `LIFE-051`); `0` OPA advisor calls on Cedar `Deny` (`POL-043`).

> **Open Measurement Gate:** Exact numeric CPU-seconds, measured receipt/WAL byte sizes, and USD/1M-call figures (including the 400-day retention and 3-replica / 3-zone fixed floors) remain open until collected on the dedicated 8-vCPU reference rig and archived alongside hardware specs, compiler/OS versions, policy bundle size, and p50/p95/p99 latency distributions (`docs/ci-gates.md`).
