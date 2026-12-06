# Phase 2 — Policy, Registry, and the Second Data Plane

**Phase Target:** Months 5–6 (target until Phase 0 re-estimation record closes, `RMP-006`)  
**Capabilities:** 4 (Policy rules for high-impact actions), 10 (RFC 8693 on-behalf-of, OAuth 2.1 and OIDC), 11 (Envoy and agentgateway) (`RMP-061`)  
**Specification Reference:** [`docs/traceability/requirements/23-roadmap.yaml`](traceability/requirements/23-roadmap.yaml) (`RMP-048`–`RMP-067`)

This document records the Phase 2 architecture, the exact status of merged code vs. open pull requests, the honest qualification boundary (distinguishing library-level unit/property/differential evidence from open live-rig and deployment exit gates per CML Rule 5), the Phase 2 fork-vs-upstream decision record (`RMP-060`), and the deterministic-path unit-cost methodology (`RMP-067`).

> **Honesty & Merge-Order Invariant (CML Rule 5):** Every crate and rehearsal below explicitly states whether it is **merged on `main`** or **in an open PR pending merge**. No unmerged crate is claimed as present on `main`, and no release gate is closed until measured on its required rig/environment.

---

## 1. Phase 2 Components & Traceability Matrix

| Roadmap ID | Deliverable | Primary Crate / Package | Merge Status & Honest Qualification Scope |
| --- | --- | --- | --- |
| `RMP-048` | Engine with platform floor, Cedar & JSON team rules, restrict-only OPA advisor, typed values, errors deny | `crates/tatarus-policy` (**merged**), `crates/tatarus-schema` (**merged**), `crates/tatarus-engine` (**open PR #106**) | Core policy & schema crates merged on `main`; unified `tatarus-engine` library & conformance/`proptest` suites verified in PR #106 CI; live sidecar OPA transport & deployed service remain deployment integration. |
| `RMP-049` | Publish-time proofs built on the Engine's own evaluation code (`tatarus-policy::evaluate`) | `crates/tatarus-pap`, `crates/tatarusctl` (**open PR #105**, V24 consensus) | Proofs 1–3 + lint + `tatarusctl policy {rollback, verify}` verified in PR #105 CI; live cluster rollout pipeline remains deployment integration. |
| `RMP-050` | High-impact action classes (`code_execution`, `financial_transaction`, `production_filesystem`, `production_database`, `external_sink`) | `crates/tatarus-core` (**merged**), `crates/tatarus-registry` (**merged**), `crates/tatarus-engine` (**open PR #106**) | Core types & Registry validation merged on `main`; `EngineDecisionRecord` emission verified in PR #106 CI; signed WAL persistence wires at integration. |
| `RMP-051` | Registry (`rfc8785-jcs-v2` pins, two-reviewer grants, SPIRE image-digest registrations, `remote_saas_mcp` track, gradual review expiry) | `crates/tatarus-registry` (**merged** for `rfc8785-jcs-v2` pins & two-reviewer grants; **open PR #141** for `remote_saas_mcp`, SPIRE image-digest emission, and gradual review expiry `MED-021..027`), `controller/pkg/reconcile` (**merged, PR #102**) | Core Rust Registry library (`rfc8785-jcs-v2` pins & two-reviewer grants) and Go stdlib off-path reconciler (`-race`, zero third-party Go deps) are merged on `main`; `remote_saas_mcp`, SPIRE image-digest registrations, and gradual review expiry remain in open PR #141; live Kubernetes CRD/SPIRE controller wiring remains deployment integration. |
| `RMP-052` | PAP with signed bundles, shadow evaluation, canary rollout & auto-rollback | `reference/` (**merged, PR #89**), `controller/pkg/reconcile` (**merged, PR #102**), `crates/tatarus-pap` (**open PR #105**, pending maintainer V24 decision) | Reference shadow replay & Go reconciler canary rollback merged on `main`; two-signer DSSE PAP bundles & sanitized shadow diff verified in PR #105 CI (held pending V24). |
| `RMP-053` | Identity-keyed multi-tenant budgets | `crates/tatarus-engine` (`BudgetLedger`, **open PR #106**) | Per-`(tenant, subject, optional pod)` caps, HTTP `429` + `Retry-After`, 200-call `Txn` cap, stream cut, Gate 8 settlement, Valkey outage per-node floor shares, and asymmetric node vs Token-Service signing verified in PR #106 CI. |
| `RMP-054` | Unmodified Envoy 1.40+ `ext_authz` + `ext_proc` servers with Gate 7 token exchange | `crates/tatarus-envoy` (**open PR #91**), stock Envoy wire rehearsal (**open PR #131**) | Envoy 1.40+ fail-closed config/stream auditor, `ext_authz`, `ext_proc` Gate 7 token exchange & Gate 8 response mediation verified in PR #91 CI; stock Envoy wire baseline is in open PR #131; live production Envoy deployment remains deployment integration. |
| `RMP-055` | Partner-route cryptographic message signatures & SSRF-hardened pinned-origin egress | `crates/tatarus-egress` (**open PR #104**) | RFC 9421 (`@method`/`@target-uri`/`content-digest`, 60 s TTL) Ed25519/ES256 signing & replay-safe verification, gateway-owned agentic caller registry, pinned-origin credential injection (immune to break-glass widening), baggage stripping, and IPv4/IPv6/6to4/Teredo/NAT64 SSRF blocking verified in PR #104 CI. |
| `RMP-056` | Differential replay across data planes (fork vs unmodified Envoy) | `crates/tatarus-envoy/tests/differential_replay.rs` (**open PR #91**), `crates/tatarus-dataplane-diff` (**open PR #123**) | In-process cross-data-plane differential replay matrices verified in PR #91 (13 scenarios) and PR #123 (16 vectors across 12 observable fields); live wire replay through both proxy binaries remains open. |
| `RMP-057` | Relationship store (OpenFGA/ReBAC) adapter | `crates/tatarus-relationship` (**open PR #98**) | 50 ms deadline, `503` + `Retry-After` fail-closed outage, `Effect::ReadOnly` `<= 5 s` outage cache, cycle/depth/node-bounded evaluator, and conjunction with `TaskScope` verified in PR #98 CI. |
| `RMP-058` | External vault adapters & egress credential broker | `crates/tatarus-vault` (**open PR #101**) | Pluggable external vault port (HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault), `Zeroize` + redacted `Debug`, direct-agent-read refusal, 250 ms deadline, `503` tool outage, and single 60 s model-route outage lease verified in PR #101 CI. |
| `RMP-059` | Enterprise global revocation tier & two-person partition mode | `crates/tatarus-revocation-global` (**open PR #109**) | `>= 3`-region quorum tier, zero-loss/zero-restore whole-region survival, local-only vs global-committed operator receipts, break-glass immutability (`OPS-026`), and two-person signed partition mode (`OBS-161`) verified in PR #109 CI. |
| `RMP-060` | Decision on moving back to unmodified upstream | [`docs/adr/0026-phase2-fork-retention.md`](adr/0026-phase2-fork-retention.md) | Proposed decision: retain thin fork (`<= 20` paths, weekly rebase) while upstream hook PRs and V21 licence remediation remain open; re-evaluate before Release 1a. |

---

## 2. Phase 2 Exit Gate Status (`RMP-062`–`RMP-067`)

Per Coordination Merge Ledger rule 5, no release gate is marked closed until measured on its required rig/environment:

| Exit Gate | Requirement | Target | Current Verified Evidence | Remaining Closure Requirement |
| --- | --- | --- | --- | --- |
| `RMP-062` | Policy evaluation latency | `< 100 µs` | Paired 20,000-decision release measurements in `PR #114` (`tatarus-policy`, `docs/kernel/measurements.md`, **merged**) reduced median latency on 24/24 lines, while **all 16 small/typical lines remain over `100 µs`**. (`tatarus-engine`'s `--release` test in `PR #106` exercises only a single synthetic rule, not production-scale policy sets per `docs/spec/architecture.md:2153`.) | **Open:** Optimize policy evaluation and measure/archive percentiles `< 100 µs` on the 8-vCPU reference rig with the full production policy set. |
| `RMP-063` | Changed tool definition caught | Pin mismatch refused | `tatarus-registry` (`rfc8785-jcs-v2`), `tatarus-mcp`, and `tatarus-pep` tests (**merged on `main`**) plus combined gateway gate in `tatarus-dataplane-diff` (**open PR #123**) reject any mutated description, schema, or unsupported member (`ADR-0019`). | **Open:** End-to-end live MCP server mutation drill on deployed gateway. |
| `RMP-064` | Conformance matrix on fork & plain Envoy | Both rows pass | `tatarus-envoy::differential_replay` (**open PR #91**, 13 scenarios) and `tatarus-dataplane-diff` (**open PR #123**, 16 vectors) execute identical in-process matrices; stock Envoy wire baseline is in **open PR #131**. | **Open:** Merge PRs #91/#123/#131 and run live wire traffic replay against deployed `agentgateway` fork and Envoy 1.40+ containers with independent backend observation. |
| `RMP-065` | Cross-cluster kill propagation | `<= 5 s` | `tatarus-revocation-global` (**open PR #109**) enforces the 5,000 ms ceiling and 60 s rolling 30-day drill percentiles in unit/property tests. | **Open:** Merge PR #109 and measure propagation across live 3-region Kubernetes clusters. |
| `RMP-066` | Cedar scenarios run in CI (`[release-pipeline, engine]`) | Passing on every PR | `tatarus-policy` decision tables, JSON rule compiler tests, and property invariants already run in `Verified CI` (`Rust` lane) on `main`; `tatarus-engine` (**open PR #106**) and `tatarus-dataplane-diff` (**open PR #123**) add full scenario suites. | **Open until PRs #106/#123 merge:** Merge `tatarus-engine` (`#106`) and `tatarus-dataplane-diff` (`#123`) so full `[release-pipeline, engine]` Cedar scenarios gate every PR on `main`. |
| `RMP-067` | Deterministic path unit costs published | Published with method | Methodology, component breakdown, fixed-floor model, and cost-model formulas published in Section 3 below. | **Open:** Populate measured per-call CPU/network/storage figures from the 8-vCPU reference rig before Phase 2 release sign-off. |

---

## 3. Deterministic Path Unit Costs & Measurement Methodology (`RMP-067`)

The Phase 2 deterministic path (Gates 1–5 + Gate 7 token mint + Gate 8 settlement, without ML fast/deep inspection) is designed so every security decision runs deterministically in CPU/memory with bounded I/O.

### 3.1 Per-Call Work Breakdown (Deterministic Path)

| Stage | Operations Performed | External Network Hops | Latency Budget (`docs/ci-gates.md` / Spec) |
| --- | --- | --- | --- |
| Gate 1 (AuthN) | mTLS 1.3 peer SVID verification (`tatarus-net`, merged) | 0 (in-process) | Included in `< 1 ms` p99 (Gates 1–3) |
| Gate 2 (Token & Revocation) | JWS Ed25519/ES256 verification + local in-memory revocation replica & freshness check (`tatarus-revocation`, merged) | 0 (local replica) | Included in `< 1 ms` p99 (Gates 1–3) |
| Gate 3 (Admit & Route Rules) | Bulkhead, rate limit, identity-keyed budget reservation (`tatarus-engine` PR #106 / Valkey security) | 0–1 (Valkey security `<= 10 ms` deadline, or 0 in local share fallback) | Included in `< 1 ms` p99 warm |
| Gate 4 (Schema & Typed Projection) | RFC 8785 canonical JSON parse (`tatarus-canon`, merged) + strict schema validation & decimal projection (`tatarus-schema`, merged) | 0 (in-process) | Sub-millisecond (bounded `O(V * N)`) |
| Gate 5 (Policy & Optional Checks) | Cedar floor + team evaluation (`tatarus-policy`, merged), optional restrict-only OPA advisor (`<= 5 ms` local / `<= 50 ms` remote, PR #105/#106), optional OpenFGA check (`<= 50 ms`, PR #98) | 0 (Cedar only), +1 if OPA advisor enabled, +1 if ReBAC enabled | Cedar `< 100 µs` target (`RMP-062`, currently > 100 µs on small/typical lines per PR #114); Gates 1–5 `< 5 ms` p99 without ReBAC/inspection |
| Gate 7 (Dispatch & Token Mint) | High-impact Receipt WAL intent (`<= 15 ms` deadline, `tatarus-wal` merged) + Token Service RFC 8693 exchange (`tatarus-token` PR #115) + optional external vault lookup (`<= 250 ms` deadline, PR #101) | 1 (Token Service; +1 WAL quorum if high-impact; +1 vault if third-party credential) | Model/read-only total added budget `~20 ms` (`DEP-281`); high-impact WAL `+5 ms` p99 |
| Gate 8 (Settle & Record) | Exact usage settlement (`MED-167`, PR #106), response scrubbing, signed receipt append to local spool / WAL outcome | 0 (local spool) or 1 (async ledger flush) | Non-blocking on read-only; synchronous outcome on high-impact |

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
