# Phase 2 — Policy, Registry, and the Second Data Plane

**Phase Target:** Months 5–6 (target until Phase 0 re-estimation record closes, `RMP-006`)  
**Capabilities:** 4 (Policy rules for high-impact actions), 10 (RFC 8693 on-behalf-of, OAuth 2.1 and OIDC), 11 (Envoy and agentgateway) (`RMP-061`)  
**Specification Reference:** [`docs/traceability/requirements/23-roadmap.yaml`](traceability/requirements/23-roadmap.yaml) (`RMP-048`–`RMP-067`)

This document records the Phase 2 architecture, implemented libraries and controls, honest qualification boundary (distinguishing library-level unit/property/differential evidence from open live-rig and deployment exit gates), the Phase 2 fork-vs-upstream decision record (`RMP-060`), and the deterministic-path unit-cost methodology (`RMP-067`).

---

## 1. Delivered Components & Traceability Matrix

| Roadmap ID | Deliverable | Primary Crate / Package | Qualification Scope (Honest Status) |
| --- | --- | --- | --- |
| `RMP-048` | Engine with platform floor, Cedar & JSON team rules, restrict-only OPA advisor, typed values, errors deny | `crates/tatarus-policy`, `crates/tatarus-schema`, `crates/tatarus-engine` | Library + conformance & `proptest` suites verified in CI; live sidecar OPA transport & deployed service remain deployment integration. |
| `RMP-049` | Publish-time proofs built on the Engine's own evaluation code (`tatarus-policy::evaluate`) | `crates/tatarus-pap`, `crates/tatarusctl` | Proofs 1–3 + lint + `tatarusctl policy {rollback, verify}` verified in CI; live cluster rollout pipeline remains deployment integration. |
| `RMP-050` | High-impact action classes (`code_execution`, `financial_transaction`, `production_filesystem`, `production_database`, `external_sink`) | `crates/tatarus-core`, `crates/tatarus-registry`, `crates/tatarus-engine` | Recorded verbatim on `EngineDecisionRecord` across all five high-impact classes; signed WAL persistence wires at integration. |
| `RMP-051` | Registry (`rfc8785-jcs-v2` pins, two-reviewer grants, SPIRE image-digest registrations, `remote_saas_mcp` track, gradual review expiry) | `crates/tatarus-registry`, `controller/pkg/reconcile` | Library & Go stdlib off-path reconciler verified (`-race`, zero third-party Go deps); live Kubernetes CRD/SPIRE controller wiring remains deployment integration. |
| `RMP-052` | PAP with signed bundles, shadow evaluation, canary rollout & auto-rollback | `crates/tatarus-pap`, `controller/pkg/reconcile`, `reference/` | Two-signer DSSE bundles, sanitized shadow diff, float-free bps canary rollback, and reference shadow replay verified in CI. |
| `RMP-053` | Identity-keyed multi-tenant budgets | `crates/tatarus-engine` (`BudgetLedger`) | Per-`(tenant, subject, optional pod)` caps, HTTP `429` + `Retry-After`, 200-call `Txn` cap, stream cut, Gate 8 settlement, Valkey outage per-node floor shares, and asymmetric node vs Token-Service signing verified in CI. |
| `RMP-054` | Unmodified Envoy 1.40+ `ext_authz` + `ext_proc` servers with Gate 7 token exchange | `crates/tatarus-envoy` | Envoy 1.40+ fail-closed config/stream auditor, `ext_authz`, `ext_proc` Gate 7 token exchange & Gate 8 response mediation verified in CI; live Envoy gRPC transport remains deployment integration. |
| `RMP-055` | Partner-route cryptographic message signatures & SSRF-hardened pinned-origin egress | `crates/tatarus-egress` | Domain-separated Ed25519/ES256 signing & transcript-digest anti-replay verification, pinned-origin credential injection (immune to break-glass widening), baggage stripping, and IPv4/IPv6/NAT64 SSRF blocking verified in CI. |
| `RMP-056` | Differential replay across data planes (fork vs unmodified Envoy) | `crates/tatarus-envoy/tests/differential_replay.rs` | 13-scenario cross-data-plane conformance matrix (including receipt-debt parity) verified in CI. |
| `RMP-057` | Relationship store (OpenFGA/ReBAC) adapter | `crates/tatarus-relationship` | 50 ms deadline, `503` + `Retry-After` fail-closed outage, `Effect::ReadOnly` `<= 5 s` outage cache, cycle/depth/node-bounded evaluator, and conjunction with `TaskScope` verified in CI. |
| `RMP-058` | External vault adapters & egress credential broker | `crates/tatarus-vault` | Pluggable external vault port (HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault), `Zeroize` + redacted `Debug`, direct-agent-read refusal, 250 ms deadline, `503` tool outage, and single 60 s model-route outage lease verified in CI. |
| `RMP-059` | Enterprise global revocation tier & two-person partition mode | `crates/tatarus-revocation-global` | `>= 3`-region quorum tier, zero-loss/zero-restore whole-region survival, local-only vs global-committed operator receipts, break-glass immutability (`OPS-026`), and two-person signed partition mode (`OBS-161`) verified in CI. |
| `RMP-060` | Decision on moving back to unmodified upstream | [`docs/adr/0026-phase2-fork-retention.md`](adr/0026-phase2-fork-retention.md) | Recorded decision: retain thin fork (`<= 20` paths, weekly rebase) while upstream hook PRs and V21 licence remediation remain open; re-evaluate before Release 1a. |

---

## 2. Phase 2 Exit Gate Status (`RMP-062`–`RMP-067`)

Per Coordination Merge Ledger rule 5, no release gate is marked closed until measured on its required rig/environment:

| Exit Gate | Requirement | Target | Current Verified Evidence | Remaining Closure Requirement |
| --- | --- | --- | --- | --- |
| `RMP-062` | Policy evaluation latency | `< 100 µs` | `tatarus-engine` instruments Cedar evaluation microseconds and asserts `p50 < 100 µs` in `--release` builds; dedicated `tatarus-policy` input-construction benchmark in progress. | Measure and archive percentiles on the 8-vCPU reference rig with the full production policy set. |
| `RMP-063` | Changed tool definition caught | Pin mismatch refused | `tatarus-registry` (`rfc8785-jcs-v2`), `tatarus-mcp`, and `tatarus-pep` tests reject any mutated description, schema, or unsupported member (`ADR-0019`). | End-to-end live MCP server mutation drill on deployed gateway. |
| `RMP-064` | Conformance matrix on fork & plain Envoy | Both rows pass | `tatarus-envoy::differential_replay` executes identical 13-scenario matrix against `tatarus-pep` and `tatarus-envoy` in CI. | Live traffic replay against deployed `agentgateway` fork and Envoy 1.40+ containers. |
| `RMP-065` | Cross-cluster kill propagation | `<= 5 s` | `tatarus-revocation-global` enforces the 5,000 ms ceiling and 60 s rolling 30-day drill percentiles in unit/property tests. | Measured propagation across live 3-region Kubernetes clusters. |
| `RMP-066` | Cedar scenarios run in CI | Passing on every PR | `tatarus-policy` decision tables, JSON rule compiler tests, and property invariants run in `Verified CI` (`Rust` lane) on every PR. | **Met in CI** (keep green as floor/team corpus grows). |
| `RMP-067` | Deterministic path unit costs published | Published with method | Methodology, component breakdown, and cost-model formulas published in Section 3 below. | Populate measured per-call CPU/network/storage figures from the 8-vCPU reference rig before Phase 2 release sign-off. |

---

## 3. Deterministic Path Unit Costs & Measurement Methodology (`RMP-067`)

The Phase 2 deterministic path (Gates 1–5 + Gate 7 token mint + Gate 8 settlement, without ML fast/deep inspection) is designed so every security decision runs deterministically in CPU/memory with bounded I/O.

### 3.1 Per-Call Work Breakdown (Deterministic Path)

| Stage | Operations Performed | External Network Hops | Latency Budget (`docs/ci-gates.md` / Spec) |
| --- | --- | --- | --- |
| Gate 1 (AuthN) | mTLS 1.3 peer SVID verification (`tatarus-net`) | 0 (in-process) | Included in `< 1 ms` p99 (Gates 1–3) |
| Gate 2 (Token & Revocation) | JWS Ed25519/ES256 verification + local in-memory revocation replica & freshness check (`tatarus-revocation`) | 0 (local replica) | Included in `< 1 ms` p99 (Gates 1–3) |
| Gate 3 (Admit & Route Rules) | Bulkhead, rate limit, identity-keyed budget reservation (`tatarus-engine` / Valkey security) | 0–1 (Valkey security `<= 10 ms` deadline, or 0 in local share fallback) | Included in `< 1 ms` p99 warm |
| Gate 4 (Schema & Typed Projection) | RFC 8785 canonical JSON parse (`tatarus-canon`) + strict schema validation & decimal projection (`tatarus-schema`) | 0 (in-process) | Sub-millisecond (bounded `O(V * N)`) |
| Gate 5 (Policy & Optional Checks) | Cedar floor + team evaluation (`tatarus-policy`), optional restrict-only OPA advisor (`<= 5 ms` local / `<= 50 ms` remote), optional OpenFGA check (`<= 50 ms`) | 0 (Cedar only), +1 if OPA advisor enabled, +1 if ReBAC enabled | Cedar `< 100 µs` (`RMP-062`); Gates 1–5 `< 5 ms` p99 without ReBAC/inspection |
| Gate 7 (Dispatch & Token Mint) | High-impact Receipt WAL intent (`<= 15 ms` deadline) + Token Service RFC 8693 exchange + optional external vault lookup (`<= 250 ms` deadline) | 1 (Token Service; +1 WAL quorum if high-impact; +1 vault if third-party credential) | Model/read-only total added budget `~20 ms` (`DEP-281`); high-impact WAL `+5 ms` p99 |
| Gate 8 (Settle & Record) | Exact usage settlement (`MED-167`), response scrubbing, signed receipt append to local spool / WAL outcome | 0 (local spool) or 1 (async ledger flush) | Non-blocking on read-only; synchronous outcome on high-impact |

### 3.2 Cost-Model Formulas (Reference Rig Reporting Format)

When the 8-vCPU reference rig (`10,000 req/s`, `2 KiB` bodies, warm caches, pinned Rust `1.100.0` `--release`) executes the Phase 2 benchmark suite, unit costs are published per 1,000,000 governed calls in three buckets:

1. **Compute (`CPU-seconds / 1M calls`)**:
   - Measured via `cargo test --release` microbenchmarks + `perf stat` / cgroup CPU accounting on the reference rig for:
     - `C_read_only`: Gates 1–5 (Cedar only, no ReBAC, no vault, no WAL intent).
     - `C_governed_tool`: Gates 1–5 + Token Service mint + local receipt spool.
     - `C_high_impact`: Gates 1–5 + Token Service atomic PostgreSQL mint (`tatarus-state-store`) + synchronous Receipt WAL intent & outcome (`tatarus-wal`).
2. **State & Storage (`bytes / 1M calls`)**:
   - Signed canonical receipt size (`~600–1,200 bytes` compressed in object-lock storage) + Receipt WAL intent/outcome pair (`~1.5 KiB` per high-impact call) + PostgreSQL mint row updates (`0` new rows on counter update; 1 row per unique consumed approval ticket).
3. **Egress & Sidecar RPCs (`calls / 1M governed calls`)**:
   - `0` external vault calls on uncredentialed routes (`ARCH-179`); `0` ReBAC calls on routes without record-level checks (`ARCH-183`, `LIFE-051`); `0` OPA advisor calls on Cedar `Deny` (`POL-043`).

> **Open Measurement Gate:** Exact numeric CPU-seconds and USD/1M-call figures remain open until collected on the dedicated 8-vCPU reference rig and archived alongside hardware specs, compiler/OS versions, policy bundle size, and p50/p95/p99 latency distributions (`docs/ci-gates.md`).
