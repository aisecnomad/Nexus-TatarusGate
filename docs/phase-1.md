# Phase 1 — Identity and Evidence

Phase 1 delivers cryptographic workload identity, pod-bound short-lived delegation tokens, identity-provider termination signals, durable dispatch and receipt evidence, fenced failover state stores, and the Phase 1 exit security verification suite (`RMP-027` through `RMP-047`).

> **Honesty invariant:** This document strictly separates **(a) verified code merged on `main`**, **(b) verified libraries and test suites in open pull requests**, and **(c) live multi-zone / IdP / reference-rig operational exit gates** that require deployed infrastructure before Phase 1 can be declared closed.

---

## 1. Capabilities and Trust Boundaries (`RMP-044`)

Phase 1 advances **Capability 8 (Tamper-Evident Evidence & Forensics)**, **Capability 9 (Workload & Human Identity / Delegation)**, and **Capability 10 (Fail-Closed Revocation & State Integrity)**:

```mermaid
flowchart LR
  User["Human User / OIDC Session"] -->|"OAuth 2.1 + OIDC"| Edge["Edge Resource Server\n(tatarus-edge-auth)"]
  IdP["External IdP\n(Keycloak / Entra / Okta)"] -->|"SSF/CAEP + Back-Channel Logout\n(tatarus-idp-events)"| Rev["Revocation & Session Check\n(tatarus-idp-session)"]
  IdP -->|"RFC 7662 / Expiry"| Rev
  Edge -->|"mTLS 1.3 SPIFFE + Pod UID"| TS["Token Service\n(tatarus-token + tatarus-state-store)"]
  TS -->|"Fenced Atomic Mint\n(Epoch + Running Totals)"| DB[("3-Zone Encrypted DB\n+ Separate Security/Volatile Valkey")]
  TS -->|"ES256 at+jwt\n(cnf.x5t#S256 + pod_uid)"| PEP["Enforcement Point\n(tatarus-pep)"]
  PEP -->|"Durable DispatchIntent /\nOutcome"| WAL[("Receipt WAL\n(tatarus-wal)")]
  PEP -->|"Per-Node Ed25519 Receipts\n& RFC 6962 Checkpoints"| Ledger["Audit Ledger\n(tatarus-audit-ledger)"]
  WAL -->|"3-Way Completeness\nReconciliation"| Ledger
```

### Non-Negotiable Security Invariants Enforced in Phase 1
1. **Zero ambient credentials:** Every exchanged delegation token is short-lived (`<= 60 s`), single-audience (`aud`), sender-constrained (`cnf.x5t#S256`), and bound to the SPIRE-attested pod instance (`pod_uid`, `RMP-029`).
2. **Authority only narrows:** Scope never widens along a lineage (even across round trips through another audience), hop budgets decrement for `Agent` and `AgenticToolServer` (with missing `agentic` defaulting to `true`), and `exp` never exceeds the user's IdP session end (`tree.ends_at()`).
3. **One agent per identity at admission (`RMP-028`):** Workloads cannot share a SPIFFE identity across distinct agents; cross-namespace service-account name collisions fail closed.
4. **Fenced state & fail-closed volatile caches (`RMP-037`, `RMP-038`, `RMP-042`):** Token Service database writes carry a monotonic `FencingEpoch` rejecting stale primaries; security Valkey and volatile replay Valkey are strictly separated; unencrypted store configurations fail closed from day 0.
5. **Cryptographic evidence completeness (`RMP-035`, `RMP-036`):** Every dispatched call writes a durable `DispatchIntent` and `DispatchOutcome` in the Receipt WAL; per-node SVID-attested Ed25519 receipt chains feed RFC 6962 (`0x00`/`0x01`) Merkle checkpoints countersigned by `RootKeyClass::LedgerCheckpoint`, reconciled three ways against the Token Service mint log and Receipt WAL.

---

## 2. Phase 1 Requirement Status Ledger (`RMP-027` – `RMP-047`)

| Requirement | Scope | Current Code & PR Status | Remaining Exit Gate Work |
| :--- | :--- | :--- | :--- |
| `RMP-002` | Ship off → 2-week audit → enforce with auto-rollback | Shadow replay & canary rollback merged (`#67`, `#75`, `#89`); Go reconciler merged (`#102`) | Live 2-week production soak per tunable control |
| `RMP-027` | SPIFFE mTLS 1.3 with pinned backends | `tatarus-net` mTLS & pinned peer primitives on `main`; `tatarus-pep` & `tatarus-egress` (#104) | Live SPIRE agent socket integration on cluster |
| `RMP-028` | One agent per identity at admission | Enforced in `tatarus-registry` (`main`) + `controller/pkg/reconcile` (`main`, `#102`) | Live Kubernetes admission webhook wiring |
| `RMP-029` | Bind tokens to pod instance (`pod_uid`) | `crates/tatarus-token` (`#115`, `pod_uid` + `cnf.x5t#S256` wire & exchange checks) | Live SPIRE pod-UID attestation plumbing |
| `RMP-030` | OAuth 2.1 resource server at edge | `crates/tatarus-edge-auth` built on `claude/clever-planck-r2yfm8` (ADR 0025) | PR open, independent review, merge to `main` |
| `RMP-031` | Token Service Phase 1 feature set | `crates/tatarus-token` (`#115`: exchange, lineage, budgets, ES256 certified keys, atomic mint, running totals) | Networked HTTP/mTLS Token Service binary + approval binding at mint |
| `RMP-032` | Two-legged & three-legged flows (Keycloak, Entra, Okta) | Pinned Keycloak acceptance suite merged (`#99`); Entra/Okta adapter lane claimed (`tatarus-federation`) | Live Entra & Okta tenant test runs |
| `RMP-033` | IdP revocation endpoint, session check & expiry rule | `tatarus-idp-events` (ADR 0023) & `tatarus-idp-session` (ADR 0024) in progress (`Claude Code 01WxhwG6`) | PRs merged + live IdP webhook drill |
| `RMP-034` | Entra, Okta, and cloud STS adapters | Claimed in `crates/tatarus-federation` (`Antigravity-Swarm f3221a30`) | PR open, review, merge + live STS verification |
| `RMP-035` | Receipt WAL with dispatch intents & outcomes | `crates/tatarus-wal` merged on `main` (quorum client, replica server, reconciliation) + `#84` binding checks | Deployed 3-replica WAL cluster |
| `RMP-036` | Audit Ledger & RFC 6962 checkpoints | `crates/tatarus-audit-ledger` (`#112`, 21/21 CI green & independently reviewed) | Merge `#112` + persistent ledger service deployment |
| `RMP-037` | High-impact running totals in Token Service DB | `crates/tatarus-token` (`#115`) + `crates/tatarus-state-store` (`#111`, 21/21 CI green) | Merge `#111`/`#115` + live PostgreSQL driver |
| `RMP-038` | Fenced failover rejecting stale primary writes | `crates/tatarus-state-store` (`#111`: monotonic `FencingEpoch` fencing guard) | Live primary-failover chaos drill on 3-zone DB |
| `RMP-039` | Node-signed security state & per-node keys | `tatarus-trust` (`main`) + `tatarus-audit-ledger` (`#112`) + `tatarus-node-state` claimed | Live node-key lifecycle wiring |
| `RMP-040` | Authenticated time & freshness ladder | `tatarus-revocation-state` (`main`, `#86`) + `tatarus-pep` (`main`) + `tatarus-node-state` claimed | Live multi-node freshness drill |
| `RMP-041` | PostgreSQL in three availability zones | Topology contract enforced in `crates/tatarus-state-store` (`#111`) | Live 3-AZ PostgreSQL Terraform/Helm deployment |
| `RMP-042` | Every store encrypted from day 0 | Fail-closed day-0 encryption guard in `crates/tatarus-state-store` (`#111`) | Live KMS-backed volume & TLS verification |
| `RMP-043` | Minimal signed entry file as Registry stand-in | `crates/tatarus-registry` merged on `main` (2-reviewer DSSE signed file) | Superseded by Phase 2 Registry service (`RMP-051`) |
| `RMP-045` | Six identity & delegation attack tests pass | `crates/tatarus-token/tests/phase1_attack_suite.rs` (`#115`: all 6 named tests passing, 0 skipped) | Merge `#115` + end-to-end live-rig replay |
| `RMP-046` | Compromised node key revoked, trees re-signed, time published | Claimed in `crates/tatarus-node-state` (`Antigravity-Swarm f3221a30`) | Live drill + published re-sign duration |
| `RMP-047` | Cost of high-assurance mode published | Methodology, cost breakdown & reproducible local harness documented in §3 below | Publish reference-rig p50/p95/p99 measurements on target hardware |

---

## 3. Cost of High-Assurance Mode (`RMP-047`)

### 3.1 Architectural Delta: Default vs. High-Assurance Mode

In **Default Mode (`ActorProof::EndpointVouched`)**, an enforcement point vouches for the first-hop caller identity from its verified mTLS peer certificate while the tree's renewal window is open.

In **High-Assurance Mode (`ActorProof::AgentProven`)** — mandatory for all high-impact routes (`target.high_assurance == true`), all multi-agent delegations (`parent.act.is_some()`), and any call after the renewal window closes — every token exchange incurs four additional deterministic work items beyond default mode:

1. **Agent proof-of-possession verification (ES256 / Ed25519 or direct mTLS handshake):** Verifies that the calling agent holds its own SVID private key bound to the exact exchange request rather than relying on an enforcement-point vouch.
2. **Certified working-key ES256 signing & verification (`tatarus-token::sign` / `verify`):** Every exchanged `at+jwt` token is signed by a replica working key certified under the issuer root (`tatarus-trust`) and verified at the receiving enforcement point.
3. **Synchronous fenced atomic mint + running-total reservation (`tatarus-token::mint` + `tatarus-state-store`):** For high-impact calls under cumulative limits, the Token Service verifies a durable Receipt WAL `DispatchIntent` digest and commits the tree call-budget charge, child `Lineage`, mint-log entry, and sliding-window running-total reservation under a monotonic `FencingEpoch` before releasing the token.
4. **Durable Receipt WAL quorum write (`2 of 3` replicas, `tatarus-wal`) + per-node Ed25519 receipt signature (`tatarus-audit-ledger`):** The enforcement point persists the `DispatchIntent` and `DispatchOutcome` to a quorum before and after dispatch.

### 3.2 Reproducible Local Microbenchmark Commands (CPU & Latency Baseline)

Before quoting target-hardware numbers on the reference rig, engineers can reproduce the exact library-layer deterministic cost components locally on quiet hardware using release builds:

```bash
# 1. Enforcement hook (Gates 1-8 state machine, in-memory ports) — CPU-seconds & percentiles per call:
cargo test --release -p tatarus-pep --test cost -- --ignored --nocapture

# 2. Policy decision engine (Cedar floor + team rules) — paired 20,000-decision latency profile:
cargo test --release -p tatarus-policy --test cost -- --ignored --nocapture

# 3. Token exchange, certified-key ES256 sign/verify, and Phase 1 six-attack verification suite:
cargo test --release -p tatarus-token --test phase1_attack_suite -- --nocapture
```

### 3.3 Budgeted Cost Envelope & Measurement Gaps (Honest Exit Status)

| Cost Component | Unit | What Exists Today | Required to Close `RMP-047` on Reference Rig |
| :--- | :--- | :--- | :--- |
| PEP gate state machine (`tatarus-pep`) | µs / CPU-s per call | Reproducible harness merged (`crates/tatarus-pep/tests/cost.rs`, `#68`) | Run on pinned Phase 1 reference rig (`Default` vs `High-Assurance`) |
| Token exchange + ES256 sign/verify (`tatarus-token`) | µs per mint | Pure-Rust `aws-lc-rs` ES256 + exchange suite (`#115`) | Measure paired `EndpointVouched` vs `AgentProven` p50/p95/p99 |
| Fenced DB mint + running-total commit | ms (p50/p99) | Fenced state-store contract (`#111`) | Measure 3-AZ PostgreSQL quorum commit latency under contention |
| Receipt WAL `2-of-3` quorum write (`tatarus-wal`) | ms (p50/p99) | Loopback 3-replica quorum suite (`main`) | Measure cross-AZ `fsync` quorum latency on target NVMe nodes |
| **Total High-Assurance Overhead** | **Delta ms & CPU-s / call** | **Methodology & local harnesses ready** | **Record exact rig spec, hardware, and measured delta here at Phase 1 exit** |

> **Exit gate rule:** `RMP-047` remains **open** until paired `Default` vs. `High-Assurance` latency (`p50`, `p95`, `p99`) and CPU-seconds-per-call measurements from a real 3-AZ reference rig run are committed to this table alongside the rig's hardware specification and exact commit SHA.
