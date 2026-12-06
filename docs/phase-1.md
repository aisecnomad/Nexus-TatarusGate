# Phase 1 — Identity and Evidence

Phase 1 delivers cryptographic workload identity, pod-bound short-lived delegation tokens, identity-provider termination signals, durable dispatch and receipt evidence, fenced failover state stores, and the Phase 1 exit security verification suite (`RMP-027` through `RMP-047`).

> **Honesty invariant:** This document strictly separates **(a) verified code merged on `main`**, **(b) verified libraries and test suites in open pull requests**, and **(c) live multi-zone / IdP / reference-rig operational exit gates** that require deployed infrastructure before Phase 1 can be declared closed.

---

## 1. Capabilities and Trust Boundaries (`RMP-044`)

Phase 1 advances **Capability 8 (OpenTelemetry, W3C trace context and signed receipts)**, **Capability 9 (SPIFFE/SPIRE, STS and Entra identity)**, and **Capability 10 (RFC 8693 on-behalf-of, OAuth 2.1 and OIDC)**:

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
| `RMP-030` | OAuth 2.1 resource server at edge | `tatarus-edge-auth` on in-progress branch (not yet opened as PR); `OAuthResourceServer` in open PR `#118` | PR open, independent review, merge to `main` |
| `RMP-031` | Token Service Phase 1 feature set | `crates/tatarus-token` (open PR `#115`: exchange, lineage, budgets, ES256 certified keys, atomic mint, running totals) + `crates/tatarus-token-service` (open PR `#118`: 7-selector `RevocationSet` & `V23` cutoffs) + `crates/tatarus-exchange-proof` (open PR `#117`: P-256 SVID PoP + PG 17.12 replay drill) | Networked HTTP/mTLS Token Service binary + approval binding at mint |
| `RMP-032` | Two-legged & three-legged flows (Keycloak, Entra, Okta) | Pinned Keycloak acceptance suite merged (`#99`); Entra/Okta adapter lane claimed (`tatarus-federation`) | Live Entra & Okta tenant test runs |
| `RMP-033` | IdP revocation endpoint, session check & expiry rule | `tatarus-idp-events` & `tatarus-idp-session` in progress on peer branch (not yet opened as PR); `RevocationSet` in open PR `#118` | PRs merged + live IdP webhook drill |
| `RMP-034` | Entra, Okta, and cloud STS adapters | Claimed in `crates/tatarus-federation` (`Antigravity-Swarm f3221a30`) | PR open, review, merge + live STS verification |
| `RMP-035` | Receipt WAL with dispatch intents & outcomes | `crates/tatarus-wal` merged on `main` (quorum client, replica server, reconciliation) + open PR `#84` binding checks | Deployed 3-replica WAL cluster |
| `RMP-036` | Audit Ledger & RFC 6962 checkpoints | `crates/tatarus-audit-ledger` (open PR `#112`, per-instance `(SpiffeId, PodUid)` hardening in progress) | Merge `#112` + persistent ledger service deployment |
| `RMP-037` | High-impact running totals in Token Service DB | `crates/tatarus-token` (open PR `#115`) + `crates/tatarus-state-store` (open PR `#111`) | Merge `#111`/`#115` + live PostgreSQL driver |
| `RMP-038` | Fenced failover rejecting stale primary writes | `crates/tatarus-state-store` (open PR `#111`: monotonic `FencingEpoch` fencing guard) | Live primary-failover chaos drill on 3-zone DB |
| `RMP-039` | Node-signed security state & per-node keys | `tatarus-trust` (merged on `main`) + `tatarus-audit-ledger` (open PR `#112`) + `tatarus-node-state` claimed | Live node-key lifecycle wiring |
| `RMP-040` | Authenticated time & freshness ladder | `tatarus-revocation-state` (merged, `#86`) + `tatarus-revocation-api` (merged, `#107`) + `tatarus-pep` (merged) + `tatarus-node-state` claimed | Live multi-node freshness drill |
| `RMP-041` | PostgreSQL in three availability zones | Topology contract enforced in `crates/tatarus-state-store` (open PR `#111`) | Live 3-AZ PostgreSQL Terraform/Helm deployment |
| `RMP-042` | Every store encrypted from day 0 | Fail-closed day-0 encryption guard in `crates/tatarus-state-store` (open PR `#111`) | Live KMS-backed volume & TLS verification |
| `RMP-043` | Minimal signed entry file as Registry stand-in | `tatarus-registry` (merged on `main`, 2-reviewer DSSE signed file) + `SignedEntryCatalog` (open PR `#118`) | Superseded by Phase 2 Registry service (`RMP-051`) |
| `RMP-045` | Six identity & delegation attack tests pass | `crates/tatarus-token/tests/phase1_attack_suite.rs` (open PR `#115`, all 6 named tests passing) + `crates/tatarus-token-service/tests/phase1_attack_matrix.rs` (open PR `#118`) | Merge `#115`/`#118` + end-to-end live-rig replay |
| `RMP-046` | Compromised node key revoked, trees re-signed, time published | Claimed in `crates/tatarus-node-state` (`Antigravity-Swarm f3221a30`) | Live drill + published re-sign duration |
| `RMP-047` | Cost of high-assurance mode published | Paired P-256 SVID proof crypto & local nonce measurements recorded in §3.3 (from open PR `#117`, `docs/kernel/measurements.md`) | Publish full production endpoint, network & replicated-commit delta on target 3-AZ rig |

---

## 3. Cost of High-Assurance Mode (`RMP-047`)

### 3.1 Architectural Delta: Default vs. High-Assurance Mode

In **Default Mode (`ActorProof::EndpointVouched`)**, an enforcement point vouches for the first-hop caller identity from its verified mTLS peer certificate while the tree's renewal window is open.

In **High-Assurance Mode (`ActorProof::AgentProven`)** — mandatory for all high-impact routes (`target.high_assurance == true`), all multi-agent delegations (`parent.act.is_some()`), and any call after the renewal window closes — every token exchange incurs four additional deterministic work items beyond default mode:

1. **Agent proof-of-possession signing & verification (`tatarus-exchange-proof`, open PR `#117`):** The agent signs the exact target URI, HTTP method, body SHA-256, parent token SHA-256, leaf `x5t#S256`, `iat`, and CSPRNG `jti` with its P-256 X.509-SVID key (`dpop+jwt`, `ES256`); the Token Service validates the forwarded certificate chain against its own trust bundle, verifies the signature pinned to the validated leaf SPKI, and atomically consumes `(actor_hash, jti)` in PostgreSQL with a monotonic collection watermark (`tatarus_proof.consume`).
2. **Certified working-key ES256 signing & verification (`tatarus-token::sign` / `verify`, open PR `#115`):** Every exchanged `at+jwt` token is signed by a replica working key certified under the issuer root (`tatarus-trust`) and verified at the receiving enforcement point.
3. **Synchronous fenced atomic mint + running-total reservation (`tatarus-token::mint` + `tatarus-state-store`, open PRs `#111`/`#115`):** For high-impact calls under cumulative limits, the Token Service verifies a durable Receipt WAL `DispatchIntent` digest and commits the tree call-budget charge, child `Lineage`, mint-log entry, and sliding-window running-total reservation under a monotonic `FencingEpoch` before releasing the token.
4. **Durable Receipt WAL quorum write (`2 of 3` replicas, `tatarus-wal`) + per-node Ed25519 receipt signature (`tatarus-audit-ledger`, open PR `#112`):** The enforcement point persists the `DispatchIntent` and `DispatchOutcome` to a quorum before and after dispatch.

### 3.2 Reproducible Local Microbenchmark Commands (CPU & Latency Baseline)

Engineers can reproduce the deterministic library-layer cost components locally on quiet hardware using release builds:

```bash
# 1. High-assurance SVID exchange proof (P-256 sign + chain verify + local nonce insert, open PR #117):
cargo test --release -p tatarus-exchange-proof --test exchange -- --exact high_assurance_cost --ignored --nocapture

# 2. Enforcement hook (Gates 1-8 state machine, in-memory ports) — CPU-seconds & percentiles per call:
cargo test --release -p tatarus-pep --test cost -- --ignored --nocapture

# 3. Policy decision engine (Cedar floor + team rules) — paired 20,000-decision latency profile:
cargo test --release -p tatarus-policy --test latency -- --ignored --nocapture

# 4. Token exchange, certified-key ES256 sign/verify, and Phase 1 six-attack verification suite (open PR #115):
cargo test --release -p tatarus-token --test phase1_attack_suite -- --nocapture
```

### 3.3 Measured Local Figures & Remaining Reference-Rig Gaps (Honest Exit Status)

The three-run cryptographic benchmark from `#117` (see `docs/kernel/measurements.md#phase-1-high-assurance-exchange-proof`) establishes the measured local CPU cost of the high-assurance SVID proof layer for a **2,048-byte request body** and the **798-byte signed parent token fixture**:

| Cost Component | Measured Local Figure / Status | Method & Scope | Required to Close `RMP-047` on Reference Rig |
| :--- | :--- | :--- | :--- |
| High-assurance SVID proof sign (`tatarus-exchange-proof`, `#117`) | **21.44 – 21.83 µs median** | Three-run release benchmark, P-256 SVID `dpop+jwt` sign over 2,048 B body + 798 B parent token | Confirm on target production agent hardware |
| High-assurance SVID proof verify + local nonce insert (`#117`) | **114.23 – 115.97 µs median** | Three-run release benchmark, full X.509-SVID chain validation + pinned ES256 verify + local nonce insert | Add live PostgreSQL `tatarus_proof.consume` RTT & replicated commit |
| Durable PG 17.12 replay drill (`tatarus_proof.consume`, `#117`) | **Verified functional** (8-session race, SIGKILL/restart, prune + clock rollback) | Pinned PostgreSQL 17.12 container (`fsync=on`, `synchronous_commit=on/remote_apply`) in CI | Measure p50/p95/p99 across 3-AZ synchronous standby |
| PEP gate state machine (`tatarus-pep`) | Reproducible harness merged (`crates/tatarus-pep/tests/cost.rs`, `#68`) | In-memory ports CPU-s & percentile loop | Run paired `Default` vs `High-Assurance` on target rig |
| Fenced DB mint + running totals (`#111`/`#115`) & WAL `2-of-3` quorum | Library & loopback quorum verified | `tatarus-state-store` + `tatarus-wal` | Measure cross-AZ `fsync` quorum + DB commit latency on target NVMe nodes |
| **Total Production High-Assurance Overhead** | **Open (network + replicated commit unmeasured)** | **Local crypto overhead ~136 µs median (`~21.6 µs` sign + `~115 µs` verify)** | **Record exact rig spec, hardware, and end-to-end delta here at Phase 1 exit** |

> **Exit gate rule:** While local cryptographic proof signing (`21.44–21.83 µs` median) and chain validation + local nonce insertion (`114.23–115.97 µs` median) are now measured and reproducible, `RMP-047` remains **open** until paired end-to-end `Default` vs. `High-Assurance` latency (`p50`, `p95`, `p99`) and CPU-seconds-per-call measurements — including production endpoint hops, network TLS RTT, and 3-AZ replicated PostgreSQL + WAL commits — are recorded from the target reference rig.
