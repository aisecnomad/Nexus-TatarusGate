# Phase 1 — Identity and Evidence

Phase 1 delivers cryptographic workload identity, pod-bound short-lived delegation tokens, identity-provider termination signals, durable dispatch and receipt evidence, fenced failover state stores, and the Phase 1 exit security verification suite (`RMP-027` through `RMP-047`).

> **Honesty invariant (CML Rule 5):** This document strictly separates **(a) verified code and test suites merged on `main@202b2b2` (342 requirements with traceability evidence)** and **(b) live multi-zone / IdP / reference-rig operational exit gates** that require deployed infrastructure before Phase 1 operational sign-off can be declared closed. All Phase 1 implementation PRs — including finalized Round 13 decisions **V22** (`#149`), **V23** (`#149`), and **V25** (`#115` + `#118`) — are merged on `main`.

> **On the branch `claude/admiring-knuth-s5yw2b`, not merged on `main`, no pull request opened:** this copy of the page also describes Token Service work that exists only on that branch. It is the identity-provider session ceiling in `TokenService` (`tests/session_ceiling.rs`); the federated root mint `TokenService::mint_root_federated` (`tests/federated_root.rs`); the cumulative limits and a call's amount through the mint (`tests/cumulative_limits.rs`); the Receipt WAL intent reader `IntentFeed` (`tests/intent_feed.rs`); the networked process `tatarus-tokend` with its messages and client in `tatarus-token-api`, and the allowance it gives each caller for the mints it asks for (`tests/admission.rs`); and `ForwardedActor`, the type that keeps a workload a gateway names in a request body apart from one that connected. Each row below marks these **On this branch**. They are checked by the workspace's tests on the branch and by nothing deployed.

---

## 1. Capabilities and Trust Boundaries (`RMP-044`)

Phase 1 advances **Capability 8 (OpenTelemetry, W3C trace context and signed receipts)**, **Capability 9 (SPIFFE/SPIRE, STS and Entra identity)**, and **Capability 10 (RFC 8693 on-behalf-of, OAuth 2.1 and OIDC)**:

```mermaid
flowchart LR
  User["Human User / OIDC Session"] -->|"OAuth 2.1 + OIDC"| Edge["Edge Resource Server\n(tatarus-edge-auth)"]
  IdP["External IdP\n(Keycloak / Entra / Okta)"] -->|"SSF/CAEP + Back-Channel Logout\n(tatarus-idp-events)"| Rev["Revocation & Session Check\n(tatarus-revocation-state + tatarus-idp-session)"]
  IdP -->|"RFC 7662 / Expiry"| Rev
  Edge -->|"mTLS 1.3 SPIFFE + Pod UID"| TS["Token Service\n(tatarus-token + tatarus-token-service + tatarus-state-store)"]
  TS -->|"Fenced Atomic Mint\n(Epoch + Running Totals)"| DB[("3-Zone Encrypted DB\n+ Separate Security/Volatile Valkey")]
  TS -->|"ES256 at+jwt\n(cnf.x5t#S256 + pod_uid)"| PEP["Enforcement Point\n(tatarus-pep)"]
  PEP -->|"Durable DispatchIntent /\nOutcome"| WAL[("Receipt WAL\n(tatarus-wal + tatarus-dispatch-record)")]
  PEP -->|"Per-Node Ed25519 Receipts\n& RFC 6962 Checkpoints"| Ledger["Audit Ledger\n(tatarus-audit-ledger)"]
  WAL -->|"3-Way Completeness\nReconciliation"| Ledger
```

### Non-Negotiable Security Invariants Enforced in Phase 1
1. **Zero ambient credentials:** Every exchanged delegation token is short-lived (`<= 60 s`), single-audience (`aud`), sender-constrained (`cnf.x5t#S256`), and bound to the SPIRE-attested pod instance (`pod_uid`, `RMP-029`).
2. **Authority only narrows:** Scope never widens along a lineage (even across round trips through another audience), hop budgets decrement for `Agent` and `AgenticToolServer` (with missing `agentic` defaulting to `true`), and `exp` never exceeds the end of the tree (`tree.ends_at()`): the earlier of the lifetime the edge asks for (15 minutes when it asks for none, eight hours at most) and the session end the edge states when it opens the tree (`RootMintRequest::session_ends_at`, required for a user's tree). The Token Service also keeps the identity-provider session the edge names for the tree (`RootMintRequest::session`): it polls the provider while the session has a live tree, ends the session's trees here and on the revocation list when the provider ends it, and gives no token a life past the last edge token the session presented (`tatarus-idp-session`, ADR 0024; the scheduler that runs the sweep is not in the networked process either, known limits S2 and TD6).
3. **One agent per identity at admission (`RMP-028`):** Workloads cannot share a SPIFFE identity across distinct agents; cross-namespace service-account name collisions fail closed.
4. **Fenced state & fail-closed volatile caches (`RMP-037`, `RMP-038`, `RMP-042`):** Token Service database writes carry a monotonic `FencingEpoch` rejecting stale primaries; security Valkey and volatile replay Valkey are strictly separated; unencrypted store configurations fail closed from day 0.
5. **Cryptographic evidence completeness (`RMP-035`, `RMP-036`):** Every dispatched high-impact call writes a durable `DispatchIntent` before it leaves the gateway and a `DispatchOutcome` afterwards in the Receipt WAL (`tatarus-dispatch-record`); every other call is recorded by its receipt; per-node SVID-attested Ed25519 receipt chains feed RFC 6962 (`0x00`/`0x01`) Merkle checkpoints countersigned by `RootKeyClass::LedgerCheckpoint`, reconciled three ways against the Token Service mint log and Receipt WAL.
6. **Revocation capacity isolation & monotonic session cutoffs (Round 13 `V22`, `V23`):** Dedicated operator kill reserve (`DEFAULT_OPERATOR_RESERVE = 2_000`) and per-tenant automated caps (`DEFAULT_PER_TENANT_AUTOMATED_CAP = 1_000`) prevent automated IdP bursts from starving manual emergency kills. The caps are not a slot for every tenant: the automated slots are one pool, the journal releases no entry, and tenants within their caps can hold all of it (known limit I8). `SessionCutoff` scopes session-ending events to pre-cutoff trees without ever downgrading persistent revocations.

---

## 2. Phase 1 Requirement Status Ledger (`RMP-027` – `RMP-047`)

| Requirement | Scope | Merged Code & Verified Evidence (`main`) | Remaining Operational Exit Gate Work |
| :--- | :--- | :--- | :--- |
| `RMP-002` | Ship off → 2-week audit → enforce with auto-rollback | **Merged:** Rollout lifecycle & Phase 0 no-audit-mode guards (`#140` at `e5c1ba6`), shadow replay & canary rollback (`#67`, `#75`, `#89`), Go stdlib reconciler (`#102`), K8s canary rehearsal (`#121` at `66d9900`) | Live 2-week production soak per tunable control |
| `RMP-027` | SPIFFE mTLS 1.3 with pinned backends | **Merged:** `tatarus-net` SPIFFE Workload API & rotation (`#129` at `05f38a3`), native SPIRE revocation (`#132` at `57c59fa`), `tatarus-pep`, `tatarus-egress` (`#104` at `4e47fe72`) | Live production SPIRE agent socket rollout across target clusters |
| `RMP-028` | One agent per identity at admission | **Merged:** `tatarus-registry`, `controller/pkg/reconcile` (`#102`), and `tatarus-token-service::SignedEntryCatalog` (`#118` at `fd556a2e`) | Live Kubernetes admission webhook wiring |
| `RMP-029` | Bind tokens to pod instance (`pod_uid`) | **Merged:** `crates/tatarus-token` (`#115` at `d203e084`) & `crates/tatarus-token-service` (`#118` at `fd556a2e`, `pod_uid` + `cnf.x5t#S256` wire & exchange checks) | Live SPIRE pod-UID attestation plumbing |
| `RMP-030` | OAuth 2.1 resource server at edge | **Merged:** `crates/tatarus-edge-auth` (`#143` at `953f604`, `ADR 0025`) & `tatarus-token-service::OAuthResourceServer` (`#118` at `fd556a2e`) | Live edge proxy deployment integration |
| `RMP-031` | Token Service Phase 1 feature set | **Merged (V25):** `crates/tatarus-token` (`#115` at `d203e084`: transactional CAS mint, lineage narrowing, budgets, ES256 certified keys, running totals) + `crates/tatarus-token-service` (`#118` at `fd556a2e`: `TokenService` composed over `tatarus-token`, 7-selector `RevocationSet` & `V23` cutoffs) + `crates/tatarus-exchange-proof` (`#117` at `618dabd`: P-256 SVID PoP + PG 17.12 replay drill) + `crates/tatarus-postgres-replay` (`#126` at `7793254`, `#134` at `a7b00a5`) | Deploying the networked process and a durable store in place of the in-memory one. **On this branch:** the networked process, `crates/tatarus-tokend` (`tatarus-tokend serve` and `check-config`: JSON over mutual TLS 1.3 under ADR 0015, callers authorised from the signed entry catalog, every mint recorded on the Receipt WAL before its token is returned, a revocation view that clears a mint only on a fresh verified heartbeat, the pump that feeds the Receipt WAL's intents to the service, and an allowance for each caller, a token bucket for each workload and pod on a minting route, charged before the body is read ([known limit TD2](kernel/known-limits.md#tatarus-tokend) says what it does not bound); `tests/loopback.rs`, `tests/admission.rs`, `tests/revocation_view.rs`, `tests/mint_log.rs`, `tests/config_verify.rs`); the identity-provider session ceiling (`tests/session_ceiling.rs`); the Receipt WAL intent reader `IntentFeed` (`tests/intent_feed.rs`). **Not in the process** ([known limits TD1 to TD17](kernel/known-limits.md#tatarus-tokend)): a durable store, the HSM key manager, the ticket route, federation providers, the session sweep and a shared nonce store |
| `RMP-032` | Two-legged & three-legged flows (Keycloak, Entra, Okta) | **Merged:** Pinned Keycloak acceptance & live session checks (`#99`, `#128` at `f550782`) + `crates/tatarus-federation` (`#146` at `479076f`). **On this branch:** `TokenService::mint_root_federated`, which opens a tree from a three-legged credential through the router (`tests/federated_root.rs`; [known limits FED1 and FED4](kernel/known-limits.md#tatarus-federation)) | Two-legged credentials as tree subjects (FED4); a provider section in `tatarus-tokend`'s configuration (its `POST /v1/token/root/federated` exists on this branch and refuses every request until one is configured, [TD6](kernel/known-limits.md#tatarus-tokend)); live Entra & Okta production tenant verification runs |
| `RMP-033` | IdP revocation endpoint, session check & expiry rule | **Merged:** `crates/tatarus-idp-events` + `crates/tatarus-idp-session` (`#143` at `953f604`, `ADR 0023`/`0024`), SCIM & Shared Signals profiles (`#130` at `32a2e18`), `tatarus-revocation-state` V22/V23 (`#149` at `ea1f57ac`), `tatarus-token-service::RevocationSet` (`#118` at `fd556a2e`). **On this branch:** the session ceiling wired into `TokenService` (`tests/session_ceiling.rs`) | Live IdP webhook & session-termination drill; the session sweep, which `tatarus-tokend` does not run ([TD6](kernel/known-limits.md#tatarus-tokend)) |
| `RMP-034` | Entra, Okta, and cloud STS adapters | **Merged:** `crates/tatarus-federation` (`#146` at `479076f`: Entra, Okta, Keycloak, AWS STS, GCP STS), reached from `TokenService::mint_root_federated` for three-legged credentials; the cloud STS credentials are two-legged and open no tree yet (known limits [FED2 and FED4](kernel/known-limits.md#tatarus-federation): the AWS adapter verifies a bridge's signature, not AWS's) | A subject form for federated workloads (FED4); the AWS bridge; live cloud STS & IdP integration tests |
| `RMP-035` | Receipt WAL with dispatch intents & outcomes | **Merged:** `crates/tatarus-wal` (`#84` at `49674e2` reconcile bindings) + `crates/tatarus-dispatch-record` (`#139` at `ad9c91e` intent-before-dispatch & outcome recording) | Deployed 3-replica WAL cluster |
| `RMP-036` | Audit Ledger & RFC 6962 checkpoints | **Merged:** `crates/tatarus-audit-ledger` (`#112` at `4ceede0`: per-instance SVID enrolment, RFC 6962 Merkle checkpoints, 3-way WAL reconciliation) | Persistent ledger service deployment |
| `RMP-037` | High-impact running totals in Token Service DB | **Merged:** `crates/tatarus-token` (`#115` at `d203e084`) + `crates/tatarus-state-store` (`#111` at `e724cfd`). **On this branch:** the path through `TokenService`: the entry file puts a tool under a `CumulativeLimit`, the exchange carries the call's canonical request, the service reads the amount from those bytes and reserves it in the mint, and the attested dispatch outcome moves the reservation (`crates/tatarus-token-service/tests/cumulative_limits.rs`) | Live PostgreSQL storage driver wiring: the running totals live in the service's memory, on `main` and on this branch |
| `RMP-038` | Fenced failover rejecting stale primary writes | **Merged:** `crates/tatarus-state-store` (`#111` at `e724cfd`: monotonic `FencingEpoch` fencing guard) + `crates/tatarus-postgres-replay` (`#134` at `a7b00a5`: fenced PostgreSQL promotion drill) | Live primary-failover chaos drill on 3-zone DB |
| `RMP-039` | Node-signed security state & per-node keys | **Merged:** `tatarus-trust`, `tatarus-audit-ledger` (`#112` at `4ceede0`), `crates/tatarus-node-state` (`#144` at `f1b86d2`) | Live node-key lifecycle deployment wiring |
| `RMP-040` | Authenticated time & freshness ladder | **Merged:** `tatarus-revocation-state` (`#149` at `ea1f57ac` V22/V23), `tatarus-revocation-api`, `tatarus-pep`, `crates/tatarus-node-state` (`#144` at `f1b86d2`) | Live multi-node freshness drill |
| `RMP-041` | PostgreSQL in three availability zones | **Merged:** Topology contract enforced in `crates/tatarus-state-store` (`#111` at `e724cfd`) | Live 3-AZ PostgreSQL Terraform/Helm deployment |
| `RMP-042` | Every store encrypted from day 0 | **Merged:** Fail-closed day-0 encryption guard in `crates/tatarus-state-store` (`#111` at `e724cfd`) | Live KMS-backed volume & TLS verification |
| `RMP-043` | Minimal signed entry file as Registry stand-in | **Merged:** `tatarus-registry` (`#141` at `428f0188`) + `tatarus-token-service::SignedEntryCatalog` (`#118` at `fd556a2e`) | Superseded by Phase 2 Registry service (`RMP-051`) |
| `RMP-045` | Six identity & delegation attack tests pass | **Merged (V25):** `crates/tatarus-token/tests/phase1_attack_suite.rs` (`#115` at `d203e084`, all 6 named tests passing in CI) + `crates/tatarus-token-service/tests/phase1_attack_matrix.rs` (`#118` at `fd556a2e`, passing in CI) | End-to-end live-rig replay on deployed services |
| `RMP-046` | Compromised node key revoked, trees re-signed, time published | **Merged:** `crates/tatarus-node-state` (`#144` at `f1b86d2`: compromise key revocation & active-tree re-sign drill) | Live cluster drill + published production re-sign duration |
| `RMP-047` | Cost of high-assurance mode published | **Merged (local measurements):** Paired P-256 SVID proof crypto & local nonce measurements recorded in §3.3 (`#117` at `618dabd`, `docs/kernel/measurements.md`) + `tatarus-token-service::measure_assurance_cost` (`#118` at `fd556a2e`) | **Open:** Publish full production endpoint, network & replicated-commit delta on target 3-AZ reference rig |

---

## 3. Cost of High-Assurance Mode (`RMP-047`)

### 3.1 Architectural Delta: Default vs. High-Assurance Mode

In **Default Mode (`ActorProof::EndpointVouched`)**, an enforcement point vouches for the first-hop caller identity from its verified mTLS peer certificate while the tree's renewal window is open.

In **High-Assurance Mode (`ActorProof::AgentProven`)** — mandatory for all high-impact routes (`target.high_assurance == true`), all multi-agent delegations (`parent.act.is_some()`), and any call after the renewal window closes — every token exchange incurs four additional deterministic work items beyond default mode:

1. **Agent proof-of-possession signing & verification (`tatarus-exchange-proof`, merged `#117` at `618dabd`):** The agent signs the exact target URI, HTTP method, body SHA-256, parent token SHA-256, leaf `x5t#S256`, `iat`, and CSPRNG `jti` with its P-256 X.509-SVID key (`dpop+jwt`, `ES256`); the Token Service validates the forwarded certificate chain against its own trust bundle, verifies the signature pinned to the validated leaf SPKI, and atomically consumes `(actor_hash, jti)` in PostgreSQL with a monotonic collection watermark (`tatarus_proof.consume`).
2. **Certified working-key ES256 signing & verification (`tatarus-token::sign` / `verify`, merged `#115` at `d203e084`):** Every exchanged `at+jwt` token is signed by a replica working key certified under the issuer root (`tatarus-trust`) and verified at the receiving enforcement point.
3. **Synchronous fenced atomic mint + running-total reservation (`tatarus-token::mint` + `tatarus-state-store`, merged `#111` at `e724cfd` & `#115` at `d203e084`):** For high-impact calls under cumulative limits, the mint (`tatarus-token::mint`) is checked against the call's durable `DispatchIntent` (tree, user, caller, target, request digest and deadline) and commits the tree call-budget charge, child `Lineage`, mint-log entry, and sliding-window running-total reservation under a monotonic `FencingEpoch` before releasing the token. `TokenService` holds an intent only as a statement the Receipt WAL's reader attested (signed under a certified node audit key by a workload granted to write intents), and an exchange through it that names an operation is refused unless the held intent is for that very call, tool included; it mints one token for the operation, which expires by the call's deadline. The entry file puts a tool under a cumulative limit (`MinimalBackendEntry::cumulative_limits`), the exchange toward it carries the canonical bytes of the call's request, and the service reads the amount from those bytes alone, holds them to the intent's request digest, and reserves the amount under the user's and the agent's running totals in the commit that issues the token; the attested dispatch outcome then releases or confirms the reservation (`TokenService::register_durable_outcome`). What reads the intents and outcomes from the WAL's replicas and hands them to the service is the intent pump of `tatarus-tokend` (on this branch), and the totals live in the service's memory ([TD1](kernel/known-limits.md#tatarus-tokend)), so this cost is measured in the library and not in a deployed service.
4. **Durable Receipt WAL quorum write (`2 of 3` replicas, `tatarus-wal` + `tatarus-dispatch-record`, merged `#139` at `ad9c91e`) + per-node Ed25519 receipt signature (`tatarus-audit-ledger`, merged `#112` at `4ceede0`):** The enforcement point persists the `DispatchIntent` and `DispatchOutcome` to a quorum before and after dispatch.

### 3.2 Reproducible Local Microbenchmark Commands (CPU & Latency Baseline)

Engineers can reproduce the deterministic library-layer cost components locally on `main` using release builds:

```bash
# 1. High-assurance SVID exchange proof (P-256 sign + chain verify + local nonce insert, merged #117):
cargo test --release -p tatarus-exchange-proof --test exchange -- --exact high_assurance_cost --ignored --nocapture

# 2. Enforcement hook (Gates 1-8 state machine, in-memory ports) — CPU-seconds & percentiles per call:
cargo test --release -p tatarus-pep --test cost -- --ignored --nocapture

# 3. Policy decision engine (Cedar floor + team rules) — paired 20,000-decision latency profile:
cargo test --release -p tatarus-policy --test latency -- --ignored --nocapture

# 4. Token exchange, certified-key ES256 sign/verify, and Phase 1 six-attack verification suite (merged #115 & #118):
cargo test --release -p tatarus-token --test phase1_attack_suite -- --nocapture
cargo test --release -p tatarus-token-service --test phase1_attack_matrix -- --nocapture
```

### 3.3 Measured Local Figures & Remaining Reference-Rig Gaps (Honest Exit Status)

The three-run cryptographic benchmark from `#117` (merged at `618dabd`; see [`docs/kernel/measurements.md`](kernel/measurements.md)) establishes the measured local CPU cost of the high-assurance SVID proof layer for a **2,048-byte request body** and the **798-byte signed parent token fixture**:

| Cost Component | Measured Local Figure / Status | Method & Scope | Required to Close `RMP-047` on Reference Rig |
| :--- | :--- | :--- | :--- |
| High-assurance SVID proof sign (`tatarus-exchange-proof`, `#117` at `618dabd`) | **21.44 – 21.83 µs median** | Three-run release benchmark, P-256 SVID `dpop+jwt` sign over 2,048 B body + 798 B parent token | Confirm on target production agent hardware |
| High-assurance SVID proof verify + local nonce insert (`#117` at `618dabd`) | **114.23 – 115.97 µs median** | Three-run release benchmark, full X.509-SVID chain validation + pinned ES256 verify + local nonce insert | Add live PostgreSQL `tatarus_proof.consume` RTT & replicated commit |
| Durable PG 17.12 replay drill (`tatarus_proof.consume`, `#117`/`#126`/`#134`) | **Verified functional on `main`** (8-session race, SIGKILL/restart, fenced promotion, prune + clock rollback) | Pinned PostgreSQL 17.12 container (`fsync=on`, `synchronous_commit=on/remote_apply`) in CI | Measure p50/p95/p99 across 3-AZ synchronous standby |
| PEP gate state machine (`tatarus-pep`) | Reproducible harness merged (`crates/tatarus-pep/tests/cost.rs`, `#68`) | In-memory ports CPU-s & percentile loop | Run paired `Default` vs `High-Assurance` on target rig |
| Fenced DB mint + running totals (`#111`/`#115`/`#118`) & WAL `2-of-3` quorum | Library & loopback quorum verified on `main` | `tatarus-state-store` + `tatarus-token` + `tatarus-token-service` + `tatarus-wal` | Measure cross-AZ `fsync` quorum + DB commit latency on target NVMe nodes |
| **Total Production High-Assurance Overhead** | **Open (network + replicated commit unmeasured)** | **Local crypto overhead ~136 µs median (`~21.6 µs` sign + `~115 µs` verify)** | **Record exact rig spec, hardware, and end-to-end delta here at Phase 1 operational exit** |

> **Exit gate rule (CML Rule 5):** While local cryptographic proof signing (`21.44–21.83 µs` median) and chain validation + local nonce insertion (`114.23–115.97 µs` median) are merged and reproducible on `main`, `RMP-047` remains **open** until paired end-to-end `Default` vs. `High-Assurance` latency (`p50`, `p95`, `p99`) and CPU-seconds-per-call measurements — including production endpoint hops, network TLS RTT, and 3-AZ replicated PostgreSQL + WAL commits — are recorded from the target 8-vCPU / 3-AZ reference rig.
