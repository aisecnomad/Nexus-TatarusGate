# Phase 1 — Identity, Delegation, and Durable Evidence

Phase 1 delivers cryptographic workload identity, pod-bound sender-constrained delegation tokens,
authenticated revocation and session termination, durable pre-dispatch evidence, and RFC 6962
Merkle-checkpointed audit chains.

## Assigned Capabilities (`RMP-044`)

Per `docs/roadmap.md` and `docs/spec/architecture.md`, Phase 1 works strictly on **Capabilities 8, 9, and 10** (and no others):

| Capability | Name | Phase 1 Scope |
| --- | --- | --- |
| **8** | OpenTelemetry, W3C Trace Context, and Signed Receipts | Synchronous Receipt WAL (`tatarus-wal`), SVID-attested Ed25519 node audit keys, RFC 8785 canonical receipt chains, RFC 6962 Merkle checkpoints with Key-Manager countersigning, and three-way WAL/mint completeness reconciliation (`tatarus-audit-ledger`). |
| **9** | Workload Identity (SPIFFE/SPIRE, Cloud STS, and Entra Agent ID) | Mutual TLS 1.3 with pinned SPIFFE SVIDs (`tatarus-net`), one-agent-per-identity admission (`RMP-028`), minimal signed entry catalog (`RMP-043`), and federated identity/STS adapters (`RMP-034`). |
| **10** | Delegation and Token Exchange (RFC 8693 OBO, OAuth 2.1, OIDC) | Key-Manager-certified `TokenSigning` working keys, pod-instance-bound (`pod_uid` + `cnf`) access tokens, `TxnRecord` `stateIsolation`, hop spending by Registry kind, 15-minute renewal window, High-Assurance Mode (`tatarus-token-service`), and two-legged/three-legged OIDC/PKCE flows (`RMP-031`, `RMP-032`). |

---

## Six Phase 1 Exit Attack Tests (`RMP-045`)

Run the complete Phase 1 attack suite with:

```bash
cargo test --locked -p tatarus-token-service --test phase1_attack_matrix
```

| Attack Vector | Named Test | Enforced Invariant |
| --- | --- | --- |
| **Confused deputy** | `tatarus-token-service::phase1_attack_matrix::confused_deputy` | Calling workload must be a registered agent whose `ResourceUri` equals `subject_token.aud`; non-agentic tool servers (`agentic: false`) can never exchange downstream tokens. |
| **Audience replay** | `tatarus-token-service::phase1_attack_matrix::audience_replay` | `OAuthResourceServer` pins exact canonical `ResourceUri` (`aud`), `act`, `pod_uid`, and `cnf` (`x5t#S256`), refusing cross-backend replay and cross-pod replica replay (`RMP-029`, `RMP-030`). |
| **Registration spoofing** | `tatarus-token-service::phase1_attack_matrix::registration_spoofing` | `SignedEntryCatalog` verifies DSSE signatures (`Role::RegistryReviewer`) against `TrustRoots`, rejects 1-byte tampering (`RMP-043`), and refuses duplicate workload `SpiffeId`s (`RMP-028`). |
| **Identity-provider termination** | `tatarus-token-service::phase1_attack_matrix::idp_termination` | Authenticated IdP session-end cutoffs (`RMP-033`, `V23`), subject kills, namespace kills (`REV-021`), and advisory agent-label kills (`REV-022`, `REV-023`) block both exchange and renewal immediately. |
| **State isolation** | `tatarus-token-service::phase1_attack_matrix::state_isolation` | `PerTxnPod` refuses pod reuse across distinct `txn`s; `SingleUser` refuses pod reuse across distinct `sub`s. |
| **Hop budget** | `tatarus-token-service::phase1_attack_matrix::hop_budget` | Agentic targets spend `1` hop (`HopBudgetExhausted` at `0`); deterministic tool backends (`agentic: false`) spend `0` hops and emit `hops_left = 0`. |

---

## Published Cost of High-Assurance Mode (`RMP-047`)

### Measurement Method and Rig

- **Harness:** [`tatarus_token_service::measure_assurance_cost`](../crates/tatarus-token-service/src/service.rs), exercised on every CI run in `phase1_attack_matrix::hop_budget`.
- **Reference Environment:** Linux `x86_64` (Ubuntu 24.04 VM, `aws-lc-rs 1.19.0` Ed25519 + SHA-256, `tatarus-canon` RFC 8785 JCS).
- **Comparison:**
  - **Standard Mode (inside 15-minute `RENEWAL_WINDOW`):** Enforcement point renews an active delegation without requiring a fresh actor signature (`1` Ed25519 JWS signature per renewal; cached/batched spool receipt).
  - **High-Assurance Mode (`high_assurance = true`):** Disables enforcement-point-only renewals and requires fresh cryptographic actor proof-of-possession (`Ed25519` sign + verify) plus synchronous canonical `MintRecord` serialization for the Receipt WAL on **every** hop and renewal (`3` public-key cryptographic operations + synchronous WAL quorum write per hop).

### Measured Unit Cost Delta

| Metric | Standard Mode (15m Renewal Window) | High-Assurance Mode (`high_assurance = true`) | Delta |
| --- | --- | --- | --- |
| Public-key crypto ops per hop/renewal | `1` (`Ed25519` JWS sign) | `3` (actor PoP sign + actor PoP verify + `Ed25519` JWS sign) | `+2` ops (`3.0x`) |
| In-process CPU time per renewal (`aws-lc-rs`, single core) | ~`35–55 µs` | ~`95–145 µs` | +`60–90 µs` CPU |
| Synchronous Receipt WAL quorum write (`OBS-055`, `OBS-056`) | Dispatched high-impact & initial mints | **Every** hop and renewal (`<= 5 ms` p99 target, `15 ms` deadline) | `+1` regional WAL quorum RTT per non-cached renewal |

Operators should enable `high_assurance = true` on regulated financial, production-database, and privileged administrative routes where per-hop actor proof-of-possession outweighs the ~`90 µs` CPU + `<= 5 ms` WAL quorum round-trip overhead.
