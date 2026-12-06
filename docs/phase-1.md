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

## Token Service authentication

The service adapter supplies the `PeerIdentity` from the current verified mTLS connection. A direct exchange obtains the actor, pod and sender certificate digest from that connection. A direct renewal checks all three against the signed credential. A gateway renewal can keep the same sender binding during the tree’s 15-minute standard renewal window.

For forwarding, the adapter supplies independently authenticated actor and egress peers. The signed catalog must grant the egress SPIFFE ID the `forwarding_gateways` role. The child records the actor separately from its presenting gateway and binds its confirmation to the gateway certificate. Forwarded high-assurance, operation-bound and delegated-actor exchanges require the request-bound proof integration in ADR 0006. Those exchanges fail closed while the request-bound proof integration is pending.

## Published Cost of High-Assurance Mode (`RMP-047`)

The in-process [renewal benchmark](../crates/tatarus-token-service/src/service.rs) exercises 50 renewals per mode in the `hop_budget` test. Both modes verify the original compact credential against its certified key and expiry, then sign the renewed credential. That accounts for two token signature operations per renewal, in addition to working-key certificate validation. The synthetic high-assurance loop also signs and verifies a challenge with a generated test key and serializes the resulting mint record. That adds two signature operations.

The harness returns mean elapsed microseconds for each mode. The earlier measurements predate signature verification on renewal. The harness uses an in-memory service and synthetic actor keys. Measuring the deployment path requires authenticated actor and egress identities, request-bound proof verification and a durable receipt write.
