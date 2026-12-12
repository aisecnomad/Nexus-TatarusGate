# Exercise reference mesh discovery and remediation

Use a disposable Linux account with PostgreSQL 17 or later on PATH, including
`initdb`, `pg_ctl` and `psql`. Run as a non-root user. The tests create a private
database and loopback mTLS listeners. No deployed mesh or administrator
credentials are needed.

```sh
cargo test --locked -p tatarus-governance --test admission -- --ignored --exact signed_discovery_changes_admission_over_mtls_without_holding_incomplete_findings
cargo test --locked -p tatarus-governance --test postgres -- --ignored
```

Expect one pass in each invocation. The admission test includes two sweeps
using distinct listeners and independent workload connections. The scanner
signs its observations and posts them to `/v1/findings`. A second observer
provides the controller's mesh view. The test reads back the PostgreSQL
holds and counts downstream calls separately from HTTP responses.

| Case | Expected effect |
| --- | --- |
| Audit with four unknown identities | No holds. Dispatch reaches the test backend. |
| Incomplete enforcing scan | Promotion freezes with no new holds or completion marker. |
| Complete enforcing scan | Two corroborated identities receive holds under the 5% limit for 40 approved backends. The freeze remains. |
| Repeated sequence | The receiver refuses the report. |
| Dispatch from both held peers | Two refusals and zero additional backend calls. |
| Registered, platform, uncorroborated and over-budget peers | The hold check permits four calls to the test counter. Other authorization checks remain mandatory in a deployment. |

## Integrate the observer

1. Follow [reviewed workload admission](reviewed-workload-admission.md) for
   the scanner pins, database roles and signed findings ingress. Derive
   `MeshCatalog` from the trusted Registry and security configuration. Bind
   one tenant, trust domain, scope and inventory generation to each observer.
   Count approved backends independently of peer traffic.
2. Capture a complete sweep with `AttestedMesh::capture` from the local
   listener's authenticated `PeerIdentity` values. Use the start of collection
   as the sample time. The scanner calls `scan` with a durable increasing
   sequence and marks any known coverage gap incomplete. Sign the returned
   report. A report that exceeds the findings or payload budget becomes
   incomplete. Never split one observation into several complete reports.
3. Supply the controller's separate sample to `Findings` as its `MeshSource`.
   Replace the immutable sample on every sweep or catalog change. Withdraw
   it on observer failure. Old samples expire after five minutes or earlier
   with the first peer certificate. Empty, foreign or oversized samples
   fail. Bound collection to 4,096 observations per scope.
4. Before dispatch, call `PostgresAdmission::hold_for_peer` with the original
   authenticated peer and the locally resolved scope and generation. Refuse
   holds and errors. A clear result removes only this restriction. Keep live
   policy, token, proof and revocation checks in place.

Monitor scan age, incomplete reports, holds, review backlog, latched freezes
and ledger failures. If the rollout must stop, return the scope to audit
under operator control, preserve prior holds and replay state, and reconcile
frozen scopes with security before resuming promotion. Never clear a freeze
by sending another report. The test harness demonstrates local admission
and dispatch. It does not qualify a production inventory feed, multi-cluster
coverage, Kubernetes admission wiring or a deployed gateway.
