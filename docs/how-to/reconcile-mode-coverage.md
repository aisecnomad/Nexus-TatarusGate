# Reconcile gateway and local enforcement receipts

Supply the Audit Ledger with verified receipt chains and independently retained
checkpoints from the gateway and local enforcement writers. Use the enrolled
deployment configuration to select the agent SPIFFE identity, the model route,
and the two disjoint sets of receipt writer identities. The ledger refuses to
reconcile writers with a shared current or historical audit key. Reconcile a closed time
window with `AuditLedger::reconcile_coverage`. Run once per workload, model route
and expected mode.

- Hook coverage counts distinct delegation sessions. A matching hook decision
  belongs to the same subject, actor and delegation. A match measures observed
  hook activity. Hook decisions retain their lower-assurance classification.
- Boundary-sidecar coverage counts distinct gateway request traces. A match
  needs an independently signed sidecar decision for the same subject, actor,
  delegation, model route and trace. The sidecar must propagate the trace
  through the gateway.

`CoverageReport` gives observed and matched counts and the delegation or trace
IDs that need investigation. Confirm the gateway export, writer enrollment,
certificate validity, latest countersigned heads and chain-gap status before
interpreting the counts. A zero observed count leaves the deployment check
inconclusive.

For a deployment rehearsal, run a coding session with the hook and another with
the hook intentionally absent in an isolated fixture. Send both model requests
through the gateway and confirm that the report shows the second session's
delegation as missing. Repeat on the deployed boundary sidecar and verify two
traces, one with a corresponding sidecar receipt and one absent from the
collected sidecar evidence. Capture the release revision, expected writers,
time window, chain checkpoint digests and coverage report with the phase
qualification evidence.

```sh
cargo test --locked -p tatarus-audit-ledger --test coverage
```
