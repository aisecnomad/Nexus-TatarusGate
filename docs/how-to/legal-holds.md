# Legal holds

| | |
|---|---|
| Trigger | A hold is requested for a data subject or a delegation tree, or an existing hold is to be lifted (`OBS-110`) |
| Owner | Platform security, with the authority that requests the hold; which role may place or lift one is open in the specification (`OBS-Q16`) |
| Target | The hold is in force before the next retention run, and its receipt is durable before the hold exists |
| What stops while it runs | Deletion for the subjects and trees the hold names: retention keeps their receipts, approvals and assertions past 400 days and their request logs past 30, and an erasure request for a held subject is suspended. Nothing else changes; the held subjects' calls keep running |

`tatarus-legal-hold` is an in-memory model for one tenant. It returns a
retention plan and unsigned canonical receipts. It has no operator command,
durable writer or automatic link to any deletion job. Its allow-list checks
one actor for both actions. It cannot establish two independent approvals.

## Steps

### Place a hold

1. Record the tenant, case, authority, exact opaque subjects (`sub`) and
   trees (`txn`) in restricted storage. Pause affected retention, backup
   purge and erasure workers while reconciling the request. If scope is
   uncertain, pause deletion for the affected stores.
2. Use each store's authoritative procedure and confirm durable placement
   before resuming deletion. Where deployed, the receipt archive requires
   a signed order from an enrolled tenant reviewer and a confirmed journal
   head. The personal memory store has separate subject cases. Consult
   [its migration and reviewer instructions](../../crates/tatarus-memory/README.md)
   for the deployed version. Neither store updates the other.
3. Record each store's case identifier and placement receipt. If a write
   fails or its outcome is unknown, keep deletion suspended and reconcile
   against the authoritative writer. A successful `LegalHoldRegister::place`
   changes the local register immediately. An external write failure cannot
   roll it back. A local digest alone is insufficient evidence of placement.
4. Check a copy of the inventory using the original event times and current
   authority. `retention_filter` reports `WithinRetention` for current
   records and `Held` for overdue records covered by at least one case.
   Keep overdue held records in custody, outside ordinary recovery.

### Lift a hold

1. Match the original tenant, case and targets. Where the signed archive
   or two-reviewer memory procedure is deployed, require two distinct
   enrolled people in each applicable store. A pending vote leaves the
   case active.
2. Verify the durable lift receipts against the current case inventories.
   Keep deletion paused for unresolved cases. Confirm all overlapping
   subject and tree holds before resuming the relevant workers.
3. Lifting a case deletes nothing. Only overdue records free of every
   matching hold become eligible at the next sweep. Check the live hold
   authority again in the deletion transaction.

## Exit check

- Each affected store has confirmed the action and its receipt, or its
  deletion and erasure workers remain suspended pending reconciliation.
- A placement protects every named subject or tree. A lift preserves all
  remaining cases, including overlapping cases.

## Drill

On each release, exercise the in-memory model with the following test.
Separately rehearse the deployed writers, restart recovery, overlapping
holds and failed commits before enabling deletion.

```sh
cargo test --locked -p tatarus-legal-hold --test legal_hold
```

## Not yet automated

This repository has no shared case coordinator. Where the deployment
cannot enforce a hold, keep the relevant retention, backup purge and
erasure workers paused. Record this as a manual containment action.
