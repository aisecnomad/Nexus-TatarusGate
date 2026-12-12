# Legal holds

| | |
|---|---|
| Trigger | A hold is requested for a data subject or a delegation tree, or an existing hold is to be lifted (`OBS-110`) |
| Owner | Tenant compliance reviewers. One may place a hold and two distinct people must approve a lift (`OBS-Q16`) |
| Target | Pause deletion on intake and make the receipt durable before publishing the register change |
| What stops while it runs | Deletion for the subjects and trees the hold names: retention keeps their receipts, approvals and assertions past 400 days and their request logs past 30, and an erasure request for a held subject is suspended. Nothing else changes; the held subjects' calls keep running |

`tatarus-legal-hold` is an in-memory model for one tenant. It returns a
retention plan and unsigned canonical receipts. It has no operator command,
durable writer or automatic link to any deletion job. Create one register
per verified tenant. The embedding service must derive each person from
a separate authenticated session and supply a trusted clock. Multiple logins
for one person must resolve to one stable person ID. Never take a reviewer
identity, tenant or timestamp from the request body.

Use `HoldAuthority` with a current compliance directory. When no directory
is available, use `DenyAll`. A static `ActorAllowList` represents one tenant
roster. Serialize updates with the review path and call
`LegalHoldRegister::replace_authority` on every roster change. This
discards pending votes and preserves all active cases. Discard pending
votes on restart too. A workload cannot vote. Person IDs differing only
in ASCII case count as one person for the quorum. Directory membership
still requires the exact enrolled ID.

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

1. Match the original tenant, case and targets. Require two distinct
   enrolled reviewers in each applicable store. In the register, one calls
   `endorse_lift` and the other confirms with `lift` within five minutes.
   The original placement never counts as endorsement. Repeating a live
   vote cannot extend the window. After expiry, require a fresh human
   decision. Do not replay a delayed request automatically. The register
   has no request ID and rechecks both people on release.
   A pending vote leaves the case active.
2. Verify the durable lift receipts against the current case inventories.
   Keep deletion paused for unresolved cases. Confirm all overlapping
   subject and tree holds before resuming the relevant workers.
3. Lifting a case deletes nothing. Only overdue records free of every
   matching hold become eligible at the next sweep. Check the live hold
   authority again in the deletion transaction.

## Receipt migration

Upgrade readers before activating v2 writers. The v2 digest commits to
the tenant and, for lifts, both reviewers and decision times. Retain v1
receipts for historical checks. Preserve all active cases and collect fresh
endorsements. If recovery fails, pause deletion and retain the new journal.
Never interpret a single vote as a release.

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
