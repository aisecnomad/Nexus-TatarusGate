# Legal holds

| | |
|---|---|
| Trigger | A hold is requested for a data subject or a delegation tree, or an existing hold is to be lifted (`OBS-110`) |
| Owner | Tenant compliance reviewers. One may place a hold in the register. Two distinct people must approve a lift (`OBS-Q16`). |
| Target | Pause deletion on intake. Confirm durable placement in each affected store before resuming its workers. |
| What stops while it runs | Each participating store suspends deletion for the named subjects and trees. Retention keeps receipts, approvals and assertions past 400 days and request logs past 30. Erasure of a held subject is suspended. The subject's calls continue. |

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
   before resuming deletion. Confirm the installed schema first. The
   original memory store keeps one active flag per tenant and subject.
   Its legal-hold role calls `tatarus_memory.set_legal_hold` with a Boolean
   decision. This interface gives no case identifier, receipt or reviewer
   step. Keep a separate case inventory and record the committed row.
   Where a store supports case-specific decisions, follow its
   [migration and grant instructions](../../crates/tatarus-memory/README.md).
   Never retry a refused case decision through the original interface.
3. Record the placement evidence each store actually gives you. Verify
   any signed order that the archive requires. `LegalHoldRegister::place`
   immediately changes the local register and returns a `HoldId` and an
   unsigned, tenant-bound receipt. IDs start from 1 in every new register.
   Keep a durable mapping from each external case to its current local ID.
   The register updates no archive, memory database or backup. An external
   write failure cannot roll back a local change. If a commit fails or its
   outcome is unknown, keep deletion paused and reconcile with each writer.
   The register starts empty after a restart. Restore all active cases
   from authoritative records before allowing a retention sweep.
4. Check a copy of the inventory using the original event times and current
   authority. In the in-memory model, `retention_filter` reports
   `WithinRetention` for current records and `Held` for overdue records
   covered by at least one case. Keep overdue held records in custody,
   outside ordinary recovery.

### Lift a hold

1. Match the original tenant, case and targets. In the register, one
   enrolled reviewer calls `endorse_lift`. A second distinct reviewer must
   confirm with `lift` before five minutes have elapsed. The register
   rechecks both people at confirmation. Placement never counts as a vote.
   Repeating the first vote cannot extend the window. A pending vote
   leaves the case active. After expiry, require a fresh human decision.
   The register has no request ID, so never replay a delayed request
   automatically.
2. Verify the durable evidence in every participating store. If the store
   uses a single flag, enforce the two-person decision outside that store
   and keep the flag set while any case covers the subject. Confirm all
   overlapping subject and tree holds before resuming the relevant workers.
   Leave deletion paused for any unresolved case.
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

- Each affected store has confirmed the action with the evidence it gives,
  or its deletion and erasure workers remain suspended pending
  reconciliation.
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

The in-memory register enforces its own reviewer quorum. The deployment
must supply a shared case coordinator, authenticated reviewer directory,
durable inventory and enforcement at each store. `tatarus-legal-hold`
does not append receipts to the audit ledger (`OBS-111`). Where the
deployment cannot enforce a hold, keep the relevant retention, backup
purge and erasure workers paused. Record the manual containment action.
