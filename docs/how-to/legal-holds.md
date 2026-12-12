# Legal holds

| | |
|---|---|
| Trigger | A hold is requested for a data subject or a delegation tree, or an existing hold is to be lifted (`OBS-110`) |
| Owner | Platform security, with the authority that requests the hold; which role may place or lift one is open in the specification (`OBS-Q16`) |
| Target | The hold is in force before the next retention run, and each affected store has durably committed it before deletion resumes |
| What stops while it runs | Deletion for the subjects and trees the hold names, in each store or job that consults the hold: retention keeps their receipts, approvals and assertions past 400 days and their request logs past 30, and an erasure request for a held subject is suspended. Nothing else changes; the held subjects' calls keep running |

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
   before resuming deletion. The memory store keeps one active flag per
   tenant and subject. A separate legal-hold database role sets it through
   `tatarus_memory.set_legal_hold`, and a hold committed before an erasure
   suspends that erasure. See
   [its migration and grant instructions](../../crates/tatarus-memory/README.md).
   The store gives no case identifier, receipt or reviewer step. This
   repository defines no receipt-archive hold interface, signed hold order or
   enrolment of hold reviewers. `tatarus-legal-hold` does not update the audit
   archive, memory store or backups, and its receipts are unsigned and carry
   no tenant. Where the deployment's archive requires a signed order or
   reviewer approval, follow that deployment's own procedure and record that
   it is outside this repository.
3. Record the placement evidence each store actually gives you. The memory
   store gives only the committed `legal_hold` row for the tenant and
   subject, with no case identifier or receipt, so record your own case
   reference beside it. `LegalHoldRegister::place` returns a `HoldId` and an
   unsigned receipt, but the register is in memory and numbers holds from 1
   in every new register, so neither is a durable case identifier or
   placement receipt. If a write fails or its outcome is unknown, keep
   deletion suspended and reconcile against the authoritative writer. A
   successful `LegalHoldRegister::place` changes the local register
   immediately. An external write failure cannot roll it back. A local
   digest alone is insufficient evidence of placement. The register has no
   constructor that restores holds from a store, so after a restart it is
   empty and `retention_filter` would call every overdue record deletable:
   keep deletion off until the holds have been placed again from the
   authoritative record.
4. Check a copy of the inventory using the original event times and current
   authority. In the in-memory model, `retention_filter` reports
   `WithinRetention` for current records and `Held` for overdue records
   covered by at least one case. Keep overdue held records in custody,
   outside ordinary recovery.

### Lift a hold

1. Match the original tenant, case and targets. This repository enforces no
   two-person rule on lifting: `ActorAllowList` lets any one listed actor
   lift, and `tatarus_memory.set_legal_hold(..., false)` lifts on a single
   call. If the deployment requires two distinct enrolled people, enforce
   that rule and keep its evidence outside this repository. Leave the hold
   active until both have acted. The memory store keeps one flag per tenant
   and subject, so lift it only when no other case names that subject.
2. Verify the lift evidence each store gave you against the current case
   inventories. Keep deletion paused for unresolved cases. Confirm all
   overlapping subject and tree holds before resuming the relevant workers.
3. Lifting a case deletes nothing. Only overdue records free of every
   matching hold become eligible at the next sweep. Check the live hold
   authority again in the deletion transaction.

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

This repository has no shared case coordinator, durable case identifier,
receipt-archive hold interface, signed hold order, enrolment of hold
reviewers or two-person rule on lifting. `tatarus-legal-hold` does not append its receipts
to the audit ledger (`OBS-111`). Where the deployment cannot enforce a hold,
keep the relevant retention, backup purge and erasure workers paused. Record
this as a manual containment action.
