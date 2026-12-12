# Database failover

| | |
|---|---|
| Trigger | Loss of the primary PostgreSQL instance (`OPS-062`) |
| Owner | Automatic first; the platform on-call owns what follows |
| Target | 60 seconds to a serving primary (`DEP-041`) |
| What stops while it runs | New trees are not started, approvals are not recorded and Registry changes are not applied; each waits for the new primary (`DEP-168`). Live trees keep running on replica reads and count as tainted (`DEP-166`, `DEP-167`). The deployment must enforce all of this itself: no running service here detects a failover (see Not yet automated). Verify revocation delivery independently (`DEP-169`) |

Require evidence that the old primary was fenced before the first new
write and that no acknowledged write was lost (`DEP-042`, `DEP-043`).
These are checks on the database deployment. A leader listing alone
cannot establish either guarantee.

## Steps

1. Confirm the automatic failover completed: one primary, fenced predecessor,
   replicas following. The command below assumes a Patroni-managed PostgreSQL
   in the `tatarus-data` namespace. Nothing in this repository deploys or
   configures either, so use the deployment's own command if it differs.

   ```bash
   kubectl -n tatarus-data exec "$HEALTHY_POSTGRES_POD" -- patronictl list
   ```

   Exactly one row is `Leader`, its state is `running`, and the old leader is
   `stopped` or absent. If two rows claim leadership, stop: page the database
   owner and do not proceed, because the fence failed.

2. Verify reconnection through the deployment's database writer and a
   controlled, acknowledged transaction on the replacement primary. Keep
   affected write paths paused until verified.

3. Treat every live tree as tainted while the failover lasts (`DEP-167`).
   The specification defines no step that confirms those trees afterwards.
   The rule to confirm a record against the taint watermark (`DEP-051`)
   covers a Valkey security-instance failover, not this one. Unless the
   deployment supplies and verifies its own confirmation, keep the trees
   that were live at the failover restricted until they end (15 minutes by
   default, 8 hours at most). Do not clear the restriction by hand.

4. Reconcile the Receipt WAL replicas against the Audit Ledger receipts as
   [the replica procedure](reconcile-replicas.md) describes
   (`tatarus_audit_ledger::reconcile_ledger_and_wal` does the mint-to-receipt
   join). A mint without a receipt or a receipt without a mint after the
   failover is an incident of its own. No reconcile routine in this
   repository reads the database, so nothing here compares the WAL with its
   running totals, consumed approvals or txn records. Do that check with the
   deployment's own tooling and record it.

## Exit check

- One primary, fenced predecessor, replicas following.
- A new tree starts, an approval is recorded and a Registry change applies on
  the reference deployment.
- Every live tree is either confirmed by the deployment's own verified
  procedure or listed in the incident as still restricted.
- The reconciliation of step 4 finds no mint without a receipt and no receipt
  without a mint, or each is listed in the incident.
- Elapsed time from the loss of the primary to the first successful write is
  recorded; the target is 60 seconds.

## Drill

On every release a fault-injection drill is specified to kill the primary
once and prove the dependency-table row and the availability budget
(`OPS-087`). It is also specified to leave a receipt (`OPS-084`) and to
measure the failover time (`OPS-046`). That drill does not exist yet
([Dependency Failure Behaviour](../deployment.md#dependency-failure-behaviour)).
The nearest test is the
[one-host fenced-promotion rehearsal](../../crates/tatarus-postgres-replay/README.md#fenced-promotion-rehearsal)
in `tatarus-postgres-replay`. It covers nonce admission only and writes no
receipt. Until the drill exists, rehearse the failover on the reference
deployment, record the measured failover time yourself and record the
missing drill as an outstanding drill gap.

## Not yet automated

The fenced failover is the managed database's own behaviour, and the
`patronictl` command is the deployment's own. This repository only
models the failover states: `ClusterDbState` in `tatarus-state-store` is in
memory and no other crate uses it. No running service here detects a
failover, holds new trees, approvals or Registry changes for the new primary
(`DEP-168`), routes live-tree reads to a replica (`DEP-166`) or marks live
trees tainted because of the failover (`DEP-167`). There is no confirmation
pass for live trees, and the per-release fault-injection drill (`OPS-087`)
is not built. The deployment must pause those write paths and keep live
trees restricted itself. Record any unverified step as an outstanding drill
gap.
