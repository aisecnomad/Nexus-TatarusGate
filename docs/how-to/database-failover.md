# Database failover

| | |
|---|---|
| Trigger | Loss of the primary PostgreSQL instance (`OPS-062`) |
| Owner | Automatic first; the platform on-call owns what follows |
| Target | 60 seconds to a serving primary (`DEP-042`) |
| What stops while it runs | New trees are not started, approvals are not recorded and Registry changes are not applied; each waits for the new primary (`DEP-168`). Keep live trees restricted unless the deployment can enforce taint until their records are confirmed (`DEP-166`, `DEP-167`). Verify revocation delivery independently (`DEP-169`) |

Require evidence that the old primary was fenced before the first new
write and that no acknowledged write was lost (`DEP-042`, `DEP-043`).
These are checks on the database deployment. A leader listing alone
cannot establish either guarantee.

## Steps

1. Confirm the automatic failover completed: one primary, fenced predecessor,
   replicas following the new primary.

   ```bash
   kubectl -n tatarus-data exec "$HEALTHY_POSTGRES_POD" -- patronictl list
   ```

   Exactly one row is `Leader`, its state is `running`, and the old leader is
   `stopped` or absent. If two rows claim leadership, stop: page the database
   owner and do not proceed, because the fence failed.

2. Verify reconnection through the database writer and a controlled,
   acknowledged transaction on the replacement primary. Keep affected
   write paths paused until verified.

3. Clear the taint on live trees by confirming their records against the taint
   watermark in each tree's txn record (`DEP-051`, `DEP-167`). The
   confirmation is a Token Service pass over the live trees after a reconnect;
   it reports the trees it confirmed and the trees it could not. A tree that
   cannot be confirmed stays tainted until it ends. Do not clear it by hand.

4. Confirm the Receipt WAL and the database agree on completeness, as
   `reconcile-replicas.md` describes. A mint without a receipt or a receipt
   without a mint after the failover is an incident of its own.

## Exit check

- One primary, fenced predecessor, replicas following.
- A new tree starts, an approval is recorded and a Registry change applies on
  the reference deployment.
- The reconcile pass reports zero unconfirmed trees, or every unconfirmed tree
  is listed in the incident.
- Elapsed time from the loss of the primary to the first successful write is
  recorded; the target is 60 seconds.

## Drill

On every release the fault-injection drill kills the primary once and proves
the dependency-table row and the availability budget (`OPS-087`). The drill's
receipt records the measured failover time.

## Not yet automated

The fenced failover is the managed database's own behaviour, and the
`patronictl` command is the reference deployment's. The Token Service does
not yet mark live trees tainted on a database failover nor run the
confirmation pass of step 3; both are tracked against `DEP-167` and
`DEP-051`. Without an independently verified taint and reconciliation
integration, keep affected live trees restricted. Record any unverified
step as an outstanding drill gap.
