# Database failover

| | |
|---|---|
| Trigger | Loss of the primary PostgreSQL instance (`OPS-062`) |
| Owner | Automatic first; the platform on-call owns what follows |
| Target | 60 seconds to a serving primary (`DEP-042`) |
| What stops while it runs | New trees are not started, approvals are not recorded and Registry changes are not applied; each waits for the new primary (`DEP-168`). Live trees keep running from a replica and count as tainted until their records are confirmed (`DEP-166`, `DEP-167`). Kills are still accepted and fanned out (`DEP-169`) |

The failover loses no acknowledged write, and the old primary is fenced
before the new one accepts its first write (`DEP-042`, `DEP-043`). The
on-call does not start the failover; the on-call confirms it finished
correctly and handles what the automation cannot.

## Steps

1. Confirm the automatic failover completed: one primary, fenced predecessor,
   replicas following the new primary.

   ```bash
   kubectl -n tatarus-data exec sts/tatarus-postgres-0 -- patronictl list
   ```

   Exactly one row is `Leader`, its state is `running`, and the old leader is
   `stopped` or absent. If two rows claim leadership, stop: page the database
   owner and do not proceed, because the fence failed.

2. Confirm the Token Service reconnected and resumed writes. The first
   successful mint after the failover ends the pause on new trees.

   ```bash
   kubectl -n tatarus-trust logs deploy/tatarus-tokend --since=3m | grep -E 'postgres (reconnected|primary)'
   ```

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
`DEP-051`, and the log lines quoted in steps 2 and 3 name the events those
changes must emit. Until they exist, a drill records the failover time and
the completeness check of step 4 only.
