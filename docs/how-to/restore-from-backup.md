# Restore from backup within a region

| | |
|---|---|
| Trigger | PostgreSQL in a cluster is lost beyond its replicas, or a region is lost in a Release 1a deployment (`RMP-074`, `RMP-155`) |
| Owner | Platform on-call, with the incident commander for a region |
| Target | The cluster serves ordinary calls when the restore completes, and new delegations only once every revocation recorded after the backup has been applied (`REV-148`), and high-impact calls only after that and once the running totals have been rebuilt from receipts (`DEP-081`) |
| What stops while it runs | Governed traffic stops while the primary is gone (`DEP-172`). After the restore: new delegations until the revocation replay completes (`REV-148`), and high-impact calls until the replay completes and the running totals have been rebuilt from receipts (`DEP-081`) |

The Receipt WAL and revocation journal are separate records. A valid
checkpoint establishes a minimum history. It cannot recover a missing
journal or prove that later events were preserved.

## Steps

1. Restore the newest verified database backup in isolation. Record its
   point in time as `$BACKUP_AT`. Reconcile expired data and legal holds
   against current independent inventories before releasing records. Follow
   [the hold procedure](legal-holds.md). Never restore legal-hold records or
   the last accepted trusted time from the backup. Take holds from the
   current independent inventories and the time from wherever the deployment
   retains it outside the database, and keep deletion suspended until both
   are reconciled.
2. Obtain the last independently confirmed revocation head for this
   cluster and its pinned keys from the deployment's independent retention
   store. Select by verified sequence and history, never file modification
   time. Recover the complete revocation journal from the deployment's
   replica of the journal. If history is missing or inconsistent, keep the
   affected service fenced.
3. Only for a torn final line, stop the authority, preserve an untouched
   copy and repair the existing journal against the retained head.
   `$REVOCATION_JOURNAL` is the journal file configured at startup.

   ```bash
   tatarusctl repair-journal --journal "$REVOCATION_JOURNAL" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" --checkpoint "$RETAINED_HEAD"
   ```

   The repair verifies existing records and truncates an unterminated
   tail. It cannot reconstruct lost entries. Restart the authority with the
   recovered journal and `--checkpoint "$RETAINED_HEAD"`. Check its live
   socket, keeping traffic isolated on any failure.

   ```bash
   tatarusctl revocation-checkpoint --dir "$REVOCATION_DIR" --cluster "$CLUSTER" \
     --key "$REVOCATION_PUBKEY" --freshness-key "$FRESHNESS_PUBKEY" --checkpoint "$RETAINED_HEAD"
   ```

4. Apply every revocation recorded after `$BACKUP_AT` to the restored
   database (`REV-147`). Nothing in this repository does this; use the
   deployment's own tooling. Reconcile the latest authoritative global and
   local histories. Escalate any gap before lifting restrictions.
5. Reconcile the receipt WAL and mints as [the replica
   procedure](reconcile-replicas.md) describes. Separately, for a local
   decision spool, stop writes and verify the file against its exact
   retained final head. This check alone cannot establish WAL completeness.

   ```bash
   tatarusctl receipt-verify --spool "$RECEIPT_SPOOL" --node "$NODE" --key "$AUDIT_PUBKEY" --expected-head "$RETAINED_RECEIPT_HEAD"
   ```

6. Rebuild the running totals for high-impact limits from receipts before the
   first high-impact call (`DEP-081`). Nothing in this repository does
   this; use the deployment's own tooling.
7. Before lifting restrictions, watch a known unrevoked drill transaction.
   Require `"status":"clear"` at a verified head in the restored history.
   This continuous command checks one synthetic selector. Confirm the
   restored service applied every required change independently.

   ```bash
   tatarusctl watch --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --freshness-key "$FRESHNESS_PUBKEY" --tenant platform --kind transaction --value "$DRILL_TXN" --checkpoint "$RETAINED_HEAD"
   ```

## Exit check

- The revocation checkpoint includes the retained head.
- The receipt spool verifies against the retained receipt head, and the
  mint-to-receipt reconciliation has no unresolved discrepancies.
- The watch gate passes for the drill transaction.
- A high-impact call on the reference deployment is served only after steps 4
  and 6 are verified and the watch gate has passed, never before.

## Drill

Once before Phase 3a exits, on the reference deployment (`RMP-080`), and
with each adopting deployment before it moves on from adoption step 3
(`RMP-135`). No drill of the whole restore is built here.
`python3 examples/local_drill.py` runs in CI and exercises the `tatarusctl`
commands that steps 3, 5 and 7 use, on one host. Nothing in this repository
exercises steps 4 and 6.

## Not yet automated

Steps 4 and 6 are not built here. Nothing applies the replayed revocations
to the restored database or rebuilds the running totals from receipts
(`REV-147`, `DEP-081`), and the CLI checks do not perform those operations.
Keep high-impact calls blocked until steps 4 and 6 are verified, and new
delegations blocked until step 4 is verified. Serve ordinary calls only where the deployment independently
satisfies its recovery gates.

Steps 2, 3, 5 and 7 need heads retained outside the journal and the spool,
and step 2 needs a durable second copy of the revocation journal. This
repository provides neither an independent store for those heads nor a
second copy. `tatarusctl revocation-checkpoint` only prints a head for you to
retain. If either is missing, keep the affected service fenced.
