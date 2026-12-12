# Restore from backup within a region

| | |
|---|---|
| Trigger | PostgreSQL in a cluster is lost beyond its replicas, or a region is lost in a Release 1a deployment (`RMP-074`, `RMP-155`) |
| Owner | Platform on-call, with the incident commander for a region |
| Target | The cluster serves ordinary calls when the restore completes, and high-impact calls and new delegations only once every revocation recorded after the backup has been applied (`REV-148`) |
| What stops while it runs | Governed traffic stops while the primary is gone (`DEP-172`). After the restore: high-impact calls and new delegations, until the revocation replay completes |

The Receipt WAL and revocation journal are separate records. A valid
checkpoint establishes a minimum history. It cannot recover a missing
journal or prove that later events were preserved.

## Steps

1. Restore the newest verified database backup in isolation. Record its
   point in time as `$BACKUP_AT`. Reconcile expired data and legal holds
   against current independent inventories before releasing records. Follow
   [the hold procedure](legal-holds.md). Never roll back a hold head or a
   trusted clock high-water mark with the database.
2. Obtain the last independently confirmed revocation head for this
   cluster and its pinned keys from the protected retention service.
   Select by verified sequence and history, never file modification time.
   Recover the complete revocation journal from its own durable replica.
   If history is missing or inconsistent, keep the affected service fenced.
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
   database (`REV-147`). Reconcile the latest authoritative global and
   local histories. Escalate any gap before lifting restrictions.
5. Reconcile the receipt WAL and mints as [the replica
   procedure](reconcile-replicas.md) describes. Separately, for a local
   decision spool, stop writes and verify the file against its exact
   retained final head. This check alone cannot establish WAL completeness.

   ```bash
   tatarusctl receipt-verify --spool "$RECEIPT_SPOOL" --node "$NODE" --key "$AUDIT_PUBKEY" --expected-head "$RETAINED_RECEIPT_HEAD"
   ```

6. Rebuild the running totals for high-impact limits from receipts before the
   first high-impact call (`DEP-081`).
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
- A high-impact call on the reference workload is served only after the
  gate passed, never before.

## Drill

Once before Phase 3a exits, on the reference deployment (`RMP-080`), and
with each adopting deployment before adoption step 3.

## Not yet automated

Steps 4 and 6, applying the replayed revocations to the restored database
and rebuilding the running totals from receipts, are Token Service
operations tracked against `REV-147` and `DEP-081`. The CLI checks do
not perform those operations. Keep both high-impact calls and new
delegations blocked until steps 4 and 6 are verified. Serve ordinary calls
only where the deployment independently satisfies its recovery gates.
