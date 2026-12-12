# Restore from backup within a region

| | |
|---|---|
| Trigger | PostgreSQL in a cluster is lost beyond its replicas, or a region is lost in a Release 1a deployment (`RMP-074`, `RMP-155`) |
| Owner | Platform on-call, with the incident commander for a region |
| Target | The cluster serves ordinary calls when the restore completes, and high-impact calls and new delegations only once every revocation recorded after the backup has been applied (`REV-148`) |
| What stops while it runs | Governed traffic stops while the primary is gone (`DEP-172`). After the restore: high-impact calls and new delegations, until the revocation replay completes |

A backup is a point in time. Everything that happened after it is in the
receipts and the Receipt WAL, not in the restored database. The restore is
not complete until that gap is closed.

## Steps

1. Restore the database from the newest backup that verifies. Record the
   backup's point in time as `$BACKUP_AT`.
2. Take the independently retained revocation head from before the loss. The
   checkpoint command printed and retained it at every scheduled interval;
   the newest retained head is the floor the restored cluster must reach.

   ```bash
   ls -t "$RETAINED_HEADS"/*.json | head -1
   ```

3. Replay the revocation journal. If the journal's own storage was lost,
   repair it from the Receipt WAL first; the repair refuses to produce a
   journal shorter than the retained head.

   ```bash
   tatarusctl repair-journal --journal "$REVOCATION_DIR/journal" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" --checkpoint "$RETAINED_HEAD"
   tatarusctl revocation-checkpoint --dir "$REVOCATION_DIR" --cluster "$CLUSTER" \
     --key "$REVOCATION_PUBKEY" --freshness-key "$FRESHNESS_PUBKEY" --checkpoint "$RETAINED_HEAD"
   ```

   The checkpoint command fails if the stream does not include the retained
   head. Do not proceed past a failure.

4. Apply every revocation recorded after `$BACKUP_AT` to the restored
   database (`REV-147`). A kill whose receipt was lost with the region is kept
   only if it had reached the global tier.
5. Verify the receipt spool against the retained receipt head and reconcile
   mints against receipts, as `reconcile-replicas.md` describes. A mint in
   the restored database with no receipt, or a receipt with no mint, is
   listed in the incident.

   ```bash
   tatarusctl receipt-verify --spool "$RECEIPT_SPOOL" --node "$NODE" --key "$AUDIT_PUBKEY" --expected-head "$RETAINED_RECEIPT_HEAD"
   ```

6. Rebuild the running totals for high-impact limits from receipts before the
   first high-impact call (`DEP-081`).
7. Lift the high-impact and new-delegation hold. Watch a drill transaction
   through the gate with the retained head as the checkpoint; the gate passes
   only once replay has caught up.

   ```bash
   tatarusctl watch --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --freshness-key "$FRESHNESS_PUBKEY" --tenant platform --kind transaction --value "$DRILL_TXN" --checkpoint "$RETAINED_HEAD"
   ```

## Exit check

- The revocation checkpoint includes the retained head.
- The receipt spool verifies against the retained receipt head, and the
  mint-to-receipt reconciliation is clean or its exceptions are listed.
- The watch gate passes for the drill transaction.
- A high-impact call on the reference workload is served only after the
  gate passed, never before.

## Drill

Once before Phase 3a exits, on the reference deployment (`RMP-080`), and
with each adopting deployment before adoption step 3.

## Not yet automated

Steps 4 and 6, applying the replayed revocations to the restored database
and rebuilding the running totals from receipts, are Token Service
operations tracked against `REV-147` and `DEP-081`; the journal repair,
checkpoint, receipt verification and the watch gate run today. Until steps
4 and 6 exist, a cluster that restores from backup keeps the high-impact
hold and serves ordinary calls only, which `REV-148` permits.
