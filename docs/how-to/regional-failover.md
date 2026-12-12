# Regional failover

| | |
|---|---|
| Trigger | Loss of a region (`OPS-064`) |
| Owner | Incident commander (`OPS-037`) |
| Target | Traffic moved away from the lost region within 15 minutes; the lost region's stores restored in another region within 30 minutes (`OPS-065`) |
| What stops while it runs | The delegation trees and the pending approvals of the lost cluster. Tenants pinned to the lost region are not moved and wait (`OPS-066`) |

This runbook is a Phase 4 deliverable (`RMP-107`). In Release 1a the loss of
a region is recovered by `restore-from-backup.md` instead, and no regional
failover is claimed (`RMP-155`). A deployment runs this runbook only once
the cross-region replica exists and the first failover drill has met its
targets (`RMP-112`).

## Steps

1. Declare the failover. Only the incident commander may; record the time.
2. Move traffic. Point the global entry at the surviving region. Clients that
   held trees in the lost cluster receive `503` with the tree closed; they
   start new trees in the surviving region.
3. Stop what the lost cluster held. Kill every tree whose home cluster is the
   lost one, so that no node that comes back later serves a tree the rest of
   the system considers gone. The global revocation tier carries the kill
   with nothing to restore (`DEP-207`).

   ```bash
   tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$SURVIVING_CLUSTER" --key "$REVOCATION_PUBKEY" \
     --tenant platform --kind instance --value "cluster:$LOST_CLUSTER" --owner "$INCIDENT_COMMANDER" --reason-code region_lost
   ```

   Pending approvals of the lost cluster are void with their trees.

4. Restore the stores in the surviving region, within 30 minutes each: the
   two PostgreSQL databases (`DEP-216`), the Token Vault (`DEP-224`), and
   policy bundles, Registry entries and configuration (`DEP-212`). Root keys
   are served from the second region's key manager in minutes (`DEP-209`).
   Valkey is not replicated across regions; its data is rebuilt, not restored
   (`DEP-225`).
5. Before the restored or newly named home cluster serves any high-impact
   call, rebuild the running totals for high-impact limits from receipts
   (`DEP-081`), and apply every revocation recorded after the restore point
   (`REV-147`, `REV-148`), as `restore-from-backup.md` describes.
6. Tenants pinned to the lost region wait. Record each, and tell its owner.

## Exit check

- Traffic serves from the surviving region; a new tree starts and a governed
  call completes there.
- Every store named in step 4 is restored, and the running totals and
  revocation list are rebuilt before the first high-impact call.
- Time from the declaration to the traffic move, and to the last restored
  store, are recorded; the targets are 15 and 30 minutes.

## Drill

Twice a year (`OPS-101`, `DEP-241`), and once before Phase 4 exits
(`RMP-112`). The drill proves the recovery objectives.

## Not yet automated

The cross-region replica, the global entry switch and the per-store restore
procedures are the deployment's; this repository supplies the kill, the
revocation replay and the receipt-based rebuild of totals. The kill selector
`instance` with a cluster value is a convention this runbook names; the
revocation entry format has no cluster selector, so a drill kills the lost
cluster's trees by tenant instead and records that it did.
