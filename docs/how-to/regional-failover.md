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
2. Fence the lost cluster, stop its traffic and identify all region-pinned
   tenants before routing anyone. Keep those tenants pinned.
3. From an authoritative inventory, revoke the lost cluster's trees by
   their exact transaction IDs and tenants. Void the corresponding pending
   approvals through the approval service. Confirm propagation independently.
   An `instance` selector names one workload instance. A synthetic cluster
   name cannot target all its trees. A tenant kill affects unrelated trees.
   Keep affected traffic fenced if the inventory or revocation is incomplete.

4. Restore the stores in the surviving region, within 30 minutes each: the
   two PostgreSQL databases (`DEP-216`), the Token Vault (`DEP-224`), and
   policy bundles, Registry entries and configuration (`DEP-212`). Root keys
   are served from the second region's key manager in minutes (`DEP-209`).
   Valkey is not replicated across regions; its data is rebuilt, not restored
   (`DEP-225`).
5. Apply the [restore gates](restore-from-backup.md), including revocation
   replay, retention checks and reconstruction of high-impact limits.
6. Route only eligible tenants and operations to the surviving region once
   their gates pass. Keep the old cluster fenced through reconciliation.
   Notify owners of tenants that must wait.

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

The deployment must supply the replica, traffic controls, tree inventory,
approval cancellation and recovery procedures. This repository's local
revocation CLI has no cluster selector. It cannot replay post-backup events
into the database or rebuild limits from receipts. Record missing controls
and leave affected traffic blocked.
