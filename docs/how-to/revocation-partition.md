# Revocation partition

| | |
|---|---|
| Trigger | The sustained-partition page, at 30 seconds of revocation staleness (`REV-067`) |
| Owner | Platform on-call (`OPS-058`) |
| Target | A decision within 15 minutes, one of three: repair, fail over, or ask two administrators for partition mode, which needs an integration that this repository does not ship (step 2) |
| What stops while it runs | From 5 seconds of staleness the affected cluster's enforcement points refuse every write, every high-impact call and every new delegation, and start no new tree. A read on a tree that was live before the last heartbeat continues (`OPS-059`, the [release contract](../release-contract.md), [deviation D16](../kernel/deviations.md)). The Token Service mints nothing once its heartbeat is 5 seconds old, so those reads stop when their current token expires, at most 60 seconds later ([TD11](../kernel/known-limits.md#tatarus-tokend)). Other clusters are not affected |

The cluster has been Restricted since 5 seconds of staleness and is in the
Sustained partition state when the page fires at 30 seconds. The two states
permit the same calls (`REV-067`), and at 15 minutes it becomes Contained.
Nothing in this runbook widens what it serves until the decision is made and,
for partition mode, recorded by two administrators.

## Steps

1. Check the gateway's feed telemetry and compare it with a synthetic
   watch on the same authority. The watch streams changes in combined
   status (`clear`, `revoked` or `unavailable`) and the head. Obtain
   heartbeat age and per-feed health from separate instrumentation.

   ```bash
   tatarusctl watch --network-config "$WATCH_CONFIG" --cluster "$CLUSTER" \
     --key "$REVOCATION_PUBKEY" --freshness-key "$FRESHNESS_PUBKEY" \
     --tenant platform --kind transaction --value "$DRILL_TXN"
   ```

2. Decide within 15 minutes. Record the decision, the time and the evidence in
   the incident.
   - **Repair** when the cause is in the cluster's own revocation replicas or
     its network path and a fix is in hand. Fail over among the replicas first
     (`REV-078`) with the deployment's own procedure. The command below is an
     example for a deployment that runs the revocation authority as a
     StatefulSet named `tatarus-revocation` in the namespace `tatarus-trust`.
     This repository ships no such manifest, and `tatarusctl serve` is a single
     authority process with no replica set, so restarting it is a restart and
     not a fail-over.

     ```bash
     kubectl -n tatarus-trust rollout restart statefulset/tatarus-revocation
     ```

   - **Fail over** when the cluster's revocation service cannot be repaired
     but another region's can serve it. Point the cluster's pull feed at the
     surviving region only if it serves the same verified history and pins.
     Confirm a fresh heartbeat and matching checkpoint.
   - **Partition mode** is not available on the Release 1a path: neither the
     enforcement point nor the Token Service has a partition mode or an
     override ([deviation D16](../kernel/deviations.md),
     [ADR 0027](../adr/0027-release-1a-is-one-qualified-path.md)). It also
     needs the global tier, which is an Enterprise component, so a Core
     deployment has no such option (`OPS-Q11`). `tatarus-revocation-global` is
     an in-process library model with no transport, and no enforcement point
     or service in this repository consults a declaration. Choose it only on a
     deployment that has built and qualified an integration that makes its
     enforcement points honour a declaration and gives the Token Service a
     partition mode too. `tatarus-tokend` refuses every mint once its last
     verified heartbeat is 5 seconds old
     ([TD11](../kernel/known-limits.md#tatarus-tokend)), and the calls that
     partition mode admits need a token that lasts 60 seconds at most, so an
     integration that changes only the enforcement points would still stop at
     the Token Service. Otherwise the choices are repair or fail over, and the
     cluster stays restricted.

     Where such an integration exists, partition mode is for when the cluster
     is healthy, the global tier is unreachable, and the business cost of
     refusing high-impact work exceeds the stated exposure (`REV-086`). It
     needs two administrators, whose identities are recorded with their
     acceptance (`REV-083`, `REV-087`). The security team must be paged as it
     starts (`REV-089`). Nothing in this repository sends that page, so page
     the security rotation by hand when the declaration is activated, naming
     the cluster and both declarers. It ends by itself in 4 hours unless two
     administrators renew it, and immediately on renewed contact (`REV-090`,
     `REV-091`).

3. When contact returns, the cluster's list and the global list merge; a kill
   on either side is in force (`REV-092`). Only the in-process model of the
   global tier does this today. This repository has no tool that produces the
   reconciliation report (`REV-093`). Build it from the receipts that carry
   the partition-mode flag, listing each action whose principal appears among
   the kills of the other side, and have the incident commander and security
   cite its digest in their review. The command below does not produce that
   report: it prints a verified head of the revocation list, so that you can
   show that the list after the merge extends the head you retained earlier.
   Run it on the host that holds the authority's socket directory, and
   capture `head-before.json` earlier with the same command without
   `--checkpoint`. See `reconcile-replicas.md` for the Receipt WAL side of the
   same check.

   ```bash
   tatarusctl revocation-checkpoint --dir "$REVOCATION_DIR" --cluster "$CLUSTER" \
     --key "$REVOCATION_PUBKEY" --freshness-key "$FRESHNESS_PUBKEY" \
     --checkpoint "$INCIDENT_DIR/head-before.json" > "$INCIDENT_DIR/head-after.json"
   ```

## Exit check

- The freshness heartbeat is fresh at every gateway of the cluster, and the
  watch passes its gate for the drill transaction.
- If partition mode was used: the declaration, the renewals, the end and the
  reconciliation report are all receipted, and the incident commander and
  security have reviewed the use (`OPS-121`).
- Time from the page to the recorded decision is recorded; the target is 15
  minutes.

## Drill

Twice a year (`OPS-100`). The specification asks for a drill that proves the
degradation ladder, the sustained-partition page and the reconciliation report
produced when the partition ends, and that includes the declaration of
partition mode by two administrators. This repository has no such drill.
Nothing here sends the page, makes an enforcement point honour a declaration
or produces the report, so record the missing drill as a gap against
`OPS-100`. The nearest evidence is in-process tests of the ladder
(`tatarus-revocation`, `tatarus-pep`) and of the partition-mode controller
(`tatarus-revocation-global`, `tests/partition_freshness.rs`). They run in CI,
leave no receipt and say nothing about a reference deployment.

## Not yet automated

Declaring and renewing partition mode is a `tatarus-revocation-global`
operation (`PartitionModeController::activate_partition_mode`) that needs two
signatures from two different people with two different keys. Ending it needs
none: it ends at its expiry, or when the caller records that contact has
returned (`end_partition_mode`), and a cluster stops honouring it once it
completes a full sync with the global tier. The review that follows needs the
incident commander and a security reviewer, who must not be among the
declarers. The library carries the two-administrator record; this repository
has no command to collect and publish a declaration, nothing that makes an
enforcement point honour one, and no partition mode in the Token Service
(step 2, [TD11](../kernel/known-limits.md#tatarus-tokend)). Use only a qualified administrative
integration that verifies both signatures. Without it, keep restrictions in
force.

Nothing in this repository sends the sustained-partition page in the Trigger
row (`REV-067`): it is a deployment alert rule over the Sustained partition
state, which the revocation library reports from 30 seconds. Nothing sends the
page when partition mode starts (`REV-089`) or produces the reconciliation
report (`REV-093`) either.
