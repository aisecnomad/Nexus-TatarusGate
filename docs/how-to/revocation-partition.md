# Revocation partition

| | |
|---|---|
| Trigger | The sustained-partition page, at 30 seconds of revocation staleness (`REV-067`) |
| Owner | Platform on-call (`OPS-058`) |
| Target | A decision within 15 minutes, one of three: repair, fail over, or ask two administrators for partition mode |
| What stops while it runs | High-impact calls and new delegations in the affected cluster are refused. Other clusters are not affected (`OPS-059`) |

The cluster is already in the Restricted state when the page fires. Nothing
in this runbook widens what it serves until the decision is made and, for
partition mode, recorded by two administrators.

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
     (`REV-078`).

     ```bash
     kubectl -n tatarus-trust rollout restart statefulset/tatarus-revocation
     ```

   - **Fail over** when the cluster's revocation service cannot be repaired
     but another region's can serve it. Point the cluster's pull feed at the
     surviving region only if it serves the same verified history and pins.
     Confirm a fresh heartbeat and matching checkpoint.
   - **Partition mode** when the cluster is healthy, the global tier is
     unreachable, and the business cost of refusing high-impact work exceeds
     the stated exposure (`REV-086`). It needs two administrators, whose
     identities are recorded with their acceptance (`REV-083`, `REV-087`).
     The security team is paged as it starts (`REV-089`). It ends by itself in
     4 hours unless two administrators renew it, and immediately on renewed
     contact (`REV-090`, `REV-091`).

3. When contact returns, the cluster's list and the global list merge; a kill
   on either side is in force (`REV-092`). Produce the reconciliation report
   and review every flagged action whose principal had been revoked on the
   other side (`REV-093`). See `reconcile-replicas.md` for the Receipt WAL
   side of the same check.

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

Twice a year (`OPS-100`). The drill proves the degradation ladder, the
sustained-partition page and the reconciliation report produced when the
partition ends. It includes the declaration of partition mode by two
administrators on the reference deployment.

## Not yet automated

Declaring, renewing and ending partition mode is a `tatarus-revocation-global`
operation that needs two signatures. The library carries the two-administrator
record; this repository has no command to collect and publish a
declaration. Use only a qualified administrative integration that verifies
both signatures. Without it, keep restrictions in force.
