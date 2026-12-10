# Approval flood

> **Today:** the approval-pressure alert and the queue it watches exist only
> as library code (`tatarus-approval`); no Approval Broker or Verifier runs,
> and no enforcement point reads the kill list
> ([Read this first](README.md#read-this-first)). Scaling the source to zero in
> step 5 is what stops it today.

## Trigger

The approval-pressure alert

The alert fires when arrivals leave the group's band, when too many tickets
expire or are shed, or when one source dominates a queue. It names the group
and the source agent and user (`ApprovalPressureAlert` in `tatarus-approval`),
but nothing raises it to a person yet. Until something does, start this
runbook when approvers report a flood of requests. Drill tickets can look like
a flood; check the requests are not a drill before acting (`OPS-Q15`).

## Owner

Security operations with the rota lead

Security operations is not yet a role in the specification's roles table
(`OPS-Q5`). The rota lead cannot be a requester on the group's routes.

## Target

Source identified and quarantined in 10 minutes

The clock starts at the alert, or at the approvers' report.

## What stops while it runs

The source agent's trees. Approvers are told to pause that queue

Other agents' trees keep running, on the same routes too. Other approver
groups keep working.

## Steps

1. Set the variables for this incident.

   ```bash
   export TENANT=acme                                              # the source's namespace
   export SOURCE_WORKLOAD=spiffe://acme.example/ns/acme/sa/agent   # the source's SPIFFE ID
   export SOURCE_DEPLOYMENT=agent                                  # the Kubernetes Deployment that runs it
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: tell the approvers of the group to pause that queue: approve
   nothing from it until told, and leave its requests pending or deny them.
   A flood is how an attacker gets a tired approver to click through.

3. Not yet available: reading the source off the alert or the queue. No
   Approval Broker or queue view exists. Instead, identify the agent and the
   user that dominate the group's pending requests from the requests the
   approvers can see, and match the agent to its Registry entry and SPIFFE ID.

4. Kill the source's workload, on the authority's host. If the source is a
   logical agent in a shared runtime, a kill of its label stops only that
   label's trees and is advisory, because the label is the runtime's word.
   The workload kill is the one certain to stop it, and it stops every logical
   agent in that runtime: check the Registry entry for how many. No command
   lifts the kill; issue it only if the workload should stay stopped until two
   people lift it.

   ```bash
   tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
     --tenant="$TENANT" --kind workload --value="$SOURCE_WORKLOAD" \
     --owner="$OPERATOR" --reason-code approval-flood \
     >> "$EVIDENCE_DIR/kills.jsonl"
   ```

5. Stop the workload at the platform too, because no enforcement point reads
   the kill yet. Scaling to zero is one of the moves the specification allows
   without the controller. Keep its definition first, so it can be restored
   after review.

   ```bash
   kubectl get deployment "$SOURCE_DEPLOYMENT" --namespace "$TENANT" --output yaml > "$EVIDENCE_DIR/source-deployment.yaml"
   kubectl scale deployment "$SOURCE_DEPLOYMENT" --namespace "$TENANT" --replicas=0
   ```

6. Not yet available: voiding the source's pending tickets and suspending its
   trees in the approval queue (`ThroughputGovernor` in `tatarus-approval` has
   no service to run in). Instead, the approvers deny the source's pending
   requests, which the pause in step 2 already holds.

7. Save the verified revocation head, and store a copy away from the
   authority's host. The journal must still hold the cluster's last retained
   head (`REVOCATION_CHECKPOINT`), so a journal that lost kills it held before
   cannot pass.

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/revocation-head.json"
   ```

8. Manual: once the source is stopped and its requests are denied, tell the
   approvers they can resume the queue, and record the time.

## Exit check

The source runs no pod, a watcher sees the kill, and the approvers have been
told:

```bash
kubectl get deployment "$SOURCE_DEPLOYMENT" --namespace "$TENANT" --output jsonpath='{.status.replicas}'   # empty or 0
timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
  --freshness-key "$FRESHNESS_KEY" --tenant="$TENANT" --kind workload --value="$SOURCE_WORKLOAD" > "$EVIDENCE_DIR/watch.jsonl"
tail -n 1 "$EVIDENCE_DIR/watch.jsonl"
```

The last line must say `revoked`. Record the time from the alert to the
kill.

## Drill record

Unconfirmed: no drill has run. The approval flood drill, quarterly
([Drills](../deployment.md#drills)), proves the rate limits, the lanes and the
pressure alert. Record each run below (`OPS-046`); a miss changes the steps or
the target (`OPS-047`).

| Date | Where | Run by | Source stopped after | Target met | Record |
|---|---|---|---|---|---|
