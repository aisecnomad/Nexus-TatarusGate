# Approval flood

| | |
|---|---|
| Trigger | The approval-pressure alert: a queue's arrival rate or depth exceeds the throughput limit for its lane (`OPS-067`) |
| Owner | Security operations with the rota lead |
| Target | The source of the flood identified and quarantined in 10 minutes |
| What stops while it runs | The delegation trees of the source agent are stopped. The approvers of the affected queue are told to pause work on it until the flood is cleared (`OPS-068`) |

Approvers never work through a flood. Pausing the queue is the first action,
not the last, because a flood is how an attacker buys a tired approver.

## Steps

1. Pause the affected queue using the deployment's intake and redemption
   controls. Notify its approvers on the independent channel and confirm
   the pause before investigating.
2. Use authenticated intake records to correlate the tenant, ticket ID,
   subject, requesting workload and logical agent. Verify the suspected
   source against the live tree inventory before revoking anything. The
   desk's `GET /v1/tickets/{id}` returns ticket status. Its response
   contains neither the subject nor the actor chain.

3. Quarantine the source. Kill its delegation trees by logical agent (every
   tree the agent holds) or target one specific `instance`. A `workload`
   selector spans instances. Record the reason code
   `approval_flood`. Then void the pending tickets of those trees at the
   authoritative approval store. If cancellation is unavailable, block
   redemption until the affected tickets have expired.

   ```bash
   tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --tenant "$TENANT" --kind logical-agent --value "$AGENT" \
     --owner "$SECOPS_ONCALL" --reason-code approval_flood
   ```

4. Confirm the queue drains: the open-ticket count for the queue falls to the
   tickets not minted by the source, and the approval-pressure alert clears.
5. Lift the pause for the approver group and tell them which tickets were
   voided so none is re-requested by a confused user.

## Exit check

- The approval-pressure alert is clear.
- The source agent's trees are killed and its pending tickets are void.
- Time from the alert to the kill is recorded; the target is 10 minutes.
- The approver group's false-accept rate for the day is reviewed with the
  group owner, not per individual (`OPS-113`).

## Drill

Every quarter (`OPS-096`), driven by the attack loop against the real queue
with drill tickets minted for a test identity against a sink backend
(`OPS-105`, `OPS-114`; see [Run approver drills](run-approver-drills.md)).
The drill proves the rate limits, the lanes and the
alert.

## Not yet automated

The deployment supplies the queue telemetry, pause controls, intake
inventory and cancellation workflow (`OPS-067`). The desk HTTP API has
no tenant listing or operator void route. A successful CLI kill confirms a
local authority commit. Verify that all relevant gateways apply that
selector and that redemption stays blocked before lifting the pause.
