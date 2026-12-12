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

1. Tell the affected approver group to pause. The independent notice channel
   carries the pause; the signing page of every open ticket in that queue
   shows it too, so an approver who missed the notice sees it before signing.
2. Identify the source. The Approval Verifier's desk status endpoint lists the
   open tickets of a tenant with their subject and requesting workload;
   group by `sub` and by `actor_chain` and take the top entry.

   ```bash
   for id in $(cat "$INCIDENT_DIR/open-tickets.txt"); do
     tatarus-desk-get "https://$DESK/v1/tickets/$id" ; done | jq -r '[.subject.sub, .subject.actor_chain[-1]] | @tsv' | sort | uniq -c | sort -rn | head
   ```

3. Quarantine the source. Kill its delegation trees by logical agent (every
   tree the agent holds) or by workload (one instance) with the reason code
   `approval_flood`. Then void the pending tickets of those trees at the
   desk, so that no approver signs for a tree that is already dead.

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

The approval-pressure alert, the per-queue pause flag and the throughput
lanes are not yet built in `tatarus-approval` or the Verifier; the desk
status endpoint returns one ticket by id, and there is no listing by tenant,
so the `open-tickets.txt` input in step 2 comes today from the Token
Service's ticket table. `tatarus-desk-get` stands for an mTLS GET with the
operator's workload identity against the desk API. The desk does not yet
learn of a tree's end, so the void in step 3 is one explicit void per ticket.
Each gap is tracked against `OPS-067`; the kill in step 3 runs today.
