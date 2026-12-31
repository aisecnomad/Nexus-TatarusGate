# Approval flood

| | |
|---|---|
| Trigger | The approval-pressure alert for an approver group (`OPS-067`, `APR-119` to `APR-122`). The throughput governor in `tatarus-approval` defines three conditions, with these default thresholds: arrival band (more than 30 arrivals in the last hour), expired-or-shed share (at least 40% of at least 5 resolved tickets) and single source (one agent holding more than half of at least 4 pending tickets). The alert names the source workload and subject |
| Owner | Security operations with the rota lead |
| Target | The source of the flood identified and quarantined in 10 minutes |
| What stops while it runs | The delegation trees of the source are stopped: a workload kill stops them, a logical-agent kill is advisory (`REV-023`). The approvers of the affected queue are told to pause work on it until the flood is cleared (`OPS-068`) |

Approvers never work through a flood. Pausing the queue is the first action,
not the last, because a flood is how an attacker buys a tired approver.

## Steps

1. Pause the affected queue using the deployment's intake and redemption
   controls. Notify its approvers on the independent channel and confirm
   the pause before investigating.
2. Use authenticated intake records to correlate the tenant, ticket ID,
   subject, requesting workload and logical agent. Verify the suspected
   source against the deployment's own record of live trees before revoking
   anything; no tool in this repository lists the live trees of an agent or
   workload. Poll `GET /v1/tickets/{id}` with the intake identity that
   created the ticket to retrieve its status. Its
   response contains neither the subject nor the actor chain.

3. Quarantine the source. Kill the workload the alert names, with
   `--kind workload` and its SPIFFE ID. That spans every instance and is the
   only kill certain to stop the agent, but it also stops every other agent
   the workload hosts. To stop less, target one specific `instance`, or the
   logical agent with `--kind logical-agent`. A logical-agent kill stops the
   trees carrying that label but is advisory, because the label is the
   runtime's word (`REV-023`). Record the reason code `approval_flood`. Then
   use the creating intake identity to send an empty
   `POST /v1/tickets/{id}/void` for each pending ticket. If the identity is
   compromised or unavailable, or a ticket has already been handed off,
   block redemption until the affected tickets have expired.

   ```bash
   tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --tenant "$TENANT" --kind workload --value "$SOURCE_WORKLOAD_SPIFFE_ID" \
     --owner "$SECOPS_ONCALL" --reason-code approval_flood
   ```

   Set `$SECOPS_ONCALL` to an identifier of 1 to 256 characters from ASCII letters,
   digits and `._:/-`, for example `person:7f3a9c`. An email address or a name
   with spaces is refused. The value must be an identifier of its kind (a
   SPIFFE ID for `workload`): `tatarusctl kill` and the authority both refuse
   one that is not, before anything is committed. No tool in this repository
   lifts a committed kill (`REV-059`), so check that the value names the
   workload you mean before sending.

4. Confirm the queue drains: the open-ticket count for the queue falls to the
   tickets not minted by the source, and the single-source alert stops firing
   for the group.
5. Lift the pause for the approver group and tell them which tickets were
   voided so none is re-requested by a confused user.

## Exit check

- The single-source alert no longer fires for the group. The arrival-band
  alert stops once the flood's arrivals leave the one-hour window. The
  expired-or-shed share alert is computed from the group's cumulative
  counters, so it keeps firing until the group's decisions exceed 1.5 times
  its expired and shed tickets. Record its state instead of waiting for it to
  clear.
- The source's trees are killed, and its pending tickets are void or
  redemption of them is blocked until they expire.
- Time from the alert to the kill is recorded; the target is 10 minutes.
- The approver group's latest drill report (false-accept rate with its
  sample size and 95% confidence interval, `OPS-108`, `DEP-289`) is reviewed
  with the group owner, not per individual (`OPS-113`). A group with no
  report is recorded as a gap. No false-accept rate is computed from the
  flood's own tickets.

## Drill

The specification asks for this drill every quarter (`OPS-096`). One agent
floods a group's queue, and the drill is meant to prove the rate limits, the
lanes and the alert: the limits shed the excess, other lanes keep their
capacity, and the alert fires and names the source. The flood tickets should be
drill tickets, minted for a test identity against a sink backend (`OPS-114`;
see [Run approver drills](run-approver-drills.md)), so that no approver is
asked to approve a real action. The specification does not say whether drill
tickets on real queues count toward the throughput limits and the
approval-pressure alert (`OPS-Q15`), so settle that before relying on them to
exercise the limits. The drill does not exist yet: no attack loop is built in
this repository, and nothing applies the rate limits, lanes or alert to the
desk's queue. Until it does,
rehearse steps 1 to 5 by hand on the reference deployment and record the
missing drill as an outstanding drill gap.

## Not yet automated

The deployment supplies the queue telemetry, pause controls, intake
inventory, live tree inventory and cancellation workflow (`OPS-067`). The
throughput governor (limits, lanes and the pressure alert) is a library that
no desk or gateway calls. The desk limits how many tickets it takes in only
by its ticket cap (65,536 by default). The desk HTTP API has no tenant
listing or operator void route. The attack loop, its flood traffic and a
pager transport are not built here. No tool in this repository lifts a
committed kill (`REV-059`). A successful CLI kill confirms a local authority
commit. Verify that all relevant gateways apply that selector and that
redemption stays blocked before lifting the pause.
