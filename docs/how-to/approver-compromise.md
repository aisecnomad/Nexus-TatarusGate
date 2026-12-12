# Compromised approver or lost authenticator

| | |
|---|---|
| Trigger | A report from the approver or their manager, or a drill failure pattern (`OPS-069`) |
| Owner | Platform security on-call |
| Target | The approver's pending approvals voided in 5 minutes |
| What stops while it runs | Approvals by that approver are not accepted. Their recent approvals are reviewed (`OPS-070`) |

A lost authenticator and a compromised approver are handled the same way,
because the Verifier cannot tell them apart: in both cases a credential may
be in someone else's hands.

## Steps

1. Revoke the approver in the Registry. The approver entry carries a
   `revoked` flag, and the Registry envelope is re-signed by the two Registry
   signers; a desk that loads the new envelope refuses assertions from the
   approver's credentials and excludes them from every rota.

   ```bash
   tatarus-registry-sign --input "$REGISTRY_DIR/registry.json" --revoke-approver "$PERSON" \
     --signer-key "$SIGNER_A" --cosigner-key "$SIGNER_B" --output "$REGISTRY_DIR/registry.v$NEXT.dsse"
   ```

2. Reload the Registry on every Verifier desk. The desk reloads on `SIGHUP`
   and refuses to downgrade the version; the `--versions` guard records the
   version it accepted.

   ```bash
   kubectl -n tatarus-approval exec deploy/tatarus-approval-verifier -- kill -HUP 1
   kubectl -n tatarus-approval logs deploy/tatarus-approval-verifier --since=1m | grep -i registry
   ```

3. Void the approver's pending tickets. Every ticket that holds a rule the
   approver could satisfy, and that no one else has yet approved, is voided
   with the reason `approver_revoked`; the requesting user is told to request
   again, and the ticket is reissued to the remaining on-duty approvers.
4. Review the approver's approvals of the last 30 days. Each approval is a
   receipt that names the ticket, the rule and the sign count. A sign count
   that moved backwards or jumped is the clone signal; any such approval is
   reported to the affected tenant.

   ```bash
   tatarusctl receipt-verify --spool "$RECEIPT_SPOOL" --node "$NODE" --key "$AUDIT_PUBKEY" \
     --expected-head "$RETAINED_HEAD" && grep -F "\"approver\":\"$PERSON\"" "$RECEIPT_SPOOL"/*.jsonl > "$INCIDENT_DIR/recent-approvals.jsonl"
   ```

5. Re-enrol the approver with a new authenticator through the enrolment
   ceremony when the report is a loss, or after the investigation when it is a
   compromise. The old credential id never returns.

## Exit check

- An assertion signed by any of the approver's old credentials is refused by
  every desk with `approver_not_eligible`.
- No pending ticket lists the approver among its eligible approvers.
- The review of recent approvals is recorded in the incident.
- Time from the report to the last voided ticket is recorded; the target is
  5 minutes.

## Drill

Monthly, as part of the approval phishing drill for each approver group
(`OPS-097`): one drill ticket per quarter is answered with a revoked drill
credential and must be refused.

## Not yet automated

`tatarus-registry-sign` stands for the Registry's two-signer envelope tool,
which exists as the `tatarus_registry::sign` library and not as a command.
The desk voids tickets individually today; the bulk void by approver in step
3 is tracked against `OPS-069`. The enrolment ceremony of step 5 is not
built. Steps 2 and 4 run today.
