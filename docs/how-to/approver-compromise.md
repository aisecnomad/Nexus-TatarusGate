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

1. Suspend affected approvals and redemption. Through the trusted
   Registry publisher, revoke the approver, obtain the required signatures
   on a higher version and install it at the configured path on each desk.
2. Reload the Registry on **each** local desk, including standalone desk
   services. An origin using a remote desk cannot reload that desk.
   For a single pod where the verifier runs as PID 1, use the following
   example with the correct namespace and container.

   ```bash
   kubectl -n tatarus-approval exec "$DESK_POD" -- kill -HUP 1
   kubectl -n tatarus-approval logs "$DESK_POD" --since=1m
   ```

   Confirm a new `registry reloaded` event and verify the revoked identity
   is rejected on each desk. A failed reload leaves the previous Registry
   active. Keep any unverified desk out of service.

3. Identify affected tickets at the authoritative approval store. Cancel
   pending tickets and block redemption of previously approved tickets
   until revalidated. A desk Registry refresh alone cannot revoke an
   issued approval. If cancellation is unavailable, keep redemption
   suspended until all affected tickets expire.
4. Review the last 30 days of authenticated approval records. Check the
   ticket, credential, rule and authenticator counter evidence where
   available. Escalate missing evidence and report suspect approvals to
   the affected tenants. The local decision spool has no approver or sign
   count fields. `receipt-verify` checks its chain and final head only.

5. Re-enrol the approver with a new authenticator through the enrolment
   ceremony ([enrol an approver](enrol-an-approver.md)) when the report is a
   loss, or after the investigation when it is a compromise. The old
   credential id never returns.

## Exit check

- Every desk refuses assertions from the approver's old credentials.
- No pending ticket lists the approver among its eligible approvers.
- The review of recent approvals is recorded in the incident.
- Time from the report to the last voided ticket is recorded; the target is
  5 minutes.

## Drill

Monthly, as part of the approval phishing drill for each approver group
(`OPS-097`): one drill ticket per quarter is answered with a revoked drill
credential and must be refused.

## Not yet automated

The local desk supports `SIGHUP` reload and checks the current Registry
on assertions. Its HTTP API provides no operator void route. The Registry
publisher, cancellation and redemption controls and durable approval
history require deployment integrations (`OPS-069`). The re-enrolment
ceremony runs on the Verifier ([enrol an approver](enrol-an-approver.md)),
but the identity provider's sign-in, the bridge that signs the enrolment
grant and the two-signer Registry signing of the result stay out of band.
