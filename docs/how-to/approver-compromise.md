# Compromised approver or lost authenticator

| | |
|---|---|
| Trigger | A report of a lost authenticator or suspected compromise (`OPS-069`). The requirement also names a drill failure pattern but does not define it (`OPS-Q9`). Drill results name an approver group and no approver, so a drill failure leads to a report about a person |
| Owner | Platform security on-call |
| Target | The approver's pending approvals voided in 5 minutes |
| What stops while it runs | Approvals by that approver are not accepted. Their recent approvals are reviewed (`OPS-070`) |

A lost authenticator and a compromised approver are handled the same way,
because the Verifier cannot tell them apart: in both cases a credential may
be in someone else's hands.

## Steps

1. Suspend affected approvals and redemption. The Registry publisher is the
   deployment's own; no command in this repository signs a Registry.
   Through it, revoke the approver (set `revoked` on their entry), obtain
   the required signatures on a higher version and install it at the
   `--registry` path on each desk.

2. Reload the Registry on **each** local desk, including standalone desk
   services. An origin using a remote desk cannot reload that desk.
   The following is the deployment's own command, for a single pod where the
   verifier runs as PID 1 and the image has `kill`. Use your own namespace,
   pod and container.

   ```bash
   kubectl -n tatarus-approval exec "$DESK_POD" -- kill -HUP 1
   kubectl -n tatarus-approval logs "$DESK_POD" --since=1m
   ```

   Confirm a new `registry reloaded` line on each desk. The line carries no
   version or digest and is also printed when the file at the path has not
   changed, so also confirm that the file installed on that desk is the
   higher version. A failed reload (`registry not reloaded`) leaves the
   previous Registry active.

   No route or command reports the loaded version or tests a credential.
   The direct check needs the old authenticator. On each desk, present a
   correctly signed assertion from the revoked credential on a test ticket
   for a harmless target that the desk holds. A badly signed one is refused
   the same way by every desk, so it proves nothing. A desk that has the new
   Registry refuses it with 403 `assertion_refused`. If a desk accepts it, or
   refuses it as `approver_not_eligible`, that desk still holds the old
   Registry. Do not use a live ticket: each assertion that a desk refuses
   with 403 `assertion_refused` counts against the ticket's limit of 16. The
   16th refusal is answered with 429 `exhausted` and voids the ticket. Do not
   use a drill ticket either: an approval on one counts as a false accept for
   its group. Keep any unverified desk out of service.

3. Identify affected tickets from the intake caller's own records: the
   ticket ids it registered and each intake receipt (`recipients`,
   `expires_at`). The desk has no route to list, search or cancel tickets,
   and it holds them in memory only, so a desk that restarted has lost them.
   While the desk still holds a ticket, `GET /v1/tickets/{id}` shows who
   approved it. Cancel pending tickets with the deployment's own
   cancellation workflow and block redemption of previously approved
   tickets until they are revalidated.

   A desk Registry reload does not touch the tickets that desk already holds
   or the approvals recorded on them. A pending ticket that holds the
   revoked approver's approval can still reach `approved` when a second
   approver signs.

   Redemption does re-check approvals. The redeemer (the Token Service,
   which redeems an approved ticket at the mint) withdraws a revoked
   approver's approval and, if that leaves a rule short, refuses the ticket
   (`NotApproved`). It checks only against the Registry and revocations it
   has itself loaded. So load the higher Registry version into the redeemer
   as well as the desks (`TokenService::set_approver_registry`). Until it
   holds that version, add the person to `live_revoked_people` in its
   exclusions with `set_approval_exclusions`. That call replaces the whole
   context, so keep the other members. Keep redemption blocked until this
   is confirmed. The shipped `tatarus-tokend` redeems no approval
   ([TD5](../kernel/known-limits.md#tatarus-tokend)), so the redeemer is the
   deployment's own. No test in this repository calls
   `set_approval_exclusions`, so this behaviour is read from
   `Ticket::redeem_at_mint` and not shown by a run. Try it on a test ticket
   before you rely on it.

   If cancellation is unavailable, keep redemption suspended until every
   affected ticket has expired. That is up to 15 minutes for a ticket with
   one approver, 30 minutes with two approvers and up to 24 hours on an
   asynchronous route, so this fallback misses the 5-minute target.

4. Review the approver's approvals over the look-back window. This runbook
   uses 30 days; the requirement leaves the window open (`OPS-070`,
   `OPS-Q9`). Use the approval records the deployment keeps. The Verifier
   keeps no approval history: its tickets are in memory and are lost when
   the desk restarts. At redemption the Token Service returns a Receipt WAL
   `ApprovalUse` statement with each approver's person and key id. The host
   that calls it signs and writes it, and the shipped `tatarus-tokend` never
   reaches it. Check the ticket, credential and rule evidence the deployment
   kept from the desk's ticket status. No
   component records the authenticator counter of an approval. The kernel
   returns it and stores none
   ([DOC-3](../kernel/known-limits.md#library-claims-that-are-not-a-live-control-tg-aud-077)),
   and the desk keeps only the newest counter per credential, in memory. So
   counter evidence exists only if the deployment captured the assertions.
   Escalate missing evidence and report suspect approvals to the affected
   tenants. The local decision spool has no approver or sign count fields.
   `tatarusctl receipt-verify` authenticates every record in it under the
   pinned node key. It detects records removed from the end of the spool
   only when given an independently retained head with `--expected-head`.

5. Re-enrol the approver with a new authenticator through the enrolment
   ceremony ([enrol an approver](enrol-an-approver.md)) when the report is a
   loss, or after the investigation when it is a compromise. Do not let the
   old credential id return: nothing in the software prevents it. The
   signers drop every credential id listed under `replaces` in the same
   Registry version that clears `revoked` for the person. When
   `registry_checked` is false, `replaces` is empty and they list the
   person's credentials in the current file themselves. If they keep the old
   entry, the old authenticator approves again. Check the published Registry
   for the old id before closing the incident.

## Exit check

- Every desk refuses assertions from the approver's old credentials.
- No pending ticket can still reach `approved` with the revoked approver's
  approval. Every desk refuses their credentials (first bullet), and the
  deployment's own ticket records show no pending ticket notified to them, or
  each such ticket is cancelled or has expired. A reload does not change a
  ticket's notified approvers; the desk refuses the revoked approver at the
  assertion.
- The redeemer holds the higher Registry (or, until it does, the revocation
  in `live_revoked_people`), and redemption was unblocked only after that was
  confirmed.
- The review of recent approvals is recorded in the incident.
- Time from the report to the last voided ticket is recorded; the target is
  5 minutes. A ticket left to expire under the step 3 fallback is not voided
  and misses the target.

## Drill

Monthly, as part of the approval phishing drill for each approver group
(`OPS-097`). The drill library mints only phishing tickets, which people must
refuse, and the loop that runs it is the deployment's own
([run approver drills](run-approver-drills.md)).

This runbook also asks for one more check, once a quarter: answer a drill
ticket with a correctly signed assertion from a revoked drill credential and
confirm that it is refused with 403 `assertion_refused`. `OPS-097` does not
ask for it, and the quarterly cadence is this runbook's own choice. It is
not built here: no tool provisions the drill credential or signs the
assertion, so the deployment supplies both. Only unit tests exercise the
refusal of a revoked credential, for example
`crates/tatarus-approval-verifier/tests/ceremony.rs`.

## Not yet automated

The local desk supports `SIGHUP` reload and checks the current Registry
on assertions. It reports no loaded Registry version. No route or command
tests a credential, and no command registers a test ticket. Its HTTP API
provides no route to list, search or cancel tickets and no operator void
route, and the desk holds tickets in memory only. The shipped
`tatarus-tokend` redeems no approval
([TD5](../kernel/known-limits.md#tatarus-tokend)), so the redemption-time
check exists only in a redeemer the deployment builds on the library.

The Registry publisher, cancellation and redemption controls and durable
approval history, including the authenticator counter of each approval,
require deployment integrations. The 5-minute target of `OPS-069` depends on
the first three. The review of recent approvals (`OPS-070`) depends on the
history. The quarterly revoked-credential check (see Drill) has no tool
behind it. The re-enrolment ceremony runs on the Verifier
([enrol an approver](enrol-an-approver.md)), but the identity provider's
sign-in, the bridge that signs the enrolment grant, the two-signer Registry
signing of the result and dropping the replaced credential from the file stay
out of band.
