# Approver compromise or lost authenticator

> **Today:** the Approval Verifier is not built, and approvals and their
> tickets exist only as library code (`tatarus-approval`), so no command voids
> an approver's approvals ([Read this first](README.md#read-this-first)). The
> identity provider step below is what stops the approver today.

## Trigger

A report, or a drill failure pattern

A report is the approver's own (a lost or stolen security key, a phone gone),
or anyone's suspicion that an approver's account is in other hands. No drill
failure pattern is defined yet (`OPS-Q9`). Record which one started the
runbook: a lost authenticator alone does not mean the person is compromised,
and step 4 applies to a compromise only.

## Owner

Platform security on-call

The owner cannot be a policy author for the same change.

## Target

Pending approvals voided in 5 minutes

The clock starts at the report.

## What stops while it runs

That approver's approvals. Recent ones are reviewed

Other approvers of the same groups keep approving. The approver's own work as
a user stops too if step 4 runs.

## Steps

1. Set the variables for this incident.

   ```bash
   export TENANT=acme                       # a tenant the approver works in; repeat step 4 per tenant
   export APPROVER_SUB=00u1a2b3c4d5e6f7     # the approver's subject at the identity provider
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: in the identity provider, remove the lost authenticator, or, for a
   compromise, disable the approver's account. This is what stops new
   approvals today: no assertion can be made with an authenticator the
   identity provider no longer accepts. Record the time.

3. Not yet available: voiding every pending approval of the approver in one
   step. `Ticket::deactivate_person` in `tatarus-approval` voids them one
   ticket at a time, and no ticket store or Approval Verifier runs. Instead,
   tell the rota lead of each of the approver's groups to treat every pending
   request the approver approved, and that has not yet run, as unapproved:
   deny it or have another approver decide it again.

4. For a compromise, kill the approver's own sessions in each tenant they
   work in, on the authority's host. A user kill ends every tree the user
   started; it does not void approvals, which step 3 handles. No command lifts
   it. Skip this step for a lost authenticator alone.

   ```bash
   tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
     --tenant="$TENANT" --kind user --value="$APPROVER_SUB" \
     --owner="$OPERATOR" --reason-code approver-compromise \
     >> "$EVIDENCE_DIR/kills.jsonl"
   ```

5. Not yet available: removing the authenticator's public key from the
   Registry, which needs a second administrator's signature. Instead, change
   the Registry entry through its own change process with a second
   administrator, and archive the old key beside the approvals it verified.

6. Not yet available: listing the approver's recent approvals. No approval
   store exists, and the look-back window is not defined (`OPS-Q9`). Instead,
   choose the window from the report, back to the last time the authenticator
   was known to be in the approver's hands, and review every approval the
   approver gave in it, from the receipts. Record the window and each
   approval's outcome.

## Exit check

- The identity provider shows the authenticator removed, or the account
  disabled, within 5 minutes of the report.
- Each rota lead has confirmed step 3 for their group.
- For a compromise, a watcher sees the user kill. The last line must say
  `revoked`:

  ```bash
  timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
    --freshness-key "$FRESHNESS_KEY" --tenant="$TENANT" --kind user --value="$APPROVER_SUB" > "$EVIDENCE_DIR/watch.jsonl"
  tail -n 1 "$EVIDENCE_DIR/watch.jsonl"
  ```

- The review window and its list of approvals are in the incident record.

## Drill record

Unconfirmed: no drill has run. No drill in the schedule times this runbook:
the approval phishing drill, monthly per approver group
([Drills](../deployment.md#drills)), measures false accepts, not how fast
pending approvals are voided. Until a drill measures the 5-minute target, it
stays unconfirmed (`OPS-046`). Record each run below; a miss changes the steps
or the target (`OPS-047`).

| Date | Where | Run by | Approvals voided after | Target met | Record |
|---|---|---|---|---|---|
