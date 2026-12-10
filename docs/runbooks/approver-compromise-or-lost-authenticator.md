# Approver compromise or lost authenticator

> **Today:** the Approval Verifier and the Token Service do not run as
> services, and approvals and their tickets exist only as library code
> (`tatarus-approval`), so no command voids an approver's approvals, and
> nothing reads the kill list ([Read this first](README.md#read-this-first)).
> Once they run, a signature counts only while the approver's Registry entry
> lists its key and does not mark the approver revoked, so the Registry
> change in step 3 stops approvals. Until then the rota leads of step 4 do,
> and the identity provider step stops sign-ins.

## Trigger

A report, or a drill failure pattern

A report is the approver's own (a lost or stolen security key, a phone gone),
or anyone's suspicion that an approver's account is in other hands. No drill
failure pattern is defined yet (`OPS-Q9`). Record which one started the
runbook: a lost authenticator alone does not mean the person is compromised,
and steps 5 to 7 apply to a compromise only.

## Owner

Platform security on-call

The owner cannot be a policy author for the same change.

## Target

Pending approvals voided in 5 minutes

The clock starts at the report: `PAGED_AT` is when it reached the paging
system, or when it was made if it came another way. Until a Token Service
runs, the approvals are voided when the last rota lead confirms, in step 4,
that every request of their groups the approver approved is denied or
decided again, or that none is pending.

## What stops while it runs

That approver's approvals. Recent ones are reviewed

Other approvers of the same groups keep approving. For a compromise, the
approver's own work stops too: step 2 disables their account, and once
enforcement reads the kill list, the kills of step 6 refuse their trees in
each tenant they name until two people lift them.

## Steps

1. Record when work starts. The target runs from `PAGED_AT`, not from this
   time. A re-run keeps the first time.

   ```bash
   [ -e "${EVIDENCE_DIR:?}/started-at" ] || date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: in the identity provider, first save in `$EVIDENCE_DIR` the
   approver's account's list of authenticators and its active sessions, as
   they stand. It is one screen or one call, so it delays nothing, and the
   actions below take entries off both lists.

   For a lost authenticator, then remove it from the account. If it was on
   a device that holds sessions, such as a phone or a laptop, also end the
   account's sessions and refresh tokens; the approver signs in again. For a
   compromise, then disable the account with the identity provider's
   reversible action, such as suspend or block sign-in, never deactivate or
   delete: products differ, some cannot undo those, and step 6 expects the
   day the account is restored. Then end all of its sessions and refresh
   tokens with the provider's own revoke action, since whether disabling
   ends them varies by product. Which action is reversible, and whether
   removing an authenticator or disabling the account keeps the log saved
   below, are facts about your identity provider: record them beside this
   runbook before an incident, not during one. Where they are not recorded,
   contain first and save the log at once after; containment never waits
   for the export.

   This stops sign-ins with the lost authenticator, or to the account. It
   does not stop approvals: a signature is checked against the approver's
   Registry entry, which this step does not change. Record the time of each
   action, then go on to steps 3 and 4 now, and come back to the rest of
   this step after step 4's messages are sent, or have a second person do
   it meanwhile. It can take long, and the approver's pending approvals stay
   live until step 4; the lost authenticator is off the account, or the
   account cannot be signed in to, while it waits.

   The rest of this step: save in `$EVIDENCE_DIR` the account's sign-in and
   factor log, back to the last time the authenticator, or for a compromise
   the account, was known to be in the approver's hands, so that a loss
   that later proves to be a theft keeps its record. For a compromise, then
   remove every authenticator added to the account since that time; the
   list saved first keeps them on record.

3. Not yet available: changing the approver's Registry entry with a command.
   The Registry is one file that two people in the role `registry_reviewer`
   sign, and no command edits or signs it. Instead, ask two holders of
   `registry_reviewer`, neither of them the approver, to sign a new version
   of the file with the change below, then go on to step 4 without waiting
   for them. Its version must be higher than the current one: the Registry
   refuses a lower version, and a different file at a version it has
   already accepted. For a lost
   authenticator, remove that credential, or mark the approver `revoked` if
   it is their only one, because a file that lists an approver with no
   credential does not load. For a compromise, mark the approver `revoked`,
   which refuses every credential they hold, including any enrolled while
   the account was in other hands. A revoked approver stays in the file so
   that old approvals still resolve. Archive a removed key beside the
   approvals it verified, and record the new Registry version and when it
   was published.

   Rotas are entries in the same file, and a revoked approver is never on
   duty (`ApproverEntry` in `tatarus-registry`). Include in the version the
   cover shifts the rota leads have arranged in step 4 by the time it is
   signed, but do not hold the revocation for them: once the Approval
   Broker runs, a rota with nobody on duty refuses its calls at once with
   `approver_unavailable`, which stops calls rather than lets them through.
   Put later cover in a next version.

   Not yet available: withdrawing the approver's own signing keys. A person
   can also hold keys in the trust roots, the file each node pins that says
   whose keys may sign as `registry_reviewer`, `policy_signer`,
   `kill_operator`, `platform_admin`, `incident_commander`, `key_custodian`
   or `approver_admin` (`TrustSigner` in `tatarus-trust`, which names the
   person as the Registry does). Marking the approver revoked in the
   Registry does not touch those keys, and no command or documented
   procedure removes a signer from the trust roots. Instead, after step 4's
   messages are sent, for a compromise, or a lost authenticator that held a
   signing key, check the trust roots for the approver and record each role
   they hold. Nodes accept that key until the file their configuration pins
   is issued again without it, so what it signed is live, not merely
   suspect. For each role held, look at what that role signs and is in
   force now, such as the current Registry version for `registry_reviewer`
   or the active policy bundle for `policy_signer`, and record its signers.
   Tell the incident commander at once of anything the approver's key signed
   since the time step 2 looks back to. Until the trust roots are issued
   again, never count the approver as a signer of anything in this
   incident. Tell the owners of the trust-roots file, and open an action
   with them to issue it again without the key.

   Once the Token Service runs, this is the change that stops approvals: it
   refuses a signature from a revoked approver or under a key the entry no
   longer lists (`verify_assertion` in `tatarus-approval`), and at the mint
   it withdraws an approval whose key the entry no longer binds to the
   approver (`redeem_at_mint`).

4. Not yet available: voiding every pending approval of the approver in one
   step. `Ticket::deactivate_person` in `tatarus-approval` voids them one
   ticket at a time, and no ticket store or Approval Verifier runs. Instead,
   tell the rota lead of each of the approver's groups to treat every
   approval by this approver as unapproved: those already given to a request
   that has not yet run, and any given later, since a stolen authenticator
   can still approve until the Registry version from step 3 is loaded. Each
   such request is denied, or another approver decides it again. Record
   when each lead confirms that every such request of their groups is denied
   or decided again, or that none is pending; the last of these is when the
   approvals were voided. The instruction stands until the incident
   commander ends it, once the lost credential, or for a compromise every
   credential of the approver, can no longer approve in the approval flow
   in use; when the services run, that is once the Registry version from
   step 3 is loaded. For a lost authenticator, a lead may accept an approval
   made after the report with a credential other than the lost one. Record
   when the instruction ends.

   Ask each lead to cover the approver's shifts on their rota too, so that
   it is never left with nobody on duty to answer its requests. Record the
   cover apart from the confirmations above: it is not part of the target.
   Today the cover is an arrangement between people; once the Approval
   Broker runs, it takes effect only through a Registry version that holds
   it (step 3).

5. Not yet available: finding the approver's handle in each tenant, which a
   compromise needs for step 6. A user kill must name the user as trees
   carry them: the opaque `sub`, `usr_` and 16 lowercase hexadecimal
   characters. The Token Service derives it from the tenant and the identity
   provider's issuer and subject, with a key only it holds
   (`derive_user_handle` in `tatarus-token-service`), so it differs in each
   tenant, and it is never the identity provider's subject or an e-mail
   address. Only the Token Service can derive the approver's handle in a
   tenant: it keeps the map from `sub` to the person, encrypted and under
   its own access rule, and no command reads that map or derives a handle.
   Never take a handle from a receipt or a delegation record, which carry
   at most the opaque `sub` and cannot show whose it is, nor from the
   approver's Registry entry, which holds one handle for all tenants. A kill on a wrong handle
   matches no tree or another person's, yet a watch for it says `revoked`,
   and no command lifts it.

   Instead, until a Token Service runs, skip steps 6 and 7: no tree exists
   for a user kill to match. Record that the approver was not killed as a
   user, and why. Once one runs, list every tenant whose routes the
   approver could start a tree in, and record where the list came from. Each must be the namespace of a
   route in the current Registry, since the tenant of a call is the
   namespace of the route it arrived on (`rules.rs` in `tatarus-registry`):
   a well-formed name that is not one still gets a handle, and its kill
   matches nothing while the real tenant stays unkilled. Have the Token
   Service's owners resolve the approver's handle in each tenant of that
   list, and write `$EVIDENCE_DIR/approver-handles.tsv` with one
   `tenant<TAB>handle` line for each. Record who resolved each handle.
   Leave out a tenant whose handle they cannot resolve, and record it as
   not killed. They hand over
   the file itself, never values for someone to type, and read its SHA-256
   aloud to the second person of step 6 separately, so a changed or
   mistyped file cannot pass. The file joins a person to their handles,
   which the specification keeps under the Token Service's own access rule:
   carry it only to the evidence directories, and never paste it into a
   ticket or a chat.

6. For a compromise, kill the approver as a user in each tenant of that
   file. Each kill is lasting, not a session kill:
   `tatarusctl kill` writes an entry with no session cutoff
   (`Kill::operator`), so once enforcement reads the list it refuses every
   tree the person starts in that tenant, now or later, until two people
   lift it. No command lifts it yet, and none writes a kill that ends only
   the current sessions; step 2 ends the sessions at the identity provider.
   A kill does not void approvals, which steps 3 and 4 handle. Today step 2
   is what stops the person; the kills are the record that enforcement will
   read.

   This step, step 7 and the exit check's block run on the authority's host
   ([Before you run a command](README.md#before-you-run-a-command)). If you
   wrote the file elsewhere, copy it and `paged-at` into the `EVIDENCE_DIR`
   of the same name there. Check the file there first. The block below
   prints its lines, its SHA-256 and `ok` only when the file is there, is
   not empty, and every line in it is a tenant as trees carry it (1 to 63
   lowercase letters, digits and inner hyphens) and a handle, separated by
   one tab. Otherwise it prints each line that is not, then `STOP`. A line
   ending in a carriage return is accepted, and the loop drops the return.
   Run it again whenever the file changes.

   ```bash
   test -s "${EVIDENCE_DIR:?}/approver-handles.tsv" \
     && { LC_ALL=C grep -n -v -x -E $'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\tusr_[0-9a-f]{16}\r?' "$EVIDENCE_DIR/approver-handles.tsv"; [ $? = 1 ]; } \
     && grep -n '' "$EVIDENCE_DIR/approver-handles.tsv" && sha256sum "$EVIDENCE_DIR/approver-handles.tsv" && echo ok \
     || echo 'STOP: approver-handles.tsv is missing, empty or has the lines above'
   ```

   Then check that the kills fit. A journal holds at most 10,000 entries and
   frees none, and once it is full every later kill in that cluster is
   refused ([known limit I8](../kernel/known-limits.md)). The line below
   prints how many stay free after these kills.

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" > "${EVIDENCE_DIR:?}/revocation-head-before.json.new" \
     && mv "$EVIDENCE_DIR/revocation-head-before.json.new" "$EVIDENCE_DIR/revocation-head-before.json" \
     && echo "free after these kills: $(( 10000 - $(jq '.sequence' "$EVIDENCE_DIR/revocation-head-before.json") - $(grep -c '' "$EVIDENCE_DIR/approver-handles.tsv") ))"
   ```

   `journal has no revocation entries` means none are in use, so 10,000
   less the lines of the file stay free. A tenant where this handle is
   already killed takes no entry, so the number printed is a floor. If it is
   negative, the kills do not all fit: the incident commander chooses the
   tenants to kill. Copy the file once to `approver-handles-resolved.tsv`
   in the same directory, keep only the chosen lines in
   `approver-handles.tsv`, record the rest as not killed, and run the file
   check above again, then the line below, which prints the resolved file's
   SHA-256 and `ok` only if every line kept is one of its lines. Otherwise
   kill them all: automated writes never take the last 2,000 entries, which
   are kept for operator kills such as these.

   ```bash
   sha256sum "${EVIDENCE_DIR:?}/approver-handles-resolved.tsv" \
     && ! grep -v -x -F -f "$EVIDENCE_DIR/approver-handles-resolved.tsv" "$EVIDENCE_DIR/approver-handles.tsv" \
     && echo ok || echo 'STOP: approver-handles.tsv holds a line the resolved file does not'
   ```

   Manual: the incident commander, or a second person, is the one who hears
   the SHA-256 the Token Service's owners read out. In the shell that will
   run the kills, they read the lines the last file check printed, and
   check that the SHA-256 it printed is the one read out; if the file was
   cut, that the line above printed that SHA-256 and `ok`. They check each
   tenant against the route namespaces of the current Registry version, and
   record that version. They confirm who resolved each handle and where the
   tenant list came from, and agree before the
   kills: a kill that is not a namespace owner's in their own namespace
   needs two people or that role ([Who may kill](../spec/architecture.md#who-may-kill)). Record who agreed
   and when. Record too a review date for each kill, which the
   specification gives every such entry and `tatarusctl kill` cannot write,
   and an open action for the day the account is restored: under the same
   identity provider subject it has the same handles, and no command lifts
   a kill, since the specification's two-person lift is not built. Until
   one is, an account restored under the same subject is refused in these
   tenants once enforcement reads the list. The incident commander decides
   with the approver whether to restore the account under a new subject,
   which gives new handles and a new Registry version with the entry's
   `user` changed; record the decision in the open action. The open action
   also says that, before the account is restored, its authenticators are
   compared with the list step 2 saved first and with the approver, and any
   the approver did not enrol is removed.

   Then kill. The loop skips a line whose tenant or handle is not in the
   form above, and a kill that fails prints its error; either way the loop
   prints the line as not killed and goes on. Running the loop again is
   safe: the authority returns the original record and takes no new entry.

   ```bash
   while IFS=$'\t' read -r TENANT HANDLE || [ -n "$TENANT" ]; do
     HANDLE=${HANDLE%$'\r'}
     [[ $TENANT =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] && [[ $HANDLE =~ ^usr_[0-9a-f]{16}$ ]] \
       && tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
         --tenant="$TENANT" --kind user --value="$HANDLE" \
         --owner="$OPERATOR" --reason-code approver-compromise \
         >> "$EVIDENCE_DIR/kills.jsonl" \
       || printf 'not killed: %s\t%s\n' "$TENANT" "$HANDLE" >&2
   done < "${EVIDENCE_DIR:?}/approver-handles.tsv"
   ```

7. If step 6 ran, save the verified revocation head, and store a copy away
   from the authority's host. The journal must still hold the cluster's last
   retained head (`REVOCATION_CHECKPOINT`), so a journal that lost kills it
   held before cannot pass. If this cluster has never saved a head, leave
   `--checkpoint` out, and record that the head was not pinned. The head is
   written to a new file that replaces the old one only on success, so a
   failed run cannot empty a head saved earlier. Run this step again after
   any later run of the kill loop: the exit check stops on a head older
   than the last kill.

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --checkpoint "$REVOCATION_CHECKPOINT" > "${EVIDENCE_DIR:?}/revocation-head.json.new" \
     && mv "$EVIDENCE_DIR/revocation-head.json.new" "$EVIDENCE_DIR/revocation-head.json"
   ```

8. Not yet available: listing the approver's recent approvals. No approval
   store runs, and no receipt names an approver: a decision receipt holds
   the time, trace, txn, target, decision, reason code and an optional
   argument digest (`DecisionReceipt` in `tatarus-revocation-state`). The
   record that would say who approved comes with the Approval Verifier and
   the Token Service, which do not run. The look-back window is not defined
   either (`OPS-Q9`). Instead, choose the window as step 2 did: back to the
   last time the authenticator, or for a compromise the account, was known
   to be in the approver's hands. Review every approval the approver gave in it, from the approval
   records your deployment keeps; the log saved in step 2 shows when the
   account was used. Record the window, where each approval was found and
   its outcome, or that no record of the approver's approvals exists.

## Exit check

- The identity provider shows, for a lost authenticator, the authenticator
  removed and, if it was on a device that holds sessions, the account's
  sessions and refresh tokens ended; for a compromise, the account disabled
  and its sessions and refresh tokens revoked. Record how long after
  `PAGED_AT` it was done. This is containment, not the target: it stops
  sign-ins, not approvals. It too should take at most 5 minutes; a miss is
  recorded in the incident record.
- Every rota lead confirmed step 4. Record how long after `PAGED_AT` the
  last confirmation came: until a Token Service runs, that is when the
  approvals were voided. The target is 5 minutes; a miss is recorded in the
  incident record and the drill record, and changes the steps or the
  target (`OPS-047`).
- The Registry version from step 3 shows the credential removed or the
  approver revoked. Record the version and how long after `PAGED_AT` it was
  published. It voids nothing until a Token Service loads it.
- For a compromise, if steps 6 and 7 ran, a watcher sees the user kill in
  every tenant of `approver-handles.tsv`, and `revocation-head.json` is
  stored away from the authority's host. The block below, run on the
  authority's host, prints each tenant with the last status its watcher
  wrote, then the SHA-256 of `revocation-head.json` and `ok` only if the
  file holds at least one line, every status is `revoked`, `kills.jsonl`
  holds at least one kill record, and `revocation-head.json` holds a head
  at or after the last of them; else it prints `STOP`. Record the SHA-256
  of the copy stored away too: the two must match. Each watcher's output is
  kept in a file of its own. If steps 6 and 7 did not run, the incident
  record says so, and why. Either way it names each tenant that was not
  killed, and why.

  ```bash
  COUNT=0 FAILED=0
  while IFS=$'\t' read -r TENANT HANDLE || [ -n "$TENANT" ]; do
    HANDLE=${HANDLE%$'\r'}
    WATCH="$EVIDENCE_DIR/watch-$TENANT-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
    timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
      --freshness-key "$FRESHNESS_KEY" --tenant="$TENANT" --kind user --value="$HANDLE" > "$WATCH"
    STATUS=$(tail -n 1 "$WATCH" | jq -r '.status')
    printf '%s\t%s\n' "$TENANT" "$STATUS"
    COUNT=$((COUNT + 1)); [ "$STATUS" = revoked ] || FAILED=1
  done < "${EVIDENCE_DIR:?}/approver-handles.tsv"
  [ "$COUNT" -gt 0 ] && [ "$FAILED" = 0 ] \
    && jq -e --slurpfile k "$EVIDENCE_DIR/kills.jsonl" \
      '($k | length) > 0 and all($k[]; (.body.sequence | type) == "number") and (.sequence | type) == "number" and .sequence >= ([$k[].body.sequence] | max)' \
      "$EVIDENCE_DIR/revocation-head.json" > /dev/null \
    && sha256sum "$EVIDENCE_DIR/revocation-head.json" && echo ok \
    || echo 'STOP: no tenant, a status that is not revoked, no kill record, or no head in revocation-head.json at or after the last kill'
  ```

- The review window and its list of approvals are in the incident record.
- Step 2's sign-in and factor log is saved in `$EVIDENCE_DIR`, beside the
  authenticator list saved first and the list as it stands now; for a
  compromise, every authenticator added since the look-back time is gone
  from the second.
- Step 4's instruction has ended, with the time, or the record says it is
  still in force and who will end it.
- For a compromise, or a lost authenticator that held a signing key, the
  roles step 3 found in the trust roots are recorded, with what each key
  signed that is in force, and the action with the trust-roots owners is
  open.
- For a compromise, the open action for the day the account is restored,
  and the incident commander's decision on its subject, are in the record.

## Drill record

Unconfirmed: no drill has run. No drill in the schedule times this runbook:
the approval phishing drill, monthly per approver group
([Drills](../deployment.md#drills)), measures false accepts, not how fast
pending approvals are voided. Until a drill measures the 5-minute target, it
stays unconfirmed (`OPS-046`). Record each run below, timed from `paged-at`;
a miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Approvals voided after | Target met | Record |
|---|---|---|---|---|---|
