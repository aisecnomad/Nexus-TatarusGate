# Key manager outage

> **Today:** TatarusGate has no key manager adapter: only the software key
> store is built (deviation D9), so no TatarusGate command takes part in this
> runbook ([Read this first](README.md#read-this-first)). The failover itself
> happens in the key manager product.

## Trigger

A failed renewal of any working key

No alert exists yet: a failed renewal is an error returned by the library
(`KeyManagerError` in `tatarus-crypto`), and nothing raises it to a person.
Until it does, start this runbook on any report that a Token Service working
key, a data key or another key renewal failed against the key manager.

## Owner

Platform on-call and a key custodian

The platform on-call cannot be a key custodian. Administrative operations on
the key manager need three of its five custodians
([Ceremony and break-glass](../spec/architecture.md#ceremony-and-break-glass)),
so one custodian cannot make them alone. The specification does not say
whether a failover is one: `OPS-Q6` asks that only of the two re-keys. Nor
does it give the custodians a rota that can gather three of them within the
target. Until it does, and since the products differ, assemble the quorum
the key manager enforces. Step 2 pages the custodians at the start, so that
the quorum gathers while the fault is diagnosed.

## Target

Service from the second region's replica within 15 minutes

From the first failed renewal, which step 3 records in `first-failure-at`,
until every instance that uses the key manager has made its own call
through the replica (Exit check). That failed renewal is the trigger
(`OPS-060`), so the clock does not start at the page (`PAGED_AT`): until an
alert exists, the page can come minutes or hours later. The data keys' 15
minutes run from the outage too. A data key stays cached for at most 15
minutes, so the target leaves no margin over that cache (`OPS-Q12`): treat
the first minutes as the whole budget. A key that no call can safely
exercise, such as an idle tenant's key-encryption key, is watched, not timed
(Exit check).

## What stops while it runs

Nothing for 15 minutes. Then vault releases and stored-content reads

Fifteen minutes is the longest a cached data key lasts, not a quiet period.
A data key encrypts a tenant's credentials or stored content; the key manager
unwraps it, and a service caches it for at most 15 minutes. A release or read
whose data key is not cached fails at once, and one whose key is cached fails
when that key's 15 minutes end, which can be in the first minute. So vault
releases and stored-content reads can fail from the first minute, and by 15
minutes they all fail, until the key manager or its replica answers.

This is not what `OPS-061` says: it has nothing stop for the first 15
minutes, and its check expects a release and a read to succeed at 14
minutes, with every other request served. In the code, 15 minutes is how
long a data key may stay cached (`DATA_KEY_CACHE_TTL` in
`crates/tatarus-core/src/limits.rs`), not how long each one has left, and a
user handle is derived on every call (below). The specification's owner
decides which changes; until then, this runbook follows the code.

The specification's table gives what stops later, and what goes on
([When the key manager is unavailable](../spec/architecture.md#when-the-key-manager-is-unavailable)):

- A working key, the short-lived key a service signs with, lasts at most 12
  hours after the key manager certified it. When the Token Service's working
  key expires, mints stop and calls that need a token get 503. When the
  Revocation service's working keys expire, it can sign no more kills or
  heartbeats, and nodes go stale. A service that restarts meanwhile cannot
  have a new key certified, so it signs nothing: do not restart one to clear
  the error. Re-pointing a service at the replica restarts it in most
  deployments, so step 6 does that one instance at a time.
- The derived hash and session keys last until the current epoch ends, 24
  hours at most. Then receipts fall back to a node-local key and are flagged,
  and legacy sessions and pending input-required rounds end.
- Receipts are still written and chained, but their checkpoints wait for the
  ledger's countersignature until the key manager returns.
- Verification goes on, since it uses pinned public keys. A bundle or grant
  whose signer's key is in the module cannot be signed.

The table leaves out some uses of the key manager:

- The working key that certifies enforcement points' audit keys also lasts
  at most 12 hours (`EnrolmentSigning` in `tatarus-trust`). After it
  expires, an enforcement point that starts cannot enrol its audit key.
- An enforcement point that starts during the outage, by a restart or a
  scale-out, can get no derived keys, so what the table gives for the end of
  the epoch happens to it at once. Do not restart enforcement points, and
  hold scale-out unless the load needs it, until a replica serves.
- Some uses keep nothing cached, so they fail from the first minute:
  deriving a user handle (`derive_user_handle` in `tatarus-token-service`
  derives one on every call), deriving a tenant's approval-code key for a
  day not yet derived, signing a new or changed agent card, and an
  operator's quarantine of a ledger checkpoint, which, unlike a
  countersignature, does not wait.

These deadlines are for services that are not built yet
([Read this first](README.md#read-this-first)). Today they apply only where a
deployment runs such a service with its own key manager adapter (deviation
D9). The revocation authority that `tatarusctl serve` runs signs with its own
keys from files, so a key manager outage stops none of its kills or
heartbeats.

## Steps

1. Record when work starts. The evidence directory must be the one that
   [Before you run a command](README.md#before-you-run-a-command) made,
   holding the page's time, `PAGED_AT`, in `paged-at`: without it the step
   writes nothing, says so and fails. Run again, it keeps the first time.

   ```bash
   if [ -d "${EVIDENCE_DIR:?}" ] && [[ $(cat "$EVIDENCE_DIR/paged-at" 2>/dev/null) =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] \
     && date -u -d "$(cat "$EVIDENCE_DIR/paged-at")" +%s > /dev/null 2>&1; then
     [ -e "$EVIDENCE_DIR/started-at" ] || date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
     echo "evidence in $EVIDENCE_DIR"
   else
     echo "no usable paged-at in $EVIDENCE_DIR: on a second machine, create a directory of the same name with umask 077 and copy paged-at from the incident's evidence directory; at the start of an incident, run the block in Before you run a command"
     false
   fi
   ```

   Put the directory it prints in the incident record. In a later shell, set
   `umask 077` and `EVIDENCE_DIR` to that directory rather than run the
   index's block again, which would make a new one.

2. Manual: page the key custodian rota now, for three custodians: the quorum
   that administrative operations on the key manager need (see Owner). The
   failover in step 6 may need all three, and gathering them takes time.
   Stand them down only if step 3 finds that no failover is needed: the
   fault is on the failing service's side, or the only keys that fail are in
   a tenant's own key manager. Keep them for any other finding.

3. Write down which key's renewal failed, which service instance asked,
   the error, and when the first renewal failed. Take that time from the
   failing service's log; if no log gives it, use the time of the earliest
   report and say so in the incident record. The target runs from it
   (Target), so record it as soon as you have it:

   ```bash
   export FIRST_FAILURE_AT=                    # set: when the first renewal failed, in UTC, like 2026-12-10T09:58:00Z
   utc='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
   paged=$(cat "$EVIDENCE_DIR/paged-at" 2>/dev/null)
   if ! [ -d "${EVIDENCE_DIR:?}" ] || ! [[ $paged =~ $utc ]] || ! paged_s=$(date -u -d "$paged" +%s); then
     echo "no usable paged-at in $EVIDENCE_DIR, or no such directory: see step 1"
     false
   elif ! [[ ${FIRST_FAILURE_AT:?set FIRST_FAILURE_AT} =~ $utc ]] || ! first_s=$(date -u -d "$FIRST_FAILURE_AT" +%s) \
     || [ "$first_s" -gt "$paged_s" ] || [ "$first_s" -lt $((paged_s - 43200)) ]; then
     echo "FIRST_FAILURE_AT must be a UTC time like 2026-12-10T09:58:00Z, no later than the page in $EVIDENCE_DIR/paged-at and at most 12 hours before it"
     false
   else
     echo "$FIRST_FAILURE_AT given at $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$EVIDENCE_DIR/first-failure-at.log"
     old=$(cat "$EVIDENCE_DIR/first-failure-at" 2>/dev/null)
     if ! [[ $old =~ $utc ]] || [ "$first_s" -lt "$(date -u -d "$old" +%s)" ]; then
       echo "$FIRST_FAILURE_AT" > "$EVIDENCE_DIR/first-failure-at"
     fi
     cat "$EVIDENCE_DIR/first-failure-at"
   fi
   ```

   It prints the time recorded. A re-run with an earlier time, such as one
   a log yields after the first report, replaces it; a later time leaves it
   as it is. Every time it accepts is kept, with when it was given, in
   `first-failure-at.log`. A refusal writes nothing and fails.
   The failure came before the page, so a later time is refused. A time
   more than 12 hours before the page is refused to catch a wrong day or
   year. A real first failure can come earlier, since a renewal fails
   hours before any service is affected and the page can come later
   still: if a log shows one, record it and the log line in the incident
   record, and measure the target from it (Exit check).

   Manual: read the error; each cause leads somewhere different. A failed
   certificate for a working key reads `the key manager did not sign:` or
   `signing failed:` and then the cause (`issue_key_certificate` in
   `tatarus-trust`), and a failed derivation reads the cause alone. The
   Token Service puts `key manager / working certificate error:` before
   either (`MintError` in `tatarus-token-service`). No code wraps or
   unwraps data keys yet, so a data key's error is whatever the
   deployment's store reports: read its log for the same causes.
   - `the caller may not use this key` or
     `the caller may not use this signing key` (`AccessDenied`): the key
     manager answered and refused the caller, so the key's policy or the
     service's identity has changed, and either is a security event. Keep
     the custodians and page the platform security on-call. Before anyone
     restores the policy or fails over, the custodians export the key's
     current policy and the module's log entries for the change, which hold
     no key material, record each file's SHA-256 (`sha256sum`) at export,
     and send the digests by a channel other than the files'. The platform
     on-call saves the files in `$EVIDENCE_DIR`, checks that the digests
     match, and records both in the incident record: the custodians work
     from their own machines and have no `$EVIDENCE_DIR`. Compare the policy with
     the last known-good one, the deployment's recorded access policy, and
     read the module's log for who changed it. For a key scheduled for
     deletion, record when the deletion completes: after that it cannot be
     undone, and a destroyed key-encryption key leaves its tenant's content
     unreadable for good
     ([Encryption at rest](../spec/architecture.md#encryption-at-rest)).
     Before then, platform security decides whether it is an intended
     erasure, at least an hour before the deletion completes so the quorum
     can act. If it is not, or no decision comes by then, the custodians
     cancel the deletion under the quorum, once the evidence is saved: a
     cancelled deletion can be scheduled again. In many products a
     cancelled deletion leaves the key disabled; enabling it again is
     platform security's decision, as for any disabled key. Fail over only if platform
     security decides to. If the change let another identity use the key,
     treat what it could sign, derive or unwrap as exposed: platform
     security starts [Emergency issuer re-key](emergency-issuer-re-key.md)
     for the issuer key and [Tenant re-key](tenant-re-key.md) for a
     key-encryption key, and decides for any other key from the
     specification's [Key classes](../spec/architecture.md#key-classes).
   - `the key manager is unavailable` or `the signing key is unavailable`
     (`Unavailable`): check the key manager provider's status page and
     whether it serves other callers. If it serves them but not this key,
     and the custodians' read of the key's state (below) finds it enabled
     and unchanged, look for the fault on the failing service's side: its
     network policy, its DNS and its egress to the key manager's endpoint.
     The platform on-call repairs a fault found there.
   - `the key manager failed to perform the operation` or
     `signing failed: signing failed` (`Failed`): the key manager answered
     but did not carry out the operation. Keep the custodians, and read the
     module's log for why.
   - Only these, after the Token Service's prefix, are the service's own
     fault, not the key manager's:
     `too many superseded working keys are still in their grace`,
     `key generation failed`, `the random source failed`, or
     `tatarus-token pins ES256 for WorkingKeyClass::TokenSigning`, which
     means the service's configuration names another algorithm. The platform
     on-call repairs it, there is no failover, and the custodians stand
     down.
   - Any other error, including a store's or an adapter's own text: keep
     the custodians and read the module's log. If it records the call
     failing, handle the error as `Unavailable` or `Failed`, as the log
     says; if it records a refusal, as `AccessDenied`. If it holds no record
     of the call, the call never reached the key manager: look for the
     fault on the failing service's side as under `Unavailable`, and the
     platform on-call repairs it, with no failover.

   Manual: whatever the error, and before step 6 fails any key over, the
   custodians read the state of each key it would fail over: each key in
   the deployment's recorded access policy and each key-encryption key.
   They read it on the primary where it can be read, and otherwise from a
   copy of the module's log kept apart from it, such as the provider's
   audit trail, for a disable, a scheduled deletion or a policy change
   since the last known-good record. A key found disabled, scheduled for
   deletion or with a changed policy is handled as `AccessDenied` above,
   whatever error the service saw: how a disabled key surfaces is up to
   the product and its adapter, and it can be `Failed`. Where neither the primary's state nor its log can be read,
   record that, and fail that key over only if platform security accepts
   it. A replica can keep its own state, so a failover can bring back a key
   that the primary disabled to contain a fault.

   The failover is decided per key, but re-pointing in step 6 is per
   service: once a service uses the replica, it uses every key of its own
   that the replica holds. So a key that is not to be failed over, because
   it is disabled or scheduled for deletion on the primary, including an
   intended erasure, or because platform security has not accepted it, is
   disabled on the replica by the custodians under the quorum before any
   service that uses it is re-pointed, or the custodians confirm that the
   replica holds no copy. Record which, for each such key.

   A failing data key may be under a key-encryption key that a tenant holds
   in its own key manager (an Enterprise tenant). The custodians cannot fail
   that one over. Ask the tenant whether its key manager refuses on
   purpose: a tenant that revokes its key-encryption key makes its content
   unreadable, and that is the intended effect
   ([Encryption at rest](../spec/architecture.md#encryption-at-rest)). If it
   does, record the answer: nothing here undoes it. If not, tell the tenant
   that its key manager does not answer.

4. Not yet available: reading from TatarusGate when each working key in use
   expires and when the current epoch of derived keys ends. No TatarusGate
   service reports either yet. Instead, take each instance's last successful
   renewal from its own log: its working key expires at most 12 hours later.
   The Token Service has a signing key in each instance, and each renews on
   its own schedule, so take the earliest. Take the epoch's end from
   whichever workload asks the key manager for the derived keys, the
   identity the access policy names for `argument_hash` and
   `session_seal`: it chooses the epoch. If you cannot find it, assume it
   may end at any time. Write down each service's earliest working-key
   expiry and the epoch's end: they are the next deadlines after the data
   keys' (What stops while it runs).

   Where the Revocation service's working keys come from this key manager,
   tell the platform security on-call their earliest expiry as soon as you
   have it, and again once that service has renewed. From that expiry until
   the renewal, no kill can be signed, even as the record that enforcement
   will read, so a workload that must stop is stopped with the moves that
   need no list: delete its SPIRE registration, apply a deny network
   policy, or scale it to zero
   ([Read this first](README.md#read-this-first)).

5. Manual: from the start, watch for the first failure that tenants see of
   any kind that What stops while it runs names; do not wait for 15
   minutes:
   - a vault release or a stored-content read;
   - a new tree that a user starts, where user handles are derived, not
     stored (`derive_user_handle`);
   - an entry-mode approval code, for a tenant whose code key for today is
     not yet derived, and for every tenant from the next day boundary.

   At the first that fails because the key manager does not answer or
   refuses, page
   the incident commander, since within 15 minutes it reaches every tenant
   whose keys are in that key manager. Tell those tenants' on-call contacts
   that these fail, as above, until a replica serves. Tell them what fails
   next if none serves by then, at each deadline step 4 found:
   - at the Token Service's working-key expiry, calls that need a token;
   - at the Revocation service's, as nodes go stale, high-impact calls and
     new delegations: within 5 seconds at gateways and sidecars on the
     stream, within a minute at sidecars that pull, and after 15 minutes at
     middleware and hook daemons
     ([Freshness and the degradation ladder](../spec/architecture.md#freshness-and-the-degradation-ladder)).
     At gateways every write and every new tree stops 15 minutes later;
     where gateways run `tatarus-pep`, every write stops at 5 seconds
     (deviation D16);
   - at the end of the epoch, legacy sessions and pending input-required
     rounds.

6. Not yet available: pointing TatarusGate at the second region's replica.
   No adapter exists, so nothing in TatarusGate can choose a replica.
   Instead, the custodians fail over in the key manager product itself (a
   multi-region key replica, or the second HSM of the pair), under the quorum
   it enforces.

   Before any service uses the replica, the custodians check in the product
   that it holds the primary's keys under the recorded policy. Where the
   product fails over by itself, as a pair of network HSMs behind a KMIP
   service can, services may use the replica before the check: run it at
   once, and record that. Then at once disable on the replica each
   region-pinned tenant's key-encryption key (below) and each key step 3
   holds back, record the interval in which the replica could use it, and
   have the custodians read the replica's log for unwraps or signatures
   under it in that interval. Tell platform security and, for a pinned
   tenant, the tenant. The check:
   - Each root key's public key is a root that the deployment's trust-roots
     file lists for its class and that is in force now: its `not_before` is
     past and its `not_after` is not (`TrustRoots` in `tatarus-trust`).
     Both are milliseconds since 1970: `date -u -d @$((N / 1000))` shows
     one, `N`, as a date. A listed root not yet or no longer in force
     certifies working keys that verifiers reject. The file holds only
     public keys, so the platform on-call hands it to the custodians, who
     are not platform administrators. The custodians check that `sha256sum`
     of the file gives the digest the deployment pins for it, which they
     take from a source the person handing them the file does not control
     alone: today the `trust_roots_sha256` of the revocation server's
     network configuration (`tatarusctl serve --network-config`), read out
     to them by a second platform administrator, or the deployment's
     change record for the file.
   - Each master and key-encryption key is a replica or a restored backup
     of the primary's, never a new key, and each key-encryption key is at
     its current version: a backup from before its last yearly rotation
     cannot unwrap the data keys re-wrapped since.
   - Each key is enabled on the replica, except a region-pinned tenant's
     key-encryption key (below) and a key step 3 holds back, each of which
     is disabled there or absent; and step 3's read of each key's state found
     no disable, scheduled deletion or policy change on the primary. Where
     that read could not be made, platform security's acceptance is in the
     incident record.
   - Each key's policy lets exactly one workload use the key (sign, derive
     or unwrap). For a root key or a master, that is the identity the
     deployment's recorded access policy names for it, the record step 3
     compares against. That policy (`AccessPolicy` in `tatarus-crypto`)
     names no key-encryption key: for those, the reference is the
     deployment's record of which store's identity, such as the vault's or
     the content store's SPIFFE ID, may unwrap each tenant's data keys.
     Where no such record exists, the custodians record the identity they
     found, platform security confirms it before any service is re-pointed,
     and the incident record notes the gap. Administration stays with the
     custodians. Do not copy the primary's policy: it may be the one that
     changed, and an outage can leave it unreadable.

   A new root key would certify working keys that every verifier rejects, a
   new master would give every derived key a different value with no error,
   and a policy widened in haste would let another workload use the key.

   A tenant whose data may be processed only in the first region has its
   data keys unwrapped in the second only if the processing-domain matrix
   allows it ([Disaster recovery](../spec/architecture.md#disaster-recovery)).
   The matrix arrives in Release 2; until it exists, the tenant's contract
   or residency record decides, and the incident record names which was
   read. Re-pointing a store is not per tenant: once a vault or content store uses
   the replica, it unwraps through the replica every tenant's data keys
   whose key-encryption key the replica holds. So where the matrix does not
   allow it, before any store is re-pointed, the custodians disable that
   tenant's key-encryption key on the replica under the quorum, a change
   they can undo, or confirm that the replica holds no copy of it, and
   record which. Only then tell that tenant that its vault releases and
   stored-content reads wait for the first region.

   Then the platform on-call points each service that uses the key manager
   at the replica, by the deployment's own configuration. Before re-pointing
   each service, check whether the primary answers it again: read the
   service's log for a successful renewal after `first-failure-at`, or ask
   the custodians whether the primary serves that service's keys again.
   Never restart an instance to test the primary: one that restarts while
   the primary is still down signs nothing (What stops while it runs). If
   the primary answers, stop: re-point no more services, record how far the
   failover went, and go to the Exit check. The custodians record any
   failover they made in the product, and undo it only if no service uses
   the replica yet.

   A configuration change restarts a service in most deployments, and a
   service that restarts without a key manager that answers it signs
   nothing (What stops while it runs). So first confirm that the service can
   reach the replica's endpoint from where it runs. Then re-point one
   instance, and the rest only once the replica's log shows that one served
   under the service's identity; the instances not yet re-pointed keep the
   keys they hold. Where one configuration object drives every instance, a
   change to it reaches them all: a change to a Kubernetes Deployment's pod
   template replaces every pod, moving on as each new one reports ready.
   There, re-point a one-instance copy of the service first, with a name of
   its own and labels the Deployment's selector does not match, keeping the
   service account and the labels the SPIRE registration selects on, so it
   has the same workload identity. If the registration selects on a label
   that the Deployment's selector also matches, the copy cannot keep both:
   first have the SPIRE administrators add an entry with the same SPIFFE ID
   that selects the copy by a label of its own, and record it, so it can be
   removed once the incident closes. If the Deployment's strategy is
   `Recreate`, which stops every pod before it starts any new one, no
   setting below protects the old pods: once the copy serves, scale the copy
   to carry the service's load, and only then change the Deployment. A
   rollout stops by itself only where a pod that cannot get a certified key
   or an unwrap fails its readiness check, and even then the default rolling
   update (`maxUnavailable` of 25%) stops up to a quarter of the old pods,
   which hold working keys, before it stalls. So when you change the Deployment itself, first set its
   `maxUnavailable` to 0, with `maxSurge` above 0 as Kubernetes requires: a
   change to the strategy replaces no pod.

   Record the time of each action, which custodians approved each in the key
   manager, and the key manager's own log entries for them. If the key
   manager let fewer than three custodians make an administrative change,
   record that too: its quorum is not set as the specification requires.

7. Manual: if no replica serves by the 15-minute target, page the incident
   commander if step 5 has not, and give them the deadlines from step 4.
   What stops at them reaches every tenant, so what to do before each is the
   incident commander's decision. Before each deadline passes, tell the
   tenants' on-call contacts again what stops at it.

## Exit check

If step 3 found that no failover is needed, or the primary answered again
before step 6 re-pointed any service, the runbook is complete when the
cause, any repair, any failover made in the product and the times are
recorded, and either:

- each instance whose renewal failed has renewed against the primary since,
  as its own log shows and the key manager's log shows under the service's
  identity. Cause that renewal through the service rather than wait for its
  schedule, which can be up to 12 hours away; or
- the only keys that failed are in a tenant's own key manager, and that
  tenant has been told, or has said that it refuses on purpose.

After a failover, the runbook is complete when all of the following hold.
If the primary answered again partway through step 6, they apply to the
services step 6 re-pointed, and the paragraph above to the rest.

- Every instance of each service that uses the key manager runs with the
  replica's endpoint in its configuration, and its own log shows a call of
  its own kind through the replica since it took that configuration: a
  certificate for a working key, a signature, a derivation or an unwrap.
  Take the instances from the orchestrator, not from step 6: the replica's
  log names only the service's identity, which all its instances share
  (the Token Service's working certificate names no pod), so one re-pointed
  instance would otherwise pass for all of them. Where step 6's restart
  caused no call, cause one by a renewal or a request the instance serves,
  rather than wait for its schedule: an instance that answers from a key it
  already held proves nothing. The target is measured to the last of these
  calls.
- Every key in the deployment's key manager access policy (`AccessPolicy`
  in `tatarus-crypto` names an identity for each of the ten), and each
  key-encryption key that a service unwraps data keys with, has been used
  through the replica by the one identity step 6's check named for it, as
  the replica's own log shows, or is listed below. Taking the keys from the
  policy, not from step 6, finds a service nobody re-pointed. Some keys
  have no use that anyone can safely cause. List each as not yet
  exercised, with step 6's check as the evidence of its presence and
  policy, and name who watches the replica's log for its first use. An
  instance whose only calls use such keys is listed with them, not in the
  bullet above.
  - An idle tenant's key-encryption key: a release or a read needs a
    delegation token or a call handle bound to a subject, and the vault has
    no administrative read path.
  - The approval-code master, before the next day: a use needs an
    approval, which pages approvers.
  - The agent-card key: a use signs a card, which publishes it.

  List apart each key-encryption key that step 6 kept in the first region
  for a region-pinned tenant, with the custodians' check that it is
  disabled on the replica or absent from it, and when that tenant was told
  that its releases and reads wait for the first region.
- Step 6's check of the replica's keys and policy is recorded.
- Which services use which region is recorded, and a follow-up owned by the
  platform on-call returns them to the primary once the custodians confirm
  its keys, their state and their policy by the same check as step 6. A
  partial failover leaves services split between the regions until then.
- Where an Audit Ledger service runs, no checkpoint still waits for its
  countersignature: the library countersigns those only when the service
  retries them (`countersign_pending_checkpoints` in
  `tatarus-audit-ledger`), not on its own.
- Where a vault or content store envelope-encrypts with this key manager, a
  vault release and a stored-content read succeed, and the replica's log
  shows the unwrap of the data key each used. A key cached before the outage
  shows none; try again once 15 minutes have passed since `PAGED_AT`. The
  external vault that `tatarus-vault` adapts uses no data key from this key
  manager.
- Record each key, the replica and the times, and how long after the first
  failed renewal (`$EVIDENCE_DIR/first-failure-at`, or the earlier time
  step 3 put in the incident record in its place) the last instance in
  the first bullet made its call through the replica. The target is 15
  minutes. If `first-failure-at` is missing, run step 3's block now, or,
  if it refuses because the first failure came more than 12 hours before
  the page, use the time step 3 put in the incident record.

## Drill record

Unconfirmed: no drill has run. The fault-injection drill, one per dependency
and every release ([Drills](../deployment.md#drills)), covers the key
manager's row of the dependency table; no fault-injection test exists yet.
Record each run below, timed from `first-failure-at`, or the earlier time
in the incident record, to the last
instance's call through the replica after the failover (Exit check,
`OPS-046`); a miss changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Served from replica after | Target met | Record |
|---|---|---|---|---|---|
