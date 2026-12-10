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
whether a failover is one, and the products differ, so assemble the quorum
the key manager enforces. Step 2 pages the custodians at the start, so that
the quorum gathers while the fault is diagnosed.

## Target

Service from the second region's replica within 15 minutes

From the page or report that starts this runbook (`PAGED_AT`) until the
replica serves every key in use (Exit check). Until an alert exists, the
first failed renewal can come minutes before that report, and the data keys'
15 minutes run from the outage, not from the report. A data key stays cached
for at most 15 minutes, so the target leaves no margin over that cache
(`OPS-Q12`): treat the first minutes as the whole budget.

## What stops while it runs

Nothing for 15 minutes. Then vault releases and stored-content reads

Fifteen minutes is the longest a cached data key lasts, not a quiet period.
A data key encrypts a tenant's credentials or stored content; the key manager
unwraps it, and a service caches it for at most 15 minutes. A release or read
whose data key is not cached fails at once, and one whose key is cached fails
when that key's 15 minutes end, which can be in the first minute. So vault
releases and stored-content reads can fail from the first minute, and by 15
minutes they all fail, until the key manager or its replica answers.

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

1. Record when work starts. The target runs from `PAGED_AT`, which
   [Before you run a command](README.md#before-you-run-a-command) saved in
   `paged-at`. Run again, this step keeps the first time.

   ```bash
   [ -e "${EVIDENCE_DIR:?}/started-at" ] || date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: page the key custodian rota now, for three custodians: the quorum
   that administrative operations on the key manager need (see Owner). The
   failover in step 6 may need all three, and gathering them takes time.
   Stand them down only if step 3 finds that no failover is needed: the
   fault is on the failing service's side, or the only keys that fail are in
   a tenant's own key manager. Keep them for any other finding.

3. Manual: write down which key's renewal failed, which service instance
   asked, the error, and when the first renewal failed: from the failing
   service's log or, if no log gives it, the time of the earliest report,
   noted as such. The error is one of three (`KeyManagerError` in
   `tatarus-crypto`), and each leads somewhere different:
   - `AccessDenied`: the log says the caller may not use the key. The key
     manager answered and refused the caller, so the key's policy or the
     service's identity has changed, and either is a security event. Keep
     the custodians, page the platform security on-call, compare the key's
     policy with the last known-good one, and read the module's log for who
     changed it. Fail over only if platform security decides to.
   - `Unavailable`: the log says the key manager or the key is unavailable.
     Check the key manager provider's status page and whether it serves
     other callers. If it does, look for the fault on the failing service's
     side: its network policy, its DNS and its egress to the key manager's
     endpoint. The platform on-call repairs a fault found there.
   - `Failed`: the key manager answered but did not carry out the
     operation. Keep the custodians, and read the module's log for why.

   A failing data key may be under a key-encryption key that a tenant holds
   in its own key manager (an Enterprise tenant). The custodians cannot fail
   that one over: tell that tenant that its key manager does not answer.

4. Not yet available: reading from TatarusGate when each working key in use
   expires and when the current epoch of derived keys ends. No TatarusGate
   service reports either yet. Instead, take each instance's last successful
   renewal from its own log: its working key expires at most 12 hours later.
   The Token Service has a signing key in each instance, and each renews on
   its own schedule, so take the earliest. Take the epoch's end from the
   gateway pool or node that asks for the derived keys: it chooses the epoch
   and passes it to the key manager. If you cannot find it, assume it may
   end at any time. Write down each service's earliest working-key expiry
   and the epoch's end: they are the next deadlines after the data keys'
   (What stops while it runs).

5. Manual: from the start, watch for failed vault releases and
   stored-content reads; do not wait for 15 minutes. At the first one that
   fails because the key manager does not answer, page the incident
   commander, since within 15 minutes it reaches every tenant whose keys are
   in that key manager. Tell those tenants' on-call contacts what fails now:
   vault releases and stored-content reads, until a replica serves. Tell
   them what fails next if none serves by then, at each deadline step 4
   found: at the Token Service's working-key expiry, calls that need a token;
   at the Revocation service's, high-impact calls and new delegations within
   5 seconds, as nodes go stale, and every write and every new tree 15
   minutes later (where gateways run `tatarus-pep`, every write stops with
   them, deviation D16); at the end of the epoch, legacy sessions and pending
   input-required rounds.

6. Not yet available: pointing TatarusGate at the second region's replica.
   No adapter exists, so nothing in TatarusGate can choose a replica.
   Instead, the custodians fail over in the key manager product itself (a
   multi-region key replica, or the second HSM of the pair), under the quorum
   it enforces.

   Before any service uses the replica, the custodians check in the product
   that it holds the primary's keys under the primary's policy. Each root
   key's public key is the root that verifiers pin; each master and
   key-encryption key is a replica or a restored backup of the primary's,
   never a new key; and each key's policy names the same one workload
   identity as the primary's, and no other. A new root key would certify
   working keys that every verifier rejects, a new master would give every
   derived key a different value with no error, and a policy widened in
   haste would let another workload use the key.

   Then the platform on-call points each service that uses the key manager
   at the replica, by the deployment's own configuration. A configuration
   change restarts a service in most deployments, and a service that
   restarts without a key manager that answers it signs nothing (What stops
   while it runs). So first confirm that the service can reach the replica's
   endpoint from where it runs. Then re-point one instance, and the rest
   only once the replica's log shows that one served under the service's
   identity; the instances not yet re-pointed keep the keys they hold. A
   tenant whose data may be processed only in the first region has its data
   keys unwrapped in the second only if the processing-domain matrix allows
   it.

   Record the time of each action, which custodians approved each in the key
   manager, and the key manager's own log entries for them. If the key
   manager let fewer than three custodians make an administrative change,
   record that too: its quorum is not set as the specification requires.

7. Manual: if no replica serves by the 15-minute target, page the incident
   commander if step 5 has not, and give them the deadlines from step 4.
   What stops at them reaches every tenant, so what to do before each is the
   incident commander's decision. Before each deadline passes, tell the
   tenants' on-call contacts again what stops at it. Where the Revocation
   service's working keys come from this key manager, tell the platform
   security on-call before they expire: from then on no kill can be signed,
   even as the record that enforcement will read, so a workload that must
   stop is stopped with the moves that need no list: delete its SPIRE
   registration, apply a deny network policy, or scale it to zero
   ([Read this first](README.md#read-this-first)).

## Exit check

If step 3 found that no failover is needed, the runbook is complete when the
cause, any repair and the times are recorded, and either the service whose
renewal failed has since renewed against the primary, as the key manager's
log shows under the service's identity, or the only keys that failed are in
a tenant's own key manager and that tenant has been told.

After a failover:

- Every key that a running service uses, including the one whose renewal
  failed, has been used through the second region's replica by the one
  workload identity its access policy names, and the replica's own log shows
  each use under that identity. Take the keys from the deployment's key
  manager access policy, not from step 6, so that a service nobody
  re-pointed is not missed: each root key and master (`AccessPolicy` in
  `tatarus-crypto` names an identity for each of the ten), and each
  key-encryption key that a service unwraps data keys with. A use is the
  identity's own kind of call: a certificate for a working key, a signature,
  a derivation or an unwrap. Where none is due soon, cause one through the
  service itself, by a renewal or a request that needs the key, rather than
  wait for its schedule: a service that answers from a key it already held
  proves nothing.
- Step 6's check of the replica's keys and policy is recorded.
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
- Record each key, the replica and the times, and how long after `PAGED_AT`
  (`$EVIDENCE_DIR/paged-at`) the replica served the last of them. The target
  is 15 minutes.

## Drill record

Unconfirmed: no drill has run. The fault-injection drill, one per dependency
and every release ([Drills](../deployment.md#drills)), covers the key
manager's row of the dependency table; no fault-injection test exists yet.
Record each run below, timed from `paged-at` to the last key the exit check
shows served (`OPS-046`); a miss changes the steps or the target
(`OPS-047`).

| Date | Where | Run by | Served from replica after | Target met | Record |
|---|---|---|---|---|---|
