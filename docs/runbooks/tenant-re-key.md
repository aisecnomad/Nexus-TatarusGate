# Tenant re-key

> **Today:** no TatarusGate command re-keys a tenant. Only the software key
> store is built (no HSM or KMS adapter, deviation D9), tenant
> key-encryption keys are not yet a key class, and the vault adapter cannot
> pause releases or revoke grants. No enforcement point reads the kill list
> either: for offboarding, the tenant kill is the record that enforcement will
> read, and the platform stop in step 4 is what stops the tenant today
> ([Read this first](README.md#read-this-first)). The steps say what each part
> must achieve and how to do it by hand until then.

## Trigger

Suspected exposure of a tenant key, or offboarding

Both are decisions, not alerts. Exposure is a report: a leaked backup, a
key-manager credential in the wrong hands, a custodian's own report.
Offboarding is the date a tenant leaves. Record which one started the
runbook, because some steps apply to one of them only.

## Owner

Two key custodians and platform security

The key manager's own rule for administrative operations is a quorum of three
of five custodians, which is more than the two named here (`OPS-Q6`).
Assemble the quorum the key manager enforces. A custodian cannot also be a
platform administrator.

## Target

1 hour

From the decision to re-key, which `PAGED_AT` holds in this runbook, until
the tenant's data keys are wrapped under the new key and its third-party
grants are revoked.

## What stops while it runs

That tenant's vault releases and stored content pause while data keys are re-wrapped. Third-party grants are revoked, so users consent again

Other tenants are not affected (`OPS-054`), unless step 2 must revoke a
key-manager credential that serves other tenants too, such as the one a
store uses for every tenant it holds: their releases and reads stop as well
from step 2 until the store has the new credential that step 2 issues. For
offboarding, step 4 also stops the tenant's workloads, and step 5 records a
tenant kill that no command lifts: once enforcement reads the list, it
refuses the tenant's traffic for good.

## Steps

1. Record when work starts, and who is present, after setting the variables
   in [Before you run a command](README.md#before-you-run-a-command). The
   target runs from `PAGED_AT`.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "${EVIDENCE_DIR:?set the variables in Before you run a command first}/started-at"
   ```

   Manual: write down the trigger, the tenant, the names and roles of the
   custodians and of platform security, and the identifier of the tenant's
   current key. Never write down key material.

2. Manual: for a suspected exposure, cut off what may have been exposed
   before anything else changes. Export the key manager's own log of every
   operation on the tenant's key, from when the exposure may have begun until
   now, into `$EVIDENCE_DIR`: step 7 and the exit check read it. If a
   key-manager credential is suspect, revoke or rotate it, remove every grant
   it holds on the key, and record the time: the exit check reads the log
   from then. Rotating the key in step 6 does not do this. A rotated key keeps
   its access policy, so a credential that could use the old version can use
   the new one. If that credential can use other tenants' keys too, their
   keys are exposed as well: tell the incident commander, and run this
   runbook for each of those tenants. Whatever was exposed, start step 9 as
   soon as this step is done, without waiting for the steps between.

   If the credential revoked is the store's own, the store needs a new one
   before it can resume. Issue it once, not once per tenant: when the old
   one served other tenants too, the incident commander names one owner,
   who issues the store a single new credential at once, with use of every
   tenant key the old one held, and records its identity. The owner also
   records the time the old one was cut off and both identities, and copies
   that record into each affected tenant's `$EVIDENCE_DIR`: every tenant's
   exit check reads the log from then. Each tenant's run then grants that
   credential its own new key in step 6. Until the store has it, every
   tenant whose keys the store holds is stopped.

3. Not yet available: pausing the tenant's vault releases and stored-content
   reads while its keys change (`OPS-054`). No TatarusGate service holds
   tenant data keys yet: the native Token Vault arrives in Phase 4. Instead,
   if your deployment stores the tenant's content under keys from your key
   manager, pause access to that store for this tenant by the store's own
   means before step 6, so that no data key is used while it changes.

4. Offboarding only: stop the tenant's workloads at the platform, because no
   enforcement point reads the kill in step 5 yet. Scaling to zero and
   deleting the SPIRE registrations are moves the specification allows
   without the controller. Scaling alone does not hold: a CronJob, a
   DaemonSet or an operator that restores replicas starts pods again. So the
   block also applies a quota of zero pods, which stops every controller from
   creating a pod in the namespace; deleting the quota undoes it. A deny
   network policy, the specification's third move, is not used: once no pod
   is left it has nothing to stop, and policies add up, so it would not cut
   what another policy in the namespace allows.

   The block first records what is there, under names with the time in them,
   so a second run cannot overwrite the first record: the namespace's
   objects, then its SPIRE entries, which a controller may delete along with
   the pods they name. Nothing changes if `EVIDENCE_DIR` or `TENANT` is
   unset, or if the namespace or the SPIRE server cannot be read.

   ```bash
   export TENANT=acme   # the tenant's namespace
   TENANT_RECORD="${EVIDENCE_DIR:?}/tenant-$(date -u +%Y%m%dT%H%M%SZ)" \
     && kubectl get namespace "${TENANT:?}" --output name \
     && kubectl get all,networkpolicies,resourcequotas --namespace "$TENANT" --output yaml > "$TENANT_RECORD.yaml" \
     && spire entry show -selector "k8s:ns:$TENANT" > "$TENANT_RECORD-spire-entries.txt" \
     && echo '{"apiVersion":"v1","kind":"ResourceQuota","metadata":{"name":"tatarus-offboarded"},"spec":{"hard":{"pods":"0"}}}' \
       | kubectl apply --namespace "$TENANT" -f - \
     && kubectl scale deployment,statefulset --all --namespace "$TENANT" --replicas=0
   ```

   Manual: delete each entry the record lists, with `spire entry delete
   -entryID <its id>`, so that nothing in the namespace gets a new SVID. If a
   controller creates those entries, change its resource instead, or it
   creates them again. The record holds only the entries that carry the
   namespace's selector: also find any entry for a SPIFFE ID the tenant's
   workloads use that selects their pods by other selectors, and delete it
   too. An SVID already issued stays valid until it expires, at most one
   hour.

   Then check that no pod is left. The quota stops new pods, not those that
   already run: a Job's, a DaemonSet's or a bare pod is not scaled above.
   Delete each one that is left with `kubectl delete pod`; the quota keeps
   its controller from starting another. The block prints `pods left:`
   with the pods that still run or wait to, which must be 0, and `quota on
   pods:`, which must be 0 too. If either line is missing, the check has not
   passed.

   ```bash
   kubectl get namespace "${TENANT:?}" --output name > /dev/null \
     && kubectl get pods --namespace "$TENANT" --field-selector=status.phase!=Succeeded,status.phase!=Failed --output json \
       | jq -r '"pods left: \(.items | length)", (.items[] | .metadata.name)' \
     && kubectl get resourcequota tatarus-offboarded --namespace "$TENANT" --output jsonpath='quota on pods: {.spec.hard.pods}{"\n"}'
   ```

5. Offboarding only: once step 4 shows no pod left, and step 10 has
   confirmed with the tenant's administrators the date its data is deleted,
   record the tenant kill, on the authority's host. Until then step 4's stop
   holds and nothing reads the kill yet, so waiting loses nothing, while a
   kill recorded for an offboarding that is then put off stays: no command
   lifts it. The kill matches the tenant's name, not this tenant: once
   enforcement reads the list, it would also refuse any tenant later given
   the same namespace. So the name is retired for good. Write that in the
   offboarding record, and never give the name to another tenant.

   On the authority's host, set the variables of [Before you run a
   command](README.md#before-you-run-a-command), with `EVIDENCE_DIR` a
   directory of the same name as on the first machine, and copy `paged-at`
   into it. Then set the tenant again in that shell. The first block prints
   the selector the kill will use, or says that the authority would refuse
   it. Platform security reads that line in this shell and approves the kill
   before the second block runs. Run again, the kill returns the record the
   authority already holds and uses no new entry.

   ```bash
   export TENANT=acme   # the tenant's namespace, set again in this shell
   [[ $TENANT =~ ^[A-Za-z0-9._:/-]{1,256}$ ]] && echo "kill: --tenant=$TENANT --kind tenant --value=$TENANT" || echo "the revocation authority refuses: $TENANT"
   ```

   ```bash
   tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
     --tenant="${TENANT:?}" --kind tenant --value="${TENANT:?}" \
     --owner="$OPERATOR" --reason-code tenant-offboarding \
     >> "${EVIDENCE_DIR:?}/kills.jsonl"
   ```

6. Not yet available: rotating the tenant's key-encryption key through
   TatarusGate. It has no tenant key class (`RootKeyClass` in
   `tatarus-crypto`) and no key manager adapter. Instead, the custodians
   rotate the key in the key manager itself, under its quorum: AWS KMS, Azure
   Key Vault Managed HSM, Google Cloud KMS, or the HSM pair. Where the key
   manager cannot disable an old version on its own, rotating leaves the old
   key usable: AWS KMS, for one, keeps the earlier key material of a rotated
   key usable for decrypt until the key itself is deleted. There, create a
   new key instead, and grant nothing on it to a credential step 2 cut off.
   Then point whatever names the tenant's key at the new key, such as a key
   alias or the key ID in the store's configuration, before step 7 disables
   the old one: otherwise the store goes on making data keys under the old
   key, and its writes fail once that key is disabled. Before you point
   anything at a new key, grant the store's credential the operations it
   needs on it: the credential the store uses now, or the one step 2 issued
   in its place. Where its permissions name key identifiers rather than an
   alias, the store's requests fail at once without this grant. Check it,
   before step 7 disables the old key, by a means that leaves the credential
   where it is: the store's own health check against the new key, or the key
   manager's policy simulation for that principal and operation. Never copy
   the store's credential into a person's shell: that hands a workload's
   secret to a human, and a workload-identity credential does not work from
   there anyway. Record the old and new key identifiers, what now names the
   new key, how the grant was checked, and the time.

7. Not yet available: re-wrapping the tenant's data keys under the new key.
   Instead, where your deployment keeps data keys wrapped under the tenant
   key, re-wrap them with the key manager's own re-encrypt operation. Disable
   the old key version, or the old key, once nothing still decrypts under it,
   and record when. Re-wrapping does not change a data key. So if step 2's
   log shows a decrypt under the old key that you cannot match to your own
   stores, or a data key may have been seen unwrapped, re-encrypt the content
   it protects under a new data key too. Record which content, and when that
   ends. It goes on after step 8 resumes the store, and can take longer than
   the 1-hour target.

8. Not yet available: resuming the tenant's vault releases and stored-content
   reads. Instead, for a suspected exposure, resume access to the store by the
   same means that paused it in step 3, once step 7 has re-wrapped the data
   keys, and record the time. Re-encrypting content does not hold this up. If
   step 2 revoked the store's own credential, the store resumes with the one
   step 2 issued, which step 6 granted the new key. For offboarding, leave
   the store paused: the tenant's data waits for the deletion date that
   step 10 confirms.

9. Not yet available: revoking the third-party grants the vault holds for the
   tenant (`OPS-055`). Instead, revoke them in the external vault that holds
   them (HashiCorp Vault or OpenBao, AgentCore, or the Entra or Auth0 token
   vault) with that product's own administration. Where a vault keeps the
   grants under the tenant's key, revoking one at the third party presents
   its token, so the vault decrypts under the old key: write down the
   identity the vault uses at the key manager, for the exit check. For a
   suspected exposure, do this as soon as step 2 is done, alongside steps 3
   to 8 rather than after them: where the grants are stored under the
   tenant's key, whoever holds the exposed key may have read them, and a
   new key does not take back what was read. If step 2 cut off the vault's
   own credential, the vault cannot decrypt the stored tokens to revoke a
   grant until it has the new one: revoke through each third party's admin
   console instead where it offers one, or wait for the new credential, and
   record which and how long. First record the time, so that the exit check
   can tell a grant found here from one a user gives later by consenting
   again.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ >> "${EVIDENCE_DIR:?}/grants-listed-at"
   ```

   Then ask each vault for every grant it holds for the tenant's users and
   clients, and write them to `$EVIDENCE_DIR/grants-held.tsv`. Then write
   each grant you revoke to `$EVIDENCE_DIR/grants-revoked.tsv`. Each line is
   one grant: the vault, the user, the client and the resource, separated by
   tabs, never its secret. The exit check compares the two files. When the
   last revocation is done, record the time:

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ >> "${EVIDENCE_DIR:?}/grants-revoked-at"
   ```

10. Manual: tell the tenant's administrators that their users will be asked to
    consent again to each third-party connection, and why. For offboarding,
    confirm with them the date the tenant's remaining data is deleted, then
    run step 5 and step 11.

11. If step 5 ran, save the verified revocation head, on the authority's host
    in step 5's shell, and store a copy away from the authority's host. The
    journal must still hold the cluster's last retained head
    (`REVOCATION_CHECKPOINT`), so a journal that lost kills it held before
    cannot pass. The head goes to a temporary file and replaces
    `revocation-head.json` only when the command succeeds, so a run that
    fails leaves the last verified head in place.

    ```bash
    tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
      --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
      --checkpoint "$REVOCATION_CHECKPOINT" > "${EVIDENCE_DIR:?}/revocation-head.tmp" \
      && mv "$EVIDENCE_DIR/revocation-head.tmp" "$EVIDENCE_DIR/revocation-head.json"
    ```

## Exit check

- The key manager shows the new key version, or the new key, in use and the
  old one disabled. Record both identifiers from its own console.
- For a suspected exposure, the key manager's own log, read after the old
  key was disabled, shows no call by the credential step 2 cut off since it
  was cut off, and no decrypt under the old key since step 2 except the
  store's own before step 3 paused it, step 7's re-wrap, and step 9's
  revocations, by the vault's identity, between the first line of
  `grants-listed-at` and the last line of `grants-revoked-at`. The vault's
  decrypts under the old key in that window number at most the lines in
  `grants-revoked.tsv`, since each revocation presents one token; record any
  beyond that as unexplained. The log must
  show step 7's re-wrap calls: a log without them does not record these
  operations, or has not caught up, and so shows nothing either way. Wait
  for them, and if they never appear, record that this check could not be
  made. A read of the tenant's stored content succeeds after step 8, once
  any cache of unwrapped data keys has expired: its data keys now unwrap
  under the new key alone.
- Each vault, asked again, lists for the tenant's users and clients no grant
  at all for offboarding, and for a suspected exposure no grant given before
  the time on the first line of `grants-listed-at`; every grant step 9 found
  is recorded as revoked. For an exposure, a grant given since is a user's
  new consent; a tenant that is leaving keeps no grant. Where a vault does
  not show when a grant was given, ask it as soon as step 9's revocations
  end, before users consent again. The first
  command prints how many grants step 9 found; if it prints 0, check in each
  vault's own console that it held none. The second prints each grant found
  but not recorded as revoked, so it must print nothing:

  ```bash
  grep -c . "${EVIDENCE_DIR:?}/grants-held.tsv" \
    && tr -d '\r' < "$EVIDENCE_DIR/grants-held.tsv" | awk 'NF' | sort -u | comm -23 - <(tr -d '\r' < "$EVIDENCE_DIR/grants-revoked.tsv" | awk 'NF' | sort -u)
  ```

- For offboarding, no pod of the tenant runs or waits to run, the quota
  still allows none, and no SPIRE entry selects its namespace. Where you
  reach the cluster, in step 4's shell, the block must
  print `pods left: 0` and `quota on pods: 0`, then the SPIRE server's
  report of no entries:

  ```bash
  kubectl get namespace "${TENANT:?}" --output name > /dev/null \
    && kubectl get pods --namespace "$TENANT" --field-selector=status.phase!=Succeeded,status.phase!=Failed --output json \
      | jq -r '"pods left: \(.items | length)", (.items[] | .metadata.name)' \
    && kubectl get resourcequota tatarus-offboarded --namespace "$TENANT" --output jsonpath='quota on pods: {.spec.hard.pods}{"\n"}' \
    && spire entry show -selector "k8s:ns:$TENANT"
  ```

- For offboarding, a watcher sees the tenant kill. On the authority's host,
  in step 5's shell, the last line of the watch must say `revoked`. Each run
  writes its own file:

  ```bash
  WATCH="${EVIDENCE_DIR:?}/watch-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
  timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
    --freshness-key "$FRESHNESS_KEY" --tenant="${TENANT:?}" --kind tenant --value="${TENANT:?}" > "${WATCH:?}"
  tail -n 1 "${WATCH:?}"
  ```

## Drill record

Unconfirmed: no drill has run. The emergency issuer re-key and tenant re-key
drill, twice a year ([Drills](../deployment.md#drills)), measures the 1-hour
target. Record each run below (`OPS-046`), timed from `paged-at`; a miss
changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Re-keyed in | Target met | Record |
|---|---|---|---|---|---|
