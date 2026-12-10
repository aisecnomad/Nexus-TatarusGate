# Tenant re-key

> **Today:** no TatarusGate command takes part in a tenant re-key. Only the
> software key store is built (no HSM or KMS adapter, deviation D9), tenant
> key-encryption keys are not yet a key class, and the vault adapter cannot
> pause releases or revoke grants
> ([Read this first](README.md#read-this-first)). The steps say what each part
> must achieve and how to do it by hand until then.

## Trigger

Suspected exposure of a tenant key, or offboarding

Both are decisions, not alerts. Exposure is a report: a leaked backup, a
key-manager credential in the wrong hands, a custodian's own report.
Offboarding is the date a tenant leaves. Record which one started the
runbook, because step 3 applies to offboarding only.

## Owner

Two key custodians and platform security

The key manager's own rule for administrative operations is a quorum of three
of five custodians, which is more than the two named here (`OPS-Q6`).
Assemble the quorum the key manager enforces. A custodian cannot also be a
platform administrator.

## Target

1 hour

From the decision to re-key until the tenant's data keys are wrapped under
the new key and its third-party grants are revoked.

## What stops while it runs

That tenant's vault releases and stored content pause while data keys are re-wrapped. Third-party grants are revoked, so users consent again

Other tenants are not affected (`OPS-054`). For offboarding, step 3 also
stops all of the tenant's traffic, for good.

## Steps

1. Set the variables for this incident and record who is present.

   ```bash
   export TENANT=acme                      # the tenant's namespace
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

   Manual: write down the trigger, the names and roles of the custodians and
   of platform security, and the identifier of the tenant's current key. Never
   write down key material.

2. Not yet available: pausing the tenant's vault releases and stored-content
   reads while its keys change (`OPS-054`). No TatarusGate service holds
   tenant data keys yet: the native Token Vault arrives in Phase 4. Instead,
   if your deployment stores the tenant's content under keys from your key
   manager, pause access to that store for this tenant by the store's own
   means before step 4, so that no data key is used while it changes.

3. Offboarding only: stop the tenant's traffic with a tenant kill, on the
   authority's host. Skip this step for a suspected exposure, where the tenant
   keeps running. No command lifts the kill.

   ```bash
   tatarusctl kill --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
     --tenant "$TENANT" --kind tenant --value "$TENANT" \
     --owner "$OPERATOR" --reason-code tenant-offboarding \
     >> "$EVIDENCE_DIR/kills.jsonl"
   ```

4. Not yet available: rotating the tenant's key-encryption key through
   TatarusGate. It has no tenant key class (`RootKeyClass` in
   `tatarus-crypto`) and no key manager adapter. Instead, the custodians
   rotate the key in the key manager itself, under its quorum: AWS KMS, Azure
   Key Vault Managed HSM, Google Cloud KMS, or the HSM pair. Record the old and
   new key identifiers and the time.

5. Not yet available: re-wrapping the tenant's data keys under the new key.
   Instead, where your deployment keeps data keys wrapped under the tenant
   key, re-wrap them with the key manager's own re-encrypt operation. Disable
   the old key version once nothing still decrypts under it, and record when.

6. Not yet available: revoking the third-party grants the vault holds for the
   tenant (`OPS-055`). Instead, revoke them in the external vault that holds
   them (HashiCorp Vault or OpenBao, AgentCore, or the Entra or Auth0 token
   vault) with that product's own administration. Record each revoked grant
   by user, client and resource, never by its secret.

7. Manual: tell the tenant's administrators that their users will be asked to
   consent again to each third-party connection, and why. For offboarding,
   confirm with them the date the tenant's remaining data is deleted.

8. If step 3 ran, save the verified revocation head, and store a copy away
   from the authority's host. The journal must still hold the cluster's last
   retained head (`REVOCATION_CHECKPOINT`), so a journal that lost kills it
   held before cannot pass.

   ```bash
   tatarusctl revocation-checkpoint --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" \
     --key "$AUTHORITY_KEY" --freshness-key "$FRESHNESS_KEY" \
     --checkpoint "$REVOCATION_CHECKPOINT" > "$EVIDENCE_DIR/revocation-head.json"
   ```

## Exit check

- The key manager shows the new key version in use and the old one disabled.
  Record both identifiers from its own console.
- Every third-party grant of the tenant is revoked in the vault that held it
  (the list from step 6).
- For offboarding, a watcher sees the tenant kill. The last line must say
  `revoked`:

  ```bash
  timeout 15 tatarusctl watch --dir "$AUTHORITY_DIR" --cluster "$CLUSTER" --key "$AUTHORITY_KEY" \
    --freshness-key "$FRESHNESS_KEY" --tenant "$TENANT" --kind tenant --value "$TENANT" > "$EVIDENCE_DIR/watch.jsonl"
  tail -n 1 "$EVIDENCE_DIR/watch.jsonl"
  ```

## Drill record

Unconfirmed: no drill has run. The emergency issuer re-key and tenant re-key
drill, twice a year ([Drills](../deployment.md#drills)), measures the 1-hour
target. Record each run below (`OPS-046`); a miss changes the steps or the
target (`OPS-047`).

| Date | Where | Run by | Re-keyed in | Target met | Record |
|---|---|---|---|---|---|
