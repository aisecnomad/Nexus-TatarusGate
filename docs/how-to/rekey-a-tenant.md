# Re-key a tenant

| | |
|---|---|
| Trigger | Suspected exposure of a tenant key-encryption key, or the tenant's offboarding |
| Owner | Two key custodians and platform security (`OPS-053`) |
| Target | 1 hour from the decision to the exit check |
| What stops while it runs | The tenant's vault releases and stored-content reads pause while data keys are re-wrapped. Every third-party grant held for the tenant is revoked, so its users consent again before a third-party credential is used for them (`OPS-055`, `KEY-144`) |

Only the named tenant is affected. Other tenants' vault entries, trees and
calls keep running. Governed calls of the re-keyed tenant that need no vault
release keep running too.

## Steps

1. Open an incident record and name the two custodians. Both are present for
   the whole procedure; the key manager refuses a wrap under a new key with a
   single custodian.
2. Pause releases for the tenant. A paused tenant's releases answer
   `503 vault_paused`, and the Engine refuses the call as an outage (errors
   deny).

   ```bash
   tatarus-vault-admin pause --tenant "$TENANT" --reason "rekey:$INCIDENT"
   ```

3. Revoke the tenant's third-party grants. The revocation is a `Tenant`
   selector kill restricted to the grant class, carried on the ordinary
   revocation stream, so every cluster sees it within the cross-cluster figure.

   ```bash
   tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --tenant "$TENANT" --kind tenant --value "$TENANT" \
     --owner "$CUSTODIAN_A,$CUSTODIAN_B" --reason-code tenant_rekey_grants
   ```

4. Generate the new key-encryption key in the key manager under the two
   custodians, then re-wrap every data key of the tenant. The re-wrap reads
   each wrapped data key, unwraps under the old key, wraps under the new one
   and writes the new ciphertext in the same row with the old generation as
   the condition. A row whose generation moved is retried, never overwritten.

   ```bash
   tatarus-vault-admin rekey --tenant "$TENANT" --new-kek "$NEW_KEK_ID" --custodians 2
   ```

5. Verify. Every data key of the tenant decrypts under the new key, none under
   the old, and the count of rows equals the count before the re-wrap.

   ```bash
   tatarus-vault-admin verify-rekey --tenant "$TENANT" --kek "$NEW_KEK_ID"
   ```

6. Destroy the old key-encryption key in the key manager and record the
   destruction receipt in the incident.
7. Resume releases.

   ```bash
   tatarus-vault-admin resume --tenant "$TENANT"
   ```

## Exit check

- `verify-rekey` reports zero rows wrapped under the old key and a row count
  equal to the pre-incident count.
- The key manager shows the old key destroyed.
- A release for the tenant succeeds on the reference workload, and a third-party
  tool call for a user of the tenant is refused with `consent_required` until
  the user consents again.
- Elapsed time from step 1 to this check is recorded; the target is 1 hour.

## Drill

Twice a year on the reference deployment with a fixture tenant (`OPS-099`).
The drill leaves a receipt that records who ran it, the start and end times,
the row counts and whether the 1-hour target was met (`KEY-146`). A missed
target changes the procedure or the target in this file; it is never left
standing (`OPS-047`).

## Not yet automated

`tatarus-vault-admin` does not exist yet, and neither do the per-tenant
pause flag, the re-wrap pass or the re-wrap verification in the
`tatarus-vault` broker, which today binds, releases and scrubs credentials
only. Steps 2, 4, 5 and 7 are therefore the specification of what the
operator command must do, tracked against `OPS-053` and `KEY-144`. Until it
is built this runbook cannot be executed end to end on the reference
deployment, and a drill that runs it records that the re-wrap was performed
with the key manager's own re-wrap operation on an exported key table, with
the row counts recorded by hand. The third-party grant revocation in step 3
runs today.
