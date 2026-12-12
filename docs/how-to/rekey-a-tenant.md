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
   the whole procedure. Confirm the key manager enforces dual control.
2. Pause releases and stored-content reads using the deployment's
   tenant-scoped controls. Confirm the pause with a test request.
3. Revoke the tenant's third-party grants through the provider and vault
   procedures. Confirm revocation for every grant and require fresh consent.
   If any remain unresolved, keep releases paused. Never substitute a
   `tatarusctl kill --kind tenant`. That persistent selector blocks every
   identity in the tenant and has no grant-only filter. A reason code
   cannot narrow its effect.

4. Generate the new key-encryption key in the key manager under the two
   custodians, then re-wrap every data key of the tenant with the tenant's own
   procedure. This repository has no re-wrap code, and the specification says
   only "re-wrapping of data keys", so what follows is a suggested procedure
   and not a requirement. Read each wrapped data key, unwrap it under the old
   key, wrap it under the new one and write the new ciphertext in the same row
   with the old generation as the condition. A row whose generation moved is
   retried, never overwritten.

5. Confirm every data key decrypts under the replacement key, verify the
   generation of each row if the tenant's store keeps one, check the row counts
   and reconcile every backup and hold that depends on the old key. Preserve
   access to retained evidence.
6. Retire the old key under the key custodians' procedure only when all
   dependencies have been cleared. Record its destruction receipt.
7. Resume releases only for continuing tenants and only after verification.

## Exit check

- The verified inventory has no rows wrapped under the old key and its
  counts reconcile with the pre-incident inventory.
- The key manager shows the old key destroyed.
- For continuing tenants, confirm a release succeeds and third-party calls
  require fresh consent. Offboarded tenants must remain blocked.
- Elapsed time from step 1 to this check is recorded; the target is 1 hour.

## Drill

Twice a year (`OPS-099`), on the reference deployment with two custodians and
platform security (`OPS-053`), on a tenant loaded to the reference volume
(`KEY-143`). The drill leaves a receipt for each run (`OPS-084`). The receipt
carries the interval from the start to the last data key re-wrapped under the
new key, and the interval is compared with the 1-hour target (`KEY-143`,
`OPS-099`). Record who ran it and the row counts in the receipt as well, so
that the review can check them.
A missed target changes the procedure or the target in this file; it is never
left standing (`OPS-047`).

## Not yet automated

This repository has no `tatarus-vault-admin` command or end-to-end
grant revocation, re-wrap and verification workflow (`OPS-053`, `KEY-144`).
Use the tenant's qualified procedures for the provider, vault and key
manager. Record the controls used and any missing capability. If a required
control is unavailable, keep releases paused and escalate to the custodians.
