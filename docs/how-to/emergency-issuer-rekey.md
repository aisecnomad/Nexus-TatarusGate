# Emergency re-key of the token issuer

| | |
|---|---|
| Trigger | Suspected exposure of a Token Service signing key |
| Owner | Two key custodians and the incident commander (`OPS-056`, `OPS-037`) |
| Target | 1 hour (`KEY-046`) |
| What stops while it runs | Every token issued under the old key stops being accepted within 60 seconds of the new key set reaching verifiers. Calls receive `503` for a short time, until workloads exchange again under the new key (`OPS-057`) |

Emergency publication has no 24-hour advance period (`KEY-141`).
Verify the deployment's trust distribution mechanism before proceeding.
The local revocation stream carries selector kills and no issuer key sets.

## Steps

1. The incident commander declares the emergency and names the two
   custodians. Record the suspected exposure time.
2. Fence issuance on every Token Service node using the deployment's
   verified traffic controls. Confirm that exchanges fail on all routes
   and keep revocation and evidence collection available independently.
   `tatarus-tokend` does not read an issuance freeze annotation.

3. Confirm the replacement configuration and key manager under dual
   control. `check-config` verifies local startup inputs and takes no lock.
   It does not generate, publish or rotate a working key.

   ```bash
   tatarus-tokend check-config --config "$NEW_TOKEND_CONFIG"
   ```

4. Rotate with `TokenService::rotate_working_key` in the trusted service
   integration. Call `retire_superseded_working_keys` to end the usual
   grace period immediately. Publish the replacement through the
   authenticated issuer trust channel and withdraw the old key from every
   verifier. A workload kill matches
   an authenticated identity. It cannot publish a key, revoke a key ID or
   prove removal from a verifier's cache.
5. Roll out the verified replacement configuration while issuance stays
   fenced. Confirm the loaded key ID and pinned trust state on every node.
6. Check rejection of an otherwise valid old-key test token on each
   verification path. Require evidence of the expected key rejection.
   Quarantine any unverified replica. Resume issuance only on verified
   nodes and confirm a new exchange succeeds on the reference workload.

7. Confirm retirement of the old key material with each custodian and
   record the receipt.

## Exit check

- A token signed under the old key id is refused by every gateway and by the
  Token Service itself.
- A fresh exchange succeeds and the reference workload completes a governed
  call.
- The `503` window, measured from step 2 to the first successful exchange on
  each node, is recorded.
- Elapsed time from step 1 to this check is recorded; the target is 1 hour.

## Drill

Twice a year (`OPS-098`, `KEY-145`), with a receipt for each run
(`KEY-146`). The drill is run on the reference deployment first and on each
adopting deployment before it moves past adoption step 3.

## Not yet automated

The deployment must supply the freeze and trust distribution controls.
`check-config` validates local inputs. It cannot confirm live publication
or verifier state. Keep issuance fenced if any of these controls cannot be
verified and record the gap against `OPS-056`.
