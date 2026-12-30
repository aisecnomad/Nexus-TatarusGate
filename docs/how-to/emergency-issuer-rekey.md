# Emergency re-key of the token issuer

| | |
|---|---|
| Trigger | Suspected exposure of a Token Service key (`OPS-056`). State in the incident record whether it is the issuer key or a working (signing) key |
| Owner | Two key custodians and the incident commander (`OPS-056`, `OPS-037`) |
| Target | 1 hour (`KEY-046`) |
| What stops while it runs | Every token issued under the old key stops being accepted within 60 seconds of the new key set reaching verifiers. Calls receive `503` for a short time, until workloads exchange again under the new key (`OPS-057`). A restart empties the Token Service's live trees, so trees that existed must start again ([TD1](../kernel/known-limits.md#tatarus-tokend)) |

Emergency publication has no 24-hour advance period (`KEY-141`).
Verify the deployment's trust distribution mechanism before proceeding.
The local revocation stream carries selector kills and no issuer key sets.

Step 4 replaces a working key only. Every new working key is certified by the
same issuer key, so rotating a working key does not replace an exposed issuer
key. For an exposed issuer key the replacement configuration of steps 3 and 5
must carry a new issuer root and every verifier must pin it (`KEY-046`,
`KEY-038`). This repository has no tool that creates or rotates an issuer root
for a Token Service to load. The
[evaluation key ceremony example](../key-ceremony.md) makes its roots in a
temporary key store and deletes the store on exit, so it leaves no issuer root
for a Token Service to use. A software key store with new roots is made with
the library call `SoftwareKeyStore::create`, which has evaluation custody.
The specification's remedy for an exposed working key, revoking its key
identifier on the revocation stream, is not built. Record both gaps against
`OPS-056`.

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

4. `tatarus-tokend` cannot be asked to rotate its working key or to retire a
   superseded one: it replaces the key every 6 hours on a timer and has no
   command, signal or route for more
   ([TD14](../kernel/known-limits.md#tatarus-tokend)). The only way to replace
   a suspect key sooner is the restart of each Token Service node in step 5.
   The new process generates a new working key and publishes only that key's
   certificate. The restart ends live trees and their local budgets. Shared
   cumulative reservations remain on the original PostgreSQL writer. Follow
   [Start a new tree after a restart](run-the-token-service.md#start-a-new-tree-after-a-restart)
   when issuance resumes.
   `TokenService::rotate_working_key` and `retire_superseded_working_keys` are
   library calls. `tatarus-tokend` calls the first only from its timer, and
   nothing outside the tests calls the second, so neither can be asked for on
   demand.
5. Restart each Token Service node on the verified replacement configuration
   while issuance stays fenced. Confirm the loaded key ID and pinned trust
   state on every node. Then publish the replacement through the
   authenticated issuer trust channel and withdraw the old key from every
   verifier. A workload kill matches an authenticated identity. It cannot
   publish a key, revoke a key ID or prove removal from a verifier's cache.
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
or verifier state. On-demand rotation and retirement of a working key are not
built into `tatarus-tokend`
([TD14](../kernel/known-limits.md#tatarus-tokend)). No tool creates or rotates
an issuer root for a Token Service to load, and revoking a key identifier on
the revocation stream is not built. Keep issuance fenced if
any of these controls cannot be verified and record the gap against `OPS-056`.
