# Emergency re-key of the token issuer

| | |
|---|---|
| Trigger | Suspected exposure of a Token Service signing key |
| Owner | Two key custodians and the incident commander (`OPS-056`, `OPS-037`) |
| Target | 1 hour (`KEY-046`) |
| What stops while it runs | Every token issued under the old key stops being accepted within 60 seconds of the new key set reaching verifiers. Calls receive `503` for a short time, until workloads exchange again under the new key (`OPS-057`) |

Unlike a scheduled rotation, the new key set is trusted on arrival over the
revocation stream; the 24 hours of advance publication do not apply
(`KEY-141`).

## Steps

1. The incident commander declares the emergency and names the two
   custodians. Record the suspected exposure time.
2. Freeze issuance on every Token Service node. A frozen node answers
   exchanges with `503 issuer_frozen` and keeps serving kills, state updates
   and receipts.

   ```bash
   kubectl -n tatarus-trust annotate deploy/tatarus-tokend tatarus.dev/issuance=frozen --overwrite
   ```

3. Generate the new working key under the two custodians and verify the
   configuration that names it before any node loads it. `check-config` opens
   no socket and takes no lock, so it runs beside the serving nodes.

   ```bash
   tatarus-tokend check-config --config "$NEW_TOKEND_CONFIG"
   ```

4. Publish the new key set and the revocation of the old key id on the
   revocation stream as one entry. Verifiers that receive it drop every token
   under the old key id within 60 seconds. Record the entry's head.

   ```bash
   tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --tenant platform --kind workload --value "$OLD_ISSUER_KEY_ID" \
     --owner "$CUSTODIAN_A,$CUSTODIAN_B" --reason-code issuer_emergency_rekey
   tatarusctl revocation-checkpoint --dir "$REVOCATION_DIR" --cluster "$CLUSTER" \
     --key "$REVOCATION_PUBKEY" --freshness-key "$FRESHNESS_PUBKEY" > "$INCIDENT_DIR/head.json"
   ```

5. Roll the Token Service nodes onto the new configuration and unfreeze
   issuance. Workloads exchange again on their next call; the `503` window
   ends when the last node is up.

   ```bash
   kubectl -n tatarus-trust rollout restart deploy/tatarus-tokend
   kubectl -n tatarus-trust rollout status deploy/tatarus-tokend --timeout=5m
   kubectl -n tatarus-trust annotate deploy/tatarus-tokend tatarus.dev/issuance-
   ```

6. Watch a synthetic transaction's revocation state at every cluster until
   the old key id is refused everywhere.

   ```bash
   tatarusctl watch --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --freshness-key "$FRESHNESS_PUBKEY" --tenant platform --kind workload --value "$OLD_ISSUER_KEY_ID" \
     --checkpoint "$INCIDENT_DIR/head.json"
   ```

7. Destroy the old key material in the key manager and record the receipt.

## Exit check

- A token signed under the old key id is refused by every gateway and by the
  Token Service itself.
- A fresh exchange succeeds and the reference workload completes a governed
  call.
- The `503` window, measured from step 4 to the first successful exchange on
  each node, is recorded.
- Elapsed time from step 1 to this check is recorded; the target is 1 hour.

## Drill

Twice a year (`OPS-098`, `KEY-145`), with a receipt for each run
(`KEY-146`). The drill is run on the reference deployment first and on each
adopting deployment before it moves past adoption step 3.

## Not yet automated

The issuance freeze annotation and the combined key-set publication are
operator conventions this runbook names. The Token Service does not yet read
the annotation, and the revocation entry format carries a key id as a
workload selector rather than a dedicated key-set record. Both gaps are
tracked against `OPS-056`; until they close, steps 2 and 4 are performed by
stopping issuance on each node and publishing the new JWKS to the verifiers'
pinned source, and the drill records that it did so.
