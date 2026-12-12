# Vulnerable component sweep

| | |
|---|---|
| Trigger | An advisory that names a component version (`OPS-073`) |
| Owner | Supply-chain security |
| Target | Every affected backend listed and quarantined in 30 minutes |
| What stops while it runs | The quarantined backends. Every other backend keeps working |

Start with the authoritative backend roster for every affected tenant.
A directory listing of available bills omits missing evidence. Keep
unresolved entries quarantined pending review.

## Steps

1. Record the advisory, affected versions and fixed versions.
2. For each roster entry, retrieve the reviewed native inventory, CycloneDX
   projection and both signed envelopes by digest. Use the [AgentBOM
   verifier environment](../../tools/agentbom/README.md). Obtain the
   namespace key, fingerprint, commit and review age independently from
   protected CI configuration. Run from a trusted checkout.

   ```bash
   python -I tools/agentbom/verify_reviewed.py \
     --inventory "$BOM/inventory.json" --envelope "$BOM/inventory.dsse.json" \
     --cyclonedx "$BOM/inventory.cdx.json" --cyclonedx-envelope "$BOM/inventory.cdx.dsse.json" \
     --public-key "$REVIEWER_PEM" --key-id "$PINNED_KEY_ID" \
     --source-revision "$EXPECTED_COMMIT" --max-age-seconds "$MAX_REVIEW_AGE"
   ```

   A failed verification or missing bill requires investigation and
   containment. A successful verification authenticates the documents
   only. Record the advisory owner's assessment of the exact verified
   versions. A substring comparison cannot determine version ranges.

3. For each confirmed affected or unresolved backend, check its tenant and
   exact registered ID before committing a persistent backend revocation.
   Confirm the acknowledgement and verify enforcement at each gateway.

   ```bash
   tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --tenant "$TENANT" --kind backend --value "$BACKEND" --owner "$SUPPLY_CHAIN_ONCALL" --reason-code vulnerable_component
   ```

4. Require a fresh reviewed bill and successful admission for a replacement.
   A new bill cannot cancel the existing persistent revocation. Keep the
   backend quarantined until the approved recovery procedure confirms the
   replacement's identity and revocation state.

## Exit check

- Every backend on the list is quarantined, and the list is attached to the
  incident with the advisory.
- Time from the advisory to the last kill is recorded; the target is 30
  minutes.

## Drill

Twice a year with the release-pipeline compromise drill (`OPS-102`), using a
fixture advisory that names a component in one fixture backend's bill.

## Not yet automated

The verifier handles one reviewed bill at a time. The deployment supplies
the complete backend roster, advisory assessment and recovery workflow.
Record missing coverage under `OPS-073`.
