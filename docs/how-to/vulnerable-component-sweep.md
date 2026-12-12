# Vulnerable component sweep

| | |
|---|---|
| Trigger | An advisory that names a component version (`OPS-073`) |
| Owner | Supply-chain security |
| Target | Every affected backend listed and quarantined in 30 minutes |
| What stops while it runs | The quarantined backends. Every other backend keeps working |

Start with the authoritative backend roster for every affected tenant.
A directory listing of available bills omits missing evidence. Treat
unresolved entries as affected until review resolves them (see step 3).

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
   A committed backend revocation cannot be lifted with `tatarusctl` or any
   other tool in this repository (the two-person lift, `REV-059`, is not
   built), and it matches the exact backend name, so committing it for an
   unresolved entry is a one-way step. Confirm the acknowledgement and verify
   enforcement at each gateway.

   ```bash
   tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
     --tenant "$TENANT" --kind backend --value "$BACKEND" --owner "$SUPPLY_CHAIN_ONCALL" --reason-code vulnerable_component
   ```

   Set `$SUPPLY_CHAIN_ONCALL` to an identifier of 1 to 256 characters from
   ASCII letters, digits and `._:/-`, for example `person:7f3a9c`. An email address
   or a name with spaces is refused. `$BACKEND` must be the backend's
   registered name: lowercase letters, digits and inner hyphens, up to 63
   characters. A kill whose value the Token Service cannot read as a backend
   name stops every mint.

4. Require a fresh reviewed bill and successful admission for a replacement.
   A new bill cannot cancel the existing persistent revocation. Keep the
   backend quarantined until the deployment's approved recovery procedure
   confirms the replacement's identity and revocation state.

## Exit check

- Every backend on the list is quarantined, and the list is attached to the
  incident with the advisory.
- Time from the advisory to the last kill is recorded; the target is 30
  minutes.

## Drill

The specification sets no drill for the sweep. Run it twice a year beside the
release-pipeline compromise drill (`OPS-102`), using a fixture advisory that
names a component in one fixture backend's bill. Nothing in this repository
runs it.

## Not yet automated

The verifier handles one reviewed bill at a time. The deployment supplies
the complete backend roster, advisory assessment and recovery workflow.
Lifting a backend revocation is not built (`REV-059`). Record missing
coverage under `OPS-073`.
