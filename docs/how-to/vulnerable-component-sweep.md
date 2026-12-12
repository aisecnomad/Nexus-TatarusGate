# Vulnerable component sweep

| | |
|---|---|
| Trigger | An advisory that names a component version (`OPS-073`) |
| Owner | Supply-chain security |
| Target | Every affected backend listed and quarantined in 30 minutes |
| What stops while it runs | The quarantined backends. Every other backend keeps working |

A backend is admitted with a reviewed bill of materials. The sweep is a
query over those bills, not a scan of running containers: a backend whose
bill does not name the component is not affected, and a backend whose bill
is missing is treated as affected.

## Steps

1. Record the advisory: component, affected version range, fixed version.
2. List the affected backends from the admitted bills of materials. The
   admission verifier reads each bill and the review that signed it.

   ```bash
   for backend in "$BOM_DIR"/*/; do
     python3 -I tools/agentbom/verify_reviewed.py --inventory "$backend/inventory.json" --envelope "$backend/inventory.dsse" \
       --cyclonedx "$backend/sbom.cdx.json" --cyclonedx-envelope "$backend/sbom.dsse" --public-key "$REVIEW_PUBKEY" >/dev/null \
       || { basename "$backend"; continue; }
     jq -e --arg c "$COMPONENT" --arg r "$RANGE" '.components[] | select(.name==$c and (.version | inside($r)))' "$backend/sbom.cdx.json" >/dev/null && basename "$backend"
   done > "$INCIDENT_DIR/affected.txt"
   ```

   A bill the verifier refuses, for any reason, puts its backend on the list.

3. Quarantine each affected backend with one kill per backend. Calls to a
   quarantined backend are denied at the gateway, and its tools leave the
   listing.

   ```bash
   while read -r backend; do
     tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
       --tenant "$TENANT" --kind backend --value "$backend" --owner "$SUPPLY_CHAIN_ONCALL" --reason-code vulnerable_component
   done < "$INCIDENT_DIR/affected.txt"
   ```

4. Each backend returns when its owner submits a new bill naming the fixed
   version and the admission review passes.

   ```bash
   python3 -I tools/agentbom/verify_reviewed.py --inventory "$BOM_DIR/$BACKEND/inventory.json" --envelope "$BOM_DIR/$BACKEND/inventory.dsse" \
     --cyclonedx "$BOM_DIR/$BACKEND/sbom.cdx.json" --cyclonedx-envelope "$BOM_DIR/$BACKEND/sbom.dsse" --public-key "$REVIEW_PUBKEY"
   ```

## Exit check

- Every backend on the list is quarantined, and the list is attached to the
  incident with the advisory.
- Time from the advisory to the last kill is recorded; the target is 30
  minutes.

## Drill

Twice a year with the release-pipeline compromise drill (`OPS-102`), using a
fixture advisory that names a component in one fixture backend's bill.

## Not yet automated

`verify_reviewed.py` verifies one reviewed bill at a time, so step 2 loops
over the admitted bills and queries each with `jq`; the version-range test
shown is a string containment and must be replaced by a proper range
comparison for the advisory at hand. A single query over every admitted bill
is tracked against `OPS-073`. The kills in step 3 run today.
