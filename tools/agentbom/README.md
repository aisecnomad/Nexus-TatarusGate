# Verify an AgentBOM before compilation

Run the verifier in the CI environment with the Nexus-Symbiote revision and
hash-locked dependencies used by the inventory replay in Verified CI
(`5be645f2baef2f300ad983ce45992b2dd164b434`). Run it from a trusted checkout.
Resolve the expected commit, permitted key for the destination namespace and
maximum review age from protected CI configuration. The submitted repository
must not control those values or the verifier.

```sh
python -I tools/agentbom/verify_reviewed.py \
  --inventory inventory.json --envelope inventory.dsse.json \
  --cyclonedx inventory.cdx.json --cyclonedx-envelope inventory.cdx.dsse.json \
  --public-key "$REVIEWER_PEM" --key-id "$PINNED_KEY_ID" \
  --source-revision "$EXPECTED_COMMIT" --max-age-seconds "$MAX_REVIEW_AGE"
```

Export CycloneDX 1.7 with the pinned peer's standard exporter, using projection
version 3. Both review attestations must bind the exact bytes, the same permitted
signer and the expected source revision. The verifier regenerates the CycloneDX
file from the reviewed native inventory and compares the bytes. Preserve the
original serialization when transporting the signed files.

Exit 0 emits SHA-256 digests for both documents and both envelopes plus the
native content digest, signer and revision. Subsequent stages must consume those exact
artifacts by digest. A refused input exits nonzero and emits no candidate.
These facts carry no deployment authority. Workload identity, image provenance,
two-reviewer grants, revocation of signer trust and independent controller
verification belong to the admission pipeline.
