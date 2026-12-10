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
  --public-key "$REVIEWER_PEM" --key-id "$PINNED_KEY_ID" \
  --source-revision "$EXPECTED_COMMIT" --max-age-seconds "$MAX_REVIEW_AGE"
```

Exit 0 emits the exact inventory and envelope digests plus the peer-verified
content digest, signer and revision. Subsequent stages must consume those exact
artifacts by digest. A refused input exits nonzero and emits no candidate.
These facts carry no deployment authority. Workload identity, image provenance,
two-reviewer grants, revocation of signer trust and independent controller
verification belong to the admission pipeline.
