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

## Compile reviewed MCP tool pins

To prepare Registry pin fields for one backend, add all three arguments to the
command above.

```sh
  --tool-pins-for "$EXPECTED_WORKLOAD_SPIFFE_ID" \
  --image-digest "$EXPECTED_OCI_IMAGE_DIGEST" \
  --tools-list captured-tools-list-result.json
```

Set the permitted reviewer key, workload ID and image digest together in
protected configuration for the namespace. The reviewed native inventory must
contain exactly one MCP server whose `tatarusgate.workload_spiffe_id` and
`tatarusgate.image_digest` match the target. Its tool count and references must
agree with the tools that identify it as their server. The OCI digest uses the
`sha256:<64 lowercase hex>` form.

Supply one complete, offline `tools/list` **result object** with a `tools`
array. Capture it through the deployment's authenticated MCP connection.
The verifier reads at most 1 MiB and refuses pagination, duplicate keys or tool
names, missing or additional tools, unsupported descriptor fields and digest
drift. It checks the original JSON under the gateway's V9 numeric profile
before applying the peer's `rfc8785-jcs-v2` fingerprint.

On success, `tool_pin_candidate` contains the target workload, image and one
row per tool sorted by name. Each `pin` has the Registry's `scheme` and
64-character hex `digest`. The output omits descriptor text. A failed
verification writes no candidate and leaves the deployed configuration intact.

Use these fields with the exact reviewed definitions when preparing a Registry
update. Supply scopes, grants and policy from the protected deployment
configuration. The Registry requires its two independent reviewers, and the
controller must verify image provenance and admission separately. Retain the
signed documents and their emitted digests for that review.
