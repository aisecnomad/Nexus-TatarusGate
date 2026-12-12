# Release-pipeline compromise, upstream or own

| | |
|---|---|
| Trigger | An advisory about an upstream builder, or a provenance mismatch found by the release gate, admission or independent rebuild (`OPS-075`) |
| Owner | Release engineering and platform security |
| Target | The running fleet verified against known-good digests within 1 hour |
| What stops while it runs | No build is promoted to a later stage or to release (`OPS-076`). Credentials reachable from an affected artifact are rotated |

## Steps

1. Freeze promotion through the deployment's protected release gates.
   Confirm that queued and running jobs cannot publish. Record the
   enforcement evidence independently. No repository workflow reads a
   freeze branch or an empty commit as a publication control.
2. Verify the current and last trusted source archives using the
   [independent source rebuild](verify-independent-source-rebuild.md).
   That comparison covers `source.tar.gz` only. Establish trusted image
   digests separately from reviewed provenance and admission records.
3. Inventory the actual container image IDs in each cluster, including init
   and ephemeral containers. Record only identifiers in restricted storage.

   ```bash
   set -euo pipefail
   umask 077
   kubectl get pods -A -o json |
   jq -r '.items[] as $p | ($p.status |
     (.initContainerStatuses[]?, .containerStatuses[]?, .ephemeralContainerStatuses[]?))
     | [$p.metadata.namespace, $p.metadata.name, .name, .imageID] | @tsv' > "$INCIDENT_DIR/running.tsv"
   ```

   Match status entries against the expected workload and container
   inventory. Resolve runtime-specific IDs to authenticated image digests
   and compare with the trusted set. Quarantine unknown or missing images.
   A configured image tag is insufficient evidence of the running bytes.

4. Roll back every affected workload to the last known-good release. The
   release process should rehearse rollback on every release (`OPS-088`).
   Rolling back the policy bundle, if its signer was reachable
   from the compromised pipeline, requires two trusted signers. Replace
   compromised signing authority first. Verify and deploy the resulting
   bundle separately after generating it.

   ```bash
   tatarusctl policy rollback --trust-roots "$TRUST_ROOTS" --trust-roots-digest "$TRUST_ROOTS_SHA256" \
     --last-good "$LAST_GOOD_BUNDLE" --current "$CURRENT_BUNDLE" \
     --signer-key "$POLICY_SIGNER_A" --cosigner-key "$POLICY_SIGNER_B" --output "$INCIDENT_DIR/rollback.dsse"
   ```

5. Rotate every credential an affected artifact could read: builder tokens,
   signing keys reachable from the pipeline, and registry push credentials.
   A signing key that may have signed an unknown artifact is revoked, and its
   artifacts are re-signed from the independent build.
6. Confirm admission refuses the affected artifacts: the admission controller
   compares provenance against the trusted builders, and a build from the
   wrong source is refused at release and again at admission (`OPS-102`).

## Exit check

- Every running image is in the known-good set.
- The policy bundle in force verifies against pinned roots:

  ```bash
  tatarusctl policy verify --trust-roots "$TRUST_ROOTS" --trust-roots-digest "$TRUST_ROOTS_SHA256" --bundle "$ACTIVE_BUNDLE"
  ```

- The credential rotation list is complete and each rotation is receipted.
- Time from the advisory or mismatch to the last rollback is recorded; the
  target is 1 hour.

## Drill

Twice a year (`OPS-102`): a build made from the wrong source must be refused
at release and again at admission.

## Not yet automated

`tatarusctl` supports policy rollback and verification. Image provenance,
a publication freeze and deployment rollback require independent release
controls. The source comparison alone cannot clear the running fleet.
