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
   The command below is the deployment's own: it needs `kubectl`, `jq` and
   read access to every cluster, and this repository provides none of them.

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
   Rolling back the policy bundle always takes two distinct `policy_signer`
   people listed in `--trust-roots`, whether or not a signer was reachable
   from the compromised pipeline. If either was reachable, replace that
   signing authority first. Then check that `--trust-roots` still lists two
   distinct `policy_signer` people who signed `--last-good` and, when
   `--current` is given, the bad bundle. The commands verify both against
   that file and refuse to sign if the replacement left either with fewer
   than two.

   Each signer runs one command, on their own host, with their own key.
   Neither key leaves its holder. The first signer proposes:

   ```bash
   tatarusctl policy rollback-propose --trust-roots "$TRUST_ROOTS" --trust-roots-digest "$TRUST_ROOTS_SHA256" \
     --last-good "$LAST_GOOD_BUNDLE" --current "$CURRENT_BUNDLE" \
     --signer-key "$POLICY_SIGNER_A" --output "$INCIDENT_DIR/rollback.proposal"
   ```

   The proposal carries one signature, and no Engine loads it. The first
   signer sends it to the second. The second signer takes `--last-good` and
   `--current` from where the fleet gets its bundles, not from the first
   signer, and co-signs:

   ```bash
   tatarusctl policy rollback-cosign --trust-roots "$TRUST_ROOTS" --trust-roots-digest "$TRUST_ROOTS_SHA256" \
     --proposal "$INCIDENT_DIR/rollback.proposal" \
     --last-good "$LAST_GOOD_BUNDLE" --current "$CURRENT_BUNDLE" \
     --cosigner-key "$POLICY_SIGNER_B" --output "$INCIDENT_DIR/rollback.dsse"
   ```

   `rollback-cosign` builds the rollback again from the second signer's own
   copies, at one version above the highest of the two bundles, runs the same
   proofs, and signs only if the result is byte for byte the proposal. A
   proposal at any other version is refused (`the proposal is at version ...`):
   the version decides which later bundle can replace this one, so the second
   signer does not take it from the proposal. If the two of you agreed a
   higher version, give it yourself with `--version`. A proposal built from another
   bundle, with another rule or another exception, is refused (`the proposal
   is not the rollback of these bundles`), and so is a second signature by
   the person who proposed. The second signature therefore means that a
   second person derived the same rollback, not that they approved a file.

   `tatarusctl policy rollback --signer-key ... --cosigner-key ...` does both
   halves in one command and needs both private keys readable by one account
   on one host. That is one point of compromise for a control that is meant
   to take two. Use it only for a rehearsal with test keys.

   The result is a new platform bundle with the last-good content,
   marked as a rollback, at a version one above the higher of the last-good
   and current bundles. It does not restore the old version number. An
   explicit `--version` must be higher than both. The command refuses a team
   bundle as `--last-good`, and `--output` must not already exist.
   `--no-current` skips the bad bundle but computes no floor exceptions, and
   an Engine whose active floor is stricter than the last-good floor refuses
   the result. The command then cannot see the bad bundle's version, so pass
   `--version` above it: a node refuses any version below the highest it has
   accepted. Verify and deploy the resulting bundle separately after
   generating it.

5. Rotate every credential an affected artifact could read: builder tokens,
   signing keys reachable from the pipeline, and registry push credentials.
   A signing key that may have signed an unknown artifact is revoked, and its
   artifacts are re-signed from a build made independently of the
   compromised pipeline. The source rebuild covers `source.tar.gz` only, and
   this repository has no second builder yet.
6. Confirm admission refuses the affected artifacts. The `tatarus-governance`
   library supplies the provenance check against the trusted builders and an
   admission webhook handler (`admission::Webhook`, path `/admit/pods`). This
   repository ships no binary or manifest that serves the handler in a
   cluster, so test the deployment's own. A build from the wrong source must
   be refused at release and again at admission (`OPS-102`).

## Exit check

- Every running image is in the known-good set.
- The policy bundle in force verifies against pinned roots:

  ```bash
  tatarusctl policy verify --trust-roots "$TRUST_ROOTS" --trust-roots-digest "$TRUST_ROOTS_SHA256" --bundle "$ACTIVE_BUNDLE"
  ```

- The credential rotation list is complete and each rotation is receipted.
- Time from the advisory or mismatch to the finished fleet verification is
  recorded; the target is 1 hour. The time of the last rollback is recorded
  beside it.

## Drill

The specification asks for this drill twice a year (`OPS-102`): a build made
from the wrong source must be refused at release and again at admission. The
release half runs in `.github/workflows/slsa-provenance.yml` on each dispatch
and each `v*` tag. Its gate job tries a wrong repository, a tampered archive,
a branch ref and a commit that main does not contain, and fails unless each is
refused. It publishes nothing. The admission half has no drill here, because
nothing in this repository serves the admission handler in a cluster. Record
that as an outstanding drill gap, and test the deployment's own admission
controller by hand.

## Not yet automated

`tatarusctl` supports policy rollback and verification. Image provenance,
an independent build to re-sign from, an admission controller that applies
the `tatarus-governance` check, a publication freeze and deployment rollback
require independent release controls. The admission drill is not built. The
source comparison alone cannot clear the running fleet.
