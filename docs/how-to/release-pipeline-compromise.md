# Release-pipeline compromise, upstream or own

| | |
|---|---|
| Trigger | An advisory about an upstream builder, or a provenance mismatch found by `tatarusctl verify release`, by admission or by the independent rebuild (`OPS-075`) |
| Owner | Release engineering and platform security |
| Target | The running fleet verified against known-good digests within 1 hour |
| What stops while it runs | No build is promoted to a later stage or to release (`OPS-076`). Credentials reachable from an affected artifact are rotated |

## Steps

1. Freeze promotion. The release workflow refuses to promote while the freeze
   file exists on the release branch; it is a one-line commit by release
   engineering.

   ```bash
   git -C "$RELEASE_REPO" commit --allow-empty -m "release: freeze promotions ($INCIDENT)" && git -C "$RELEASE_REPO" push origin release-freeze
   ```

2. Establish the known-good digests. The independent source rebuild gives a
   second builder's digest for every release artifact; a release is known
   good only when both builders agree. Follow
   `verify-independent-source-rebuild.md` for the current release and for the
   last release before the advisory's window.
3. Verify the running fleet. For every running image, compare its digest with
   the known-good set. An image not in the set is affected.

   ```bash
   kubectl get pods -A -o jsonpath='{range .items[*].spec.containers[*]}{.image}{"\n"}{end}' | sort -u > "$INCIDENT_DIR/running.txt"
   comm -23 "$INCIDENT_DIR/running.txt" "$INCIDENT_DIR/known-good.txt" > "$INCIDENT_DIR/affected-images.txt"
   ```

4. Roll back every affected workload to the last known-good release. The
   rollback drill runs on every release, so the rollback path is exercised
   (`OPS-088`). Rolling back the policy bundle, if its signer was reachable
   from the compromised pipeline, is a two-signer operation:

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

`tatarusctl verify release` is named by the specification and not yet a
subcommand; today the independent rebuild's comparison is the release
verification. The promotion freeze is a convention of the reference
deployment's release workflow. Steps 3, 4 and the exit check's `policy
verify` run today.
