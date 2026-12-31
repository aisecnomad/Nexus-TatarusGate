# Verify the origin of a test-environment prerelease

The [test signing workflow](../../.github/workflows/test-environment-prerelease-signatures.yml)
signs two files. The checksum list covers the engineering distribution and
commissioned archive. A statement binds that list to the repository, workflow,
commit, branch and run. It identifies the test environment and sets both
`qualified` and `production_release` to `false`.

This signature proves build origin only. All ten claims still require
[qualification evidence and independent review](qualify-test-environment-1a.md).
The [production release](verify-release-distribution.md) and the
[engineering signatures on main](verify-pre-release-1a.md) have their own
identities and verification procedures.

## Authorization

Signing defaults to off. Only the repository owner can dispatch the first
attempt with `authorize_signing` enabled and the reviewed full SHA in
`expected_commit`. The selected ref must be a protected branch under
`test-environment/` whose commit is already in the history of `main`.
A tag, an unprotected branch or a rerun is ineligible. Confirm the branch
rules protect the workflow and its inputs before dispatch. A skipped job
provides no signature.

Only the signing job receives an OIDC token. A separate read-only job checks
both Sigstore bundles and the distribution before retaining the final
signature artifact. The unverified handoff is kept for one day and is not
the artifact to download. No production release is published.

## Verify a download

Use a trusted checkout and independently confirm the run ID, source commit
and full test branch ref with the owner. Set `RUN`, `COMMIT` and `REF` in
your shell, using a ref such as `refs/heads/test-environment/rc-1`. Stop
on any error. Use the files from this private directory after verification.

```sh
set -eu
umask 077
repo=aisecnomad/Nexus-TatarusGate
work=$(mktemp -d)
mkdir "$work/downloads"
for artifact in "pre-release-1a-${COMMIT:?}" "commissioned-engineering-$COMMIT"
do
  gh run download "${RUN:?}" --repo "$repo" --name "$artifact" --dir "$work/downloads/$artifact"
done
gh run download "$RUN" --repo "$repo" --name test-environment-prerelease-signature \
  --dir "$work/signatures"
tools/ci/fetch_cosign.sh "$work/bin"
python3 -I -B tools/ci/test_environment_signing.py verify \
  --commit "$COMMIT" --ref "${REF:?}" --run "$RUN" \
  --downloads "$work/downloads" --signatures "$work/signatures" \
  --cosign "$work/bin/cosign"
```

Discard the download if any identity, signature, digest or receipt check
fails. Earlier receipts without an archive digest and run ID cannot satisfy
this check.
