# Verify the independent source rebuild

This implements the source archive comparison for RMP-011 and REL-058/059.
The [provenance workflow](../../.github/workflows/slsa-provenance.yml) still
produces CI artifacts only. No second operator or publication job is configured.
The command cannot prove that two operators have separate administrators.

## Trust setup

- Have the second operator and the verification service each maintain a clean,
  full Git clone. Fetch the protected release tag and `origin/main` independently
  over authenticated HTTPS from the repository in
  [release.lock](../../tools/ci/release.lock). Provision the expected `TAG` and
  full `COMMIT` from the protected release request in both jobs. The local URL
  and ref checks cannot authenticate a clone supplied by another builder.
- Run the tools from a separately reviewed, read-only checkout identified by
  `POLICY`. Neither builder may alter the verifier, its pins or its jobs. Keep
  all release code out of the signing process. Use Linux, Python 3.12, Git,
  OpenSSH with SSH signatures, and the tools required by the
  [primary gate](../../tools/ci/README.md#release-gate).
- Provision a dedicated Ed25519 signing key under the second operator's
  control. Pin the single OpenSSH public key in the verification service's
  protected configuration at `BUILDER_PUBLIC_KEY`. Reject any key supplied
  with the build. Audit both operators' administrators and credentials for
  overlap before relying on this result.

## Second operator

At the independent clone root, rebuild from the commit object. Write to a
fresh private `OUT` directory outside the clone. The command repeats
the workflow's `git archive --format=tar.gz` and emits the record to sign.
It takes no digest or archive from the first builder. Keep signing isolated
from the first pipeline.
`SIGNER_PUBLIC_KEY` selects the second operator's protected signing agent.

```sh
set -eu
python3 -I -B "$POLICY/tools/ci/release_rebuild.py" build \
  --tag "$TAG" --commit "$COMMIT" > "$OUT/rebuild.json"
ssh-keygen -Y sign -n source-rebuild-v1@tatarusgate \
  -f "$SIGNER_PUBLIC_KEY" "$OUT/rebuild.json"
```

Retain the record, signature, Git version and run ID. Send the detached
`rebuild.json.sig` to the verification service. The signing job must take
its input solely from its own successful rebuild.

## Verification service

From the service's own clone root, supply the first builder's immutable archive and
provenance and the second builder's signature. The command reconstructs the
signed record, checks ancestry, compares the signature against the pinned
key and runs both primary provenance checks. It downloads the project's
SHA-256-pinned SLSA verifier. A network failure stops verification.

```sh
set -eu
python3 -I -B "$POLICY/tools/ci/release_rebuild.py" verify \
  --tag "$TAG" --commit "$COMMIT" --artifact "$ARCHIVE" \
  --provenance "$PROVENANCE" --signature "$REBUILD_SIGNATURE" \
  --trusted-key "$BUILDER_PUBLIC_KEY"
```

Require exit zero and `gate=both-builders` for the selected tag and commit.
Retain the result and bind any later action to its exact SHA-256 in immutable
storage. Reopening a mutable path can select different bytes. The offline
`compare` command omits `--provenance` and emits `gate=rebuild-only`. It can
diagnose a mismatch and cannot establish primary authenticity.

On refusal withhold publication. Check the ref, signing key, toolchain
versions and both digests. Preserve both attempts. After correcting the cause,
rerun with fresh inputs for the same protected revision. Revoke a compromised
signer by withdrawing its pin and repeating verification under a reviewed
replacement. Two-maintainer approval, short-lived workload-bound publishing
credentials and the other [release conditions](../../SECURITY.md#what-a-release-has-to-meet)
remain necessary. This check covers only `source.tar.gz`.
