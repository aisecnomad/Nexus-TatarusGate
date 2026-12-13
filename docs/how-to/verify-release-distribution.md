# Verify the Release 1a binary distribution

Use this procedure for the five Linux services covered by the
[rebuilt candidate review](review-release-candidate.md). It produces a public
record containing digests and build identity. Customers can verify that
record without access to private deployment reports.

**No release has been published.** The current [provenance workflow](../../.github/workflows/slsa-provenance.yml)
attests the source archive only. It still needs a protected producer for
the per-service provenance and signatures below. The [CI inventories](../../.github/workflows/sbom.yml)
describe source trees. Neither an archive attestation nor a source inventory
satisfies this procedure. No command here signs a tag, grants deployment
approval, updates the acceptance matrix or publishes files.

## Establish trust independently

Follow the [candidate guide](review-release-candidate.md) for the clean clone,
protected tag, `COMMIT`, `POLICY`, Python and Linux prerequisites, the three
Ed25519 public keys in `TRUST` and the isolated output directory. Run from the
root of your own clone. Check that the tag is still protected and current.
Keep all verification code and trusted material read-only and separate from
the package. Provision two additional files in `TRUST` from trusted channels.

- Obtain [Cosign v3.1.6 for Linux amd64](https://github.com/sigstore/cosign/releases/tag/v3.1.6)
  as `cosign-linux-amd64`. Authenticate it before provisioning. The verifier
  independently checks its [pinned SHA-256](../../tools/traceability/release_distribution.py)
  before execution.
- Obtain a current Sigstore `trusted_root.json` through the organisation's
  authenticated Sigstore trust update process. Record the root digest, review
  its validity and refresh it before verification. Refuse a root supplied by
  the distributor.

Use a private executable temporary filesystem with room for the verifiers and
the largest binary. The [SLSA verifier installer](../../tools/ci/fetch_slsa_verifier.sh)
uses the existing reviewed checksum and needs network access. A failed
download or missing tool stops verification.

## Stage immutable inputs

Put exactly the five service executables in `BINARIES`, up to 1 GiB each.
Put exactly four files per executable in `ATTACHMENTS`. For example,
for `tatarusctl` provide the following.

| File | Required evidence |
| --- | --- |
| `tatarusctl.intoto.jsonl` | One SLSA provenance statement with the service filename and digest as the sole subject. The existing [release pins](../../tools/ci/release.lock) govern the source, tag workflow and builder. |
| `tatarusctl.sigstore.json` | Sigstore v0.3 keyless blob signature for the executable. |
| `tatarusctl.cdx.json` | CycloneDX JSON 1.6 or 1.7 with a nonempty component inventory. The application in `metadata.component` must have the service filename as its name and exactly one SHA-256 matching the executable, in lowercase hex. |
| `tatarusctl.cdx.json.sigstore.json` | Sigstore v0.3 keyless blob signature for the exact SBOM file. |

Use regular files. The limits are 32 MiB per inventory and 1 MiB per
proof or bundle. The two blob signatures must identify the pinned workflow
at the requested tag, the GitHub Actions issuer, repository, commit, tag ref
and push trigger. Cosign checks them with its transparency checks enabled.
The SLSA verifier authenticates the separate build provenance. The local
policy check independently matches the subject, source and builder.
Reviewers must also validate the complete CycloneDX schema, dependency
coverage, licences and actual build inputs. A matching subject digest alone
cannot establish these properties.

## Review and endorse

Each maintainer starts with the original private `PROOFS`, including the
builder signature, both candidate reviews and the ten deployment reports.
Run this after the private review on the same retained bytes.

```sh
set -eu
umask 077
python3 -I "$POLICY/tools/traceability/release_distribution.py" review \
  --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" \
  --attachments "$ATTACHMENTS" --trust "$TRUST" --proofs "$PROOFS" \
  --deployment "$DEPLOYMENT" --environment "$ENVIRONMENT" > "$OUT/distribution.json"
```

Require success. Compare `review_sha256` with the verified candidate's
`record_sha256` and compare every digest with the retained outputs. Each
reviewer signs the independently reconstructed public record only after
the checks pass and their review is complete.

```sh
ssh-keygen -Y sign -n distribution-review-v1@tatarusgate \
  -f "$REVIEWER_SIGNER" "$OUT/distribution.json"
```

The public proof directory contains only the original `builder.sig` and the
new endorsements `distribution/maintainer-1.sig` and
`distribution/maintainer-2.sig`. Keep the private reports and candidate
review files out of this directory. Announce the approved tag, commit,
candidate review digest and public record digest through an independently
authenticated release channel.

## Verify as a customer

Obtain `REVIEW_SHA256` from that channel, refresh your own protected refs
and trust material, and use the public proof directory. The verifier rebuilds
the public record locally from the files. It verifies the builder's signature
and two distinct endorsements. It does not read a distributor's manifest.

```sh
set -eu
python3 -I "$POLICY/tools/traceability/release_distribution.py" verify \
  --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" \
  --attachments "$ATTACHMENTS" --trust "$TRUST" --proofs "$PUBLIC_PROOFS" \
  --review-sha256 "$REVIEW_SHA256" > "$OUT/result.json"
```

Require exit zero, `gate=signed-binary-distribution-only` and a
`record_sha256` matching the announced public record. Use only immutable
objects addressed by the returned digests. Stop on any disagreement,
withdrawn key, failed check or unresolved review. Preserve both attempts
and repeat the whole review if the inputs change. Customers rely on the
reviewers for the private deployment evidence. The checks do not establish
administrative independence, container image integrity or a SLSA level.
The [other release conditions](../../SECURITY.md#what-a-release-has-to-meet)
still apply.
