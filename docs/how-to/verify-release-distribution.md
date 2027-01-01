# Verify the Release 1a binary distribution

Use this procedure for the five Linux services covered by the
[rebuilt candidate review](review-release-candidate.md). It produces a public
record containing digests and build identity. Customers can verify that
record without access to private deployment reports.

**No production release has been published.** GitHub prereleases
[`v0.1.0-pre.1a.1`](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.1)
and
[`v0.1.0-pre.1a.2`](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.2)
publish evaluation packages with disposable test signatures. They are not a
production release and they do not satisfy this procedure. The Git tags
`v0.1.0-rc.1` and `v0.1.0` mark engineering source tags and nothing more; the
GitHub prereleases attached to them carry only a superseded do-not-use notice
and no artifacts. The
[provenance workflow](../../.github/workflows/slsa-provenance.yml)
attests only the source archive by default. Its [opt-in service jobs](#authorize-the-protected-service-jobs)
require protected settings and independent signatures. They have only been
tested with offline fixtures. Live signing and customer verification remain open. The [CI inventories](../../.github/workflows/sbom.yml)
describe source trees. Neither an archive attestation nor a source inventory
satisfies this procedure. No command here signs a tag, grants deployment
approval, updates the acceptance matrix or publishes files.

For unsigned archives, Debian packages, runtime images and the engineering
Helm chart, use [Install an engineering candidate](install-pre-release-1a.md).
Their checksum manifests and build records are deliberately separate from
the signed release record described here. An engineering artifact cannot
satisfy this procedure merely by being renamed or uploaded.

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

Each maintainer provisions a separate resident Ed25519 key on an approved
FIDO2 authenticator.

```sh
ssh-keygen -t ed25519-sk -O resident -O verify-required
```

OpenSSH writes a public key of type `sk-ssh-ed25519@openssh.com` and a local
key handle. Protect the handle. The `verify-required` option requests user
verification on the authenticator during signing. During enrollment, verify
the authenticator's provenance and each maintainer's identity independently
before pinning their public key. The public key format alone cannot prove
hardware provenance or the authenticator's enrollment settings.

The protected service and container jobs use `--custody hardware`. This
requires both reviewer pins to have the OpenSSH security-key type and
verifies their signatures. The builder may use a file-backed Ed25519 key.
Offline drills default to `--custody rehearsal`, which also accepts ordinary
Ed25519 reviewer keys. Check the reported custody mode before relying on
a verification result.

Use a private executable temporary filesystem with room for the verifiers and
the largest binary. The [SLSA verifier installer](../../tools/ci/fetch_slsa_verifier.sh)
uses the existing reviewed checksum and needs network access. A failed
download or missing tool stops verification.

## Prepare unsigned inventories in the builder

For a new candidate, both isolated builders should use the following
per-service recipe from the start. Use the same toolchain, cache contents
and linker on both builders. Their checkout, cache and output paths may
differ: the recipe maps them to fixed names inside the binaries.
Single-package builds can resolve
different features from a joint build. Qualify the exact binaries obtained
here, then use those same bytes for the [independent comparison and
reviews](review-release-candidate.md#rebuild-and-review). Never substitute
a fresh build for a previously qualified service.

Start in a clean Linux amd64 checkout of the protected tag. The target
must be the native host. Set `CARGO_HOME` to the absolute path of a preloaded,
reviewed dependency cache. Choose a nonexistent directory outside the
checkout as `BUILDER_OUT`. These steps require no signing identity.

```sh
python3 -I -B "$POLICY/tools/traceability/build_candidate.py" \
  --tag "$TAG" --commit "$COMMIT" --output "$BUILDER_OUT"
BINARIES="$BUILDER_OUT/candidate/binaries"
UNSIGNED_INVENTORIES="$BUILDER_OUT/candidate/attachments"
```

The checked [candidate builder](../../tools/traceability/build_candidate.py)
uses a fresh target directory for each service and the shared frozen recipe.
It checks the installed compiler, requires clean source before and
after the build, binds each inventory to the staged executable, and exposes
a completed candidate only after all five builds pass. It does not install,
sign, publish or approve anything. `build.json` explicitly records
`unsigned-unqualified`; the optional untagged engineering mode cannot pass
the release verifiers. See the [candidate guide](review-release-candidate.md)
for isolation and failure handling.

Retain `BUILDER_OUT/captures` privately with the build logs. They include local paths.
The producer joins [Cargo compiler messages](https://doc.rust-lang.org/cargo/reference/external-tools.html#artifact-messages)
to package metadata and the tagged lock. It includes build-time crates and
uses the crate archive checksums for registry packages. It binds the
application to the actual executable digest. Local workspace packages have
no registry checksum. No capture authenticates itself.

Treat this output as an **incomplete** inventory. Check the captured package
set against the build, review the Cargo licence declarations, account for
native libraries, generated code and system dependencies, and validate each
final document against the [CycloneDX schema](https://cyclonedx.org/docs/1.6/json/).
Transfer the reviewed documents and executables by digest to the separate
protected attestation and signing process. Keep the recorded binary subject
and digest unchanged. No private inputs belong in the signed inventory.

## Authorize the protected service jobs

This is a release operator procedure. Keep `TATARUS_BINARY_TAG` unset during
engineering. A PR, a manual run, an ordinary branch push or a prerelease tag
cannot authorize these jobs. A real run creates public transparency log entries
for the five services and their inventories. Every uploaded workflow artifact
must be safe to disclose, even if a later check fails. No job creates a GitHub
release or grants deployment approval.

1. Select the candidate commit already on `main`. Coordinate the exact final
   annotated tag object privately, before its first push. Verify the tag,
   its intended protection and the exact commit independently. Use the
   same local tag object on each builder and reviewer clone. Retain the
   [candidate review](review-release-candidate.md), including the independent
   builder signature, two private reviews and all ten deployment observations.
   The reviewed evidence can live at a later policy revision. Never move an
   existing tag or sign an engineering run as a substitute.
2. Each maintainer completes the inventory review above and independently
   reconstructs the signing request with the verified policy checkout.
   `DEPLOYMENT` and `IMAGES` are the inputs of the
   [candidate review](review-release-candidate.md#check-the-deployment-and-sign).
   `INVENTORIES` must contain only five completed `NAME.cdx.json` files.
   The request binds their exact bytes, the selected tag object and commit,
   the independent builder signature, all five service digests, the private
   review digest and the independently provisioned Sigstore root digest.

   ```sh
   set -eu
   umask 077
   python3 -I -B "$POLICY/tools/traceability/release_signing.py" request \
     --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" \
     --trust "$TRUST" --proofs "$PROOFS" --deployment "$DEPLOYMENT" \
     --image-inventory "$IMAGES" --environment "$ENVIRONMENT" \
     --inventories "$INVENTORIES" --custody hardware > "$OUT/request.json"
   sha256sum "$OUT/request.json"
   ssh-keygen -Y sign -n service-signing-request-v1@tatarusgate \
     -f "$REVIEWER_SIGNER" "$OUT/request.json"
   ```

3. Compare the two request digests independently. In a reviewed subsequent
   commit on `main`, stage exactly these public regular files under
   `release-requests/TAG/`, substituting the tag for `TAG`. Include
   `request.json`, the original `builder.sig`, the new request signatures
   `maintainer-1.sig` and `maintainer-2.sig`, `trusted_root.json`, and all five
   inventories. Only use file mode `100644`. Withhold private candidate
   signatures, reports, logs, signing keys, credentials and branch policy.
   Review the workflow code at the candidate commit separately. It runs the
   authorization checks, so its integrity is part of the trust boundary.
4. Provision the protected **release-1a-signing** GitHub environment in
   advance. Require independent reviewers, prevent self-review, disallow
   bypass, and restrict deployment refs to protected final tags. Check
   these controls and the live tag ruleset independently. GitHub's
   `ref_protected` flag alone cannot establish these properties. Supply
   these public configuration variables only in that environment.

   | Variable | Independently verified value |
   | --- | --- |
   | `TATARUS_INPUT_COMMIT` | Full 40-character SHA of the reviewed public input commit on `main` |
   | `TATARUS_REQUEST_SHA256` | Lowercase digest both maintainers computed in step 2 |
   | `TATARUS_BUILDER_PUBLIC_KEY` | Independent builder's OpenSSH Ed25519 public key |
   | `TATARUS_MAINTAINER_1_PUBLIC_KEY`, `TATARUS_MAINTAINER_2_PUBLIC_KEY` | Two distinct `sk-ssh-ed25519@openssh.com` maintainer keys, also distinct from the builder |

5. Only after release approval, set the repository variable
   `TATARUS_BINARY_TAG` to this exact tag and arrange the protected push of
   the agreed object. The source gate must pass first. A fresh runner
   rebuilds with frozen Cargo and no signing authority. At the first
   environment review, confirm the policy and request pins. The next job
   reconstructs the approved request and verifies all three signatures.
   The pinned SLSA generator then attests one subject per service.
   At the second environment review check all five results and recheck
   the request digest. The keyless job has no source checkout. It checks
   every binary and inventory before requesting the first blob signature.
   The generator's optional asset upload stays disabled.
6. Remove the repository opt-in after the attempt. A separate read-only job
   checks all twenty attachments. Retain only a successful
   `awaiting-distribution-review` artifact for the steps below. Its
   `binaries/`, `attachments/` and `builder.sig` still need independent
   distribution review. Compare `request.json` to both offline copies.
   Never consume intermediate uploads. A failure can leave partial
   transparency log entries. Record the failure, withhold publication
   and repeat the complete review for any changed input.

The workflow verifies the signed request as the maintainers' endorsement
of the private review. The private reports never enter Actions. The
workflow cannot validate administrative separation, independently attest
the cluster, or establish that a reviewed inventory is complete.
Container signing and release publication remain separate.

## Authorize container signatures separately

Keep `TATARUS_CONTAINER_TAG` unset during development. Container signing needs
the same approved service request, production review, keys and Sigstore
root as the preceding procedure. It does not publish images or authorize
deployment. Each real run can create fifteen public transparency log entries.

1. Before the protected tag push, each maintainer independently builds the
   unsigned engineering candidate from the selected clean checkout with
   `build_candidate.py --commit "$COMMIT"`. Omit `--tag` for this packaging
   step. Set `CANDIDATE` to its `candidate` directory. First land the approved
   service inputs on `main` as described above. `SERVICE_INPUT_COMMIT` is that
   full commit ID and `SERVICE_REQUEST_SHA256` is the digest both maintainers
   verified. The following commands verify the builder and both service
   approvals, then create a private copy containing the exact approved
   inventories. Keep `OUT` outside the checkout.

   ```sh
   set -eu
   umask 077
   python3 -I -B "$POLICY/tools/traceability/release_image_signing.py" prepare-package \
     --candidate "$CANDIDATE" --trust "$TRUST" --tag "$TAG" --commit "$COMMIT" \
     --input-commit "$SERVICE_INPUT_COMMIT" --service-request-sha256 "$SERVICE_REQUEST_SHA256" \
     --output "$OUT/approved" --custody hardware
   python3 -I -B "$POLICY/tools/traceability/package_candidate.py" \
     --candidate "$OUT/approved/candidate" --output "$OUT/dist" --images
   python3 -I -B "$POLICY/tools/traceability/package_candidate.py" --verify "$OUT/dist"
   mkdir "$OUT/images"
   CONTAINERS="$OUT/images"
   cp "$OUT/dist/images/"*.oci.tar "$OUT/dist/images/"*.cdx.json "$CONTAINERS/"
   ```

   Take `REVIEW_SHA256` from the verified production service request. Before
   signing, independently compare the ordered uncompressed base layer digests
   with the authenticated Linux amd64 image pinned by `runtime.lock.json`.
   Review all subsequent layers, runtime settings and dependency inventories.
   Packaging compares the base layers with the pulled image. Offline verification
   checks the signed archive digest, pinned base label and required runtime
   libraries. It cannot establish the upstream provenance of those layers alone.

   ```sh
   set -eu
   umask 077
   python3 -I -B "$POLICY/tools/traceability/release_image_signing.py" request \
     --images "$CONTAINERS" --trust "$TRUST" --tag "$TAG" --commit "$COMMIT" \
     --review-sha256 "$REVIEW_SHA256" > "$OUT/container-request.json"
   sha256sum "$OUT/container-request.json"
   ssh-keygen -Y sign -n container-signing-request-v1@tatarusgate \
     -f "$REVIEWER_SIGNER" "$OUT/container-request.json"
   ```

2. Compare both digests independently. In a subsequent commit on `main`,
   put exactly `container-request.json`, `maintainer-1.sig` and
   `maintainer-2.sig` in `container-release-requests/TAG/` with mode `100644`.
   Leave the service request directory unchanged. Set `TATARUS_INPUT_COMMIT`
   to the new commit containing both sets of approvals. Set
   `TATARUS_CONTAINER_REQUEST_SHA256` in the protected `release-1a-signing`
   environment to the agreed digest. Only after approval set the repository
   variable `TATARUS_CONTAINER_TAG` to the exact final tag. The authorization
   job rechecks the independent service build, both sets of maintainer
   signatures, embedded service binaries and inventories, and the root.
   Recheck the digest at the isolated signing job. Remove the repository
   opt-in after the attempt.
3. Retain only a successful `awaiting-container-distribution-review` artifact.
   Use the independently obtained request digest and trusted root. `TRUST`
   must also contain the pinned `cosign-linux-amd64` executable.

   ```sh
   python3 -I -B "$POLICY/tools/traceability/release_image_signing.py" verify-archive \
     --images "$ARTIFACT/stage/images" --signatures "$ARTIFACT/signatures" \
     --trust "$TRUST" --tag "$TAG" --commit "$COMMIT" \
     --request "$ARTIFACT/stage/container-request.json" \
     --request-sha256 "$CONTAINER_REQUEST_SHA256" --custody hardware > "$OUT/containers.json"
   ```

   The result remains `awaiting-distribution-review` until the builder and
   both maintainers independently review and sign the canonical `distribution`
   object (sorted keys, compact ASCII JSON, one trailing LF) under
   `container-distribution-review-v1@tatarusgate`. Re-run with
   `--proofs "$CONTAINER_PROOFS"` containing `builder.sig`, `maintainer-1.sig`
   and `maintainer-2.sig`. Require `multi_party_verified` to be true and
   `custody` to read `hardware`. The preliminary result has null custody
   until the endorsements are verified. Compare `record_sha256` independently.
   Any changed input needs fresh review.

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
Private review also requires the [independently checked branch policy](review-release-candidate.md#check-the-branch-policy)
in `TRUST/main-ruleset.json`. Keep the export private. Public verification
uses the approved candidate review digest.
Run this after the private review on the same retained bytes.

```sh
set -eu
umask 077
python3 -I -B "$POLICY/tools/traceability/release_distribution.py" review \
  --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" \
  --attachments "$ATTACHMENTS" --trust "$TRUST" --proofs "$PROOFS" \
  --deployment "$DEPLOYMENT" --image-inventory "$IMAGES" \
  --environment "$ENVIRONMENT" --custody hardware > "$OUT/distribution.json"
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
python3 -I -B "$POLICY/tools/traceability/release_distribution.py" verify \
  --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" \
  --attachments "$ATTACHMENTS" --trust "$TRUST" --proofs "$PUBLIC_PROOFS" \
  --review-sha256 "$REVIEW_SHA256" --custody hardware > "$OUT/result.json"
```

Require exit zero, `gate=signed-binary-distribution-only`, a `custody` field
reading `hardware` and a `record_sha256` matching the announced public record.
Use only immutable
objects addressed by the returned digests. Stop on any disagreement,
withdrawn key, failed check or unresolved review. Preserve both attempts
and repeat the whole review if the inputs change. Customers rely on the
reviewers for the private deployment evidence. The checks do not establish
administrative independence, container image integrity or a SLSA level.
The [other release conditions](../../SECURITY.md#what-a-release-has-to-meet)
still apply.
