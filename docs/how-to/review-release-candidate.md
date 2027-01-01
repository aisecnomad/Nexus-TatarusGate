# Review the rebuilt Release 1a services

Run this preflight alongside [source verification](verify-independent-source-rebuild.md).
It checks a second builder's signature over the service digests, the ten
[deployment observations](../traceability/acceptance.md), the exported
branch policy and two detached maintainer signatures over the same review
record. The preflight runs without publication credentials and leaves the
deployment and dashboard unchanged.

Choose `--profile production` for release qualification or
[`--profile test-environment`](qualify-test-environment-1a.md) for a separate
test review. Both the `review` and `verify` commands require the profile.
It must match the [acceptance matrix](../traceability/acceptance.md), all ten
claim states, the cluster record and the evidence. The signed record and
verification output both identify the profile. Only a production review
can proceed to service signing or release distribution.

## Prepare the inputs

Use a clean Linux clone of the canonical repository for each builder
and each verifier. Fetch the protected tag and `origin/main` as described
in the source verification guide. Run at that clone's root. Obtain `TAG`,
the full 40-character `COMMIT` and the expected `ENVIRONMENT` from the
protected release request. Keep the exact tag object unchanged.
Both profiles use the existing tag checks. An untagged engineering build can
run the observation checker before the owner authorizes a tagged review.

Set `POLICY` to a separate, read-only, independently reviewed checkout
containing the verification code, release pins, contract and acceptance
matrix. Record its commit. This revision can follow the candidate commit
because deployment results arrive later. The matrix must name the earlier
candidate, its manifest digest and environment. Run the verifier with
Python 3.12 and the [pinned dependencies](../../tools/ci/requirements-traceability.txt).
Use a fresh private directory outside the clone for `OUT` at every step.
The Linux verifier also needs Git and OpenSSH with SSH signature support.

Use the per-service recipe below for both builders. The [distribution](../../deploy/distribution/README.md)
that a cluster installs packages the output of the same recipe. The [single-image
engineering build](build-pre-release-1a.md) compiles the five binaries together
and can select different Cargo features. It needs its own evidence.

Each builder builds from its own clean checkout of the requested commit,
including no untracked or ignored files. Use the reviewed toolchain and
dependency cache, the same target, OS and linker. The recipe maps the
checkout, the cache and the output directory to fixed names inside the
binaries, so the two builders need not share a directory layout. Keep the
three in separate directories whose paths contain no equals sign; the builder
refuses nested ones. Set
`CARGO_HOME` to an absolute path containing the preloaded, reviewed cache;
keep its configuration under the builder operator's control. The builder
locates rustup in the operator's `$HOME/.rustup` before setting a private
`HOME`. For a custom location, export an absolute `RUSTUP_HOME`.
Choose a nonexistent directory outside the checkout as `BUILDER_OUT`. Record the
build environment and check out the source before entering the isolated
builder. No signing service should execute candidate code.

```sh
python3 -I -B "$POLICY/tools/traceability/build_candidate.py" \
  --tag "$TAG" --commit "$COMMIT" --output "$BUILDER_OUT"
BINARIES="$BUILDER_OUT/candidate/binaries"
```

This is the same per-service recipe used for the [distribution inventories](verify-release-distribution.md#prepare-unsigned-inventories-in-the-builder).
It requires the installed pinned native Linux amd64 toolchain, performs
only frozen offline Cargo builds, and records the source timestamp, compiler
versions, five executable digests and unsigned inventory digests. It never
installs a toolchain or dependencies. Cargo's offline mode does not sandbox
build scripts: the isolated builder must separately deny network access and
hold no signing credentials.

The completed `candidate` directory appears only after all five services,
their inventory subjects and the unchanged checkout pass. A failed attempt
retains private captures and target directories for diagnosis, removes the
partial candidate and refuses to reuse the output directory. Keep captures
private because they include local paths. The `build.json` status is always
`unsigned-unqualified`; the inventories still need completion and review.
No acceptance claim changes.

Stage only the five outputs in `BINARIES`, including `tatarusctl` for the
revocation feed. The verifier reads regular files of at most 1 GiB each.
Preserve outputs in immutable storage. Reproducibility is an observation on
an actual build pair. Different build IDs or a one-byte difference stop the
comparison. Retain both builds and investigate mismatches.

One pair is recorded for the recipe's independence from the directory
layout. At `5a9e9ca`, the recipe ran twice on one host: from two checkouts at
different paths, with two copies of the dependency cache at different paths,
and into two output directories, one with a space in its name. Both runs
produced these five binaries, byte for byte, with the same `inventory.json`,
`build.json` and five unsigned bills of materials.

| Binary | SHA-256 |
| --- | --- |
| `tatarus-connector` | `6556866369331de98438e30f7b733479e2f87306013a0ed95bef4f3dcc26466f` |
| `tatarus-extproc-server` | `8923f8120506973edd561735ff84e1db4e3c6f9dcda4688c3926a9095efe5ba1` |
| `tatarus-tokend` | `2d72b15aef414dfbc12ed1ce6b5d4f49689f9a0e3517341694bebf7570f57023` |
| `tatarus-wald` | `257dfe6e9984dc728be323f57d2d5d6f5583b2ffc6797836e38e0694b134ab5b` |
| `tatarusctl` | `c32093b5b7df39fa0899ea779b0a2349b189da07f17c0cd4326a588fef22d5b3` |

The host ran Ubuntu 24.04.5 with rustc 1.100.0, GNU ld 2.42 and GCC 13.3.0.
Without the path mapping, `tatarusctl` built from the same two checkouts
differed in size and digest and carried 2,560 strings naming the builder's
directories; with it, none. The pair shows that the directory layout no longer
reaches the binaries. It shows nothing about two hosts, two toolchain
installations or two linkers, and these digests are not release digests. The
[distribution workflow](../../.github/workflows/engineering-distribution.yml)
repeats the two-path comparison on every run.

For an engineering build of a committed branch, omit `--tag`. That mode
still requires clean exact source and the canonical origin, but deliberately
does not require a commit on `main`. It creates no tag and emits a distinct
engineering inventory without a release tag. It cannot satisfy the tagged
release, independent-review or distribution verifiers. Use it for testing
the recipe before starting release qualification. The
[engineering installation guide](install-pre-release-1a.md) describes packaging,
deployment inputs and the observations to collect from those builds.

## Rebuild and review

The independent signing service receives its own builder's outputs as
`BINARIES`. It reconstructs the inventory locally and signs only that file
using the dedicated builder identity. Refuse empty or failed output.

```sh
set -eu
python3 -I -B "$POLICY/tools/traceability/release_candidate.py" inventory \
  --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" > "$OUT/builder"
ssh-keygen -Y sign -n binary-rebuild-v1@tatarusgate -f "$BUILDER_SIGNER" "$OUT/builder"
```

Keep the resulting `builder.sig` in `PROOFS`. Provision `TRUST` independently
with `builder.pub`, `maintainer-1.pub` and `maintainer-2.pub`, each a dedicated
OpenSSH Ed25519 key. For production, the two maintainer keys are FIDO2
hardware keys provisioned with `ssh-keygen -t ed25519-sk -O resident
-O verify-required`, so their private halves never exist as files; the
[release-authorization checks](verify-release-distribution.md#establish-trust-independently)
refuse file-backed maintainer keys under hardware custody. Never read these
pins from the artifact bundle. Check
that the two reviewers are different people. For production, confirm that
the independent builder has separate administrators. A test-environment
review may use a second clean build under the same administrator, with
separate directories and cache. All three keys must still be distinct.

### Check the branch policy

Before each review and verification, obtain a fresh GitHub export using
an identity that can see the bypass list. Use a trusted workstation outside
the builder. Follow the [independent review procedure](../governance/branch-protection.md#enabling-independent-review)
if the policy check fails. The December 13 snapshot with zero required
approvals fails this check.

```sh
set -eu
umask 077
gh api --hostname github.com repos/aisecnomad/Nexus-TatarusGate/rulesets/28669761 \
  > "$OUT/main-ruleset.json"
python3 -I -B "$POLICY/tools/ci/check_main_ruleset.py" "$OUT/main-ruleset.json"
sha256sum "$OUT/main-ruleset.json"
```

Record the retrieval time and digest with the protected release request.
Provision those exact bytes in `TRUST/main-ruleset.json` alongside the public
keys, independently of the release inputs. Use a regular file of at most
1 MiB. Compare the protected digest with the fresh export before signing
or verifying. Stop on any difference and repeat both reviews against the
new export. Both signatures cover `main_ruleset_sha256`, including changes
to whitespace. They also cover `cluster_sha256`, the digest of the
[cluster record](qualify-release-1a.md#the-cluster-record) the preflight
accepted. Earlier v1 and v2 signatures cannot approve a v3 review.

The offline verifier checks policy and binds the supplied bytes. It cannot
authenticate the export, establish its freshness, or prove who approved
the candidate's changes. Verify those facts independently in GitHub.

### Check the deployment and sign

For each dashboard link, authenticate the [observation index and its
captures](qualify-release-1a.md). Stage them under `PROOFS`. The preflight
recomputes all ten checks and binds each index digest to the review. It
requires the index result to equal the dashboard row. A dashboard pass or
an opaque report alone cannot enter the signing flow. No URL is fetched.

Each reviewer uses the **primary** builder's `BINARIES`, the
[deployment manifest](qualify-release-1a.md#the-deployment-manifest) `DEPLOYMENT`
and the image inventory `IMAGES` that the manifest names. The inventory is the
`distribution.json` of the installed build. [Verify the signature](verify-pre-release-1a.md)
over that build first. The command verifies the
independent signature over the primary digests and refuses missing,
inconclusive, failed, library-only or integration-only claims. It checks
the manifest digest against the reviewed candidate, the
[cluster record](qualify-release-1a.md#the-cluster-record) against the manifest,
and the five programs inside the deployed image against `BINARIES`. It cannot see
the staged configuration, such as the policy bundle, the Registry and the adapter
file. Check those, the backend and the running arguments against the reviewed
inputs. Authenticate the linked reports and compare conditions with the contract
before signing. Reviewers must retain their reviewed records and evidence
independently.

```sh
set -eu
review_candidate() {
  python3 -I -B "$POLICY/tools/traceability/release_candidate.py" "$1" \
    --profile production \
    --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" \
    --environment "$ENVIRONMENT" --deployment "$DEPLOYMENT" \
    --image-inventory "$IMAGES" --trust "$TRUST" --proofs "$PROOFS"
}
review_candidate review > "$OUT/review.json"
```

For a test review, replace `--profile production` with `--profile test-environment`
in the function. Check the recorded profile and all ten states before signing.
After review, each maintainer signs the exact file independently.

```sh
ssh-keygen -Y sign -n candidate-review-v3@tatarusgate -f "$REVIEWER_SIGNER" "$OUT/review.json"
```

Store the signatures as `maintainer-1.sig` and `maintainer-2.sig` under
`PROOFS` according to the protected key assignments. The verification service
runs the same shell function with its own inputs and `review_candidate verify`.
Require success and matching `profile` and `record_sha256` for each retained review.
The result identifies the exact hashes to use downstream. Never reread a
mutable staging path for publication.

The result covers only `binary-rebuild-and-review-only`. It cannot certify
build isolation, independently validate the evidence behind a URL, verify
Sigstore signatures or the SBOM, sign a Git tag, grant protected-environment
approvals, or establish [release eligibility](../../SECURITY.md#what-a-release-has-to-meet).
Those controls remain separate. Stop on any missing control, disputed key,
changed tag or candidate, or inconclusive rerun. Withdraw obsolete key pins,
retain the attempt and repeat verification against fresh reviewed inputs.
