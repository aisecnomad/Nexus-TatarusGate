# Review the rebuilt Release 1a services

Run this preflight alongside [source verification](verify-independent-source-rebuild.md).
It checks a second builder's signature over the service digests, the ten
[deployment observations](../traceability/acceptance.md) and two detached
maintainer signatures over the same review record. It has no publication
credentials, performs no deployment and never updates the dashboard.

## Prepare the inputs

Use a clean Linux clone of the canonical repository for each builder
and each verifier. Fetch the protected tag and `origin/main` as described
in the source verification guide. Run at that clone's root. Obtain `TAG`,
the full 40-character `COMMIT` and the expected `ENVIRONMENT` from the
protected release request. Keep the exact tag object unchanged.

Set `POLICY` to a separate, read-only, independently reviewed checkout
containing the verification code, release pins, contract and acceptance
matrix. Record its commit. This revision can follow the candidate commit
because deployment results arrive later. The matrix must name the earlier
candidate, its manifest digest and environment. Run the verifier with
Python 3.12 and the [pinned dependencies](../../tools/ci/requirements-traceability.txt).
Use a fresh private directory outside the clone for `OUT` at every step.
The Linux verifier also needs Git and OpenSSH with SSH signature support.

Each builder builds from its own clean checkout of the requested commit.
Use the reviewed toolchain and dependency cache, the same absolute paths,
target, OS and linker, and a fresh target directory. Record the build
environment and check out the source before entering the isolated builder.
No signing service should execute candidate code.

```sh
set -eu
umask 077
test "$(git rev-parse HEAD)" = "$COMMIT"
test -z "$(git status --porcelain --untracked-files=all)"
export CARGO_TARGET_DIR="$OUT/target"
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct "$COMMIT")"
cargo build --release --frozen -p tatarus-connector -p tatarus-extproc-server \
  -p tatarus-tokend -p tatarus-wald -p tatarusctl
mkdir "$OUT/binaries"
for service in tatarus-connector tatarus-extproc-server tatarus-tokend tatarus-wald tatarusctl
do
  install -m 0755 "$CARGO_TARGET_DIR/release/$service" "$OUT/binaries/$service"
done
```

Stage only these five outputs, including `tatarusctl` for the revocation
feed. The verifier reads regular files of at most 1 GiB each. Preserve
outputs in immutable storage. Reproducibility is an observation on an
actual build pair. Different build IDs or a one-byte difference stop the
comparison. Retain both builds and investigate mismatches.

## Rebuild and review

The independent signing service receives its own builder's outputs as
`BINARIES`. It reconstructs the inventory locally and signs only that file
using the dedicated builder identity. Refuse empty or failed output.

```sh
set -eu
python3 -I "$POLICY/tools/traceability/release_candidate.py" inventory \
  --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" > "$OUT/builder"
ssh-keygen -Y sign -n binary-rebuild-v1@tatarusgate -f "$BUILDER_SIGNER" "$OUT/builder"
```

Keep the resulting `builder.sig` in `PROOFS`. Provision `TRUST` independently
with `builder.pub`, `maintainer-1.pub` and `maintainer-2.pub`, each a dedicated
OpenSSH Ed25519 key. Never read these pins from the artifact bundle. Check
that the two reviewers are different people and the independent builder
has separate administrators. Key inequality alone cannot establish either.

For each dashboard link, independently authenticate the evidence and save
the exact linked report or signed evidence index in `PROOFS` under its claim
ID, from `RC-1` to `RC-10`, without extensions. Each file must be nonempty,
regular and no larger than 32 MiB. A signed index should bind larger files
by digest. Verify the index and its contents before review. The preflight
binds the local file hashes to the review and never fetches a URL.

Each reviewer uses the **primary** builder's `BINARIES` and the immutable
deployment manifest `DEPLOYMENT` (up to 32 MiB). The command verifies the
independent signature over the primary digests and refuses missing,
inconclusive, failed, library-only or integration-only claims. It checks
the manifest digest against the reviewed candidate. The manifest itself is
opaque. Check its artifact references and observed deployment against the
five hashes, stock Envoy, backend, images and configuration. Authenticate
the linked reports and compare conditions with the contract before signing.
Reviewers must retain their reviewed records and evidence independently.

```sh
set -eu
review_candidate() {
  python3 -I "$POLICY/tools/traceability/release_candidate.py" "$1" \
    --tag "$TAG" --commit "$COMMIT" --binaries "$BINARIES" \
    --environment "$ENVIRONMENT" --deployment "$DEPLOYMENT" \
    --trust "$TRUST" --proofs "$PROOFS"
}
review_candidate review > "$OUT/review.json"
```

After review, each maintainer signs the exact file independently.

```sh
ssh-keygen -Y sign -n candidate-review-v1@tatarusgate -f "$REVIEWER_SIGNER" "$OUT/review.json"
```

Store the signatures as `maintainer-1.sig` and `maintainer-2.sig` under
`PROOFS` according to the protected key assignments. The verification service
runs the same shell function with its own inputs and `review_candidate verify`.
Require success and a matching `record_sha256` for each retained review.
The result identifies the exact hashes to use downstream. Never reread a
mutable staging path for publication.

The result covers only `binary-rebuild-and-review-only`. It cannot certify
build isolation, independently validate the evidence behind a URL, verify
Sigstore signatures or the SBOM, sign a Git tag, grant protected-environment
approvals, or establish [release eligibility](../../SECURITY.md#what-a-release-has-to-meet).
Those controls remain separate. Stop on any missing control, disputed key,
changed tag or candidate, or inconclusive rerun. Withdraw obsolete key pins,
retain the attempt and repeat verification against fresh reviewed inputs.
