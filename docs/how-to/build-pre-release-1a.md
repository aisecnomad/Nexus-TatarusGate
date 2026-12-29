# Build and verify Pre-Release 1a

For a small test environment, [build, deploy and sign the native packages on one host](qualify-local-1a.md).
That profile needs neither Docker nor Helm. The four-format build below is separate.

The Linux amd64 engineering build packages the same five executable files four ways. Use it for private evaluation. The output contains no deployment keys, token grants or signed approval tickets. The [release contract](../release-contract.md) and [candidate review](review-release-candidate.md) still apply before publication.

See the [17 December 2026 build comparison](../engineering-results/fb040fe.md) for the pinned source, download links and checksums for that revision.

| File in the output directory | Purpose |
| --- | --- |
| `bin/` | Prebuilt `tatarusctl`, `tatarus-connector`, `tatarus-extproc-server`, `tatarus-tokend` and `tatarus-wald` |
| `tatarus-linux-x86_64.tar` | [Private install archive](install-evaluation-bundle.md) with executable modes, license and manifest |
| `tatarusgate_0.1.0~1a.1_amd64.deb` | [Debian package](install-engineering-deb.md) with system dependency metadata and no service activation |
| `tatarusgate-0.1.0-1a.1-linux-amd64.oci.tar` | OCI image layout with Docker load metadata, pinned Debian runtime files, no shell, default UID and GID 65532 |
| `tatarusgate-0.1.0-1a.1.tgz` | [Helm chart](../../deploy/helm/tatarusgate/README.md) for the standalone read path |
| `image-values.yaml` | Application image manifest digest for the chart |
| `release-1a.cedar` | Source for the exact platform floor compiled into the processor. Operators must provision the signed bundle and trust roots separately |
| `engineering.json`, `evaluation.json`, `SHA256SUMS` | Source revision, image identity, file hashes and explicit engineering status |

## Build from a fresh checkout

Use Debian 13 x86-64, the pinned Rust toolchain, a native C compiler and linker, Python 3.12, Git, Docker with the local Unix socket, Helm 4.3.3, dpkg-dev, binutils, jq and OpenSSL. Keep the Cargo cache, virtual environments and build output outside the checkout. Allow several GiB for temporary compilation and packaging. The [manual CI workflow](../../.github/workflows/pre-release-1a.yml) shows the pinned Helm and Envoy setup. It retains unsigned engineering artifacts for seven days when explicitly run. It has no publishing permission.

Run from the trusted repository root. Docker fetches the pinned Debian runtime on first use. Cargo compiles from the frozen lockfile after the fetch.

```bash
set -euo pipefail
umask 077
revision="$(git rev-parse HEAD)"
work="$(mktemp -d)"
out="$work/dist"
cargo fetch --locked
checksums="$(python3 -I -B tools/ci/engineering_distribution.py build "$out" --revision "$revision")"
printf 'Build %s\nRevision %s\nSHA256SUMS digest %s\n' "$out" "$revision" "$checksums"
```

Record the revision and the checksum list digest independently. To repeat packaging from an existing build of this same revision, supply both `--archive PATH` and `--archive-sha256 DIGEST` to `build` and choose a fresh output path. Compare the two checksum lists. Use the same native dependencies, packaging tools and Helm version for a byte comparison.

## Verify and install locally

With downloaded files, set `out` to the absolute path of the transferred distribution and supply `revision` and `checksums` from the trusted build record. A checksum received only from the same distributor cannot establish authenticity. Run the verifier from the reviewed source for this revision. It checks the fixed file set, the digest of each file, binary manifest, lockfile, floor and license. Keep reports outside the distribution directory.

```bash
set -euo pipefail
python3 -I -B tools/ci/engineering_distribution.py verify "$out" \
  --revision "$revision" --sha256 "$checksums"
install_root="$(mktemp -d)/installed"
python3 -I -B tools/ci/evaluation_bundle.py install "$out/tatarus-linux-x86_64.tar" \
  --prefix "$install_root" --revision "$revision" \
  --sha256 "$(jq -er .evaluation_sha256 "$out/engineering.json")"
"$install_root/bin/tatarusctl" --help
python3 -B examples/local_drill.py "$install_root/bin/tatarusctl"
```

Install from the tar archive after transfer through GitHub Actions. The Actions ZIP loses loose executable modes. For the full smoke test below, restore modes on the five verified `bin/` files with `chmod 0755 "$out"/bin/*` if necessary.

## Test the container, package and store

Use a disposable local Docker daemon. Loading the archive assigns the local tag `tatarusgate:0.1.0-1a.1`. Run the tests against the image configuration digest from the verified metadata. The smoke test uses a Rust integration client, so keep the locked dependencies available.

```bash
set -euo pipefail
docker load --input "$out/tatarusgate-0.1.0-1a.1-linux-amd64.oci.tar"
image="$(jq -er .image.config "$out/engineering.json")"
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --network none "$image" --help
reports="$(mktemp -d)"
tools/ci/smoke_engineering.sh "$out" "$revision" "$checksums" "$reports/backend.json"
```

The test runs every executable on the host and in the image. It installs the Debian package in a disposable container, compares installed hashes and removes the package. A separate rehearsal uses two network-disabled containers with different user IDs, a private Unix socket, disposable credentials and a seeded store. The authorized connector must read the same random record before and after the backend restarts. The reported image ID refers to the **configuration**. The digest used by Kubernetes identifies the **manifest**.

## Render before deployment

```bash
chart="$out/tatarusgate-0.1.0-1a.1.tgz"
example=deploy/helm/tatarusgate/ci/render-values.yaml
helm template pilot "$chart" --namespace gate -f "$example" -f "$out/image-values.yaml" \
  --set bootstrap.backend=true,bootstrap.revocation=true,bootstrap.notAfter=1 > "$reports/bootstrap.yaml"
helm template pilot "$chart" --namespace gate -f "$example" -f "$out/image-values.yaml" \
  > "$reports/read-path.yaml"
```

The example is for rendering only. The fixed deadline of one Unix millisecond has expired. The generated `images.services` points at an offline registry name. Replace that name with your verified repository while preserving the manifest digest. To use an authorized cluster, follow the [operator guide](../../deploy/helm/tatarusgate/README.md). Supply real identities, trust roots, signed policy, a revocation authority, persistent storage and a registry accessible to the nodes. Transfer the image while preserving its OCI manifest digest and check it against `engineering.json`. A mismatch requires investigation and another review. Do not replace the digest with a mutable tag.

The standalone path intentionally refuses writes without an authenticated grant and human approval. The [approved-write rehearsal](qualify-the-read-pilot.md) uses the trusted in-process interfaces to stage a single-use approval. Its success does not grant the chart that capability.

## Check the ten contract claims

Run the [engineering checker](check-engineering-claims.md) with the exact commit and pinned stock Envoy. It records distinct tests for every claim, complete local latency samples and the remaining deployment requirements. Collect [RC-6 revocation evidence](collect-revocation-evidence.md) over the full rolling window and [RC-10 paired route timings](measure-route-latency.md) on the same reviewed deployment as the other claims. Use the [observation verifier](qualify-release-1a.md) to check the complete set.

The engineering build uses a joint Cargo compilation. The [signed release procedure](verify-release-distribution.md) requires separate per-service builds, inventories, provenance, independent rebuild and reviews. Never transfer qualification between different executable hashes. The release preflight still rejects a main branch policy with zero required approvals.
