# Pre-Release 1a engineering distribution

Version `0.1.0-pre.1a.1` builds for Linux amd64. The Actions job retains an engineering bundle for its exact Git revision with SHA-256 checksums, the OCI manifest digest, Cargo dependency notices, and build metadata. The bundle is unsigned unless a signing workflow signed it ([check a signature](../../docs/how-to/verify-pre-release-1a.md)). GitHub separately hosts the native single-host evaluation packages with disposable test signatures. Protected production publication and independent qualification have separate evidence requirements. [Engineering workflow](../../.github/workflows/engineering-distribution.yml) · [Single-host evaluation downloads](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.2) · [Release verification](../../docs/how-to/verify-release-distribution.md) · [Results by contract claim](../../docs/how-to/pre-release-1a-claims.md)

| Download | Contents |
| --- | --- |
| `tatarusgate-0.1.0-pre.1a.1-linux-amd64.oci.tar` | Shell-free Debian 13 distroless image (`gcr.io/distroless/cc-debian13:nonroot`) containing the five executables, Cedar floor source, CycloneDX Cargo SBOM, and license notices. The default command displays CLI help. |
| `tatarusgate-0.1.0-pre.1a.1.tgz` | Helm chart for stock Envoy, the processing server, Token Service, revocation service, three receipt WAL replicas, and the connector with its records backend. |
| `nexus-tatarusgate_0.1.0~pre.1a.1_amd64.deb` | Debian package with binaries in `/usr/bin`, floor under `/usr/share/tatarusgate/policy/`, and notices and build metadata under `/usr/share/doc/nexus-tatarusgate/`. |
| `nexus-tatarusgate-0.1.0-pre.1a.1-linux-amd64.tar.gz` | Five prebuilt executables with permissions preserved, the floor, the MIT license, third-party notices and `build-info.json`. |
| `tatarusgate-0.1.0-pre.1a.1-engineering-floor.tar.gz` | Public two-signer floor envelope, its evaluation-domain public roots, checksum pins and an offline verification procedure. [Floor verification](policy/engineering/README.md) |
| `engineering-fixture-source.tar.gz` | Source and operating instructions for generating fresh read-only test inputs in a private test environment. [Commissioning exercise](../rehearsal/commission/README.md) |
| `bin/` | The same five binaries individually. The archive preserves executable modes when transferring between machines. |

`tatarusctl` provides operator commands and the revocation service. `tatarus-extproc-server` serves Envoy's external processing API. `tatarus-tokend` handles token exchange. `tatarus-wald` serves a receipt-log replica. `tatarus-connector` runs the first-party connector and its Unix-socket records backend. The package installs files only. Starting services requires commissioned identities, signed inputs and durable volumes. The standalone processor serves the enrolled read path and can stage a human-approved write through its opt-in write-authority listener and the hosted Approval Desk. Supply the external grant issuer and ceremony clients and qualify the full path on the deployment. The chart cannot complete `annotate_record` ([known limit QL-19](../../docs/kernel/known-limits.md#release-artifacts-and-qualification)). [Processor write authority](../helm/tatarusgate/README.md#processor-write-authority) · [Task and approval authority](../../docs/release-contract.md#rc-4-untrusted-content-cannot-grant-authority)

## Build from a clean checkout

Use Linux amd64 with a Debian-family packaging environment, GNU coreutils, Bash, Git, Python 3.11 or newer, a C/C++ toolchain with CMake and Perl, binutils, dpkg-dev, rustup, Docker Engine 25 or newer with Buildx and the classic image store used for the tested OCI export, and Helm 4.3.3. Use the repository's pinned Rust toolchain and its standard-library notices. The initial build downloads locked Cargo dependencies, toolchain components and the pinned Debian base. Choose a new output directory outside the checkout. The build verifies the exported files before making them available.

`build.sh` builds the five programs with [`build_candidate.py`](../../docs/how-to/review-release-candidate.md#prepare-the-inputs), one Cargo call and one target directory each. The release path signs the output of the same recipe, so the image holds the bytes that it signs. One Cargo call for all five would select other dependency features and give other bytes. The recipe needs a clone of the canonical repository without untracked or ignored files, and a `CARGO_HOME` outside it. A hosted runner takes about 15 minutes for the five programs. To package an existing candidate, supply a trusted build directory as the second argument. The builder snapshots exactly five regular files and checks the canonical inventory for this commit before packaging or running any program. It runs the supplied verifier when building the floor bundle. Authenticate the source of the directory first. An inventory shipped alongside the files cannot establish their origin.

```sh
rustup show active-toolchain
rustup component add rust-docs
bash deploy/distribution/build.sh ../tatarusgate-engineering-1a
cd ../tatarusgate-engineering-1a
sha256sum --check --strict SHA256SUMS
```

An image is built only from programs that equal the candidate's `inventory.json`. The build then reads the programs back from the finished image. `distribution.json` records their digests as `programs`, and as `containers` the image of every container that a qualified deployment runs. The approval verifier and the scheduled reconciliation are not among them. A cluster is [checked against that list](../../docs/how-to/qualify-release-1a.md#the-cluster-record) before any observation counts, so install the chart and the image from one distribution. The file also identifies the binary source and the packaging source. A clean build uses the same commit for both. Compare the manifest for the specific download you use. Linker, system libraries, Docker exporter and Helm packaging can affect checksums across builders. `build-info.json` in the native archive includes runtime dependencies derived from the ELF binaries. Cargo programs may display the workspace crate version `0.1.0`.

The builder reads the chart-pinned Envoy and OPA indexes with `docker buildx imagetools inspect --raw` and checks each digest. It selects one Linux amd64 manifest for each. The inventory records the indexes in `envoy_index` and `opa_index`, the selected Envoy manifest under `containers.gateway.gateway`, and the selected OPA manifest under `opa_image` and `security_adapter_containers.opa`. Use `image-values.yaml` to pin the unified service image, Envoy manifest, and OPA manifest together. CI verifies that it scans those exact Envoy and OPA images with zero suppressions.

For an Actions download, unpack the workflow's ZIP first. Extract its tar archive to restore executable permissions, then verify the full bundle.

```sh
tar -xf engineering-distribution.tar
cd engineering-distribution
sha256sum --check --strict SHA256SUMS
```

## Use the native binaries

After checking the bundle, install the package on a compatible Debian-family host or extract the archive as an unprivileged user.

```sh
sudo apt install ./nexus-tatarusgate_0.1.0~pre.1a.1_amd64.deb
tatarusctl --help
```

```sh
tar -xzf nexus-tatarusgate-0.1.0-pre.1a.1-linux-amd64.tar.gz
./nexus-tatarusgate-0.1.0-pre.1a.1-linux-amd64/bin/tatarusctl --help
```

## Use the image and chart

Docker can load the local archive for inspection and a CLI smoke check. The repository name is an import reference for an unpublished image with no image signature of its own. The engineering build does not push it to `ghcr.io`.

```sh
docker load --input tatarusgate-0.1.0-pre.1a.1-linux-amd64.oci.tar
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
  ghcr.io/aisecnomad/tatarusgate:0.1.0-pre.1a.1 --help
```

For an offline containerd cluster, import the archive into the Kubernetes namespace on every eligible node. `--base-name` gives the digest the repository name that the chart asks for. Preload the Envoy platform manifest from `image-values.yaml` on those nodes as well. Verify that the CRI resolves the service image by the digest shown in `image-values.yaml`. When using a private registry, copy the archive with a tool that keeps the manifest digest and set `images.services` to the reference in that registry. Pushing the image that Docker loaded can store another manifest, and the cluster check refuses its digest.

```sh
sudo ctr -n k8s.io images import --digests --base-name ghcr.io/aisecnomad/tatarusgate \
  tatarusgate-0.1.0-pre.1a.1-linux-amd64.oci.tar
```

Follow the chart's operator guide to prepare the nonsecret deployment values, image references, identity Secrets, signed policy envelopes, durable state and first-install bootstrap settings. The floor source in the download supplies the canonical bytes to verify during policy commissioning. It needs a signed envelope for the chosen trust roots before the processor accepts it. The chart supports verification and rollback against retained volumes. [Helm deployment and recovery](../helm/tatarusgate/README.md)
