# Pre-Release 1a engineering distribution

`tools/traceability/package_candidate.py` consumes the exact five binaries and
CycloneDX inventories emitted by `build_candidate.py`. It checks every source
hash before packaging, snapshots the inputs, and publishes a completed output
directory only after its integrity checks pass. It accepts the engineering
inventory schema only; it cannot produce a qualified release.

```sh
python3.12 -m venv /absolute/build-tools
/absolute/build-tools/bin/python -m pip install --require-hashes --only-binary=:all: \
  -r tools/ci/requirements-traceability.txt
/absolute/build-tools/bin/python -I -B tools/traceability/package_candidate.py \
  --candidate /absolute/build/candidate \
  --output /absolute/new-distribution \
  --images
/absolute/build-tools/bin/python -I -B tools/traceability/package_candidate.py \
  --verify /absolute/new-distribution
```

The builder needs Python 3.12 or 3.13 with the hash-locked traceability
requirements, Docker with Buildx, and native Linux amd64. Keep the Python
environment, candidate build output, and packaging output outside the source checkout.
`--docker-host` optionally selects an explicit local Docker endpoint. Image
building is optional; omit `--images` to prepare the binary archive, Debian
package, and fixed container contexts without accessing a daemon or registry.

Outputs:

- `tatarusgate-<version>-linux-amd64.tar.gz`: `bin/` and `share/tatarusgate/`.
- `tatarusgate_<version>_amd64.deb`: `/usr/bin/` and `/usr/share/tatarusgate/`;
  Debian 13, amd64, `libc6 >= 2.41-12+deb13u6`, and `libgcc-s1`. No maintainer scripts,
  automatic activation, service accounts, configuration, or credentials.
- `docker-contexts/<service>/`: a fixed Dockerfile, one verified binary, and
  its metadata. Contexts contain no ambient checkout files or secrets.
- With `--images`, `images/<service>.oci.tar` and
  `images/<service>.docker.tar.gz`: the same runtime image in OCI and Docker
  import formats. Classic Docker image stores require the latter:
  `docker load --input images/tatarusctl.docker.tar.gz`.
- With `--images`, `images/<service>.cdx.json`: the image digest, the binary's
  Rust dependency inventory, and the installed packages from the pinned base.
- `distribution.json` and `SHA256SUMS`: source identity, artifact hashes,
  runtime pin, image digests, and the image smoke-test result.

Versions default to `0.1.0~pre1a.g<commit12>`, which sorts before `0.1.0` in
Debian. `--version` can set a reviewed engineering package identifier; it does
not change the unsigned/unqualified status. Loaded image tags are
`tatarusgate-engineering/<service>:<commit12>`. Select deployment images by
registry manifest digest after an authorized registry import.

All archive file ordering, ownership, permissions, and timestamps are fixed.
The Debian package's `Installed-Size` follows `dpkg-gencontrol`'s deterministic
KiB estimate of the unpacked files and directories; verification checks it
against the exact payload.
Packaging the same verified inputs with the same recipe and compression
implementation produces the same binary/Debian archives. Image builds set
`SOURCE_DATE_EPOCH`, use one digest-pinned base, and include no `RUN` steps. OCI
export validates Docker's uncompressed layer hashes and writes content-addressed
blobs. Independent rebuild comparison remains a release requirement; local
archive determinism does not replace it.

The digest-pinned distroless Debian 13 runtime contains no shell or package
manager. Each service image contains one binary under `/usr/local/bin/` with
an absolute entrypoint. The image defaults to UID/GID 65532, clears the base
command, and includes no writable state or credentials. Run with a read-only
root filesystem, dropped capabilities, no privilege escalation, and explicit
state/configuration mounts. Every image is smoke-tested with those restrictions
and networking disabled before packaging succeeds. Helm uses a separate pinned
init image for projected-secret preparation; the runtime image never needs a
shell. OS inventories come from the pinned base's Debian metadata, copied from a
stopped container without executing any program in it.

`container/runtime.lock.json` is reviewed supply-chain policy. The `FROM`
line in `container/Dockerfile.in` is that same digest, not a placeholder:
`package_candidate.py` refuses to package or verify if they differ. To update
the base, resolve a new immutable digest, write it in both files, inspect the
distribution and architecture, review its OS package inventory, build all five
images, and repeat their smoke and installed-route checks. Never replace the
digest with a moving tag.

Run verification from the matching source revision: it enforces that checkout's
packaging recipe and runtime policy. It compares the payloads in the binary archive,
Debian package, Docker contexts, and OCI layers against the candidate inventory,
including file modes and metadata. Docker import archives must have the same image
configuration and uncompressed layer digests as their OCI counterparts.

These unsigned manifests check consistency and accidental corruption, not
publisher authenticity. They do not satisfy signed distribution verification,
independent review, installed-path qualification, or the 30-day revocation gate.
See the [installation guide](../docs/how-to/install-pre-release-1a.md) and
[Release 1a contract](../docs/release-contract.md) for those separate boundaries.
