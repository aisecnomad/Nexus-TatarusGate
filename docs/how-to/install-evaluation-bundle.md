# Install a private evaluation build

Build the command-line tools from a trusted checkout on Linux x86-64 with
glibc. This creates a single unsigned tar archive for local use. It contains
`tatarusctl`, `tatarus-connector`, `tatarus-extproc-server`, `tatarus-tokend`
and `tatarus-wald`. You supply the configuration and identities separately.
Installation starts no services and changes no system paths.

## Build and retain the checksum

Use Python 3.12, Git, the [pinned Rust toolchain](../../rust-toolchain.toml),
a native C compiler and linker, and a private executable filesystem with
space for a release build. Use a fresh checkout of the reviewed commit.
The build checks for tracked changes, untracked files and ignored output
before and after compilation. Keep Cargo's home and the output directory
outside the checkout. Fetch the locked dependencies while online.

Run from the repository root in the same shell throughout this guide.

```sh
set -eu
umask 077
revision="$(git rev-parse HEAD)"
out="$(mktemp -d "$HOME/tatarus-evaluation.XXXXXXXX")"
archive="$out/evaluation.tar"
cargo fetch --locked
digest="$(python3 -I -B tools/ci/evaluation_bundle.py build "$archive" --revision "$revision")"
printf 'Build directory %s\nCommit %s\nSHA-256 %s\n' "$out" "$revision" "$digest"
```

Retain the commit and digest separately from the archive. SHA-256 checks
the bytes against your own record. It cannot authenticate someone else's
build. Use the verification script, licence and lockfile from your trusted
checkout.

## Verify and install

Choose a new private directory under a parent you control. The installer
repeats verification on its own snapshot before creating the directory.
It refuses an existing destination.

```sh
prefix="$out/installed"
python3 -I -B tools/ci/evaluation_bundle.py verify "$archive" \
  --revision "$revision" --sha256 "$digest"
python3 -I -B tools/ci/evaluation_bundle.py install "$archive" \
  --revision "$revision" --sha256 "$digest" --prefix "$prefix"
"$prefix/bin/tatarusctl" --help
python3 -B examples/local_drill.py "$prefix/bin/tatarusctl"
```

Inspect `$prefix/evaluation.json` for the revision, target, Cargo lockfile
digest, individual file digests and `release_authorized: false`. The
[local drill](../phase-0.md) exercises the CLI on one host.

## Compare a rebuild

Repeat the build from the same commit on a second clean host. Compare the
printed SHA-256 digests. For different archive digests, compare the verified
manifests to locate the differing binaries. Keep toolchain, system libraries,
linker and build configuration identical when testing reproducibility.

The [builder](../../tools/ci/evaluation_bundle.py) uses a fresh target,
a joint frozen Cargo build, the commit timestamp as `SOURCE_DATE_EPOCH`
and path remapping. Packaging fixes member order, names, modes and timestamps.
Identical input files and revision produce identical archives. Different
native toolchains can still produce different executable bytes.

For a release, follow the separate [candidate review](review-release-candidate.md)
and [signed distribution process](verify-release-distribution.md). Their
per-service builds can resolve different features. This evaluation recipe
supplies no deployment qualification, signatures or publication authority.
