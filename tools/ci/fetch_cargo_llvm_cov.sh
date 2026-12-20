#!/usr/bin/env bash
# Download the pinned cargo-llvm-cov release into "$1" and verify its SHA-256
# and archive member safety before anything from the archive is executed.
# Exits non-zero on any mismatch.
set -euo pipefail
umask 077

dest="${1:?usage: fetch_cargo_llvm_cov.sh <dest-dir>}"
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || {
  echo "fetch_cargo_llvm_cov.sh requires Linux amd64" >&2
  exit 1
}
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/cargo-llvm-cov.lock" CARGO_LLVM_COV_

mkdir -p "$dest"
staging="$(mktemp -d "$dest/.cargo-llvm-cov-stage.XXXXXXXX")"
trap 'rm -rf -- "$staging"' EXIT
archive="$staging/$CARGO_LLVM_COV_ARCHIVE"
url="https://github.com/taiki-e/cargo-llvm-cov/releases/download/v${CARGO_LLVM_COV_VERSION}/${CARGO_LLVM_COV_ARCHIVE}"

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 2 --max-time 120 --max-filesize 33554432 --output "$archive" "$url"

echo "${CARGO_LLVM_COV_SHA256}  ${archive}" | sha256sum --check --strict
python3 -I -B - "$archive" "$staging/cargo-llvm-cov" <<'PY'
from pathlib import Path
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    matches = [member for member in archive.getmembers() if member.name == "cargo-llvm-cov"]
    if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= 64 << 20:
        raise SystemExit("invalid cargo-llvm-cov executable in archive")
    source = archive.extractfile(matches[0])
    if source is None:
        raise SystemExit("missing cargo-llvm-cov executable in archive")
    target = Path(sys.argv[2])
    with target.open("xb") as output:
        while chunk := source.read(1 << 20):
            output.write(chunk)
    target.chmod(0o500)
PY
mv -f -- "$staging/cargo-llvm-cov" "$dest/cargo-llvm-cov"
version_out="$("$dest/cargo-llvm-cov" llvm-cov --version)"
printf '%s\n' "$version_out"
[[ "$version_out" == "cargo-llvm-cov ${CARGO_LLVM_COV_VERSION}" ]] || {
  echo "unexpected cargo-llvm-cov version: $version_out" >&2
  exit 1
}
