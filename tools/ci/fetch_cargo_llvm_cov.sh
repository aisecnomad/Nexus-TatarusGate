#!/usr/bin/env bash
# Download the pinned cargo-llvm-cov release into "$1" and verify its SHA-256
# before anything from the archive is executed. Exits non-zero on any mismatch.
set -euo pipefail

dest="${1:?usage: fetch_cargo_llvm_cov.sh <dest-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/cargo-llvm-cov.lock" CARGO_LLVM_COV_

mkdir -p "$dest"
staging="$(mktemp -d "$dest/.cargo-llvm-cov-stage.XXXXXXXX")"
trap 'rm -rf "$staging"' EXIT
archive="$staging/$CARGO_LLVM_COV_ARCHIVE"
url="https://github.com/taiki-e/cargo-llvm-cov/releases/download/v${CARGO_LLVM_COV_VERSION}/${CARGO_LLVM_COV_ARCHIVE}"

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --max-time 120 --output "$archive" "$url"

echo "${CARGO_LLVM_COV_SHA256}  ${archive}" | sha256sum --check --strict
tar --extract --gzip --file "$archive" --directory "$staging" cargo-llvm-cov
chmod 0755 "$staging/cargo-llvm-cov"
mv -f "$staging/cargo-llvm-cov" "$dest/cargo-llvm-cov"
"$dest/cargo-llvm-cov" llvm-cov --version
