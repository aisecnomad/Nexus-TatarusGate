#!/usr/bin/env bash
# Download the pinned slsa-verifier release into "$1" and verify its SHA-256
# before it is made executable. Exits non-zero on any mismatch.
set -euo pipefail
umask 077

dest="${1:?usage: fetch_slsa_verifier.sh <dest-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/slsa-verifier.lock" SLSA_VERIFIER_

mkdir -p "$dest"
staging="$(mktemp -d "$dest/.slsa-stage.XXXXXXXX")"
trap 'rm -rf "$staging"' EXIT
staged="$staging/slsa-verifier"
binary="$dest/slsa-verifier"
url="https://github.com/slsa-framework/slsa-verifier/releases/download/v${SLSA_VERIFIER_VERSION}/${SLSA_VERIFIER_ASSET}"

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 2 --max-time 120 --max-filesize 67108864 --output "$staged" "$url"

echo "${SLSA_VERIFIER_SHA256}  ${staged}" | sha256sum --check --strict
chmod 0500 "$staged"
mv -f "$staged" "$binary"
"$binary" version
