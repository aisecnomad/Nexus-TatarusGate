#!/usr/bin/env bash
# Download the pinned slsa-verifier release into "$1" and verify its SHA-256
# before it is made executable. Exits non-zero on any mismatch.
set -euo pipefail

dest="${1:?usage: fetch_slsa_verifier.sh <dest-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/slsa-verifier.lock" SLSA_VERIFIER_

mkdir -p "$dest"
binary="$dest/slsa-verifier"
url="https://github.com/slsa-framework/slsa-verifier/releases/download/v${SLSA_VERIFIER_VERSION}/${SLSA_VERIFIER_ASSET}"

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --max-time 120 --output "$binary" "$url"

echo "${SLSA_VERIFIER_SHA256}  ${binary}" | sha256sum --check --strict
chmod 0755 "$binary"
"$binary" version
