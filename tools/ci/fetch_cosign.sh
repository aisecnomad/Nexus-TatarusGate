#!/usr/bin/env bash
# Download the pinned cosign release into "$1" and verify its SHA-256
# before it is made executable. Exits non-zero on any mismatch.
set -euo pipefail
umask 077

dest="${1:?usage: fetch_cosign.sh <dest-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/cosign.lock" COSIGN_

[[ ! -L "$dest" ]] || { echo "refusing symlink destination: $dest" >&2; exit 1; }
mkdir -p -- "$dest"
staging="$(mktemp -d -- "$dest/.cosign-stage.XXXXXXXX")"
trap 'rm -rf -- "$staging"' EXIT
staged="$staging/cosign"
binary="$dest/cosign"
url="https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/${COSIGN_ASSET}"

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 2 --max-time 120 --max-filesize 268435456 --output "$staged" "$url"

echo "${COSIGN_SHA256}  ${staged}" | sha256sum --check --strict
chmod 0500 -- "$staged"
"$staged" version
mv -fT -- "$staged" "$binary"
