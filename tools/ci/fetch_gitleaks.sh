#!/usr/bin/env bash
# Download the pinned gitleaks release into "$1" and verify its SHA-256 before
# anything from the archive is executed. Exits non-zero on any mismatch.
set -euo pipefail

dest="${1:?usage: fetch_gitleaks.sh <dest-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/gitleaks.lock" GITLEAKS_

mkdir -p "$dest"
archive="$dest/$GITLEAKS_ARCHIVE"
url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GITLEAKS_ARCHIVE}"

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --max-time 120 --output "$archive" "$url"

echo "${GITLEAKS_SHA256}  ${archive}" | sha256sum --check --strict
tar --extract --gzip --file "$archive" --directory "$dest" gitleaks
chmod 0755 "$dest/gitleaks"
"$dest/gitleaks" version
