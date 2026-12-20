#!/usr/bin/env bash
# Download the pinned gitleaks release into "$1" and verify its SHA-256 before
# anything from the archive is executed. Exits non-zero on any mismatch.
set -euo pipefail
umask 077

dest="${1:?usage: fetch_gitleaks.sh <dest-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/gitleaks.lock" GITLEAKS_

mkdir -p "$dest"
staging="$(mktemp -d "$dest/.gitleaks-stage.XXXXXXXX")"
trap 'rm -rf "$staging"' EXIT
archive="$staging/$GITLEAKS_ARCHIVE"
url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${GITLEAKS_ARCHIVE}"

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 2 --max-time 120 --max-filesize 67108864 --output "$archive" "$url"

echo "${GITLEAKS_SHA256}  ${archive}" | sha256sum --check --strict
tar --extract --gzip --no-same-owner --file "$archive" --directory "$staging" gitleaks
chmod 0500 "$staging/gitleaks"
mv -f "$staging/gitleaks" "$dest/gitleaks"
"$dest/gitleaks" version
