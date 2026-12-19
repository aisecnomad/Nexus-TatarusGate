#!/usr/bin/env bash
# Download the pinned anchore/syft Linux amd64 release into "$1" and verify its
# SHA-256 and archive member safety before making it executable.
set -euo pipefail
umask 077

dest="${1:?usage: fetch_syft.sh <dest-dir>}"
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || {
  echo "fetch_syft.sh requires Linux amd64" >&2
  exit 1
}
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/syft.lock" SYFT_

mkdir -p "$dest"
staging="$(mktemp -d "$dest/.syft-stage.XXXXXXXX")"
trap 'rm -rf -- "$staging"' EXIT
archive="$staging/$SYFT_ASSET"
url="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${SYFT_ASSET}"

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 2 --max-time 120 --max-filesize 67108864 --output "$archive" "$url"

echo "${SYFT_SHA256}  ${archive}" | sha256sum --check --strict
python3 -I -B - "$archive" "$staging/syft" <<'PY'
from pathlib import Path
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    matches = [member for member in archive.getmembers() if member.name == "syft"]
    if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= 256 << 20:
        raise SystemExit("invalid syft executable in archive")
    source = archive.extractfile(matches[0])
    if source is None:
        raise SystemExit("missing syft executable in archive")
    target = Path(sys.argv[2])
    with target.open("xb") as output:
        while chunk := source.read(1 << 20):
            output.write(chunk)
    target.chmod(0o500)
PY
mv -f -- "$staging/syft" "$dest/syft"
actual_version="$("$dest/syft" version)"
printf '%s\n' "$actual_version"
escaped_version="${SYFT_VERSION//./\\.}"
if ! printf '%s\n' "$actual_version" | grep -Eq "(^|[^0-9.])${escaped_version}([^0-9.]|$)"; then
  echo "unexpected syft version (expected $SYFT_VERSION)" >&2
  rm -f -- "$dest/syft"
  exit 1
fi
