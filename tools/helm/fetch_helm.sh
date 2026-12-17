#!/usr/bin/env bash
# Reviewed Linux amd64 release, with the checksum published at
# https://github.com/helm/helm/releases/tag/v3.20.0.
set -euo pipefail
umask 077
[[ $# == 1 ]] || { echo 'usage: fetch_helm.sh NEW_DIRECTORY' >&2; exit 2; }
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Helm installer requires Linux amd64' >&2; exit 1; }
output="$1"
[[ ! -e "$output" && ! -L "$output" ]] || { echo 'output already exists' >&2; exit 1; }
staging="$(mktemp -d "${output}.incomplete.XXXXXX")"
trap 'rm -rf -- "$staging"' EXIT
archive="$staging/helm.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-time 120 --max-filesize 33554432 --retry 2 \
  --output "$archive" https://get.helm.sh/helm-v3.20.0-linux-amd64.tar.gz
echo "dbb4c8fc8e19d159d1a63dda8db655f9ffa4aac1b9a6b188b34a40957119b286  $archive" | sha256sum --check --strict
# Copy only the one expected regular member. Never extract a release archive
# over the caller's filesystem. Failed downloads never become installations.
python3 -I -B - "$archive" "$staging/helm" <<'PY'
from pathlib import Path
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    matches = [member for member in archive.getmembers() if member.name == "linux-amd64/helm"]
    if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= 128 << 20:
        raise SystemExit("invalid Helm executable in release archive")
    source = archive.extractfile(matches[0])
    if source is None:
        raise SystemExit("missing Helm executable")
    destination = Path(sys.argv[2])
    with destination.open("xb") as output:
        output.write(source.read())
    destination.chmod(0o500)
PY
[[ "$("$staging/helm" version --template '{{.Version}}')" == v3.20.0 ]]
mkdir -- "$output"
mv -- "$staging/helm" "$output/helm"
