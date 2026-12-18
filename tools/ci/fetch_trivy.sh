#!/usr/bin/env bash
# Pinned upstream Linux amd64 asset; digest recorded by GitHub release v0.77.0.
set -euo pipefail
umask 077
[[ $# == 1 ]] || { echo 'usage: fetch_trivy.sh NEW_DIRECTORY' >&2; exit 2; }
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Trivy installer requires Linux amd64' >&2; exit 1; }
output="$1"
[[ ! -e "$output" && ! -L "$output" ]] || { echo 'output already exists' >&2; exit 1; }
staging="$(mktemp -d "${output}.incomplete.XXXXXX")"
trap 'rm -rf -- "$staging"' EXIT
archive="$staging/trivy.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-time 120 --max-filesize 67108864 --retry 2 --output "$archive" \
  https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz
echo "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  $archive" | sha256sum --check --strict
python3 -I -B - "$archive" "$staging/trivy" <<'PY'
from pathlib import Path
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    matches = [member for member in archive.getmembers() if member.name == "trivy"]
    if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= 256 << 20:
        raise SystemExit("invalid Trivy executable")
    source = archive.extractfile(matches[0])
    if source is None:
        raise SystemExit("missing Trivy executable")
    with Path(sys.argv[2]).open("xb") as output:
        output.write(source.read())
    Path(sys.argv[2]).chmod(0o500)
PY
[[ "$("$staging/trivy" --version)" == 'Version: 0.77.0' ]]
mkdir -- "$output"
mv -- "$staging/trivy" "$output/trivy"
