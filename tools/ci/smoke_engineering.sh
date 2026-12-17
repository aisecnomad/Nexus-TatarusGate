#!/usr/bin/env bash
# Run on a disposable Linux Docker daemon with the image already loaded.
set -euo pipefail
if [[ $# != 4 ]]; then
    echo 'Usage: smoke_engineering.sh DIRECTORY REVISION CHECKSUM_LIST_SHA256 NEW_REPORT' >&2
    exit 2
fi
dir="$(realpath "$1")"
revision="$2"
digest="$3"
report="$4"
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
local_docker() { docker --host=unix:///var/run/docker.sock "$@"; }
python3 -I -B tools/ci/engineering_distribution.py verify "$dir" --revision "$revision" --sha256 "$digest"
meta="$dir/engineering.json"
image="$(jq -er .image.config "$meta")"
base="$(jq -er .image.runtime "$meta")"
package="$(jq -er .debian "$meta")"
[[ "$(local_docker image inspect --format '{{.Id}}' "$image")" == "$image" ]]
[[ "$(local_docker image inspect --format '{{.Config.User}}' "$image")" == 65532:65532 ]]
runtime=(--rm --network=none --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64)
for tool in tatarusctl tatarus-connector tatarus-extproc-server tatarus-tokend tatarus-wald; do
    "$dir/bin/$tool" --help >/dev/null
    local_docker run "${runtime[@]}" --read-only --entrypoint="/usr/local/bin/$tool" "$image" --help >/dev/null
done
python3 -B examples/local_drill.py "$dir/bin/tatarusctl"
# Install and remove inside a disposable Debian root filesystem only.
# Stream the package so private host ownership and restrictive umasks work.
local_docker run "${runtime[@]}" -i "$base" sh -ec '
    cat >/tmp/gate.deb
    dpkg --install /tmp/gate.deb
    for tool in tatarusctl tatarus-connector tatarus-extproc-server tatarus-tokend tatarus-wald; do
        "/usr/bin/$tool" --help >/dev/null
        sha256sum "/usr/bin/$tool"
    done
    dpkg --remove tatarusgate
    test ! -e /usr/bin/tatarusctl
    test ! -e /usr/share/doc/tatarusgate/evaluation.json
' < "$dir/$package" | python3 -I -B -c '
import json, pathlib, sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
expected = {digest + "  /usr/" + name for name, digest in manifest["sha256"].items() if name.startswith("bin/")}
actual = [line.strip() for line in sys.stdin if "  /usr/bin/" in line]
if len(actual) != 5 or expected != set(actual):
    sys.exit("installed executable mismatch")
' "$dir/evaluation.json"
python3 -I -B tools/ci/engineering_backend.py "$report" --image "$image"
