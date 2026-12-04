#!/usr/bin/env bash
# Download the pinned agentgateway release binary to "$1" and verify its
# SHA-256 before it is made executable. Exits non-zero on any mismatch. The
# reference lane's OAuth discovery check pins the same digest a second time
# before it starts the binary.
set -euo pipefail

dest="${1:?usage: fetch_agentgateway.sh <dest-file>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/agentgateway.lock" AGENTGATEWAY_

url="https://github.com/agentgateway/agentgateway/releases/download/${AGENTGATEWAY_VERSION}/${AGENTGATEWAY_ASSET}"

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --retry 2 --max-time 300 --output "$dest" "$url"

echo "${AGENTGATEWAY_SHA256}  ${dest}" | sha256sum --check --strict
chmod 0755 "$dest"
