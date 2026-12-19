#!/usr/bin/env bash
# Download the pinned agentgateway release binary to "$1" and verify its
# SHA-256 before it is made executable. Exits non-zero on any mismatch. The
# reference lane's OAuth discovery check pins the same digest a second time
# before it starts the binary.
set -euo pipefail
umask 077

dest="${1:?usage: fetch_agentgateway.sh <dest-file>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=read_lock.sh
source "$here/read_lock.sh"
read_lock "$here/agentgateway.lock" AGENTGATEWAY_

url="https://github.com/agentgateway/agentgateway/releases/download/${AGENTGATEWAY_VERSION}/${AGENTGATEWAY_ASSET}"

dest_dir="$(dirname "$dest")"
mkdir -p "$dest_dir"
staged="$(mktemp "$dest_dir/.agentgateway-stage.XXXXXXXX")"
trap 'rm -f "$staged"' EXIT

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --retry 2 --max-time 300 --max-filesize 268435456 --output "$staged" "$url"

echo "${AGENTGATEWAY_SHA256}  ${staged}" | sha256sum --check --strict
chmod 0500 "$staged"
mv -f "$staged" "$dest"
