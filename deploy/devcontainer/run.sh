#!/usr/bin/env bash
# Start one ephemeral, network-isolated development workspace. Run from a
# trusted host checkout. Never run a launcher supplied by workspace content.
set -euo pipefail

extra=()
args=()
if [[ ${1:-} == --probe ]]; then
    shift
    probe=$(cd "$(dirname "$0")" && pwd -P)/probe.py
    [[ -f $probe && $probe != *','* ]]
    extra=(--mount "type=bind,source=$probe,target=/run/probe.py,readonly" --entrypoint python3)
    args=(-I -B /run/probe.py)
fi

if [[ $# != 2 || ! $1 =~ ^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$ ||
      ! $2 =~ ^/[a-zA-Z0-9._/-]+$ || ! -S $2 || -L $2 || ! -O $2 || $EUID == 0 ]]; then
    echo 'usage (non-root): run.sh [--probe] approved-image@sha256:<digest> /absolute/relay.sock' >&2
    exit 2
fi
image=$1
socket=$2
gid=$(id -g)

# Image-declared anonymous volumes would introduce other writable mounts.
if [[ $(docker image inspect --format '{{if .Config.Volumes}}1{{else}}0{{end}}' "$image") != 0 ]]; then
    echo 'the local image must have no declared volumes' >&2
    exit 1
fi
exec docker run --rm -i --pull never --network none --read-only --ipc none \
    --user "$EUID:$gid" --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 128 --memory 1g --workdir /workspace --env HOME=/workspace \
    --tmpfs "/workspace:rw,nosuid,nodev,size=512m,mode=0700,uid=$EUID,gid=$gid" \
    --mount "type=bind,source=$socket,target=/run/tatarus.sock,readonly" \
    "${extra[@]}" "$image" "${args[@]}"
