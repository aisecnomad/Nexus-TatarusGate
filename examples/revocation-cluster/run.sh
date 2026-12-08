#!/usr/bin/env bash
# Rehearse mTLS revocation across kind workers on one host's monotonic clock.
set -euo pipefail

if [ "$#" != 3 ]; then
    echo "Usage: bash $0 KIND_LINUX_AMD64 TATARUSCTL REVOCATION_FIXTURE" >&2
    exit 2
fi
kind_bin=$(realpath "$1")
cli=$(realpath "$2")
issuer=$(realpath "$3")
fixture_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
kind_digest=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
node_image=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
# The base image is pinned once, in the Dockerfile, so a digest bump (by hand
# or by Dependabot) cannot leave this script pre-pulling a different image from
# the one the offline build below resolves. Exactly one digest-pinned FROM line
# is accepted; anything else stops the rehearsal.
python_image=$(sed -n -E 's#^FROM (docker\.io/library/python:[0-9A-Za-z._-]+@sha256:[0-9a-f]{64})$#\1#p' \
    "$fixture_dir/Dockerfile")
if [ -z "$python_image" ] || [ "$(printf '%s\n' "$python_image" | wc -l)" -ne 1 ] \
    || [ "$(grep -c '^FROM ' "$fixture_dir/Dockerfile")" -ne 1 ]; then
    echo "The Dockerfile must have exactly one digest-pinned python FROM line" >&2
    exit 1
fi
printf '%s  %s\n' "$kind_digest" "$kind_bin" | sha256sum --check --strict >&2

scratch=$(mktemp -d)
suffix=$(python3 -B -c 'import secrets; print(secrets.token_hex(8))')
cluster="tatarus-revocation-$suffix"
image="local/tatarusgate-revocation:$suffix"
kubeconfig="$scratch/kubeconfig"
cluster_started=false
image_built=false
export KIND_EXPERIMENTAL_PROVIDER=docker

cleanup() {
    local status=$?
    if [ "$cluster_started" = true ]; then
        if [ "$status" != 0 ]; then
            docker exec -i "$cluster-control-plane" kubectl --kubeconfig=/etc/kubernetes/admin.conf \
                --namespace=tatarus-revocation-drill get pods -o wide >&2 || :
        fi
        "$kind_bin" delete cluster --name "$cluster" --kubeconfig "$kubeconfig" >&2 || :
    fi
    if [ "$image_built" = true ]; then
        docker image rm "$image" >&2 || :
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

existing_clusters=$("$kind_bin" get clusters)
if grep -Fxq "$cluster" <<< "$existing_clusters"; then
    echo "The disposable cluster name is already in use" >&2
    exit 1
fi
docker pull "$python_image" >&2
mkdir "$scratch/image"
cp -- "$cli" "$scratch/image/tatarusctl"
docker build --network=none --pull=false --file "$fixture_dir/Dockerfile" \
    --tag "$image" "$scratch/image" >&2
image_built=true

cluster_started=true
"$kind_bin" create cluster --name "$cluster" --kubeconfig "$kubeconfig" \
    --image "$node_image" --config "$fixture_dir/../upstream-cluster/cluster.yaml" --wait 2m >&2
"$kind_bin" load docker-image "$image" --name "$cluster" >&2
docker exec -i "$cluster-control-plane" kubectl --kubeconfig=/etc/kubernetes/admin.conf \
    --namespace=kube-system rollout status daemonset/kindnet --timeout=90s >&2
python3 -B "$fixture_dir/rehearse.py" "$cluster" "$image" "$cli" "$issuer"
