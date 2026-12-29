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
# The Python image is pinned once, in the Dockerfile, where Dependabot updates it. It is
# pulled by that pin below and the build then runs with no network, so a second pin here
# would have to change in the same commit or the build could not find its base image.
python_image=$(sed -n 's|^FROM \(docker\.io/library/python:[^ @]*@sha256:[0-9a-f]\{64\}\)$|\1|p' \
    "$fixture_dir/Dockerfile")
if [ "$(grep -c '^FROM ' "$fixture_dir/Dockerfile")" != 1 ] || [ -z "$python_image" ]; then
    echo "The Dockerfile must name one base image: docker.io/library/python, pinned by digest" >&2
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
# This cluster is a rehearsal: its nodes are containers on this host. The release qualifier
# must refuse the inventory a real kind cluster reports, for the reasons kind gives it.
docker exec -i "$cluster-control-plane" kubectl --kubeconfig=/etc/kubernetes/admin.conf \
    get nodes -o json > "$scratch/nodes.json"
if refusal=$(python3 -I -B "$fixture_dir/../../tools/traceability/cluster_record.py" \
    --profile production --nodes "$scratch/nodes.json" 2>&1); then
    echo "The release qualifier accepted a kind cluster as a deployment" >&2
    exit 1
fi
echo "$refusal" >&2
for reason in 'created by kind' 'share a running kernel'; do
    if ! grep -Fq -- "$reason" <<< "$refusal"; then
        echo "The kind inventory was not refused for this reason: $reason" >&2
        exit 1
    fi
done
python3 -B "$fixture_dir/rehearse.py" "$cluster" "$image" "$cli" "$issuer"
