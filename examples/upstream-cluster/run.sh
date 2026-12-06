#!/usr/bin/env bash
# Run the pinned upstream executable on an isolated, disposable kind cluster.
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: bash $0 KIND_LINUX_AMD64 AGENTGATEWAY_LINUX_AMD64 [OTELCOL_ARCHIVE]" >&2
    exit 2
fi
kind_bin=$(realpath "$1")
agentgateway_bin=$(realpath "$2")
collector_archive="${3:-}"
fixture_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
kind_digest=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
node_image=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
gateway_image=local/tatarusgate-upstream:v1.8.1
collector_image=local/tatarusgate-collector:v0.166.0
collector_archive_digest=b2feb1185c156dc9def40d800afe58977bc2c85b2560274147a4f631f3e0deda

read -r revision source_digest < <(python3 -B - "$fixture_dir/../upstream_baseline.py" <<'PY'
import runpy
import sys

baseline = runpy.run_path(sys.argv[1])
print(baseline["REVISION"], baseline["SHA256"])
PY
)
printf '%s  %s\n' "$kind_digest" "$kind_bin" | sha256sum --check --strict >&2
printf '%s  %s\n' "$source_digest" "$agentgateway_bin" | sha256sum --check --strict >&2

scratch=$(mktemp -d)
cluster="tatarus-baseline-$(python3 -B -c 'import secrets; print(secrets.token_hex(8))')"
export KIND_EXPERIMENTAL_PROVIDER=docker
kubeconfig="$scratch/kubeconfig"
control_plane="$cluster-control-plane"
cluster_started=false

k() {
    docker exec -i "$control_plane" kubectl --kubeconfig=/etc/kubernetes/admin.conf "$@"
}

build_image() {
    docker build --network=none --pull=false --file "$fixture_dir/Dockerfile" \
        --tag "$1" "$2" >&2
}

cleanup() {
    local status=$?
    if [ "$cluster_started" = true ]; then
        if [ "$status" != 0 ] && docker inspect --type=container "$control_plane" >/dev/null 2>&1; then
            k --namespace=tatarus-baseline get pods -o wide >&2 || :
            k --namespace=tatarus-baseline get events --sort-by=.lastTimestamp >&2 || :
        fi
        "$kind_bin" delete cluster --name "$cluster" --kubeconfig "$kubeconfig" >&2
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

existing_clusters=$("$kind_bin" get clusters)
if grep -Fxq "$cluster" <<< "$existing_clusters"; then
    echo "The disposable cluster name is already in use" >&2
    exit 1
fi

mkdir "$scratch/gateway"
cp -- "$agentgateway_bin" "$scratch/gateway/service"
printf '%s  %s\n' "$source_digest" "$scratch/gateway/service" | sha256sum --check --strict >&2
build_image "$gateway_image" "$scratch/gateway"
if [ -n "$collector_archive" ]; then
    printf '%s  %s\n' "$collector_archive_digest" "$collector_archive" | sha256sum --check --strict >&2
    mkdir "$scratch/collector"
    tar -xOzf "$collector_archive" otelcol > "$scratch/collector/service"
    build_image "$collector_image" "$scratch/collector"
fi

cluster_started=true
"$kind_bin" create cluster --name "$cluster" --kubeconfig "$kubeconfig" \
    --image "$node_image" --config "$fixture_dir/cluster.yaml" --wait 2m >&2
"$kind_bin" load docker-image "$gateway_image" --name "$cluster" >&2
k --namespace=kube-system rollout status daemonset/kindnet --timeout=90s >&2
k apply -f - < "$fixture_dir/network.yaml" >&2
python3 -B "$fixture_dir/workloads.py" fixture "$fixture_dir/fixture.py" | k apply -f - >&2
gateway_args=()
probe_args=()
if [ -n "$collector_archive" ]; then
    "$kind_bin" load docker-image "$collector_image" --name "$cluster" >&2
    python3 -B "$fixture_dir/workloads.py" collector | k apply -f - >&2
    k --namespace=tatarus-baseline wait --for=condition=Ready pod/collector --timeout=90s >&2
    collector_ip=$(k --namespace=tatarus-baseline get pod/collector -o jsonpath='{.status.podIP}')
    gateway_args=(--collector-ip "$collector_ip")
    probe_args=(--trace)
fi
k --namespace=tatarus-baseline wait --for=condition=Ready pod/backend pod/client --timeout=2m >&2
backend_ip=$(k --namespace=tatarus-baseline get pod/backend -o jsonpath='{.status.podIP}')
python3 -B "$fixture_dir/workloads.py" gateway "$backend_ip" "${gateway_args[@]}" | k apply -f - >&2
k --namespace=tatarus-baseline wait --for=condition=Ready pod/gateway --timeout=90s >&2

gateway_node=$(k --namespace=tatarus-baseline get pod/gateway -o jsonpath='{.spec.nodeName}')
backend_node=$(k --namespace=tatarus-baseline get pod/backend -o jsonpath='{.spec.nodeName}')
[[ $gateway_node == "$cluster-worker" && $backend_node == "$cluster-worker2" ]]
container=$(k --namespace=tatarus-baseline get pod/gateway -o jsonpath='{.status.containerStatuses[0].containerID}')
[[ $container =~ ^containerd://[0-9a-f]{64}$ ]]
gateway_pid=$(docker exec "$gateway_node" crictl inspect "${container#containerd://}" |
    python3 -B -c 'import json, sys; print(json.load(sys.stdin)["info"]["pid"])')
[[ $gateway_pid =~ ^[1-9][0-9]*$ ]]
running_digest=$(docker exec "$gateway_node" sha256sum "/proc/$gateway_pid/exe" | cut -d' ' -f1)
if [ "$running_digest" != "$source_digest" ]; then
    echo "The running gateway executable differs from the pinned release" >&2
    exit 1
fi
gateway_ip=$(k --namespace=tatarus-baseline get pod/gateway -o jsonpath='{.status.podIP}')
k --namespace=tatarus-baseline exec pod/client -- \
    python -B /fixture/fixture.py probe "$gateway_ip" "$backend_ip" "${probe_args[@]}" > "$scratch/checks.json"

if [ -n "$collector_archive" ]; then
    status=2
    for attempt in {1..24}; do
        k --namespace=tatarus-baseline logs pod/collector --limit-bytes=131072 > "$scratch/collector.log"
        status=0
        python3 -B "$fixture_dir/trace_evidence.py" "$scratch/checks.json" "$scratch/collector.log" \
            > "$scratch/trace.json" 2> "$scratch/trace.err" || status=$?
        if [ "$status" != 2 ]; then
            break
        fi
        sleep 0.5
    done
    if [ "$status" != 0 ]; then
        printf 'Trace evidence failed after %s collection attempts\n' "$attempt" >&2
        cat "$scratch/trace.err" >&2
        exit 1
    fi
fi

python3 -B - "$scratch/checks.json" "$revision" "$running_digest" "$node_image" \
    "$gateway_node" "$backend_node" "$scratch/trace.json" "$collector_archive_digest" <<'PY'
import json
import sys
from pathlib import Path

checks, revision, digest, node_image, gateway_node, backend_node, trace, collector_digest = sys.argv[1:]
evidence = {
    "upstream_revision": revision,
    "running_executable_sha256": digest,
    "node_image": node_image,
    "gateway_node": gateway_node,
    "backend_node": backend_node,
    "checks": json.loads(Path(checks).read_text()),
}
if Path(trace).is_file():
    evidence["trace"] = {
        **json.loads(Path(trace).read_text()),
        "collector_archive_sha256": collector_digest,
    }
print(json.dumps(evidence, indent=2))
PY
