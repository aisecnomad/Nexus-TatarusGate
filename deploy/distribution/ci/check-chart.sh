#!/usr/bin/env bash
# Exercise the packaged image and chart on a disposable single-node kind cluster.
set -euo pipefail
dist=$(realpath "${1:?provide the verified engineering distribution directory}")
private=$(mktemp -d "${RUNNER_TEMP:?}/chart-cluster.XXXXXXXX")
export KUBECONFIG="$private/kubeconfig" KIND_EXPERIMENTAL_PROVIDER=docker
name="tatarus-review-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}"
node_image=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
cleanup() {
    kind delete cluster --name "$name" --kubeconfig "$KUBECONFIG" || true
    rm -rf "$private"
}
trap cleanup EXIT
kind create cluster --name "$name" --kubeconfig "$KUBECONFIG" --image "$node_image" --wait 2m

namespace=tatarus-chart-check
release=pilot
kube=(kubectl --context "kind-$name" --namespace "$namespace" --request-timeout=30s)
helm=("${HELM:-helm}" --kube-context "kind-$name" --namespace "$namespace")
"${kube[@]}" create namespace "$namespace"
version=$(jq -er '.version' "$dist/distribution.json")
image=$(jq -er '.oci_image' "$dist/distribution.json")
digest=$(cat "$dist/tatarusgate-$version-linux-amd64.oci.digest")
[[ $digest =~ ^sha256:[0-9a-f]{64}$ && $image == "ghcr.io/aisecnomad/tatarusgate@$digest" ]]
node=$(kind get nodes --name "$name")
docker exec -i "$node" ctr --namespace k8s.io images import --local --platform linux/amd64 \
  --base-name ghcr.io/aisecnomad/tatarusgate --digests - < "$dist/tatarusgate-$version-linux-amd64.oci.tar"
docker exec "$node" crictl inspecti "$image" | jq -e --arg image "$image" '.status.repoDigests | index($image) != null'

jq -n --arg image "$image" '{
  apiVersion:"v1", kind:"Pod", metadata:{name:"binary-smoke"}, spec:{
    restartPolicy:"Never", automountServiceAccountToken:false,
    securityContext:{runAsNonRoot:true,runAsUser:65532,seccompProfile:{type:"RuntimeDefault"}},
    containers:[{name:"cli",image:$image,imagePullPolicy:"Never",command:["/usr/local/bin/tatarusctl","--help"],
      securityContext:{allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}}}]
  }}' | "${kube[@]}" create -f -
"${kube[@]}" wait '--for=jsonpath={.status.phase}=Succeeded' pod/binary-smoke --timeout=90s
"${kube[@]}" logs binary-smoke | grep -F 'Usage: tatarusctl'

connector_sha=$(jq -er '.files["bin/tatarus-connector"].sha256' "$dist/distribution.json")
python3 -I deploy/rehearsal/backend_restart.py --kind "$(command -v kind)" \
  --kubeconfig "$KUBECONFIG" --context "kind-$name" --binary "$dist/bin/tatarus-connector" > "$private/recovery.json"
jq -e --arg sha "$connector_sha" --arg context "kind-$name" '
  .binary_sha256 == $sha and .context == $context and .environment == "kubernetes"
  and .release_authorized == false and (.reads | map(.replayed)) == [false,true]
  and all(.reads[]; .http_status == 200 and .note_count == 1)
  and .reads[0].instance_uid != .reads[1].instance_uid
  and .reads[0].volume_name == .reads[1].volume_name
  and .reads[0].record_sha256 == .reads[1].record_sha256
  and .reads[0].commit_sha256 == .reads[1].commit_sha256' "$private/recovery.json"
install -m 0644 "$private/recovery.json" "$RUNNER_TEMP/backend-recovery.json"
echo 'recovery=passed' >> "$GITHUB_OUTPUT"

# Only the public evaluation roots file supplies a digest. Role identities and
# signed policy inputs are intentionally absent from this private namespace.
roots=$(sha256sum tests/fixtures/contracts/tatarus-registry/trust-roots.json)
chart="$dist/tatarusgate-$version.tgz"
values=(
  -f "$dist/image-values.yaml"
  --set-string "trustRootsSha256=${roots%% *}"
  --set walAccess.version=1
  --set-string "walAccess.sha256=${roots%% *}"
  --set evaluationAdapters=true
  --set-string imagePullPolicy=Never
)
revision() {
    "${kube[@]}" get deployments -l "app.kubernetes.io/instance=$release" -o json |
      jq -e --arg revision "$1" --arg image "$image" '
        (.items | length) == 1 and .items[0].metadata.name == "'"$release"'-gateway"
        and .items[0].spec.template.metadata.annotations["tatarusgate.io/input-revision"] == $revision
        and (.items[0].spec.template.spec.initContainers | map(.image)) == [$image]'
    "${kube[@]}" get statefulsets -l "app.kubernetes.io/instance=$release" -o json |
      jq -e --arg revision "$1" --arg image "$image" '
        (.items | length) == 7 and all(.items[];
          .spec.template.metadata.annotations["tatarusgate.io/input-revision"] == $revision
          and all(.spec.template.spec.containers[]; .image == $image))'
}

token_entry() {
    "${kube[@]}" get networkpolicy "$release-tokend-traffic" -o json |
      jq -e --argjson enabled "$1" '
        .spec.ingress as $rules |
        [$rules[] | select(any(.from[]; has("namespaceSelector")))] as $external |
        ($rules | length) == (1 + ($external | length)) and
        $external == (if $enabled then [{
          from: [{namespaceSelector: {matchLabels: {role: "edge-namespace"}},
                  podSelector: {matchLabels: {role: "edge-initiator"}}}],
          ports: [{protocol: "TCP", port: 8443}]
        }] else [] end)'
}

# Secrets and ConfigMaps are intentionally absent in this uncommissioned
# lifecycle check; the full commissioned three-node readiness and authenticated
# read verification runs next in deploy/rehearsal/commission/kind_read.py.
"${helm[@]}" template "$release" "$chart" "${values[@]}" --set-string inputRevision=first > "$private/resources.yaml"
"${kube[@]}" apply --dry-run=server --validate=strict -f "$private/resources.yaml"
mode=(--wait=hookOnly --timeout=60s)
"${helm[@]}" install "$release" "$chart" "${values[@]}" --set-string inputRevision=first "${mode[@]}"
revision first
token_entry false
"${helm[@]}" upgrade "$release" "$chart" "${values[@]}" --set-string inputRevision=second \
  --set-string tokenEntry.namespaceLabels.role=edge-namespace,tokenEntry.podLabels.role=edge-initiator "${mode[@]}"
revision second
token_entry true
"${helm[@]}" rollback "$release" 1 "${mode[@]}"
revision first
token_entry false
"${helm[@]}" history "$release" -o json | jq -e '
  map([.revision,.status]) == [[1,"superseded"],[2,"superseded"],[3,"deployed"]]'
"${helm[@]}" uninstall "$release" --cascade foreground --wait=watcher --timeout=2m
remaining=$("${kube[@]}" get --ignore-not-found -f "$private/resources.yaml" -o name)
[[ -z $remaining ]]
"${helm[@]}" list -o json | jq -e --arg release "$release" 'all(.[]; .name != $release)'
printf '%s\n' 'The digest-addressed CLI Pod exited successfully. Kubernetes validated the chart resources. Installation, upgrade, rollback and uninstall passed with uncommissioned roles. Role readiness and authenticated traffic were outside this check.' >> "$GITHUB_STEP_SUMMARY"
