# Retain a private test cluster on a Linux host

Use an always-on Linux amd64 machine with Docker, Python 3.11 or later, free disk space for three Kubernetes nodes, and persistent local storage for both Docker and your home directory. The API binds to `127.0.0.1`. The setup publishes no application ports. Run it from a trusted repository checkout under the same operating-system account on every invocation. Anyone with access to the Docker daemon can control the cluster.

On a retained host the cluster stays up when the operator signs out. A GitHub-hosted runner discards its containers at the end of the job. Preserve the node containers and Docker volumes on your retained host, keep the daemon running and exclude them from prune jobs. The configuration uses one control plane and two workers on one physical host. A live gateway route, observations and independent review are required to qualify release claims. [Release observations](../../../docs/how-to/qualify-release-1a.md)

## Prepare the host

From the repository root, download the pinned clients into a private tools directory. Keep the state directory separate. Docker must be accessible through a local Unix socket. A rootless Docker host also needs systemd cgroup delegation for kind. [Upstream rootless requirements](https://kind.sigs.k8s.io/docs/user/rootless/)

```sh
umask 077
retained_root="$HOME/.local/share/tatarus-review"
install -d -m 0700 "$retained_root" "$retained_root/bin"
curl -fSL --proto '=https' --proto-redir '=https' \
  https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
  -o "$retained_root/bin/kind"
curl -fSL --proto '=https' --proto-redir '=https' \
  https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl \
  -o "$retained_root/bin/kubectl"
chmod 0500 "$retained_root/bin/kind" "$retained_root/bin/kubectl"
```

The setup verifies both clients by SHA-256 before executing them. It uses the repository's pinned Kubernetes node image and its loopback-only three-node configuration. [Cluster configuration](../../../examples/upstream-cluster/cluster.yaml)

## Create or resume

```sh
manage_cluster() {
  python3 -I deploy/rehearsal/host/retained.py "$1" --name tatarus-review \
    --state "$retained_root/state" --kind "$retained_root/bin/kind" \
    --kubectl "$retained_root/bin/kubectl"
}
manage_cluster setup
```

For a Docker daemon on a different local Unix socket, pass `--docker-socket /absolute/path/to/docker.sock` on each invocation. `setup` waits for all three nodes to become ready. The first successful invocation returns `created` and the `kube-system` namespace UID. Run the same command after signing back in. A successful `resumed` result verifies the Docker container IDs, saved kubeconfig digest and live Kubernetes UID. Keep `state` private. It includes the cluster administrator credential.

```sh
"$retained_root/bin/kubectl" --kubeconfig "$retained_root/state/kubeconfig" \
  --context kind-tatarus-review get nodes
```

Use that kubeconfig and context for the [backend restart rehearsal](../README.md). Its JSON report identifies a single measured exercise. Run a separate collector and retain its authenticated observations if you intend to qualify a longer observation window. [Revocation drill window](../../../docs/how-to/qualify-release-1a.md#rc-6-drill-series)

## Interrupted setup or identity mismatch

Keep the state directory and node containers for diagnosis. Setup refuses to take over an existing cluster by name. If initial creation was interrupted before identity was recorded, inspect `kind get nodes --name tatarus-review` and the dedicated kubeconfig locally. If a recorded container disappeared or its ID changed, recover the original host state or start a fresh candidate with its own identity. Keep earlier evidence associated with the original candidate.

## Deliberate teardown

Archive required evidence before running `manage_cluster delete`. This command validates the same identity as `setup`, then deletes the named kind cluster and its node-local volumes. It preserves the identity record. To create a new candidate after a deliberate teardown, choose a fresh state directory. Protect or securely retire the old credential files under your host's retention policy.
