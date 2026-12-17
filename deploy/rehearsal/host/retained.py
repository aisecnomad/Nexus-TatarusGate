"""Create or resume a dedicated, loopback-only kind cluster on an always-on Linux Docker host."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from uuid import UUID


KIND_SHA256 = "aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d"
KUBECTL_SHA256 = "6129359f4e1f3848a5572ccb0b26cf28b8ca08cef38c95a765b2f64a2c961a2f"
NODE = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
CONFIG = Path(__file__).resolve().parents[3] / "examples/upstream-cluster/cluster.yaml"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*command, timeout=300):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE,
                          text=True, timeout=timeout).stdout.strip()


def node_ids(name):
    rows = run("docker", "ps", "--all", "--no-trunc", "--filter", f"label=io.x-k8s.kind.cluster={name}",
               "--format", "{{.Names}} {{.ID}}")
    return dict(row.split() for row in rows.splitlines())


def start_stopped_nodes(nodes):
    for container_id in nodes.values():
        status = run("docker", "inspect", "--type", "container", "--format", "{{.State.Status}}", container_id)
        require(status in {"running", "restarting", "exited"}, f"unexpected retained node status: {status}")
        if status == "exited":
            run("docker", "start", container_id)


def cluster_uid(kubectl, wait_seconds):
    command = [*kubectl, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"]
    if not wait_seconds:
        return run(*command, timeout=20)
    deadline = time.monotonic() + wait_seconds
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            return run(*command, timeout=min(20, remaining))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            time.sleep(max(0, min(3, deadline - time.monotonic())))
    raise TimeoutError(f"Kubernetes API did not return the cluster UID within {wait_seconds} seconds")


def host_identity(args, config, saved):
    ctx = "kind-" + args.name
    nodes = node_ids(args.name)
    if saved is not None:
        require(nodes, "registered cluster is absent; recover it or use fresh state after deliberate teardown")
        require(saved["nodes"] == nodes, "retained Docker node identity changed")
    expected = {f"{args.name}-{role}" for role in ("control-plane", "worker", "worker2")}
    require(nodes.keys() == expected, "Docker node inventory differs from the three-node configuration")
    require(config.is_file() and not config.is_symlink() and config.stat().st_uid == os.getuid()
            and config.stat().st_mode & 0o077 == 0, "expected a private, operator-owned kubeconfig")
    config_digest = sha256(config)
    if saved is not None:
        require(saved["kubeconfig_sha256"] == config_digest, "retained kubeconfig changed")
    kubectl = [args.kubectl, "--kubeconfig", config, "--context", ctx, "--request-timeout=15s"]
    view = json.loads(run(*kubectl, "config", "view", "-o", "json"))
    require(view["current-context"] == ctx and [c["name"] for c in view["contexts"]] == [ctx]
            and [c["name"] for c in view["clusters"]] == [ctx], "expected one dedicated kind context")
    endpoint = urlsplit(view["clusters"][0]["cluster"]["server"])
    require(endpoint.scheme == "https" and endpoint.hostname == "127.0.0.1", "expected a loopback API")
    return {"cluster": args.name, "context": ctx, "nodes": nodes, "kubeconfig_sha256": config_digest}, kubectl


def save_identity(record, observed, directory):
    with tempfile.NamedTemporaryFile(mode="w", dir=record.parent, delete=False) as stream:
        pending = Path(stream.name)
        try:
            json.dump(observed, stream)
            stream.flush()
            os.fsync(stream.fileno())
            pending.replace(record)
            os.fsync(directory)
        finally:
            pending.unlink(missing_ok=True)


def manage(args, directory):
    config = args.state / "kubeconfig"
    record = args.state / "identity.json"
    saved = None
    if record.exists():
        saved = json.loads(record.read_text())
        require(saved["cluster"] == args.name, "cluster name differs from the identity record")
        if args.action == "delete":
            require(saved["kube_system_uid"] is not None, "finish initial setup before deleting this cluster")
    else:
        require(args.action == "setup", "no identity record for deletion")
        require(not any(args.state.iterdir()), "state directory contains unregistered files")
        require(not node_ids(args.name), "cluster name already exists without a matching state record")
        # Let kind complete bootstrap and its own error cleanup, including a slow image pull.
        run(args.kind, "create", "cluster", "--name", args.name, "--kubeconfig", config, "--config", CONFIG,
            "--image", NODE, "--wait", f"{args.ready_timeout}s", timeout=None)
    observed, kubectl = host_identity(args, config, saved)
    if saved is None:
        # A later setup can finish registration if the API is still booting.
        save_identity(record, {**observed, "kube_system_uid": None}, directory)
    elif args.action == "setup":
        start_stopped_nodes(observed["nodes"])
    uid = cluster_uid(kubectl, args.ready_timeout if args.action == "setup" else 0)
    require(str(UUID(uid)) == uid, "invalid kube-system UID")
    observed["kube_system_uid"] = uid
    if saved is None or saved["kube_system_uid"] is None:
        save_identity(record, observed, directory)
        result = "created"
    else:
        require(saved == observed, "retained Kubernetes cluster identity changed")
        result = "resumed"
    if args.action == "delete":
        run(args.kind, "delete", "cluster", "--kubeconfig", config, "--name", args.name)
        require(not node_ids(args.name), "dedicated kind containers still exist")
        result = "deleted"
    else:
        run(args.kubectl, "--kubeconfig", config, "--context", observed["context"], "wait", "node", "--all",
            "--for=condition=Ready", f"--timeout={args.ready_timeout}s", timeout=args.ready_timeout + 15)
    return {key: observed[key] for key in ("cluster", "context", "kube_system_uid")} | {"result": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("setup", "delete"))
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--kind", type=Path, required=True)
    parser.add_argument("--kubectl", type=Path, required=True)
    parser.add_argument("--ready-timeout", type=int, default=900, metavar="SECONDS",
                        help="seconds to wait for each readiness stage (default 900)")
    parser.add_argument("--docker-socket", type=Path, default=Path("/var/run/docker.sock"))
    args = parser.parse_args()
    require(args.ready_timeout > 0, "ready-timeout must be positive")
    require(re.fullmatch(r"tatarus-review(?:-[0-9]+-[0-9]+)?", args.name) and len(args.name) <= 48,
            "expected tatarus-review or tatarus-review-<run number>-<attempt>")
    args.kind, args.kubectl = args.kind.resolve(strict=True), args.kubectl.resolve(strict=True)
    require(sha256(args.kind) == KIND_SHA256 and sha256(args.kubectl) == KUBECTL_SHA256,
            "kind or kubectl differs from the Linux amd64 pin")
    require(args.docker_socket.is_absolute() and stat.S_ISSOCK(args.docker_socket.stat().st_mode),
            "expected a local Docker Unix socket")
    os.umask(0o077)
    for key in ("DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        os.environ.pop(key, None)
    os.environ.update(DOCKER_HOST=f"unix://{args.docker_socket}", KIND_EXPERIMENTAL_PROVIDER="docker")
    if args.action == "setup":
        args.state.mkdir(mode=0o700, exist_ok=True)
    args.state = args.state.absolute()
    with socket.socket(socket.AF_UNIX) as name_lock:
        # Multiple state directories may otherwise race to create the same Docker cluster.
        name_lock.bind("\0tatarus-retained-" + args.name)
        directory = os.open(args.state, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            require(info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                    "state directory must be private and owned by this operator")
            fcntl.flock(directory, fcntl.LOCK_EX)
            print(json.dumps(manage(args, directory), sort_keys=True))
        finally:
            os.close(directory)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"retained cluster: {error}")
