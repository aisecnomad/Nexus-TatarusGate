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


def run(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE,
                          text=True, timeout=300).stdout.strip()


def node_ids(name):
    rows = run("docker", "ps", "--all", "--no-trunc", "--filter", f"label=io.x-k8s.kind.cluster={name}",
               "--format", "{{.Names}} {{.ID}}")
    return dict(row.split() for row in rows.splitlines())


def identity(args, config):
    ctx = "kind-" + args.name
    require(config.is_file() and not config.is_symlink() and config.stat().st_uid == os.getuid()
            and config.stat().st_mode & 0o077 == 0, "expected a private, operator-owned kubeconfig")
    kubectl = [args.kubectl, "--kubeconfig", config, "--context", ctx, "--request-timeout=15s"]
    view = json.loads(run(*kubectl, "config", "view", "-o", "json"))
    require(view["current-context"] == ctx and [c["name"] for c in view["contexts"]] == [ctx]
            and [c["name"] for c in view["clusters"]] == [ctx], "expected one dedicated kind context")
    endpoint = urlsplit(view["clusters"][0]["cluster"]["server"])
    require(endpoint.scheme == "https" and endpoint.hostname == "127.0.0.1", "expected a loopback API")
    nodes = node_ids(args.name)
    expected = {f"{args.name}-{role}" for role in ("control-plane", "worker", "worker2")}
    require(nodes.keys() == expected, "Docker node inventory differs from the three-node configuration")
    uid = run(*kubectl, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}")
    require(str(UUID(uid)) == uid, "invalid kube-system UID")
    return {"cluster": args.name, "context": ctx, "nodes": nodes, "kube_system_uid": uid,
            "kubeconfig_sha256": sha256(config)}


def manage(args, directory):
    config = args.state / "kubeconfig"
    record = args.state / "identity.json"
    if record.exists():
        saved = json.loads(record.read_text())
        require(saved["cluster"] == args.name, "cluster name differs from the identity record")
        current_nodes = node_ids(args.name)
        require(current_nodes, "registered cluster is absent; recover it or use fresh state after deliberate teardown")
        require(saved["nodes"] == current_nodes, "retained Docker node identity changed")
        require(saved["kubeconfig_sha256"] == sha256(config), "retained kubeconfig changed")
        observed = identity(args, config)
        require(saved == observed, "retained Kubernetes cluster identity changed")
        result = "resumed"
        if args.action == "delete":
            run(args.kind, "delete", "cluster", "--kubeconfig", config, "--name", args.name)
            require(not node_ids(args.name), "dedicated kind containers still exist")
            result = "deleted"
    else:
        require(args.action == "setup", "no identity record for deletion")
        require(not any(args.state.iterdir()), "state directory contains unregistered files")
        require(not node_ids(args.name), "cluster name already exists without a matching state record")
        run(args.kind, "create", "cluster", "--name", args.name, "--kubeconfig", config, "--config", CONFIG,
            "--image", NODE, "--wait", "180s")
        observed = identity(args, config)
        pending = record.with_suffix(".pending")
        with pending.open("x") as stream:
            json.dump(observed, stream)
            stream.flush()
            os.fsync(stream.fileno())
        pending.replace(record)
        os.fsync(directory)
        result = "created"
    if result != "deleted":
        run(args.kubectl, "--kubeconfig", config, "--context", observed["context"], "wait", "node", "--all",
            "--for=condition=Ready", "--timeout=120s")
    return {key: observed[key] for key in ("cluster", "context", "kube_system_uid")} | {"result": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("setup", "delete"))
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--kind", type=Path, required=True)
    parser.add_argument("--kubectl", type=Path, required=True)
    parser.add_argument("--docker-socket", type=Path, default=Path("/var/run/docker.sock"))
    args = parser.parse_args()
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
