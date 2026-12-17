"""Verify revocation delivery across two disposable Kubernetes workers."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from local_drill import child_process, json_events, run_cli
from revocation_latency import OBSERVATION_NS, classify, collect, matches_head


NAMESPACE = "tatarus-revocation-drill"
PODS = {"authority": "edge", "reader-0": "edge", "reader-1": "backend"}
READERS = ("reader-0", "reader-1")
PORT = 9443
RUNTIME = "/state/run"
CLI = "/opt/tatarusctl"
CLUSTER = "local-drill"
INSTALL_PRIVATE_FILES = """
import base64, json, os, pathlib, sys
root = pathlib.Path('/state/run')
root.mkdir(mode=0o700)
for name, data in json.load(sys.stdin).items():
    if pathlib.Path(name).name != name or name in ('', '.', '..'):
        raise ValueError('invalid fixture filename')
    with os.fdopen(os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as output:
        output.write(base64.b64decode(data, validate=True))
"""


def render_pod(name, worker, image):
    role = "authority" if name == "authority" else "reader"
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": NAMESPACE,
                     "labels": {"tatarusgate.io/revocation-drill-role": role}},
        "spec": {
            "automountServiceAccountToken": False, "enableServiceLinks": False,
            "restartPolicy": "Never", "activeDeadlineSeconds": 300,
            "nodeSelector": {"tatarusgate.io/baseline-worker": worker},
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": role, "image": image, "imagePullPolicy": "Never",
                "command": ["python", "-IBc", "from threading import Event; Event().wait()"],
                "env": [{"name": "TOKIO_WORKER_THREADS", "value": "2"}],
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]}},
                "resources": {"requests": {"cpu": "50m", "memory": "32Mi"},
                              "limits": {"memory": "256Mi"}},
                "volumeMounts": [{"name": "state", "mountPath": "/state"}],
            }],
            "volumes": [{"name": "state", "emptyDir": {"medium": "Memory", "sizeLimit": "32Mi"}}],
        },
    }


def run(command, *, stdin=None, timeout=15):
    return subprocess.run(command, input=stdin, check=True, stdout=subprocess.PIPE,
                          text=True, timeout=timeout).stdout


def install_material(kubectl, name, config_path, address, root):
    config = json.loads(config_path.read_text(encoding="utf-8"))
    files = {}
    for part, path in config["identity"].items():
        source = Path(path)
        files[source.name] = source.read_bytes()
        config["identity"][part] = f"{RUNTIME}/{source.name}"
    files["entry.pub"] = (root / "entry.pub").read_bytes()
    files["freshness.pub"] = (root / "freshness.pub").read_bytes()
    if name == "authority":
        config["bind"] = f"0.0.0.0:{PORT}"
        for field in ("trust_roots", "reader_policy"):
            source = Path(config[field])
            files[source.name] = source.read_bytes()
            config[field] = f"{RUNTIME}/{source.name}"
        for key in ("entry.key", "freshness.key"):
            files[key] = (root / key).read_bytes()
    else:
        config["host"] = address
    files["network.json"] = json.dumps(config).encode()
    encoded = {name: base64.b64encode(data).decode("ascii") for name, data in files.items()}
    run([*kubectl, "exec", "-i", name, "--", "python", "-IBc", INSTALL_PRIVATE_FILES],
        stdin=json.dumps(encoded))


def prepare(kubectl, image, binary, issuer, root):
    network = Path(__file__).with_name("network.yaml")
    run([*kubectl, "apply", "-f", "-"], stdin=network.read_text(encoding="utf-8"))
    resources = {"apiVersion": "v1", "kind": "List",
                 "items": [render_pod(name, worker, image) for name, worker in PODS.items()]}
    run([*kubectl, "apply", "-f", "-"], stdin=json.dumps(resources))
    pods = [f"pod/{name}" for name in PODS]
    run([*kubectl, "wait", "--for=condition=Ready", "--timeout=90s", *pods], timeout=100)
    deployed = {item["metadata"]["name"]: item for item in json.loads(
        run([*kubectl, "get", *pods, "-o", "json"])
    )["items"]}
    placement = {name: deployed[name]["spec"]["nodeName"] for name in PODS}
    if len({placement[reader] for reader in READERS}) != len(READERS):
        raise RuntimeError("both readers must run on different Kubernetes workers")

    uids = root / "pod-uids.json"
    uids.write_text(json.dumps([deployed[name]["metadata"]["uid"] for name in PODS]), encoding="utf-8")
    run_cli(issuer, root, PORT, len(READERS), uids)
    for key in ("entry", "freshness"):
        run_cli(binary, "init-key", "--secret", root / f"{key}.key", "--public", root / f"{key}.pub")
    with open(binary, "rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    clock = os.readlink("/proc/self/ns/time")
    address = deployed["authority"]["status"]["podIP"]
    for name in PODS:
        info = run([*kubectl, "exec", name, "--", "python", "-IBc",
                    "import hashlib, os; print(os.readlink('/proc/self/ns/time')); "
                    "print(hashlib.file_digest(open('/opt/tatarusctl', 'rb'), 'sha256').hexdigest())"])
        if info.splitlines() != [clock, digest]:
            raise RuntimeError("a pod uses a different monotonic clock or executable")
        config_path = root / ("server.json" if name == "authority" else f"{name}.json")
        install_material(kubectl, name, config_path, address, root)
    return placement, digest


def drill(kubectl):
    # The authority admits a kill that names a real transaction identifier.
    selector = ["--tenant", "drill", "--kind", "transaction", "--value", f"del-{uuid.uuid4()}"]
    local = ["--dir", RUNTIME, "--cluster", CLUSTER]
    route = ["--network-config", f"{RUNTIME}/network.json"]
    journal = f"{RUNTIME}/journal"
    entry_pin = f"{RUNTIME}/entry.pub"
    freshness_pin = f"{RUNTIME}/freshness.pub"
    authority_exec = [*kubectl, "exec", "authority", "--", CLI]
    run([*authority_exec, "init-journal", "--journal", journal])
    with ExitStack() as stack:
        authority = stack.enter_context(child_process(
            authority_exec[0], *authority_exec[1:], "serve", *local, *route,
            "--journal", journal, "--key", f"{RUNTIME}/entry.key",
            "--freshness-key", f"{RUNTIME}/freshness.key", "--drill-timing",
        ))
        commits = json_events(authority)
        watchers = {}
        for name in READERS:
            process = stack.enter_context(child_process(
                kubectl[0], *kubectl[1:], "exec", name, "--", CLI, "watch", *route,
                "--cluster", CLUSTER, "--key", entry_pin, "--freshness-key", freshness_pin,
                *selector, "--drill-timing",
            ))
            watchers[name] = (json_events(process), [])
        ready_by = time.monotonic_ns() + 3 * OBSERVATION_NS
        for events, history in watchers.values():
            collect(events, history, ready_by, "clear")
            if not history or not isinstance(history[-1][1], dict) or history[-1][1]["status"] != "clear":
                raise RuntimeError("a reader did not establish a verified head")
        started = time.monotonic_ns()
        reply = json.loads(run([*authority_exec, "kill", *local, "--key", entry_pin, *selector,
                               "--owner", "cluster-rehearsal", "--reason-code", "kill-drill"]))
        finished = time.monotonic_ns()
        head = {"sequence": reply["body"]["sequence"], "hash": reply["hash"]}
        _, marker = commits.get(timeout=5)
        if not matches_head(head, marker):
            raise RuntimeError("the durable commit does not match the signed acknowledgement")
        committed = marker["monotonic_ns"]
        if type(committed) is not int or not started <= committed <= finished:
            raise RuntimeError("the durable commit timestamp is outside the operator request")
        observations = []
        for name, (events, history) in watchers.items():
            collect(events, history, committed + OBSERVATION_NS, "revoked")
            observations.append({"reader": name, **classify(history, committed, head)})
        return {"head": head, "committed_monotonic_ns": committed, "readers": observations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cluster")
    parser.add_argument("image")
    parser.add_argument("binary")
    parser.add_argument("issuer")
    args = parser.parse_args()
    kubectl = ["docker", "exec", "-i", f"{args.cluster}-control-plane", "kubectl",
               "--kubeconfig=/etc/kubernetes/admin.conf", f"--namespace={NAMESPACE}"]
    with tempfile.TemporaryDirectory(prefix="tatarus-revocation-cluster-") as temporary:
        placement, digest = prepare(kubectl, args.image, args.binary, args.issuer, Path(temporary))
        observed = drill(kubectl)
    print(json.dumps({"schema": "tatarusgate-kind-kill-drill-v1", "shared_monotonic_clock": True,
                      "nodes": placement, "binary_sha256": digest, **observed}), flush=True)
    if any(item["outcome"] != "denied" or item["latency_ns"] >= 1_000_000_000
           for item in observed["readers"]):
        raise SystemExit("a reader missed the same-host Kubernetes drill target")


if __name__ == "__main__":
    main()
