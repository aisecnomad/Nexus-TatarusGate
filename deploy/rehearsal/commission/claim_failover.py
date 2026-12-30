"""One governed read with each commissioned WAL replica paused, then restored.

The clients pool connections. Removing a Service endpoint would leave existing
connections usable. Pause the exact containerd task inside the disposable kind
node, leaving the Pod, credentials and volume intact. The read counts are a
diagnostic only. They cannot establish the paired RC-10 latency budget.
"""

import json
import os
import re
import stat
import subprocess

import qualify_kind as diagnostic

commission = diagnostic.commission

# The kernel can complete a TCP handshake even while the WAL process is
# stopped. Ask for the first server handshake record, without sending an
# identity or application data. Only a response timeout *after* the client
# hello counts as unresponsive. DNS, connect and protocol errors fail the run.
# The probe runs in the audit Pod's credential-free reader container.
TLS_PROBE = """
import socket, ssl, sys
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.set_alpn_protocols(["http/1.1"])
outgoing = ssl.MemoryBIO()
session = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=sys.argv[1])
try:
    session.do_handshake()
except ssl.SSLWantReadError:
    pass
with socket.create_connection((sys.argv[1], 8443), timeout=3) as sock:
    sock.sendall(outgoing.read())
    try:
        first = sock.recv(1)
    except TimeoutError:
        print("timeout")
    else:
        if first != bytes([22]):
            sys.exit(1)
        print("handshake")
"""


def _require(condition):
    if not condition:
        raise ValueError("inconsistent failover observation")


def _output(*command, limit=1 << 20):
    code, raw = commission.bounded_output(command, limit, 15)
    _require(code == 0 and len(raw) <= limit)
    return raw


def _nodes(kube, fixture):
    """Accept only this driver's private configuration and three running kind nodes."""
    parent = fixture.parent
    private = parent.parent if parent.name == "read" else parent
    prefix = "tatarus-kind-read-" if private != parent else "tatarus-kind-diagnostic-"
    _require(fixture.is_absolute() and fixture.resolve() == fixture and fixture.name == "fixture"
             and re.fullmatch(prefix + "[a-z0-9_]{8}", private.name))
    for path in {private, parent, fixture, parent / "kubeconfig"}:
        info = path.lstat()
        _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
        _require(stat.S_ISREG(info.st_mode) if path.name == "kubeconfig" else stat.S_ISDIR(info.st_mode))
    _require(isinstance(kube, list) and len(kube) == 7 and isinstance(kube[4], str)
             and re.fullmatch("kind-tg-read-[0-9a-f]{16}", kube[4])
             and kube == diagnostic.cluster_kube(fixture.parent / "kubeconfig", kube[4]))
    name = kube[4].removeprefix("kind-")
    raw = _output("docker", "ps", "--no-trunc", "--filter", f"label=io.x-k8s.kind.cluster={name}",
                  "--format", "{{.Names}} {{.ID}}", limit=4096)
    rows = raw.decode("ascii").splitlines()
    nodes = dict(line.split() for line in rows)
    _require(len(rows) == 3 and len(set(nodes.values())) == 3 and
             nodes.keys() == {f"{name}-{part}" for part in ("control-plane", "worker", "worker2")} and
             all(commission.HEX64.fullmatch(v) for v in nodes.values()))
    return nodes


def _target(ns, nodes, uids, role):
    """Pin both Docker and CRI identities before addressing a task by its full ID."""
    _require(role in commission.WALS)
    name = commission.stateful_pod_name(role)
    pod = commission.strict_json(_output(*ns, "get", "pod", name, "-o", "json"))
    meta = pod["metadata"]
    _require(meta["name"] == name and meta["namespace"] == commission.NAMESPACE
             and meta["uid"] == uids[name] and not meta.get("deletionTimestamp")
             and meta["labels"]["app.kubernetes.io/component"] == "wal"
             and meta["labels"]["tatarusgate.io/replica"] == role[-1])
    spec, = pod["spec"]["containers"]
    _require(spec["name"] == "wal" and spec["command"] == ["/usr/local/bin/tatarus-wald"])
    node = nodes[pod["spec"]["nodeName"]]
    container, = pod["status"]["containerStatuses"]
    match = re.fullmatch("containerd://([0-9a-f]{64})", container["containerID"])
    _require(match and container["name"] == "wal" and container["ready"] is True
             and "running" in container["state"] and container["restartCount"] == 0)
    task = match[1]
    info = commission.strict_json(_output("docker", "exec", node, "crictl", "inspect", task))["status"]
    labels = info["labels"]
    _require(info["id"] == task and info["metadata"]["name"] == "wal" and info["state"] == "CONTAINER_RUNNING"
             and labels["io.kubernetes.pod.uid"] == uids[name]
             and labels["io.kubernetes.pod.name"] == name
             and labels["io.kubernetes.pod.namespace"] == commission.NAMESPACE)
    return node, task


def _tasks(node, *args):
    return _output("docker", "exec", node, "ctr", "--namespace", "k8s.io", "--timeout", "10s", "tasks", *args)


def _state(target):
    node, task = target
    rows = _tasks(node, "list").decode("ascii").splitlines()
    row, = [fields for fields in map(str.split, rows) if fields[:1] == [task]]
    _require(len(row) == 3 and row[1].isdecimal() and int(row[1]) > 0)
    return row[2]


def _check(ns, role, target, paused):
    """Corroborate task state with a new connection through the Service."""
    _require(_state(target) == ("PAUSED" if paused else "RUNNING"))
    response = _output(*commission.observer_kube(ns), "exec", commission.AUDITOR, "-c", "reader", "--",
                       "python3", "-I", "-B", "-c", TLS_PROBE, commission.service_host(role), limit=128)
    _require(response == (b"timeout\n" if paused else b"handshake\n"))


def _read(kube, fixture, uids, digest):
    try:
        payload, _ = diagnostic.commissioned_client(kube, fixture, uids, "--record-body-sha256", digest)
    except subprocess.TimeoutExpired:
        return False
    return isinstance(payload, dict) and diagnostic.read_succeeded(commission.read_observation(payload))


def run(kube, fixture, uids):
    """Suppress raw process errors and keep only counted, verified results."""
    stage = "disposable kind nodes"
    try:
        nodes = _nodes(kube, fixture)
        ns = diagnostic.namespaced(kube)
        seed = json.loads(diagnostic.read_bounded(fixture / "records.json", 1 << 20))
        digest = diagnostic.sha256_bytes(seed[0]["body"].encode())
        stage = "WAL Pod and CRI identities"
        targets = {role: _target(ns, nodes, uids, role) for role in commission.WALS}
        _require({node for node, _ in targets.values()} == set(nodes.values()))
        _require(len({task for _, task in targets.values()}) == len(targets))
        stage = "initial TLS response"
        for role, target in targets.items():
            _check(ns, role, target, False)
        served = recovered = 0
        for role, target in targets.items():
            node, task = target
            stage = "task identity before pause"
            _require(target == _target(ns, nodes, uids, role) and _state(target) == "RUNNING")
            paused_or_ambiguous = True
            try:
                stage = "pause"
                try:
                    _tasks(node, "pause", task)
                except subprocess.TimeoutExpired:
                    raise
                except Exception:
                    paused_or_ambiguous = _state(target) != "RUNNING"
                    raise
                stage = "paused service"
                _check(ns, role, target, True)
                _require(all(_state(other) == "RUNNING" for other in targets.values() if other != target))
                stage = "read during pause"
                served += _read(kube, fixture, uids, digest)
                _require(all(_state(other) == "RUNNING" for other in targets.values() if other != target))
                _check(ns, role, target, True)
            finally:
                # A timed-out or ambiguous pause can have taken effect. Always
                # attempt to resume unless pause failed synchronously and CRI
                # confirms the task is still RUNNING.
                if paused_or_ambiguous:
                    previous, stage = stage, "resume"
                    _tasks(node, "resume", task)
                    stage = previous
            stage = "restored service"
            _check(ns, role, target, False)
            _require(target == _target(ns, nodes, uids, role))
            stage = "read after resume"
            recovered += _read(kube, fixture, uids, digest)
        return {"scope": "single-wal-pause", "replicas_exercised": len(targets),
                "reads_during_pause": served, "reads_after_resume": recovered}
    except (OSError, subprocess.SubprocessError, KeyError, IndexError, TypeError, ValueError, RuntimeError):
        pass
    raise RuntimeError(f"WAL failover diagnostic failed during {stage}")
