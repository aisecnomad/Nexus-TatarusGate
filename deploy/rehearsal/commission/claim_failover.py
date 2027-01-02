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
import time

import qualify_kind as diagnostic
from read_smoke import LATENCY_ATTEMPTS, LATENCY_CONCURRENCY, LATENCY_SPACING_NS, PAUSED_BATCH_SIZE, TXN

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
try:
    connection = socket.create_connection((sys.argv[1], 8443), timeout=3)
except TimeoutError:
    print("connect-timeout")
    sys.exit(1)
except OSError:
    print("connect-error")
    sys.exit(1)
with connection as sock:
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


def _target(ns, nodes, uids, role, *, restarts=0):
    """Pin both Docker and CRI identities before addressing a task by its full ID."""
    _require(role in (*commission.WALS, "tokend"))
    component, binary = ("tokend", "tatarus-tokend") if role == "tokend" else ("wal", "tatarus-wald")
    name = commission.stateful_pod_name(role)
    pod = commission.strict_json(_output(*ns, "get", "pod", name, "-o", "json"))
    meta = pod["metadata"]
    _require(meta["name"] == name and meta["namespace"] == commission.NAMESPACE
             and meta["uid"] == uids[name] and not meta.get("deletionTimestamp")
             and meta["labels"]["app.kubernetes.io/component"] == component)
    if component == "wal":
        _require(meta["labels"]["tatarusgate.io/replica"] == role[-1])
    spec, = pod["spec"]["containers"]
    _require(spec["name"] == component and spec["command"] == ["/usr/local/bin/" + binary])
    if component == "tokend":
        # With the checked Pod UID these Kubernetes volume bindings are immutable.
        state, = [v for v in pod["spec"]["volumes"] if v["name"] == "state"]
        # A second state mount would expose the claim outside the private subdirectory.
        private = "/var/lib/tatarus/private"
        mount, = [m for m in spec["volumeMounts"] if m["name"] == "state" or m["mountPath"] == private]
        _require(state["persistentVolumeClaim"]["claimName"] and mount["name"] == "state"
                 and mount["mountPath"] == private and mount.get("subPath") == "private" and not mount.get("subPathExpr")
                 and not mount.get("readOnly") and not state["persistentVolumeClaim"].get("readOnly"))
    node = nodes[pod["spec"]["nodeName"]]
    container, = pod["status"]["containerStatuses"]
    match = re.fullmatch("containerd://([0-9a-f]{64})", container["containerID"])
    _require(match and container["name"] == component and container["ready"] is True
             and "running" in container["state"] and type(container["restartCount"]) is int and container["restartCount"] == restarts)
    task = match[1]
    info = commission.strict_json(_output("docker", "exec", node, "crictl", "inspect", task))["status"]
    labels = info["labels"]
    _require(info["id"] == task and info["metadata"]["name"] == component and info["state"] == "CONTAINER_RUNNING"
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


class _ProbeConnectTimeout(RuntimeError):
    """No TCP connection was established, so a TLS stall cannot be inferred."""


class _ProbeConnectError(RuntimeError):
    """A DNS or connection error is also inconclusive."""


def _check(ns, role, target, paused):
    """Corroborate task state with a new connection through the Service."""
    _require(_state(target) == ("PAUSED" if paused else "RUNNING"))
    command = (*commission.observer_kube(ns), "exec", commission.AUDITOR, "-c", "reader", "--",
               "python3", "-I", "-B", "-c", TLS_PROBE, commission.service_host(role))
    code, response = commission.bounded_output(command, 128, 15)
    if code and response == b"connect-timeout\n":
        raise _ProbeConnectTimeout
    if code and response == b"connect-error\n":
        raise _ProbeConnectError
    _require(code == 0 and response == (b"timeout\n" if paused else b"handshake\n"))


def _read(kube, fixture, uids, digest, *options, timeout=45):
    try:
        payload, _ = diagnostic.commissioned_client(kube, fixture, uids, "--record-body-sha256", digest,
                                                    *options, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    if isinstance(payload, dict) and diagnostic.read_succeeded(commission.read_observation(payload)):
        return payload
    return None


def read_latency(kube, fixture, uids, digest, *, paused=False):
    """Only terminal outcomes and their durations can leave the checker."""
    options = ("--paused-batch",) if paused else ()
    payload, _ = diagnostic.commissioned_client(
        kube, fixture, uids, "--record-body-sha256", digest, "--sample-read-latency", *options, timeout=180
    )
    _require(isinstance(payload, dict) and payload.keys() == {"samples"})
    samples = payload["samples"]
    _require(isinstance(samples, list) and len(samples) == (PAUSED_BATCH_SIZE if paused else LATENCY_ATTEMPTS))
    for row in samples:
        _require(isinstance(row, list) and len(row) == 2 and type(row[0]) is int
                 and 0 < row[0] <= 180_000_000_000 and row[1] in ("ok", "failed", "timeout"))
    return samples


def _summary(samples):
    # Take the nearest rank over all outcomes, never a percentile of percentiles.
    _require(len(samples) == LATENCY_ATTEMPTS == 100)
    durations = sorted(row[0] for row in samples)
    return {"samples": samples, "successes": sum(row[1] == "ok" for row in samples),
            "p99_ns": durations[98]}


def run(kube, fixture, uids, *, measure_latency=False):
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
        for role, target in targets.items():
            stage = f"{role} initial TLS response"
            _check(ns, role, target, False)
        measurements = {}
        if measure_latency:
            stage = "healthy read latency"
            measurements["normal"] = _summary(read_latency(kube, fixture, uids, digest))
        # A paused process cannot drain the listener's bounded accept queue.
        # Re-establish identity, reachability and recovery around every batch.
        batches = LATENCY_ATTEMPTS // PAUSED_BATCH_SIZE if measure_latency else 1
        served = recovered = 0
        for role, target in targets.items():
            node, task = target
            samples, during, after = [], [], []
            for batch in range(1, batches + 1):
                probe = f"{role} batch {batch}/{batches}"
                stage = f"{probe} task identity before pause"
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
                    stage = f"{probe} paused TLS probe before reads"
                    _check(ns, role, target, True)
                    stage = f"{probe} other replica states before reads"
                    _require(all(_state(other) == "RUNNING" for other in targets.values() if other != target))
                    stage = f"{probe} read during pause"
                    during.append(_read(kube, fixture, uids, digest) is not None)
                    if measure_latency:
                        stage = f"{probe} read latency during verified pause"
                        samples.extend(read_latency(kube, fixture, uids, digest, paused=True))
                    stage = f"{probe} other replica states after reads"
                    _require(all(_state(other) == "RUNNING" for other in targets.values() if other != target))
                    stage = f"{probe} paused TLS probe after reads"
                    _check(ns, role, target, True)
                finally:
                    # A timed-out or ambiguous pause can have taken effect. Always
                    # attempt to resume unless pause failed synchronously and CRI
                    # confirms the task is still RUNNING.
                    if paused_or_ambiguous:
                        previous, stage = stage, "resume"
                        _tasks(node, "resume", task)
                        stage = previous
                stage = f"{probe} restored service"
                _check(ns, role, target, False)
                stage = f"{probe} restored task identity"
                _require(target == _target(ns, nodes, uids, role))
                stage = f"{probe} read after resume"
                after.append(_read(kube, fixture, uids, digest) is not None)
            # Each replica counts only if every one of its probes succeeded.
            served += all(during)
            recovered += all(after)
            if measure_latency:
                measurements[role] = _summary(samples)
        result = {"scope": "single-wal-pause", "replicas_exercised": len(targets),
                "reads_during_pause": served, "reads_after_resume": recovered}
        if measure_latency:
            result["read_latency"] = {
                "profile": "fresh-root-session-seeded-read", "concurrency": LATENCY_CONCURRENCY,
                "spacing_ns": LATENCY_SPACING_NS, "paused_batches_per_replica": batches,
                "samples_per_pause": PAUSED_BATCH_SIZE,
                "conditions": measurements,
            }
        return result
    except _ProbeConnectTimeout:
        stage += " (TCP connect timed out)"
    except _ProbeConnectError:
        stage += " (DNS or TCP connection failed)"
    except subprocess.TimeoutExpired:
        stage += " (command timed out)"
    except (OSError, subprocess.SubprocessError, KeyError, IndexError, TypeError, ValueError, RuntimeError):
        pass
    raise RuntimeError(f"WAL failover diagnostic failed during {stage}")


def token_service_restart(kube, fixture, uids):
    """Exercise a fresh authorization after one process replacement on its original Pod and disk."""
    nodes = _nodes(kube, fixture)
    ns = diagnostic.namespaced(kube)
    seed = commission.strict_json(diagnostic.read_bounded(fixture / "records.json", 1 << 20))
    digest = diagnostic.sha256_bytes(seed[0]["body"].encode())

    def read_transaction(timeout):
        # This client mode also verifies the RPC envelope. The two authenticated
        # identifiers stay in memory and never enter the receipt or diagnostics.
        payload = _read(kube, fixture, uids, digest, "--report-transaction", timeout=timeout)
        if payload is None:
            return None
        txn = payload.get("txn")
        _require(isinstance(txn, str) and TXN.fullmatch(txn))
        return txn

    node, original = _target(ns, nodes, uids, "tokend")
    old_txn = read_transaction(45)
    _require(old_txn is not None)
    _require(_target(ns, nodes, uids, "tokend") == (node, original))
    # The full CRI ID targets just this verified process. The kubelet owns
    # replacement. Never retry an ambiguous stop or delete the Pod or volume.
    started = time.monotonic_ns()
    try:
        _output("docker", "exec", node, "crictl", "stop", "--timeout", "2", original)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        raise RuntimeError("failed to stop the Token Service container") from None
    deadline = started + 120_000_000_000
    while time.monotonic_ns() < deadline:
        try:
            replacement = _target(ns, nodes, uids, "tokend", restarts=1)
        except (KeyError, TypeError, ValueError):
            # Readiness is reported before application-level recovery.
            time.sleep(1)
            continue
        _require(replacement[0] == node and replacement[1] != original)
        remaining_seconds = (deadline - time.monotonic_ns()) // 1_000_000_000
        if remaining_seconds < 1:
            break
        new_txn = read_transaction(min(45, remaining_seconds))
        if new_txn is not None:
            _require(new_txn != old_txn)
            _require(_target(ns, nodes, uids, "tokend", restarts=1) == replacement)
            elapsed = time.monotonic_ns() - started
            _require(0 < elapsed <= 120_000_000_000)
            return {"same_pod": True, "container_restarts": 1, "fresh_authorized_read": True,
                    "elapsed_until_verified_ns": elapsed}
        time.sleep(1)
    raise RuntimeError("Token Service did not serve a verified fresh read after restart")
