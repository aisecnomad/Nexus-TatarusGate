#!/usr/bin/env python3
"""Run authenticated read diagnostics on the commissioned three-node kind cluster.

All ten qualification claims remain open. The only public outputs are the
commissioned receipt and the diagnostic report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
import kind_read as commission  # noqa: E402

PROFILE = "test-environment"
ENVIRONMENT = "kind-test-environment"


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_bounded(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(f"{path.name} is not a regular file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds {limit} bytes")
    return data


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def cluster_kube(kubeconfig, context):
    return [
        "kubectl",
        "--kubeconfig",
        str(kubeconfig),
        "--context",
        context,
        "--request-timeout",
        "30s",
    ]


def namespaced(kube):
    return [*kube, "--namespace", commission.NAMESPACE]


def save_inventory(kube, proofs, candidate):
    nodes = commission.output(*kube, "get", "nodes", "-o", "json")
    pods = commission.output(*namespaced(kube), "get", "pods", "-o", "json")
    (proofs / "cluster.nodes").write_bytes(nodes)
    (proofs / "cluster.pods").write_bytes(pods)
    record = {
        "schema": "tatarus.cluster-record.v1",
        "candidate": candidate,
        "scope": "measured",
        "profile": PROFILE,
        "nodes_sha256": sha256_bytes(nodes),
        "pods_sha256": sha256_bytes(pods),
    }
    write_json(proofs / "cluster", record)
    checked = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(REPO / "tools/traceability/cluster_record.py"),
            "--profile",
            PROFILE,
            "--nodes",
            str(proofs / "cluster.nodes"),
            "--pods",
            str(proofs / "cluster.pods"),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    return {"accepted": checked.returncode == 0}


def smoke(kube, fixture, logical_uids, body_sha256):
    """Use the commissioned MCP client and retain only its typed observation."""
    issued = json.loads(read_bounded(fixture / "pod-uids.json", 1 << 20))
    uid = logical_uids[commission.CHECKER]
    if issued[commission.CHECKER] != uid:
        raise RuntimeError("smoke client changed since identity issuance")
    script = (HERE / "read_smoke.py").read_bytes()
    command = [
        *namespaced(kube), "exec", "-i", commission.CHECKER, "--",
        "python3", "-I", "-B", "-",
        "--secrets", "/identities",
        "--token-host", commission.RELEASE + "-tokend",
        "--gateway-host", commission.RELEASE + "-gateway",
        "--pod-uid", uid,
        "--record", "sample-1",
        "--record-body-sha256", body_sha256,
    ]
    started = time.monotonic_ns()
    result = subprocess.run(
        command, input=script, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=45, check=False
    )
    elapsed = time.monotonic_ns() - started
    try:
        observation = commission.read_observation(json.loads(result.stdout))
    except (ValueError, RecursionError):
        observation = commission.read_observation({})
    return {
        "ok": (
            result.returncode == 0
            and observation["root_status"] == 200
            and observation["gateway_status"] == 200
            and observation["record_id_matched"] is True
            and observation["record_content_matched"] is True
        ),
        "elapsed_ns": elapsed,
        "observation": observation,
    }


def start_probe(kube, name, component, image):
    """Test TCP reachability without mounting the caller's identities."""
    command = namespaced(kube)
    spec = commission.component_probe_pod(name, component, image)
    commission.checked(
        *command, "create", "-f", "-", input=json.dumps(spec).encode(), stdout=subprocess.DEVNULL
    )
    commission.checked(
        *command, "--request-timeout=65s", "wait", "--for=jsonpath={.status.phase}=Running",
        f"pod/{name}", "--timeout=60s", stdout=subprocess.DEVNULL, timeout=70,
    )


def delete_probe(kube, name):
    commission.checked(
        *namespaced(kube), "--request-timeout=80s", "delete", "pod", name,
        "--ignore-not-found", "--wait=true", stdout=subprocess.DEVNULL, timeout=90,
    )


OPEN_CLAIMS = {
    "RC-1": "No approved annotation, credential replay or backend arrival evidence.",
    "RC-2": "No floor-denial or evaluation-error exercise.",
    "RC-3": "No complete delegation or binding observations at each hop.",
    "RC-4": "No task grant or approval ceremony on the read fixture.",
    "RC-5": "No operation and request binding across all dispatch stages.",
    "RC-6": "Read samples do not measure durable revocation or disconnected gateways.",
    "RC-7": "No recovery exercise for an unrecorded write outcome.",
    "RC-8": "No weaker publication probes against the installed floor.",
    "RC-9": "No reconciliation of deployed WAL records and receipts.",
    "RC-10": "No paired baseline, fixed budgets or dependency-failure arms.",
}

STORE_LIMIT = 16 * 1024 * 1024
CLAIM_CLIENT = r'''
import hashlib, http.client, json, ssl, sys, time
from pathlib import Path
TOKEN_SERVICE = "spiffe://drill.example/ns/tatarus-system/sa/token-service"
GATEWAY = "spiffe://drill.example/ns/gateway/sa/envoy"

def exchange(host, port, identity, peer, path, body=None, headers=None, timeout=8):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(str(identity / "ca.crt"))
    context.load_cert_chain(str(identity / "tls.crt"), str(identity / "tls.key"))
    context.check_hostname = False
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=timeout)
    try:
        connection.connect()
        names = connection.sock.getpeercert().get("subjectAltName", ())
        if peer and [value for kind, value in names if kind == "URI"] != [peer]:
            raise ValueError("unexpected workload identity")
        content = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        connection.request("POST", path, content, {"content-type": "application/json", **(headers or {})})
        response = connection.getresponse()
        raw = response.read(262145)
        return response.status, raw
    finally:
        connection.close()

def root_token(secrets, token_host, pod_uid):
    edge, agent = secrets / "edge", secrets / "agent"
    thumb = hashlib.sha256(ssl.PEM_cert_to_DER_cert((agent / "tls.crt").read_text())).hexdigest()
    body = {
        "client_id": "edge-web", "sub": "spiffe://drill.example/ns/finance/sa/scheduler",
        "session_ends_at": time.time_ns() // 1_000_000 + 900_000,
        "entry_agent": "refund-agent", "audience": "refund-agent", "agent_pod_uid": pod_uid,
        "agent_cnf": {"x5t_s256": thumb}, "scope": ["a2a:invoke"], "requested_hops": 2,
    }
    status, raw = exchange(token_host, 8443, edge, TOKEN_SERVICE, "/v1/token/root", body)
    payload = json.loads(raw)
    if status != 200:
        print(json.dumps({"root_status": status}))
        raise SystemExit(1)
    return payload["access_token"], agent

action, token_host, pod_uid, target = sys.argv[1:5]
secrets = Path("/identities")
token, agent = root_token(secrets, token_host, pod_uid)
if action == "annotate":
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "annotate_record",
                       "arguments": {"record_id": "sample-1", "note": "qualify", "idempotency_key": "qualify-1"}}}
    try:
        status, raw = exchange(target, 8443, agent, GATEWAY, "/mcp", call,
                               {"authorization": "Bearer " + token, "host": "records.internal"})
        payload = json.loads(raw) if raw[:1] == b"{" else {}
        print(json.dumps({"status": status, "reason": payload.get("reason")}))
    except Exception as error:
        print(json.dumps({"status": None, "error": type(error).__name__}))
elif action == "direct":
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_record", "arguments": {"record_id": "sample-1"}}}
    try:
        status, raw = exchange(target, 8443, agent, None, "/mcp", call,
                               {"authorization": "Bearer " + token}, timeout=4)
        print(json.dumps({"reached": True, "status": status}))
    except Exception as error:
        print(json.dumps({"reached": False, "error": type(error).__name__}))
else:
    raise SystemExit("unknown action")
'''


def read_succeeded(observation):
    return (
        observation["root_status"] == 200
        and observation["gateway_status"] == 200
        and observation["record_id_matched"] is True
        and observation["record_content_matched"] is True
    )


def read_receipt(receipt, revision, manifest_sha, chart_sha):
    """Export only bounded fields. Pod identities and private inputs stay local."""
    read = commission.read_observation(receipt["read"])
    isolation = {
        key: receipt["network_isolation"].get(key) is True
        for key in (
            "caller_to_gateway_8443_allowed",
            "caller_to_connector_8443_denied",
            "gateway_to_connector_8443_allowed",
            "connector_to_every_other_service_denied",
        )
    }
    return {
        "scope": "diagnostic",
        "profile": PROFILE,
        "source_commit": revision,
        "distribution_sha256": manifest_sha,
        "chart_sha256": chart_sha,
        "success": receipt.get("success") is True and read_succeeded(read) and all(isolation.values()),
        "read": read,
        "network_isolation": isolation,
        "release_authorized": False,
    }


def check_connectivity(kube, pods, image):
    """Confirm a live connector with the gateway labels before and after the denied path."""
    probe = commission.GATEWAY_PROBE
    target = pods[commission.stateful_pod_name("connector")]["status"]["podIP"]
    try:
        start_probe(kube, probe, "gateway", image)
        states = [
            commission.tcp_probe(namespaced(kube), caller, target, 8443)
            for caller in (probe, commission.CHECKER, probe)
        ]
        if states != ["open", "timeout", "open"]:
            raise RuntimeError("connector isolation diagnostic failed")
    finally:
        delete_probe(kube, probe)


def read_samples(kube, fixture, uids, minutes):
    """Time one immediate smoke read and one after each requested minute."""
    if not 0 <= minutes <= 60:
        raise ValueError("sample minutes must be between 0 and 60")
    seed = json.loads(read_bounded(fixture / "records.json", 1 << 20))
    body_sha = sha256_bytes(seed[0]["body"].encode())
    samples = []
    start = time.monotonic_ns()
    minute_ns = 60_000_000_000
    for index in range(minutes + 1):
        due = start + index * minute_ns
        remaining = due - time.monotonic_ns()
        if remaining > 0:
            time.sleep(remaining / 1_000_000_000)
        observed = time.monotonic_ns()
        if observed >= due + minute_ns:
            raise RuntimeError("missed a scheduled diagnostic read")
        sample = smoke(kube, fixture, uids, body_sha)
        read = commission.read_observation(sample["observation"])
        if sample["ok"] is not True or not read_succeeded(read):
            raise RuntimeError("commissioned read diagnostic failed")
        # This includes kubectl exec, session setup and the read. It does not
        # measure gateway overhead or record any revocation commit.
        samples.append({"offset_ns": observed - start, "kubectl_exec_ns": sample["elapsed_ns"],
                        "read": read})
    return samples


def parse_store(raw):
    if len(raw) < 33 or len(raw) > STORE_LIMIT:
        raise ValueError("backend snapshot size is outside the store bound")
    checksum, payload = raw[:32], raw[32:]
    if hashlib.sha256(payload).digest() != checksum:
        raise ValueError("backend snapshot checksum mismatch")
    state = json.loads(payload.decode("utf-8"))
    if set(state) != {"records", "journal", "next_note"}:
        raise ValueError("backend snapshot fields differ from the store schema")
    return {"journal_entries": len(state["journal"]), "records": len(state["records"])}


def copy_backend_store(cluster, destination):
    nodes = commission.output("kind", "get", "nodes", "--name", cluster).decode().split()
    found = []
    for node in nodes:
        listing = subprocess.run(
            ["docker", "exec", node, "find", "/var/lib/kubelet/pods", "-name", "records.v1"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=False,
        )
        if listing.returncode == 0:
            found.extend((node, line) for line in listing.stdout.decode().splitlines() if line.endswith("/records.v1"))
    if len(found) != 1:
        raise RuntimeError("expected one backend snapshot")
    node, remote = found[0]
    commission.checked("docker", "cp", f"{node}:{remote}", str(destination), stdout=subprocess.DEVNULL, timeout=30)
    return parse_store(read_bounded(destination, STORE_LIMIT))


def run_claim_client(kube, action, pod_uid, target):
    result = subprocess.run(
        [*namespaced(kube), "exec", "-i", commission.CHECKER, "--", "python3", "-I", "-B", "-",
         action, commission.RELEASE + "-tokend", pod_uid, target],
        input=CLAIM_CLIENT.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=45, check=False,
    )
    try:
        payload = json.loads(result.stdout.decode("utf-8"))
    except ValueError:
        payload = {"unparsed": True}
    return {key: payload[key] for key in payload if key in ("status", "reason", "reached", "error", "root_status")}


def attempt_kill(kube):
    result = subprocess.run(
        [*namespaced(kube), "exec", commission.stateful_pod_name("revocation"), "--",
         "/usr/local/bin/tatarusctl", "kill", "--dir", "/var/lib/tatarus/private/operator",
         "--cluster", "local-drill", "--key", "/run/tatarus/config/entry.pub",
         "--tenant", "finance", "--kind", "logical-agent", "--value", "refund-agent",
         "--owner", "qualify", "--reason-code", "drill"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False,
    )
    return {"accepted": result.returncode == 0}


def claim_results(observations):
    claims = {name: {"status": "open", "reason": reason} for name, reason in OPEN_CLAIMS.items()}
    annotation = observations.get("annotation", {})
    journal_before = observations.get("backend_before", {}).get("journal_entries")
    journal_after = observations.get("backend_after_annotation", {}).get("journal_entries")
    if annotation.get("status") != 200 or journal_after == journal_before:
        claims["RC-1"] = {
            "status": "failed",
            "reason": "connector annotation did not arrive at the backend journal",
        }
    if observations.get("direct_with_credential", {}).get("reached") is True:
        claims["RC-1"] = {
            "status": "failed",
            "reason": "a caller-position request with a captured credential reached the connector",
        }
    kill = observations.get("kill", {})
    after = observations.get("read_after_kill", {})
    if kill.get("accepted") is True and after.get("ok") is True:
        claims["RC-6"] = {"status": "failed", "reason": "a read still succeeded after the durable kill"}
    elif kill.get("accepted") is not True:
        claims["RC-6"] = {"status": "open", "reason": "the durable kill was not accepted, so the revocation window was not measured"}
    restart = observations.get("read_after_restart", {})
    if restart.get("ok") is not True:
        claims["RC-7"] = {"status": "failed", "reason": "the commissioned read failed after the connector restart"}
    return claims


def exercise_claims(kube, cluster, fixture, uids, private):
    observations = {}
    try:
        observations["backend_before"] = copy_backend_store(cluster, private / "backend-before.records.v1")
        observations["annotation"] = run_claim_client(
            kube, "annotate", uids[commission.CHECKER], commission.RELEASE + "-gateway"
        )
        observations["backend_after_annotation"] = copy_backend_store(
            cluster, private / "backend-after-annotation.records.v1"
        )
        observations["direct_with_credential"] = run_claim_client(
            kube, "direct", uids[commission.CHECKER], commission.RELEASE + "-connector"
        )
        observations["kill"] = attempt_kill(kube)
        seed = json.loads(read_bounded(fixture / "records.json", 1 << 20))
        observations["read_after_kill"] = smoke(
            kube, fixture, uids, sha256_bytes(seed[0]["body"].encode())
        )
        observations["read_after_kill"] = {
            "ok": observations["read_after_kill"]["ok"],
            "gateway_status": observations["read_after_kill"]["observation"]["gateway_status"],
        }
        subprocess.run(
            [*namespaced(kube), "delete", "pod", commission.stateful_pod_name("connector"), "--wait=true"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False,
        )
        commission.wait_ready(namespaced(kube), [commission.stateful_pod_name("connector")])
        observations["backend_after_restart"] = copy_backend_store(
            cluster, private / "backend-after-restart.records.v1"
        )
        restarted = smoke(kube, fixture, uids, sha256_bytes(seed[0]["body"].encode()))
        observations["read_after_restart"] = {
            "ok": restarted["ok"],
            "gateway_status": restarted["observation"]["gateway_status"],
        }
    except Exception as error:
        observations["exercise_error"] = type(error).__name__
    return observations


def exercise(kube, fixture, images, receipt, private, settings_path, minutes, cluster=None):
    ns = namespaced(kube)
    uids = json.loads(read_bounded(fixture / "pod-uids.json", 1 << 20))
    observed, gateway = commission.observed_identities(ns)
    if observed != uids:
        raise RuntimeError("commissioned Pod identities changed")
    pods = commission.snapshot(ns)
    commission.verified_pods(pods, uids, gateway, images)
    commission.service_ports(ns, pods, gateway)

    # Bind the temporary inventory check to this installation. The distribution
    # alone identifies neither the selected chart settings nor the running Pods.
    deployment = {
        "distribution_sha256": receipt["distribution_sha256"],
        "chart_sha256": receipt["chart_sha256"],
        "values_sha256": commission.digest(settings_path),
        "pod_uids_sha256": commission.digest(fixture / "pod-uids.json"),
    }
    candidate = {
        "commit": receipt["source_commit"],
        "deployment_sha256": sha256_bytes(json.dumps(deployment, sort_keys=True).encode()),
        "environment": ENVIRONMENT,
    }
    if save_inventory(kube, private, candidate)["accepted"] is not True:
        raise RuntimeError("cluster inventory diagnostic failed")
    check_connectivity(kube, pods, images["client"])
    samples = read_samples(kube, fixture, uids, minutes)
    observations = exercise_claims(kube, cluster, fixture, uids, private) if cluster else {}
    final = commission.snapshot(ns)
    commission.verified_pods(final, uids, gateway, images)
    commission.service_ports(ns, final, gateway)
    claims = claim_results(observations) if observations else {
        name: {"status": "open", "reason": reason} for name, reason in OPEN_CLAIMS.items()
    }
    return {
        "schema": "tatarus.test-environment-diagnostic.v1",
        "scope": "diagnostic",
        "profile": PROFILE,
        "candidate": candidate,
        "cluster_inventory_checked": True,
        "connector_isolation_checked": True,
        "read_samples": samples,
        "observations": {
            key: observations[key]
            for key in observations
            if key != "exercise_error"
        },
        "claims": claims,
        "accepted_claims": 0,
        "release_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser(description="Run read-only kind diagnostics. No qualification is recorded.")
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sample-minutes", type=int, default=0,
                        help="additional minutes of smoke reads, from 0 to 60")
    args = parser.parse_args()
    if not 0 <= args.sample_minutes <= 60:
        parser.error("--sample-minutes must be between 0 and 60")
    os.umask(0o077)
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    revision = commission.output("git", "-C", str(REPO), "rev-parse", "--verify", "HEAD").decode().strip()
    if commission.output("git", "-C", str(REPO), "status", "--porcelain"):
        raise ValueError("run the diagnostic from a clean source revision")
    args.output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="tatarus-kind-diagnostic-") as temporary:
        private = Path(temporary)
        chart, archive, service, manifest_sha = commission.packaged(
            args.distribution.resolve(), revision, stage=private
        )
        images = {
            "services": service,
            "envoy": commission.public_image(commission.ENVOY),
            "client": commission.public_image(commission.CLIENT),
        }
        fixture = private / "fixture"
        fixture.mkdir(mode=0o700)
        commission.fixtures("generate", fixture, service, images["client"])
        roots = (fixture / "trust-root-sha256.txt").read_text(encoding="utf-8").strip()
        wal_access = (fixture / "wal-access-sha256.txt").read_text(encoding="utf-8").strip()
        settings = commission.values(service, images["envoy"], roots, wal_access)
        values_path = private / "values.json"
        values_path.write_text(json.dumps(settings), encoding="utf-8")
        with commission.new_cluster(private) as (name, kubeconfig, calico_lock):
            commission.import_images(name, archive, images)
            context = "kind-" + name
            kube = cluster_kube(kubeconfig, context)
            ns = namespaced(kube)
            commission.checked(*ns, "create", "namespace", commission.NAMESPACE)
            # Commission this exact Pod once. Replacing it would invalidate
            # the UID embedded in its short-lived credentials.
            checker = commission.checker(images["client"])
            checker["spec"]["containers"][0]["command"] = [
                "python3", "-I", "-B", "-c", "import time; time.sleep(10800)"
            ]
            commission.checked(*ns, "create", "-f", "-", input=json.dumps(checker).encode())
            commission.checked(
                os.environ.get("HELM", "helm"), "install", commission.RELEASE, chart,
                "--kubeconfig", kubeconfig, "--kube-context", context,
                "--namespace", commission.NAMESPACE, "-f", values_path,
                "--wait=hookOnly", "--timeout=2m",
            )
            result = commission.commission(ns, fixture, images, calico_lock)
            receipt = read_receipt(result, revision, manifest_sha, commission.digest(chart))
            write_json(args.output / "commissioned-read.json", receipt)
            if not receipt["success"]:
                raise SystemExit("the commissioned read diagnostic failed")
            report = exercise(
                kube, fixture, images, receipt, private, values_path, args.sample_minutes, name
            )
    # A failed diagnostic or cleanup never leaves a successful run report.
    write_json(args.output / "run-report.json", report)
    failed = sum(claim["status"] == "failed" for claim in report["claims"].values())
    opened = sum(claim["status"] == "open" for claim in report["claims"].values())
    print(f"Read diagnostics finished. Claims failed: {failed}. Claims still open: {opened}.")


if __name__ == "__main__":
    main()
