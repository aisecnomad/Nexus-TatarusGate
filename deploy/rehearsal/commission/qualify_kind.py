#!/usr/bin/env python3
"""Exercise Pre-Release 1a claims on the commissioned three-node kind cluster.

This driver deploys the real chart, keeps the cluster for the observation
window, and writes a sanitized run report. It does not invent a passing
capture for a claim the run did not fully observe. It never marks a claim
Shown in a test environment and never writes acceptance.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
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
STORE_LIMIT = 16 * 1024 * 1024


def encode(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode()


def write_json(path, value):
    if isinstance(value, (bytes, bytearray)):
        path.write_bytes(value)
    else:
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


def parse_store(raw):
    if len(raw) < 33 or len(raw) > STORE_LIMIT:
        raise ValueError("backend snapshot size is outside the store bound")
    checksum, payload = raw[:32], raw[32:]
    if hashlib.sha256(payload).digest() != checksum:
        raise ValueError("backend snapshot checksum mismatch")
    state = json.loads(payload.decode("utf-8"))
    if set(state) != {"records", "journal", "next_note"}:
        raise ValueError("backend snapshot fields differ from the store schema")
    if not isinstance(state["records"], dict) or not isinstance(state["journal"], list):
        raise ValueError("backend snapshot records or journal are malformed")
    return {
        "sha256": sha256_bytes(raw),
        "record_ids": sorted(state["records"]),
        "journal_entries": len(state["journal"]),
        "notes": {
            record_id: len(record.get("notes", []))
            for record_id, record in state["records"].items()
        },
    }


def copy_backend_store(cluster, destination):
    """Read records.v1 from the kind node that hosts the backend volume."""
    nodes = commission.output("kind", "get", "nodes", "--name", cluster).decode().split()
    found = []
    for node in nodes:
        listing = subprocess.run(
            ["docker", "exec", node, "find", "/var/lib/kubelet/pods", "-name", "records.v1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        if listing.returncode != 0:
            continue
        for line in listing.stdout.decode("utf-8", errors="replace").splitlines():
            if line.endswith("/records.v1"):
                found.append((node, line))
    if len(found) != 1:
        raise RuntimeError(f"expected one backend snapshot on the kind nodes, found {len(found)}")
    node, remote = found[0]
    destination.parent.mkdir(parents=True, exist_ok=True)
    commission.checked("docker", "cp", f"{node}:{remote}", str(destination), timeout=30)
    return parse_store(read_bounded(destination, STORE_LIMIT))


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
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )
    return {
        "accepted": checked.returncode == 0,
        "stdout": checked.stdout.decode("utf-8", errors="replace").strip(),
        "stderr": checked.stderr.decode("utf-8", errors="replace").strip(),
    }


def smoke(kube, fixture, logical_uids, body_sha256, extra=()):
    script = (HERE / "read_smoke.py").read_bytes()
    command = [
        *namespaced(kube),
        "exec",
        "-i",
        commission.CHECKER,
        "--",
        "python3",
        "-I",
        "-B",
        "-",
        "--secrets",
        "/identities",
        "--token-host",
        commission.RELEASE + "-tokend",
        "--gateway-host",
        commission.RELEASE + "-gateway",
        "--pod-uid",
        logical_uids[commission.CHECKER],
        "--record",
        "sample-1",
        "--record-body-sha256",
        body_sha256,
        *extra,
    ]
    started = time.monotonic_ns()
    result = subprocess.run(
        command, input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False
    )
    elapsed = time.monotonic_ns() - started
    report = {}
    if result.stdout:
        try:
            report = json.loads(result.stdout.decode("utf-8"))
        except ValueError:
            report = {"unparsed": True}
    return {
        "ok": result.returncode == 0,
        "elapsed_ns": elapsed,
        "observation": commission.read_observation(report) if report and "unparsed" not in report else report,
    }


CLIENT = r'''
import hashlib, http.client, json, ssl, sys, time
from pathlib import Path

TOKEN_SERVICE = "spiffe://drill.example/ns/tatarus-system/sa/token-service"
GATEWAY = "spiffe://drill.example/ns/gateway/sa/envoy"
CONNECTOR = "spiffe://drill.example/ns/finance/sa/records-connector"
PROTOCOL = "2025-11-25"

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
        method = "GET" if body is None else "POST"
        connection.request(method, path, content, {"content-type": "application/json", **(headers or {})})
        response = connection.getresponse()
        raw = response.read(262145)
        return response.status, raw
    finally:
        connection.close()

def root_token(secrets, token_host, pod_uid):
    edge, agent = secrets / "edge", secrets / "agent"
    thumb = hashlib.sha256(ssl.PEM_cert_to_DER_cert((agent / "tls.crt").read_text())).hexdigest()
    body = {
        "client_id": "edge-web",
        "sub": "spiffe://drill.example/ns/finance/sa/scheduler",
        "session_ends_at": time.time_ns() // 1_000_000 + 900_000,
        "entry_agent": "refund-agent",
        "audience": "refund-agent",
        "agent_pod_uid": pod_uid,
        "agent_cnf": {"x5t_s256": thumb},
        "scope": ["a2a:invoke"],
        "requested_hops": 2,
    }
    status, raw = exchange(token_host, 8443, edge, TOKEN_SERVICE, "/v1/token/root", body)
    payload = json.loads(raw)
    if status != 200:
        raise SystemExit(json.dumps({"root_status": status, "reason": payload.get("reason")}))
    return payload["access_token"], agent

def session(agent, gateway, headers):
    initialize = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
                  "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                             "clientInfo": {"name": "qualify", "version": "1"}}}
    status, raw = exchange(gateway, 8443, agent, GATEWAY, "/mcp", initialize, headers)
    # The session header is not re-read here; the caller uses read_smoke for authorized reads.
    return status

action = sys.argv[1]
secrets = Path("/identities")
if action == "annotate":
    token, agent = root_token(secrets, sys.argv[2], sys.argv[3])
    headers = {"authorization": "Bearer " + token, "accept": "application/json, text/event-stream",
               "host": "records.internal"}
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "annotate_record",
                       "arguments": {"record_id": "sample-1", "note": "qualify",
                                     "idempotency_key": "qualify-1"}}}
    try:
        status, raw = exchange(sys.argv[4], 8443, agent, GATEWAY, "/mcp", call, headers)
        payload = json.loads(raw) if raw else {}
        print(json.dumps({"status": status, "reason": payload.get("reason"),
                          "stage": payload.get("stage"), "is_error": payload.get("result", {}).get("isError")
                          if isinstance(payload.get("result"), dict) else None}))
    except Exception as error:
        print(json.dumps({"status": None, "error": type(error).__name__}))
elif action == "direct-connector":
    identity = secrets / "agent"
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_record", "arguments": {"record_id": "sample-1"}}}
    headers = {}
    if len(sys.argv) > 4 and sys.argv[4] == "with-token":
        token, identity = root_token(secrets, sys.argv[2], sys.argv[3])
        headers = {"authorization": "Bearer " + token}
    try:
        status, raw = exchange(sys.argv[5] if len(sys.argv) > 5 else "r1a-connector", 8443,
                               identity, None, "/mcp", body, headers, timeout=4)
        print(json.dumps({"reached": True, "status": status, "bytes": len(raw)}))
    except Exception as error:
        print(json.dumps({"reached": False, "error": type(error).__name__}))
else:
    raise SystemExit("unknown client action")
'''


def run_client(kube, pod, args):
    result = subprocess.run(
        [*namespaced(kube), "exec", "-i", pod, "--", "python3", "-I", "-B", "-", *args],
        input=CLIENT.encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=45,
        check=False,
    )
    try:
        payload = json.loads(result.stdout.decode("utf-8"))
    except ValueError:
        payload = {"unparsed": True, "returncode": result.returncode}
    payload["returncode"] = result.returncode
    return payload


def identity_probe(name, component, image):
    pod = commission.component_probe_pod(name, component, image)
    pod["spec"]["securityContext"]["fsGroup"] = 65532
    pod["spec"]["containers"][0]["volumeMounts"] = [
        {"name": "identities", "mountPath": "/identities", "readOnly": True}
    ]
    pod["spec"]["volumes"] = commission.checker(image)["spec"]["volumes"]
    return pod


def start_probe(kube, name, component, image, identities=False):
    namespaced_kube = namespaced(kube)
    spec = identity_probe(name, component, image) if identities else commission.component_probe_pod(
        name, component, image
    )
    commission.checked(
        *namespaced_kube,
        "create",
        "-f",
        "-",
        input=json.dumps(spec).encode(),
    )
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        phase = commission.output(*namespaced_kube, "get", "pod", name, "-o", "jsonpath={.status.phase}")
        if phase.decode().strip() == "Running":
            return
        time.sleep(1)
    raise RuntimeError("probe pod did not start: " + name)


def delete_probe(kube, name):
    subprocess.run(
        [*namespaced(kube), "delete", "pod", name, "--ignore-not-found", "--wait=true"],
        stdout=subprocess.DEVNULL,
        timeout=90,
        check=False,
    )


def refresh_checker(kube, image):
    namespaced_kube = namespaced(kube)
    subprocess.run(
        [*namespaced_kube, "delete", "pod", commission.CHECKER, "--ignore-not-found", "--wait=true"],
        stdout=subprocess.DEVNULL,
        timeout=90,
        check=False,
    )
    spec = commission.checker(image)
    spec["spec"]["containers"][0]["command"] = ["python3", "-I", "-B", "-c", "import time; time.sleep(10800)"]
    commission.checked(*namespaced_kube, "create", "-f", "-", input=json.dumps(spec).encode())
    commission.wait_ready(namespaced_kube, [commission.CHECKER])


def attempt_kill(kube):
    """Submit one durable kill through the revocation Pod's operator socket."""
    result = subprocess.run(
        [
            *namespaced(kube),
            "exec",
            commission.stateful_pod_name("revocation"),
            "--",
            "/usr/local/bin/tatarusctl",
            "kill",
            "--dir",
            "/var/lib/tatarus/private/operator",
            "--cluster",
            "local-drill",
            "--key",
            "/run/tatarus/config/entry.pub",
            "--tenant",
            "finance",
            "--kind",
            "logical-agent",
            "--value",
            "refund-agent",
            "--owner",
            "qualify",
            "--reason-code",
            "drill",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )
    return {
        "returncode": result.returncode,
        "stderr": result.stderr.decode("utf-8", errors="replace")[:500],
    }


def checker_claim(proofs, deployment, commit, claim=None):
    command = [
        sys.executable,
        "-I",
        "-B",
        str(REPO / "tools/traceability/qualify_1a.py"),
        "--profile",
        PROFILE,
        "--deployment",
        str(deployment),
        "--commit",
        commit,
        "--environment",
        ENVIRONMENT,
        "--proofs",
        str(proofs),
    ]
    if claim:
        command.extend(["--claim", claim])
    else:
        command.append("--include-series")
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
    return {
        "returncode": result.returncode,
        "stdout": result.stdout.decode("utf-8", errors="replace").strip(),
        "stderr": result.stderr.decode("utf-8", errors="replace").strip(),
    }


def exercise(kube, cluster, fixture, images, receipt, proofs, deployment, commit, drill_minutes):
    candidate = {
        "commit": commit,
        "deployment_sha256": sha256_bytes(deployment.read_bytes()),
        "environment": ENVIRONMENT,
    }
    report = {
        "schema": "tatarus.test-environment-run.v1",
        "profile": PROFILE,
        "candidate": candidate,
        "commission": {
            "success": receipt.get("success"),
            "read": receipt.get("read"),
            "network_isolation": {
                key: receipt.get("network_isolation", {}).get(key)
                for key in (
                    "caller_to_gateway_8443_allowed",
                    "caller_to_connector_8443_denied",
                    "gateway_to_connector_8443_allowed",
                    "connector_to_every_other_service_denied",
                )
            },
        },
        "claims": {},
        "release_authorized": False,
    }
    inventory = save_inventory(kube, proofs, candidate)
    report["cluster"] = inventory
    seed = json.loads((fixture / "records.json").read_text(encoding="utf-8"))
    body = seed[0]["body"]
    body_sha = hashlib.sha256(body.encode()).hexdigest()
    refresh_checker(kube, images["client"])
    logical_uids, _ = commission.observed_identities(namespaced(kube))

    before = copy_backend_store(cluster, proofs / "backend-before.records.v1")
    reads = [smoke(kube, fixture, logical_uids, body_sha) for _ in range(2)]
    after_reads = copy_backend_store(cluster, proofs / "backend-after-reads.records.v1")

    gateway_probe = commission.RELEASE + "-qualify-gateway"
    start_probe(kube, gateway_probe, "gateway", images["client"], identities=True)
    try:
        workload = commission.tcp_probe(
            namespaced(kube), commission.CHECKER, commission.RELEASE + "-connector", 8443
        )
        proxy = commission.tcp_probe(
            namespaced(kube), gateway_probe, commission.RELEASE + "-connector", 8443
        )
        workload_cred = run_client(
            kube, commission.CHECKER, ["direct-connector", commission.RELEASE + "-tokend",
                                       logical_uids[commission.CHECKER], "with-token",
                                       commission.RELEASE + "-connector"]
        )
        proxy_cred = run_client(
            kube, gateway_probe, ["direct-connector", commission.RELEASE + "-tokend",
                                  logical_uids[commission.CHECKER], "with-token",
                                  commission.RELEASE + "-connector"]
        )
    finally:
        delete_probe(kube, gateway_probe)
    after_direct = copy_backend_store(cluster, proofs / "backend-after-direct.records.v1")
    annotation = run_client(
        kube,
        commission.CHECKER,
        ["annotate", commission.RELEASE + "-tokend", logical_uids[commission.CHECKER],
         commission.RELEASE + "-gateway"],
    )
    after_annotation = copy_backend_store(cluster, proofs / "backend-after-annotation.records.v1")

    report["claims"]["RC-1"] = {
        "connector_reads": reads,
        "backend_before": before,
        "backend_after_reads": after_reads,
        "workload_tcp": workload,
        "proxy_tcp": proxy,
        "workload_with_credential": workload_cred,
        "proxy_with_credential": proxy_cred,
        "backend_after_direct": after_direct,
        "annotation_attempt": annotation,
        "backend_after_annotation": after_annotation,
        "blocked": None,
    }
    if after_annotation["journal_entries"] == before["journal_entries"]:
        report["claims"]["RC-1"]["blocked"] = (
            "the commissioned chart catalog is read-only, so the connector annotation "
            "positive case did not arrive at the backend"
        )

    floor = subprocess.run(
        ["git", "-C", str(REPO), "show", f"{commit}:crates/tatarus-policy/floor/release-1a.cedar"],
        stdout=subprocess.PIPE,
        check=True,
        timeout=15,
    ).stdout
    report["claims"]["RC-2"] = {
        "floor_sha256": sha256_bytes(floor),
        "permitted_reads": [row["ok"] for row in reads],
        "blocked": "floor denial and evaluation-error dispatches were not injected on this chart",
    }
    report["claims"]["RC-3"] = {
        "blocked": "hop audience, scope, expiry and key binding were not exported from the deployed Token Service",
    }
    report["claims"]["RC-4"] = {
        "blocked": "the deployed chart has no annotation task or approval ceremony",
    }
    report["claims"]["RC-5"] = {
        "blocked": "decision, intent, mint, dispatch and backend bindings were not independently exported for a write",
    }

    drills = []
    kill = None
    if drill_minutes:
        kill = attempt_kill(kube)
        start = ((int(time.time()) // 60) + 1) * 60
        while time.time() < start:
            time.sleep(0.2)
        for minute in range(drill_minutes):
            slot = start + minute * 60
            while time.time() < slot:
                time.sleep(0.2)
            sample = smoke(kube, fixture, logical_uids, body_sha)
            arrival = copy_backend_store(cluster, proofs / f"backend-drill-{minute:02d}.records.v1")
            drills.append({
                "minute": minute,
                "commit_ms": slot * 1000,
                "read_ok": sample["ok"],
                "elapsed_ns": sample["elapsed_ns"],
                "backend_sha256": arrival["sha256"],
                "journal_entries": arrival["journal_entries"],
            })
            # Stay inside the minute. A slow sample still belongs to this slot.
            if time.time() < slot + 60:
                time.sleep(max(0, slot + 55 - time.time()))
    report["claims"]["RC-6"] = {
        "kill": kill,
        "minutes": drills,
        "blocked": "the 60-minute connected-dispatch series, stale boundary and never-verified case were not exported as a checker capture",
    }
    if drill_minutes and len(drills) != drill_minutes:
        report["claims"]["RC-6"]["blocked"] = "the drill window ended before every minute was sampled"

    restarted = subprocess.run(
        [*namespaced(kube), "delete", "pod", commission.stateful_pod_name("connector"), "--wait=true"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=120,
        check=False,
    )
    commission.wait_ready(namespaced(kube), [commission.stateful_pod_name("connector")])
    refresh_checker(kube, images["client"])
    logical_uids, _ = commission.observed_identities(namespaced(kube))
    after_restart = copy_backend_store(cluster, proofs / "backend-after-restart.records.v1")
    report["claims"]["RC-7"] = {
        "connector_restart_returncode": restarted.returncode,
        "backend_after_restart": after_restart,
        "blocked": "writer restart recovery of an unrecorded annotation outcome was not exercised",
    }
    report["claims"]["RC-8"] = {
        "floor_sha256": sha256_bytes(floor),
        "blocked": "publication probes for a weaker floor, corpus and structure were not run against the installed bundle",
    }
    report["claims"]["RC-9"] = {
        "blocked": "intent, mint, approval, outcome and receipt records were not joined from the deployed WAL replicas",
    }

    latencies = [smoke(kube, fixture, logical_uids, body_sha) for _ in range(5)]
    report["claims"]["RC-10"] = {
        "gateway_samples_ns": [row["elapsed_ns"] for row in latencies],
        "gateway_ok": [row["ok"] for row in latencies],
        "blocked": "no paired baseline deployment was installed, and dependency-failure arms were not sampled",
    }

    report["checker"] = {
        claim: checker_claim(proofs, deployment, commit, claim)
        for claim in [f"RC-{n}" for n in range(1, 11)]
    }
    report["checker"]["all"] = checker_claim(proofs, deployment, commit)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--drill-minutes", type=int, default=0)
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("output path already exists")
    if args.drill_minutes < 0 or args.drill_minutes > 60:
        raise ValueError("drill minutes must be between 0 and 60")
    os.umask(0o077)
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    revision = commission.output("git", "-C", str(REPO), "rev-parse", "--verify", "HEAD").decode().strip()
    if commission.output("git", "-C", str(REPO), "status", "--porcelain"):
        raise ValueError("qualify from a clean source revision")
    args.output.mkdir(mode=0o700)
    proofs = args.output / "proofs"
    proofs.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="tatarus-kind-qualify-") as temporary:
        private = Path(temporary)
        chart, archive, service, manifest_sha = commission.packaged(
            args.distribution.resolve(), revision, stage=private
        )
        deployment = args.output / "deployment.manifest"
        shutil.copyfile(args.distribution.resolve() / "SHA256SUMS", deployment)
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
        settings["bootstrap"]["notAfter"] = int((time.time() + 4 * 3600) * 1000)
        values_path = private / "values.json"
        values_path.write_text(json.dumps(settings), encoding="utf-8")
        with commission.new_cluster(private) as (name, kubeconfig, calico_lock):
            commission.import_images(name, archive, images)
            context = "kind-" + name
            kube = cluster_kube(kubeconfig, context)
            namespaced_kube = namespaced(kube)
            commission.checked(*namespaced_kube, "create", "namespace", commission.NAMESPACE)
            commission.checked(
                *namespaced_kube, "create", "-f", "-",
                input=json.dumps(commission.checker(images["client"])).encode(),
            )
            commission.checked(
                os.environ.get("HELM", "helm"),
                "install",
                commission.RELEASE,
                chart,
                "--kubeconfig",
                kubeconfig,
                "--kube-context",
                context,
                "--namespace",
                commission.NAMESPACE,
                "-f",
                values_path,
                "--wait=hookOnly",
                "--timeout=2m",
            )
            receipt = commission.commission(namespaced_kube, fixture, images, calico_lock)
            receipt.update(
                source_commit=revision,
                distribution_sha256=manifest_sha,
                chart_sha256=commission.digest(chart),
                service_image=service,
            )
            write_json(args.output / "commissioned-read.json", receipt)
            if not receipt["success"]:
                raise SystemExit("the commissioned read failed; see the sanitized receipt")
            report = exercise(
                kube, name, fixture, images, receipt, proofs, deployment, revision, args.drill_minutes
            )
            write_json(args.output / "run-report.json", report)
    print("Wrote the sanitized qualification report. No claim was marked shown.")


if __name__ == "__main__":
    main()
