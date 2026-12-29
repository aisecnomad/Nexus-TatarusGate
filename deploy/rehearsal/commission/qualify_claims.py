#!/usr/bin/env python3
"""Exercise Release 1a claims on the commissioned test-environment cluster.

The driver records measured observations and runs the offline checker. It
does not invent a passing capture, does not modify acceptance.json, and
leaves a claim open or failed when the deployed path did not show it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
import kind_read as commission  # noqa: E402

PROFILE = "test-environment"
ENVIRONMENT = "kind-test-environment"
STORE_LIMIT = 16 * 1024 * 1024


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def cluster_kube(kubeconfig, context):
    return ["kubectl", "--kubeconfig", str(kubeconfig), "--context", context, "--request-timeout", "30s"]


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
    return {"journal_entries": len(state["journal"]), "records": len(state["records"])}


def copy_backend_store(cluster, destination):
    nodes = commission.output("kind", "get", "nodes", "--name", cluster).decode().split()
    found = []
    for node in nodes:
        listing = subprocess.run(
            ["docker", "exec", node, "find", "/var/lib/kubelet/pods", "-name", "records.v1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False,
        )
        if listing.returncode != 0:
            raise RuntimeError("could not list the backend snapshot on " + node)
        found.extend((node, line) for line in listing.stdout.decode().splitlines() if line.endswith("/records.v1"))
    if len(found) != 1:
        raise RuntimeError(f"expected one backend snapshot, found {len(found)}")
    node, remote = found[0]
    commission.checked("docker", "cp", f"{node}:{remote}", str(destination), stdout=subprocess.DEVNULL, timeout=30)
    return parse_store(destination.read_bytes())


def smoke(kube, uids, body_sha):
    script = (HERE / "read_smoke.py").read_bytes()
    command = [
        *namespaced(kube), "exec", "-i", commission.CHECKER, "--",
        "python3", "-I", "-B", "-",
        "--secrets", "/identities",
        "--token-host", commission.RELEASE + "-tokend",
        "--gateway-host", commission.RELEASE + "-gateway",
        "--pod-uid", uids[commission.CHECKER],
        "--record", "sample-1",
        "--record-body-sha256", body_sha,
    ]
    started = time.monotonic_ns()
    result = subprocess.run(command, input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False)
    observation = {}
    if result.stdout:
        try:
            observation = commission.read_observation(json.loads(result.stdout))
        except ValueError:
            observation = commission.read_observation({})
    return {
        "ok": result.returncode == 0 and observation.get("gateway_status") == 200
        and observation.get("record_id_matched") is True and observation.get("record_content_matched") is True,
        "elapsed_ns": time.monotonic_ns() - started,
        "gateway_status": observation.get("gateway_status"),
        "reason": observation.get("reason"),
    }


CLIENT = r'''
import hashlib, http.client, json, ssl, sys, time
from pathlib import Path
TOKEN_SERVICE = "spiffe://drill.example/ns/tatarus-system/sa/token-service"
GATEWAY = "spiffe://drill.example/ns/gateway/sa/envoy"

def exchange(host, identity, peer, path, body, headers, timeout=8):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(str(identity / "ca.crt"))
    context.load_cert_chain(str(identity / "tls.crt"), str(identity / "tls.key"))
    context.check_hostname = False
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    connection = http.client.HTTPSConnection(host, 8443, context=context, timeout=timeout)
    try:
        connection.connect()
        names = connection.sock.getpeercert().get("subjectAltName", ())
        if peer and [value for kind, value in names if kind == "URI"] != [peer]:
            raise ValueError("unexpected workload identity")
        connection.request("POST", path, json.dumps(body, separators=(",", ":")).encode(),
                           {"content-type": "application/json", **headers})
        response = connection.getresponse()
        raw = response.read(262145)
        return response.status, raw
    finally:
        connection.close()

secrets = Path("/identities")
edge, agent = secrets / "edge", secrets / "agent"
thumb = hashlib.sha256(ssl.PEM_cert_to_DER_cert((agent / "tls.crt").read_text())).hexdigest()
root = {
    "client_id": "edge-web", "sub": "spiffe://drill.example/ns/finance/sa/scheduler",
    "session_ends_at": time.time_ns() // 1_000_000 + 900_000,
    "entry_agent": "refund-agent", "audience": "refund-agent", "agent_pod_uid": sys.argv[2],
    "agent_cnf": {"x5t_s256": thumb}, "scope": ["a2a:invoke"], "requested_hops": 2,
}
status, raw = exchange(sys.argv[3], edge, TOKEN_SERVICE, "/v1/token/root", root, {})
payload = json.loads(raw)
if status != 200:
    print(json.dumps({"root_status": status}))
    raise SystemExit(1)
token = payload["access_token"]
action = sys.argv[1]
if action == "annotate":
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "annotate_record",
                       "arguments": {"record_id": "sample-1", "note": "qualify", "idempotency_key": "qualify-1"}}}
    try:
        status, raw = exchange(sys.argv[4], agent, GATEWAY, "/mcp", call,
                               {"authorization": "Bearer " + token, "host": "records.internal"})
        body = json.loads(raw) if raw[:1] == b"{" else {}
        print(json.dumps({"status": status, "reason": body.get("reason")}))
    except Exception as error:
        print(json.dumps({"status": None, "error": type(error).__name__}))
elif action == "direct":
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_record", "arguments": {"record_id": "sample-1"}}}
    try:
        status, raw = exchange(sys.argv[4], agent, None, "/mcp", call, {"authorization": "Bearer " + token}, timeout=4)
        print(json.dumps({"reached": True, "status": status}))
    except Exception as error:
        print(json.dumps({"reached": False, "error": type(error).__name__}))
else:
    raise SystemExit("unknown action")
'''


def run_client(kube, action, uid, token_host, target):
    result = subprocess.run(
        [*namespaced(kube), "exec", "-i", commission.CHECKER, "--", "python3", "-I", "-B", "-",
         action, uid, token_host, target],
        input=CLIENT.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False,
    )
    try:
        payload = json.loads(result.stdout.decode())
    except ValueError as error:
        raise RuntimeError("claim client returned no observation") from error
    return {key: payload[key] for key in ("status", "reason", "reached", "error", "root_status") if key in payload}


def kill_transaction(kube, value):
    result = subprocess.run(
        [*namespaced(kube), "exec", commission.stateful_pod_name("revocation"), "--",
         "/usr/local/bin/tatarusctl", "kill",
         "--dir", "/var/lib/tatarus/private/operator",
         "--cluster", "local-drill",
         "--key", "/run/tatarus/config/entry.pub",
         "--tenant", "finance", "--kind", "transaction", "--value", value,
         "--owner", "qualify", "--reason-code", "drill"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False,
    )
    reply = None
    if result.stdout:
        try:
            reply = json.loads(result.stdout.decode())
        except ValueError:
            reply = None
    return {
        "accepted": result.returncode == 0,
        "returncode": result.returncode,
        "sequence": None if not isinstance(reply, dict) else (reply.get("body") or {}).get("sequence"),
    }


def save_cluster(kube, proofs, candidate):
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
        [sys.executable, "-I", "-B", str(REPO / "tools/traceability/cluster_record.py"),
         "--profile", PROFILE, "--nodes", str(proofs / "cluster.nodes"), "--pods", str(proofs / "cluster.pods")],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False,
    )
    if checked.returncode != 0:
        raise RuntimeError(checked.stderr.decode("utf-8", errors="replace").strip() or "cluster inventory refused")
    return json.loads(checked.stdout.decode())


def checker(proofs, deployment, commit, claim=None):
    command = [
        sys.executable, "-I", "-B", str(REPO / "tools/traceability/qualify_1a.py"),
        "--profile", PROFILE, "--deployment", str(deployment), "--commit", commit,
        "--environment", ENVIRONMENT, "--proofs", str(proofs),
    ]
    if claim:
        command.extend(["--claim", claim])
    else:
        command.append("--include-series")
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
    return {
        "returncode": result.returncode,
        "stderr": result.stderr.decode("utf-8", errors="replace").strip(),
    }


def claim_status(observations):
    claims = {}
    before = observations["backend_before"]["journal_entries"]
    after_read = observations["backend_after_read"]["journal_entries"]
    after_direct = observations["backend_after_direct"]["journal_entries"]
    after_annotation = observations["backend_after_annotation"]["journal_entries"]
    annotation_ok = observations["annotation"].get("status") == 200 and after_annotation > before
    direct_reached = observations["workload_direct"].get("reached") is True or observations["proxy_direct"].get("reached") is True
    if observations["read"]["ok"] and annotation_ok and not direct_reached and after_direct == after_read:
        claims["RC-1"] = {"status": "observed", "reason": "read and annotation arrived and direct attempts did not"}
    elif not annotation_ok:
        claims["RC-1"] = {"status": "failed", "reason": "the connector annotation did not arrive at the backend journal"}
    elif direct_reached:
        claims["RC-1"] = {"status": "failed", "reason": "a direct connector request reached the connector"}
    else:
        claims["RC-1"] = {"status": "failed", "reason": "the commissioned read did not succeed"}

    claims["RC-2"] = {
        "status": "open",
        "reason": "permitted reads were observed, but floor denial and evaluation error were not injected",
        "permitted_reads": observations["read"]["ok"],
    }
    claims["RC-3"] = {"status": "open", "reason": "hop audience, scope, expiry and key binding were not exported"}
    claims["RC-4"] = {"status": "open", "reason": "the deployed chart has no annotation task or approval ceremony"}
    claims["RC-5"] = {"status": "open", "reason": "dispatch bindings were not independently exported"}
    drills = observations["drills"]
    if drills and all(row["kill"]["accepted"] for row in drills) and len(drills) == observations["drill_minutes"]:
        claims["RC-6"] = {
            "status": "open",
            "reason": "durable transaction kills were accepted, but signed dispatch and arrival offsets were not exported",
            "minutes": len(drills),
            "reads_after_kill": sum(1 for row in drills if row["read"]["ok"]),
        }
    else:
        claims["RC-6"] = {"status": "failed", "reason": "the revocation drill window did not complete"}
    claims["RC-7"] = {"status": "open", "reason": "no approved annotation outcome was left unrecorded and recovered"}
    claims["RC-8"] = {"status": "open", "reason": "weaker publication probes were not run against the installed floor"}
    claims["RC-9"] = {"status": "open", "reason": "WAL intent, mint, approval, outcome and receipt records were not joined"}
    claims["RC-10"] = {
        "status": "open",
        "reason": "gateway read timings were recorded, but no paired baseline or dependency-failure arm was installed",
        "gateway_elapsed_ns": [row["elapsed_ns"] for row in observations["latency"]],
    }
    return claims


def exercise(kube, cluster, fixture, images, receipt, output, drill_minutes):
    proofs = output / "proofs"
    proofs.mkdir(mode=0o700)
    deployment = output / "deployment.manifest"
    seed = json.loads((fixture / "records.json").read_text(encoding="utf-8"))
    body_sha = sha256_bytes(seed[0]["body"].encode())
    uids = json.loads((fixture / "pod-uids.json").read_text(encoding="utf-8"))
    candidate = {
        "commit": receipt["source_commit"],
        "deployment_sha256": sha256_bytes(deployment.read_bytes()),
        "environment": ENVIRONMENT,
    }
    cluster_summary = save_cluster(kube, proofs, candidate)
    before = copy_backend_store(cluster, output / "backend-before.records.v1")
    read = smoke(kube, uids, body_sha)
    after_read = copy_backend_store(cluster, output / "backend-after-read.records.v1")
    workload = run_client(kube, "direct", uids[commission.CHECKER], commission.RELEASE + "-tokend",
                          commission.RELEASE + "-connector")
    probe = commission.RELEASE + "-qualify-gateway"
    spec = commission.component_probe_pod(probe, "gateway", images["client"])
    spec["spec"]["securityContext"]["fsGroup"] = 65532
    spec["spec"]["containers"][0]["volumeMounts"] = [{"name": "identities", "mountPath": "/identities", "readOnly": True}]
    spec["spec"]["volumes"] = commission.checker(images["client"])["spec"]["volumes"]
    commission.checked(*namespaced(kube), "create", "-f", "-", input=json.dumps(spec).encode(), stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            phase = commission.output(*namespaced(kube), "get", "pod", probe, "-o", "jsonpath={.status.phase}").decode().strip()
            if phase == "Running":
                break
            time.sleep(1)
        else:
            raise RuntimeError("gateway probe did not start")
        proxy = subprocess.run(
            [*namespaced(kube), "exec", "-i", probe, "--", "python3", "-I", "-B", "-",
             "direct", uids[commission.CHECKER], commission.RELEASE + "-tokend", commission.RELEASE + "-connector"],
            input=CLIENT.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False,
        )
        try:
            proxy_direct = json.loads(proxy.stdout.decode())
        except ValueError as error:
            raise RuntimeError("proxy claim client returned no observation") from error
    finally:
        commission.checked(*namespaced(kube), "delete", "pod", probe, "--ignore-not-found", "--wait=true",
                           stdout=subprocess.DEVNULL, timeout=90)
    after_direct = copy_backend_store(cluster, output / "backend-after-direct.records.v1")
    annotation = run_client(kube, "annotate", uids[commission.CHECKER], commission.RELEASE + "-tokend",
                            commission.RELEASE + "-gateway")
    after_annotation = copy_backend_store(cluster, output / "backend-after-annotation.records.v1")

    drills = []
    if drill_minutes:
        start = ((int(time.time()) // 60) + 1) * 60
        while time.time() < start:
            time.sleep(0.2)
        for minute in range(drill_minutes):
            slot = start + minute * 60
            while time.time() < slot:
                time.sleep(0.2)
            killed = kill_transaction(kube, "del-" + uuid.uuid4())
            observed = smoke(kube, uids, body_sha)
            drills.append({"minute": minute, "slot_ms": slot * 1000, "kill": killed, "read": observed})
    latency = [smoke(kube, uids, body_sha) for _ in range(5)]
    observations = {
        "backend_before": before,
        "read": read,
        "backend_after_read": after_read,
        "workload_direct": workload,
        "proxy_direct": {key: proxy_direct[key] for key in ("reached", "status", "error") if key in proxy_direct},
        "backend_after_direct": after_direct,
        "annotation": annotation,
        "backend_after_annotation": after_annotation,
        "drill_minutes": drill_minutes,
        "drills": drills,
        "latency": latency,
    }
    claims = claim_status(observations)
    checks = {claim: checker(proofs, deployment, receipt["source_commit"], claim) for claim in claims}
    checks["all"] = checker(proofs, deployment, receipt["source_commit"])
    report = {
        "schema": "tatarus.test-environment-qualification.v1",
        "profile": PROFILE,
        "candidate": candidate,
        "cluster": cluster_summary,
        "commissioned_read": receipt.get("success") is True,
        "observations": {
            "read_ok": read["ok"],
            "backend_journal_before": before["journal_entries"],
            "backend_journal_after_read": after_read["journal_entries"],
            "backend_journal_after_annotation": after_annotation["journal_entries"],
            "annotation": annotation,
            "workload_direct": workload,
            "proxy_direct": observations["proxy_direct"],
            "drill_minutes": len(drills),
            "kills_accepted": sum(1 for row in drills if row["kill"]["accepted"]),
            "reads_ok_after_kill": sum(1 for row in drills if row["read"]["ok"]),
        },
        "claims": claims,
        "checker": checks,
        "accepted_claims": 0,
        "release_authorized": False,
    }
    write_json(output / "run-report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--drill-minutes", type=int, default=0)
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("output path already exists")
    if not 0 <= args.drill_minutes <= 60:
        raise ValueError("drill minutes must be between 0 and 60")
    os.umask(0o077)
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    revision = commission.output("git", "-C", str(REPO), "rev-parse", "--verify", "HEAD").decode().strip()
    if commission.output("git", "-C", str(REPO), "status", "--porcelain"):
        raise ValueError("qualify from a clean source revision")
    args.output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="tatarus-kind-qualify-") as temporary:
        private = Path(temporary)
        chart, archive, service, manifest_sha = commission.packaged(args.distribution.resolve(), revision, stage=private)
        (args.output / "deployment.manifest").write_bytes((args.distribution.resolve() / "SHA256SUMS").read_bytes())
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
        with commission.new_cluster(private, keep=True) as (name, kubeconfig, calico_lock):
            try:
                commission.import_images(name, archive, images)
                context = "kind-" + name
                kube = cluster_kube(kubeconfig, context)
                ns = namespaced(kube)
                commission.checked(*ns, "create", "namespace", commission.NAMESPACE)
                checker_pod = commission.checker(images["client"])
                checker_pod["spec"]["containers"][0]["command"] = [
                    "python3", "-I", "-B", "-c", "import time; time.sleep(10800)"
                ]
                commission.checked(*ns, "create", "-f", "-", input=json.dumps(checker_pod).encode())
                commission.checked(
                    os.environ.get("HELM", "helm"), "install", commission.RELEASE, chart,
                    "--kubeconfig", kubeconfig, "--kube-context", context,
                    "--namespace", commission.NAMESPACE, "-f", values_path,
                    "--wait=hookOnly", "--timeout=2m",
                )
                receipt = commission.commission(ns, fixture, images, calico_lock)
                receipt.update(source_commit=revision, distribution_sha256=manifest_sha,
                               chart_sha256=commission.digest(chart), service_image=service)
                write_json(args.output / "commissioned-read.json", {
                    "success": receipt.get("success") is True,
                    "read": commission.read_observation(receipt.get("read") or {}),
                    "source_commit": revision,
                    "release_authorized": False,
                })
                if receipt.get("success") is not True:
                    raise SystemExit("the commissioned read failed")
                report = exercise(kube, name, fixture, images, receipt, args.output, args.drill_minutes)
            finally:
                commission.checked("kind", "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig, timeout=180)
    failed = sum(claim["status"] == "failed" for claim in report["claims"].values())
    opened = sum(claim["status"] == "open" for claim in report["claims"].values())
    print(f"Qualification finished. Failed: {failed}. Open: {opened}. Accepted: 0.")


if __name__ == "__main__":
    main()
