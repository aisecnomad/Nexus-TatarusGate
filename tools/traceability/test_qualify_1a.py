"""Synthetic measurement records for offline checks only. Never write to the dashboard."""

import contextlib
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import acceptance
import chart_runtime_args
import deployment_manifest
import qualify_1a as review
import release_drills
import renewal_evidence


def write(path, data):
    raw = json.dumps(data, separators=(",", ":")).encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def counts(yes=(), no=()):
    return {name: {"attempts": 2, "accepted": 2 if name in yes else 0} for name in (*yes, *no)}


def day(candidate, start, minutes):
    sample = {"state": "connected", "first_deny_ns": 123, "last_dispatch_ns": 81,
              "last_arrival_ns": 98}
    return {
        "schema": "tatarus.drill-day.v1", "candidate": candidate, "scope": "measured",
        "rosters": {"fleet": ["east", "west"]},
        "drills": [{"commit_ms": start + slot * 60_000, "roster": "fleet", "last_mint_ns": -1,
                    "gateways": {"east": sample.copy(), "west": sample.copy()}}
                   for slot in range(minutes)],
    }


def renewal_bundle(candidate, start, minutes, *, armed):
    """Synthetic reported state; no fixture claims independent provenance."""
    nodes, pods = inventory(armed=armed)
    installed = values(armed=armed)
    inputs = dict.fromkeys(renewal_evidence.staged_references(installed, "gateway"), "c" * 64)
    state = {"values": installed, "nodes": nodes, "pods": pods, "staged_inputs": inputs,
             "review": {"reviewer": "fixture-reviewer", "record_sha256": "d" * 64}}
    return {"schema": renewal_evidence.SCHEMA, "candidate": candidate,
            "scope": "measured", "profile": "production",
            "states": [dict(deepcopy(state), observed_ms=slot) for slot in (
                *range(start, start + minutes * release_drills.MINUTE_MS,
                       renewal_evidence.MAX_GAP_MS),
                start + minutes * release_drills.MINUTE_MS)]}


def write_renewals(path, bundle):
    raw = renewal_evidence.encode(bundle)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def boundary():
    values = {"writes": 0, "high_impact": 0, "delegations": 0, "new_trees": 0}

    def probe(age, allowed):
        result = dict(attempts=1, accepted=int(allowed), stale_freshness=int(not allowed))
        return {"age_ms": age, "existing": result, "new": result.copy()}

    probes = {name: {"control": probe(4999, True), "stale": probe(5000, False),
                     "unverified": probe(None, False)} for name in ("east", "west")}
    return {"stale": dict(values, state="stale", age_ms=5000, existing_reads=0),
            "unverified": dict(values, state="unverified", age_ms=None, existing_reads=0),
            "read_probes": probes}


def boundary_receipt(candidate, start, profile="production"):
    return {"schema": "tatarus.drill-boundary.v2", "candidate": candidate, "scope": "measured",
            "profile": profile, "observed_ms": start, "boundary": boundary()}


def route(root, candidate, qualification="production", *, armed=False):
    samples = [{"attempt": i, "offset_ns": (i - 1) * 10_000, "case_sha256": f"{i:064x}",
                "elapsed_ns": 1500, "outcome": "ok" if i <= 100 else "denied"}
               for i in range(1, 102)]
    schedule = "".join(f"{s['attempt']} {s['offset_ns']} {s['case_sha256']}\n" for s in samples)
    limits = {"max_gateway_p99_ns": 1511, "max_p99_difference_ns": 11,
              "max_paired_delta_p99_ns": 11, "min_paired_successes": 100,
              "max_baseline_errors": 0, "max_gateway_errors": 0}
    refused = ["processor", "tokend", "wal-quorum", "revocation", "connector", "backend"]
    served = ["wal-0", "wal-1", "wal-2"]
    if armed:
        refused += ["opa", "openfga"]
        served += ["vault", "receipt-ledger"]
    plan = {
        "schema": "tatarus.route-plan.v2", "scope": "measured", "candidate": candidate,
        "profile": qualification,
        "baseline_sha256": "c" * 64, "rig": "lab", "versions": {"proxy": "envoy"},
        "bundles": {"d" * 64: 4}, "collector_sha256": "e" * 64, "request_mix": "read-write",
        "workload_sha256": hashlib.sha256(schedule.encode()).hexdigest(), "caches_warm": True,
        "concurrency": 1, "warmup_ms": 0, "window_ms": 50, "attempts": len(samples),
        "dependencies": [*refused, *served],
        "budgets": {**dict.fromkeys(["normal", *served], limits),
                    **dict.fromkeys(refused, dict(limits, min_paired_successes=0, max_gateway_errors=100))},
    }

    def pair(outcome):
        gateway = [dict(row, elapsed_ns=1511, outcome=outcome if row["outcome"] == "ok" else "denied")
                   for row in samples]
        return {"baseline": {"deployment_sha256": "c" * 64, "samples": samples},
                "gateway": {"deployment_sha256": candidate["deployment_sha256"], "samples": gateway}}

    capture = {"schema": review.route_latency.WITNESSED_CAPTURE, "scope": "measured",
               "plan_sha256": write(root / "RC-10.plan", plan), "candidate": candidate,
               "runs": {**{name: pair("ok") for name in ("normal", *served)},
                        **{name: pair("timeout") for name in refused}}}
    route_sources(root, plan, capture)
    return capture


def route_sources(root, plan, capture):
    """Temporary caller observations used only by tests of the actual qualification parser."""
    windows = {"schema": "tatarus.route-windows.v1", "plan_sha256": capture["plan_sha256"],
               "scope": capture["scope"], "runs": {}}
    start = 10_000_000_000
    for condition, pair in capture["runs"].items():
        for arm, result in pair.items():
            run = f"{condition}-{arm}"
            raw = []
            for row in result["samples"]:
                sample = row.copy()
                sample["started_ns"] = start + sample["offset_ns"]
                sample["finished_ns"] = sample["started_ns"] + sample.pop("elapsed_ns")
                raw.append(sample)
            identity = {"condition": condition, "arm": arm, "deployment_sha256": result["deployment_sha256"]}
            trace = {**identity, "schema": "tatarus.route-arm.v1", "scope": capture["scope"],
                     "plan_sha256": capture["plan_sha256"], "run_id": run, "start_ns": start,
                     "collector_sha256": plan["collector_sha256"], "samples": raw}
            absent = [] if condition == "normal" else [condition]
            windows["runs"][run] = {**identity, "from_ns": 1, "through_ns": start + 1_000_000_000,
                                    "unavailable": absent, "trace_sha256": write(root / f"{run}.trace", trace),
                                    "evidence_sha256": write(root / f"{run}.monitor", {"fixture": absent})}
    capture["sources_sha256"] = write(root / "RC-10.sources", windows)


def node(name, **changes):
    """One Node as `kubectl get nodes -o json` lists it, with facts unique to its name."""
    info = {"bootID": "boot-" + name, "machineID": "machine-" + name, "systemUUID": "uuid-" + name,
            "kubeletVersion": "v1.37.0", "containerRuntimeVersion": "containerd://2.2.0",
            "kernelVersion": "6.8.0"}
    info.update(changes)
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
            "spec": {"providerID": "example://zone/" + name},
            "status": {"conditions": [{"type": "MemoryPressure", "status": "False"},
                                      {"type": "Ready", "status": "True"}],
                       "nodeInfo": {key: value for key, value in info.items() if value is not None}}}


SERVICES = "registry.invalid/tatarusgate@sha256:" + "5" * 64
ENVOY = "registry.invalid/envoy@sha256:" + "6" * 64
ENVOY_INDEX = "registry.invalid/envoy@sha256:" + "a" * 64
OPA = "registry.invalid/opa@sha256:" + "4" * 64
OPA_INDEX = "registry.invalid/opa@sha256:" + "c" * 64
ROOTS, ACCESS = "7" * 64, "8" * 64
ADAPTERS = "security-adapters.json"
IMAGES = {
    "gateway": {"stage-gateway": SERVICES, "gateway": ENVOY},
    "processor": {"stage-inputs": SERVICES, "processor": SERVICES},
    "connector": {"stage-inputs": SERVICES, "stage-backend": SERVICES, "connector": SERVICES, "backend": SERVICES},
    "tokend": {"stage-inputs": SERVICES, "tokend": SERVICES},
    "revocation": {"stage-inputs": SERVICES, "revocation": SERVICES},
    **{f"wal-{index}": {"stage-inputs": SERVICES, "wal": SERVICES} for index in range(3)},
}
ADAPTER_IMAGES = {
    "stage-opa": SERVICES,
    "stage-receipt-ledger": SERVICES,
    "opa": OPA,
    "receipt-ledger": SERVICES,
}


def program(name):
    """The stand-in bytes of one released program."""
    return name.encode()


def distribution(commit="b" * 40):
    """What the checks read of the distribution.json that a build writes."""
    programs = ("tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl")
    digests = {name: hashlib.sha256(program(name)).hexdigest() for name in programs}
    return {"version": "1", "binary_source_commit": commit, "packaging_source_commit": commit,
            "files": {"tatarusgate-1.tgz": {"bytes": 1, "sha256": "9" * 64},
                      **{f"bin/{name}": {"bytes": len(program(name)), "sha256": digest}
                         for name, digest in digests.items()}},
            "containers": IMAGES, "security_adapter_containers": ADAPTER_IMAGES,
            "oci_image": SERVICES, "envoy_index": ENVOY_INDEX,
            "opa_index": OPA_INDEX, "opa_image": OPA, "programs": digests}


def values(*, armed=False):
    """What `helm get values --all -o json` prints, as far as the checks read it."""
    return {"images": {"services": SERVICES, "envoy": ENVOY, "opa": OPA}, "trustRootsSha256": ROOTS,
            "trustDomain": "drill.example", "issuer": "https://tokens.tatarus.example",
            "resource": "https://records.tatarus.example/mcp", "revocationCluster": "pilot",
            "identities": {
                "gateway": "spiffe://tatarus.example/ns/gateway/sa/envoy",
                "tokenService": "spiffe://tatarus.example/ns/identity/sa/token-service",
                "revocation": "spiffe://tatarus.example/ns/identity/sa/revocation",
                "wal": [f"spiffe://tatarus.example/ns/audit/sa/wal-{number}" for number in range(3)]},
            "walAccess": {"version": 3, "sha256": ACCESS}, "securityAdaptersConfig": ADAPTERS if armed else "",
            "tokend": {"approvalDesk": {"enabled": False, "port": 8444}},
            "evaluationAdapters": not armed, "storage": {"size": "1Gi"}, "inputRevision": "1",
            "identitySecrets": {"processor": "processor-1"}, "configMaps": {"processor": "processor-1"},
            "bootstrap": {"backend": False, "revocation": False, "notAfter": None}}


def set_sources(pods, installed):
    """Populate the Pod volume references emitted by the chart's active roles."""
    sources = renewal_evidence.pod_sources(renewal_evidence.effective_references(installed, "gateway"))
    for item in pods["items"]:
        role = deployment_manifest.cluster_record.workload(item, "gateway")
        item["spec"]["volumes"] = [
            {"name": volume, kind: {"secretName" if kind == "secret" else "name": name}}
            for mounts in sources.values() for consumer, volume, kind, name in mounts if consumer == role]
        containers = {container["name"]: container for field in ("initContainers", "containers")
                      for container in item["spec"][field]}
        for container in containers.values():
            container.pop("volumeMounts", None)
            if container["name"].startswith("stage-"):
                container["args"] = ["stage-runtime"]
        copies = {}
        armed = bool(installed.get("securityAdaptersConfig"))
        encrypted = installed.get("securitySidecars", {}).get("enabled", False)
        for mounts in sources.values():
            for consumer, volume, _, _ in mounts:
                if consumer != role:
                    continue
                for stage, path, operation in renewal_evidence.source_usage(role, volume, armed=armed, encrypted=encrypted):
                    containers[stage].setdefault("volumeMounts", []).append(
                        {"name": volume, "mountPath": path, "readOnly": True})
                    if operation is not None:
                        copies.setdefault(stage, []).extend(operation)
        for stage, args in copies.items():
            containers[stage]["args"] = chart_runtime_args.expected(role, stage, installed, "gateway")
            target, service = renewal_evidence.STAGED_TARGET[stage]
            service = ("wal" if role.startswith("wal-") else role) if service is None else service
            item["spec"]["volumes"].append({"name": target, "emptyDir": {}})
            containers[stage].setdefault("volumeMounts", []).append(
                {"name": target, "mountPath": "/work"})
            containers[service].setdefault("volumeMounts", []).append(
                {"name": target, "mountPath": "/run/tatarus", "readOnly": True})
        if role == "processor" and armed:
            claim = installed.get("existingClaims", {}).get("processor") or "state-gateway-processor-0"
            item["spec"]["volumes"].append({"name": "state", "persistentVolumeClaim": {"claimName": claim}})
            containers["stage-inputs"]["volumeMounts"].append({"name": "state", "mountPath": "/var/lib/tatarus"})
            containers["processor"]["volumeMounts"].append(
                {"name": "state", "mountPath": "/var/lib/tatarus/private", "subPath": "private"})
            for vol_name, path, init_c, writer, reader in (
                ("opa-socket", "/run/opa", "stage-opa", "opa", "processor"),
                ("receipt-ledger-socket", "/run/receipt-ledger", "stage-receipt-ledger", "receipt-ledger", "processor"),
            ):
                item["spec"]["volumes"].append({"name": vol_name, "emptyDir": {}})
                containers[init_c].setdefault("volumeMounts", []).append({"name": vol_name, "mountPath": path})
                mount = {"name": vol_name, "mountPath": path + "/private", "subPath": "private"}
                containers[writer].setdefault("volumeMounts", []).append(mount)
                containers[reader].setdefault("volumeMounts", []).append(mount | {"readOnly": True})
        for stage, container in containers.items():
            if stage.startswith("stage-"):
                container["args"] = chart_runtime_args.expected(role, stage, installed, "gateway")
        for container in containers.values():
            container["args"] = chart_runtime_args.expected(role, container["name"], installed, "gateway")


def pod(workload, on, *, armed=False):
    """One Pod of the release `gateway` as `kubectl get pods -o json` lists it."""
    role, _, replica = workload.partition("-")
    labels = {"app.kubernetes.io/name": "tatarusgate", "app.kubernetes.io/instance": "gateway",
              "app.kubernetes.io/component": role}
    if replica:
        labels["tatarusgate.io/replica"] = replica
    role_images = dict(IMAGES.get(workload, {}))
    if workload == "processor" and armed:
        role_images.update(ADAPTER_IMAGES)
    listed = [{"name": name, "image": image} for name, image in role_images.items()]
    binaries = {
        "gateway": "/usr/local/bin/envoy",
        "processor": "/usr/local/bin/tatarus-extproc-server",
        "opa": "/opa",
        "receipt-ledger": "/usr/local/bin/tatarusctl",
        "connector": "/usr/local/bin/tatarus-connector",
        "backend": "/usr/local/bin/tatarus-connector",
        "tokend": "/usr/local/bin/tatarus-tokend",
        "wal": "/usr/local/bin/tatarus-wald",
    }
    for container in listed:
        name = container["name"]
        container["command"] = [binaries.get(name, "/usr/local/bin/tatarusctl")]
        container["args"] = (["stage-runtime"] if name.startswith("stage-") else
                             {"gateway": ["-c", "/etc/tatarus/envoy.yaml"],
                              "opa": ["run", "--server", "--addr=unix:///run/opa/private/opa.sock",
                                      "--unix-socket-perm=660", "--skip-version-check", "/run/opa/policy"],
                              "receipt-ledger": [
                                  "receipt-ledger", "serve",
                                  "--socket", "/run/receipt-ledger/private/ledger.sock",
                                  "--processor-uid", "10011",
                                  "--socket-group", "12001",
                                  "--state-dir", "/var/lib/tatarus/receipt-ledger/private",
                                  "--trust-roots", "/run/tatarus/config/trust-roots.json",
                                  "--trust-roots-sha256", ROOTS,
                                  "--node-chain", "/run/tatarus/config/node-chain.json",
                                  "--ledger-identity", "spiffe://drill.example/ns/audit/sa/receipt-ledger",
                              ],
                              "backend": ["backend", "--require-attribution"]}.get(name, ["serve"]))
        if workload == "processor" and name == "stage-inputs":
            container["env"] = [{"name": "TATARUS_STAGE_POD_NAME",
                                 "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.name"}}}]
            container["args"] += ["--require-pod-name", "gateway-processor-0"]
        if name == "tokend":
            container["args"] += ["--expected-token-port", "8443"]
        if container["name"] in ("processor", "connector"):
            container["args"] += ["--trust-roots-sha256", ROOTS]
        if container["name"] == "processor":
            container["args"] += ["--wal-access-version", "3", "--wal-access-sha256", ACCESS, *(
                ["--security-adapters", "/run/tatarus/config/" + ADAPTERS,
                 "--accounting-dir", "/var/lib/tatarus/private/accounting"]
                if armed else ["--evaluation-adapters"])]
    staged = [container for container in listed if container["name"].startswith("stage-")]
    served = [container for container in listed if container not in staged]
    # A node reports the image it runs beside the image that was asked for.
    running = [[{"name": container["name"], "imageID": container["image"], "state": state, "ready": True}
                for container in group]
               for group, state in ((staged, {"terminated": {"exitCode": 0}}), (served, {"running": {}}))]
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"gateway-{workload}-0", "uid": f"uid-{workload}",
                         "namespace": "gateway", "labels": labels},
            "spec": {"nodeName": on, "initContainers": staged, "containers": served},
            "status": {"phase": "Running", "initContainerStatuses": running[0], "containerStatuses": running[1]}}


def inventory(names=("north", "south", "west"), *, armed=False):
    """Three machines, one log replica on each, and the other workloads beside them."""
    nodes = {"apiVersion": "v1", "kind": "List", "items": [node(name) for name in names]}
    pods = {"apiVersion": "v1", "kind": "List", "items": [
        *(pod(f"wal-{index}", name) for index, name in enumerate(names)),
        *(pod(name, names[0], armed=armed) for name in ("processor", "connector", "gateway", "tokend", "revocation")),
    ]}
    set_sources(pods, values(armed=armed))
    return nodes, pods


def deploy(root, commit="b" * 40, *, armed=False):
    """Write root/deployment and the root/images it names, and return them loaded."""
    write(root / "images", distribution(commit))
    (root / "deployment").write_bytes(deployment_manifest.describe(
        (root / "images").read_bytes(), values(armed=armed), inventory()[0], "gateway", "gateway"))
    return deployment_manifest.load(root / "deployment", root / "images")


def stage_cluster(root, candidate, nodes=None, pods=None):
    default = inventory()
    return write(root / "cluster", {
        "schema": "tatarus.cluster-record.v1", "candidate": candidate, "scope": "measured",
        "profile": "production",
        "nodes_sha256": write(root / "cluster.nodes", default[0] if nodes is None else nodes),
        "pods_sha256": write(root / "cluster.pods", default[1] if pods is None else pods),
    })


def stage(root, dashboard, *, armed=False):
    candidate = dashboard["candidate"]
    stage_cluster(root, candidate, *inventory(armed=armed))
    floor = review.read(review.FLOOR)[1]
    operations = {name: {step: {"operation": name, "body_sha256": "4" * 64, "audience": "connector"}
                         for step in ("decision", "intent", "mint", "dispatch", "backend")}
                  for name in ("read", "annotation")}
    operations["annotation"]["verified_approval"] = dict(operations["annotation"]["decision"])
    records = {k: ["read", "annotation", "retry"] for k in ("intent", "mint", "outcome", "receipt")}
    records["approval"] = ["annotation", "retry"]
    hop = {"parent_audience": "gateway", "parent_scopes": ["lookup"],
           "id": "exchange", "audiences": ["connector"], "expected_audience": "connector",
           "caller_key_sha256": "f" * 64, "bound_key_sha256": "f" * 64, "issued_ms": 1,
           "expires_ms": 60001, "parent_issued_ms": 1, "parent_expires_ms": 60001, "granted_scopes": ["read"],
           "permitted_scopes": ["read", "annotate"]}
    data = {
        "RC-1": counts(["connector_read", "connector_annotation"],
                       ["workload", "proxy", "workload_with_credential", "proxy_with_credential"]),
        "RC-2": {"floor_sha256": floor,
                 "checks": counts(["permitted"], ["floor_denial", "evaluation_error"])},
        "RC-3": {"root_scopes": {"gateway": ["lookup"], "connector": ["read", "annotate"]},
                 "hops": [hop], "checks": counts(no=["extra_audience", "wider_scope",
                                                     "later_expiry", "wrong_key"])},
        "RC-4": counts(["granted"], ["outside_task", "benign_override"]),
        "RC-5": {"operations": operations,
                 "checks": counts(no=["changed_body", "changed_destination", "changed_operation",
                                       "without_approval", "wrong_approval_origin"])},
        "RC-6": {"start_ms": 60_000, "deadline_ns": 200, "profile": "production",
                 "boundary_receipt": boundary_receipt(candidate, 60_000),
                 "days": [write(root / "RC-6.00", day(candidate, 60_000, 2))],
                 "renewals_sha256": write_renewals(root / "RC-6.renewals", renewal_bundle(
                     candidate, 60_000, 2, armed=armed))},
        "RC-7": {"checks": counts(["caller_notified", "restart_reconciled"],
                                   ["without_intent_quorum", "dependent_while_unknown",
                                    "dependent_after_restart", "duplicate_effect"]),
                 "operation": "retry", "pending": "a" * 64, "recovered": "a" * 64,
                 "missing_before": 1, "missing_after": 0, "backend_effects": 1},
        "RC-8": {"floor_sha256": floor, "checks": counts(["unchanged"],
                    ["weaker_probe", "weaker_corpus", "weaker_structure"])},
        "RC-9": {"records": records, "checks": counts(["detected_" + k for k in records])},
        "RC-10": route(root, candidate, armed=armed),
    }
    for row in dashboard["gates"]:
        key = row["id"]
        if key in data:
            raw = data[key] if key == "RC-10" else {
                "schema": "tatarus.capture.v1", "candidate": candidate, "scope": "measured",
                "profile": "production",
                "claim": key, "observations": data[key],
            }
            write(root / key, {"schema": "tatarus.release-evidence.v1", "claim": key,
                               "result": row["result"],
                               "capture_sha256": write(root / f"{key}.capture", raw)})


class CommitFloorBinding(unittest.TestCase):
    def test_floor_sha256_for_commit_reads_candidate_git_blob_not_working_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git = lambda *a: subprocess.run(
                ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@invalid", *a],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            git("init", "--quiet", "--initial-branch=main")
            floor_path = repo / review.FLOOR_RELPATH
            floor_path.parent.mkdir(parents=True, exist_ok=True)
            v1 = b"forbid(principal, action, resource);\n"
            floor_path.write_bytes(v1)
            git("add", review.FLOOR_RELPATH)
            git("commit", "-q", "-m", "v1")
            c1 = git("rev-parse", "HEAD")

            v2 = b"forbid(principal, action, resource) when { true };\n"
            floor_path.write_bytes(v2)
            git("add", review.FLOOR_RELPATH)
            git("commit", "-q", "-m", "v2")
            c2 = git("rev-parse", "HEAD")

            self.assertEqual(review.floor_sha256_for_commit(c1, repo=repo), hashlib.sha256(v1).hexdigest())
            self.assertEqual(review.floor_sha256_for_commit(c2, repo=repo), hashlib.sha256(v2).hexdigest())
            self.assertNotEqual(review.floor_sha256_for_commit(c1, repo=repo), hashlib.sha256(v2).hexdigest())
            with self.assertRaises(ValueError):
                review.floor_sha256_for_commit("HEAD", repo=repo)
            with self.assertRaises(ValueError):
                review.floor_sha256_for_commit("0" * 40, repo=repo)


class Review(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(review.profile, "PRODUCTION_DRILL_DAYS", 1))
        self.enterContext(patch.object(review.profile, "PRODUCTION_DRILL_MINUTES", 2))
        self.enterContext(patch.object(review, "floor_sha256_for_commit", return_value=review.read(review.FLOOR)[1]))
        self.deployment = deploy(self.root, armed=True)
        self.identity = {"commit": "b" * 40, "environment": "lab", "deployment_sha256": self.deployment.sha256}
        self.gates = [{"id": key, "result": {
            "candidate": self.identity, "outcome": "pass", "level": "deployed",
            "conditions": "observed", "evidence": "https://example.org/" + key,
        }} for key in acceptance.RELEASE_1A]
        self.stage()

    def stage(self):
        stage(self.root, {"candidate": self.identity, "gates": self.gates}, armed=self.deployment.adapters)

    def check(self):
        return review.collect(self.root, self.identity, self.deployment, self.gates, series=True,
                              image_inventory=(self.root / "images").read_bytes())

    def change(self, key, edit):
        index = read(self.root / key)
        path = self.root / (key + ".capture")
        data = read(path)
        edit(data.get("observations", data))
        index["capture_sha256"] = write(path, data)
        write(self.root / key, index)

    def test_whole_bundle_and_offline_cli(self):
        result = self.check()
        self.assertIs(result["release_authorized"], False)
        self.assertEqual(len(result["reports_sha256"]), 10)
        self.assertEqual(result["cluster"], {
            "record_sha256": hashlib.sha256((self.root / "cluster").read_bytes()).hexdigest(),
            "nodes": 3, "log_replica_nodes": 3, "profile": "production", "containers": self.deployment.containers})
        self.assertEqual(result["programs"], distribution()["programs"])
        self.assertEqual(result["measurements"]["RC-10"]["normal"]["p99_difference_ns"], 11)
        self.assertEqual(result["measurements"]["RC-6"]["connected_pairs"], 4)
        args = ["--deployment", self.root / "deployment", "--image-inventory", self.root / "images",
                "--environment", "lab", "--commit", self.identity["commit"], "--proofs", self.root,
                "--profile", "production"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(review.main([str(arg) for arg in args] + ["--include-series"]), 0)
        self.assertEqual(json.loads(out.getvalue()), result)
        (self.root / "RC-10").unlink()
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(review.main([str(arg) for arg in args]), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertEqual(review.main([str(arg) for arg in args] + ["--claim", "RC-7"]), 0)

    def test_replaced_inputs_and_pods_keep_the_drill_candidate(self):
        """The qualification flow keeps one candidate across replacement Pods."""
        images = (self.root / "images").read_bytes()
        nodes, pods = inventory(armed=True)
        renewed = values(armed=True) | {
            "configMaps": {"processor": "processor-config-v2", "connector": "connector-config-v2",
                           "tokend": "tokend-config-v2"},
            "identitySecrets": {"processor": "processor-identity-v2", "tokend": "tokend-identity-v2",
                                "wal-0": "wal-0-identity-v2"},
            "inputRevision": "2",
        }
        # StatefulSet Pod names survive replacement. Every UID changes and
        # the Deployment creates an Envoy Pod with a new generated name.
        for index, item in enumerate(pods["items"]):
            if item["metadata"]["labels"]["app.kubernetes.io/component"] == "gateway":
                item["metadata"]["name"] += "-replacement"
            item["metadata"]["uid"] = f"replacement-{index}"
        set_sources(pods, renewed)
        after = deployment_manifest.describe(images, renewed, nodes, "gateway", "gateway")
        self.assertEqual(after, (self.root / "deployment").read_bytes())
        stage_cluster(self.root, self.identity, nodes, pods)
        with self.assertRaisesRegex(ValueError, "RC-6 observation check failed"):
            self.check()
        source = self.root / "RC-6.renewals"
        bundle = json.loads(source.read_bytes())
        state = bundle["states"][-1]
        state.update(values=renewed, nodes=nodes, pods=pods,
                     staged_inputs=dict.fromkeys(renewal_evidence.staged_references(renewed, "gateway"), "c" * 64),
                     review={"reviewer": "fixture-reviewer", "record_sha256": "e" * 64})
        self.change("RC-6", lambda data: data.update(
            renewals_sha256=write_renewals(source, bundle)))
        self.assertEqual(self.check()["measurements"]["RC-6"]["drills"], 2)

        changed = deployment_manifest.describe(images, renewed | {"trustRootsSha256": "a" * 64},
                                               nodes, "gateway", "gateway")
        self.assertNotEqual(after, changed)
        with self.assertRaisesRegex(ValueError, "of another candidate"):
            review.collect(self.root, self.identity, deployment_manifest.check(changed, images),
                           self.gates, series=True, image_inventory=images)

    def test_production_refuses_missing_or_changed_renewal_evidence(self):
        source = self.root / "RC-6.renewals"
        original = source.read_bytes()
        source.unlink()
        with self.assertRaisesRegex(ValueError, "RC-6 observation check failed"):
            self.check()
        source.write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "RC-6 observation check failed"):
            self.check()

        bundle = json.loads(original)
        bundle["states"][0]["values"]["refreshWorkingCertificates"] = True
        pin = write_renewals(source, bundle)
        self.change("RC-6", lambda data: data.update(renewals_sha256=pin))
        with self.assertRaisesRegex(ValueError, "RC-6 observation check failed"):
            self.check()

    def test_production_refuses_noncanonical_renewal_evidence_even_with_a_matching_pin(self):
        source = self.root / "RC-6.renewals"
        pretty = json.dumps(json.loads(source.read_bytes()), indent=2).encode()
        source.write_bytes(pretty)
        self.change("RC-6", lambda data: data.update(
            renewals_sha256=hashlib.sha256(pretty).hexdigest()))
        with self.assertRaisesRegex(ValueError, "RC-6 observation check failed"):
            self.check()

    def test_renewal_snapshot_requires_reviewed_input_pins_and_coverage(self):
        images = (self.root / "images").read_bytes()
        bundle = renewal_bundle(self.identity, 1000, 2, armed=True)
        state = bundle["states"][0]
        state["values"]["identitySecrets"]["connector"] = "connector-identity-v2"
        references = renewal_evidence.staged_references(state["values"], "gateway")
        self.assertTrue({"identitySecrets.processor", "identitySecrets.connector",
                         "identitySecrets.gateway", "configMaps.processor",
                         "configMaps.connector", "backendCredentialSecret"} <= references)
        state["staged_inputs"].pop("configMaps.connector")
        with self.assertRaisesRegex(ValueError, "staged-input digest"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        state["staged_inputs"]["configMaps.connector"] = "c" * 64
        state["staged_inputs"].pop("identitySecrets.processor")
        with self.assertRaisesRegex(ValueError, "staged-input digest"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        state["staged_inputs"]["identitySecrets.processor"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "mounts another staged source"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        set_sources(state["pods"], state["values"])
        bundle["states"][-1]["values"]["identitySecrets"]["connector"] = "connector-identity-v2"
        set_sources(bundle["states"][-1]["pods"], bundle["states"][-1]["values"])
        bundle["states"][-1]["review"]["record_sha256"] = "e" * 64
        renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        next_state = bundle["states"][-1]
        next_state["staged_inputs"]["identitySecrets.processor"] = "f" * 64
        next_state["review"]["record_sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "reused a review record"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        next_state["review"]["record_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "did not replace its consuming Pod"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        for item in next_state["pods"]["items"]:
            if deployment_manifest.cluster_record.workload(item, "gateway") == "processor":
                item["metadata"]["uid"] = "processor-replacement"
        renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        bundle["states"].pop()
        with self.assertRaisesRegex(ValueError, "after the drill series"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000,
                                    121_000)

        bundle["states"].append(dict(state, observed_ms=1000 + renewal_evidence.MAX_GAP_MS + 1))
        with self.assertRaisesRegex(ValueError, "missing or unordered"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000,
                                    121_000)

    def test_renewal_stage_uses_each_reviewed_source(self):
        images = (self.root / "images").read_bytes()
        bundle = renewal_bundle(self.identity, 1000, 2, armed=True)
        first = bundle["states"][0]
        processor = next(item for item in first["pods"]["items"]
                         if deployment_manifest.cluster_record.workload(item, "gateway") == "processor")
        stage = next(item for item in processor["spec"]["initContainers"]
                     if item["name"] == "stage-inputs")
        stage["args"].append("--copy-dir=/unreviewed:/work/config")
        with self.assertRaisesRegex(ValueError, "processor/stage-inputs arguments differ"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        stage["args"].pop()
        mount = next(item for item in stage["volumeMounts"] if item["name"] == "config-source")
        mount["name"] = "unreviewed-source"
        with self.assertRaisesRegex(ValueError, "does not mount the reviewed source"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)

        mount["name"] = "config-source"
        service = next(item for item in processor["spec"]["containers"] if item["name"] == "processor")
        service["volumeMounts"].append({"name": "unreviewed-source",
                                        "mountPath": "/run/tatarus/config", "readOnly": True})
        with self.assertRaisesRegex(ValueError, "staged-input destination is not shared"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)
        service["volumeMounts"].pop()

        connector = next(item for item in first["pods"]["items"]
                         if deployment_manifest.cluster_record.workload(item, "gateway") == "connector")
        stage = next(item for item in connector["spec"]["initContainers"]
                     if item["name"] == "stage-inputs")
        mount = next(item for item in stage["volumeMounts"] if item["name"] == "backend-source")
        mount["name"] = "unreviewed-source"
        with self.assertRaisesRegex(ValueError, "does not mount the reviewed source"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)

    def test_renewal_mount_normalization_isolation_and_uid_reuse(self):
        # Normalized mountPath overlap, subPathExpr, mountPropagation, and non-dict entries fail closed.
        base = [{"name": "config-source", "mountPath": "/source/config", "readOnly": True}]
        renewal_evidence.checked_mount(base, "/source/config", "config-source", True)
        for bad_mounts in (
            [*base, {"name": "evil", "mountPath": "//source/config/sub", "readOnly": True}],
            [*base, {"name": "evil", "mountPath": "/source/config/./sub", "readOnly": True}],
            [*base, {"name": "evil", "mountPath": "/source/../source/config/sub", "readOnly": True}],
            [{"name": "config-source", "mountPath": "/source/config", "readOnly": True, "subPathExpr": "$(POD)"}],
            [{"name": "config-source", "mountPath": "/source/config", "readOnly": True, "mountPropagation": "Bidirectional"}],
            [*base, "not-a-dict"],
        ):
            with self.subTest(bad_mounts=bad_mounts), self.assertRaises(ValueError):
                renewal_evidence.checked_mount(bad_mounts, "/source/config", "config-source", True)

        # env, envFrom, and volumeDevices on any container are rejected.
        images = (self.root / "images").read_bytes()
        for field, value in (
            ("env", [{"name": "INJECT", "value": "1"}]),
            ("envFrom", [{"configMapRef": {"name": "extra"}}]),
            ("volumeDevices", [{"name": "dev", "devicePath": "/dev/x"}]),
        ):
            bundle = renewal_bundle(self.identity, 60_000, 2, armed=True)
            proc = next(item for item in bundle["states"][0]["pods"]["items"]
                        if deployment_manifest.cluster_record.workload(item, "gateway") == "processor")
            proc["spec"]["containers"][0][field] = value
            with self.subTest(forbidden=field), self.assertRaisesRegex(ValueError, field):
                renewal_evidence.verify(bundle, self.identity, self.deployment, images, 60_000, 180_000)

        # Reusing a Pod UID from an earlier snapshot (not only the immediately preceding one) fails closed.
        bundle = renewal_bundle(self.identity, 60_000, 2, armed=True)
        mid = deepcopy(bundle["states"][0])
        mid["observed_ms"] = 120_000
        mid["staged_inputs"]["configMaps.processor"] = "e" * 64
        mid["review"] = {"reviewer": "fixture-reviewer", "record_sha256": "e" * 64}
        mid_proc = next(item for item in mid["pods"]["items"]
                        if deployment_manifest.cluster_record.workload(item, "gateway") == "processor")
        mid_proc["metadata"]["uid"] = "uid-processor-v2"
        end = bundle["states"][1]
        end["staged_inputs"]["configMaps.processor"] = "f" * 64
        end["review"] = {"reviewer": "fixture-reviewer", "record_sha256": "f" * 64}
        # end keeps "uid-processor", which appeared in states[0] before mid ("uid-processor-v2").
        bundle["states"] = [bundle["states"][0], mid, end]
        with self.assertRaisesRegex(ValueError, "did not replace its consuming Pod"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 60_000, 180_000)

    def test_backend_cannot_enable_unpinned_bootstrap(self):
        images = (self.root / "images").read_bytes()
        bundle = renewal_bundle(self.identity, 1000, 2, armed=True)
        connector = next(item for item in bundle["states"][0]["pods"]["items"]
                         if deployment_manifest.cluster_record.workload(item, "gateway") == "connector")
        backend = next(item for item in connector["spec"]["containers"] if item["name"] == "backend")
        backend["args"] += ["--bootstrap-seed", "/seed/records.json",
                            "--bootstrap-not-after", "1800000000000"]
        with self.assertRaisesRegex(ValueError, "connector/backend arguments differ from the chart"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)

    def test_processor_cannot_change_wal_quorum_or_replicas(self):
        images = (self.root / "images").read_bytes()
        for change in ("quorum", "replicas"):
            with self.subTest(change=change):
                bundle = renewal_bundle(self.identity, 1000, 2, armed=True)
                processor = next(item for item in bundle["states"][0]["pods"]["items"]
                                 if deployment_manifest.cluster_record.workload(item, "gateway") == "processor")
                args = next(item for item in processor["spec"]["containers"]
                            if item["name"] == "processor")["args"]
                if change == "quorum":
                    args[args.index("--wal-quorum") + 1] = "3"
                else:
                    del args[args.index("--wal-quorum"):args.index("--wal-quorum") + 2]
                    del args[args.index("--wal-replica") + 2:]
                with self.assertRaisesRegex(ValueError, "processor/processor arguments differ from the chart"):
                    renewal_evidence.verify(bundle, self.identity, self.deployment, images, 1000, 121_000)

    def test_final_renewal_snapshot_must_be_observed_after_the_series(self):
        images = (self.root / "images").read_bytes()
        end = time.time_ns() // 1_000_000 - 1000
        start = end - 2 * release_drills.MINUTE_MS
        bundle = renewal_bundle(self.identity, start, 2, armed=True)
        bundle["states"][-1]["observed_ms"] = end + release_drills.MINUTE_MS
        with self.assertRaisesRegex(ValueError, "outside the drill window"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, start, end)
        bundle["states"].pop()
        with self.assertRaisesRegex(ValueError, "after the drill series"):
            renewal_evidence.verify(bundle, self.identity, self.deployment, images, start, end)

    def test_each_claim_requires_substantive_evidence_even_with_fresh_hashes(self):
        for key, edit in (
            ("RC-1", lambda x: x["proxy"].update(accepted=1)),
            ("RC-2", lambda x: x.update(floor_sha256="1" * 64)),
            ("RC-3", lambda x: x["hops"][0].update(expires_ms=60002)),
            ("RC-3", lambda x: x["hops"][0].update(parent_expires_ms=60002)),
            ("RC-3", lambda x: x["hops"][0].update(parent_scopes=[])),
            ("RC-3", lambda x: x["hops"][0].update(granted_scopes=[])),
            ("RC-3", lambda x: x["hops"][0].update(granted_scopes=["other"])),
            ("RC-3", lambda x: x["hops"][0].update(audiences=[])),
            ("RC-3", lambda x: x["hops"][0].update(bound_key_sha256="1" * 64)),
            ("RC-4", lambda x: x["outside_task"].update(accepted=False)),
            ("RC-5", lambda x: x["operations"]["read"]["backend"].update(audience="other")),
            ("RC-6", lambda x: x["boundary_receipt"]["boundary"]["stale"].update(age_ms=4999)),
            ("RC-7", lambda x: x.update(backend_effects=2)),
            ("RC-7", lambda x: x.update(recovered="b" * 64)),
            ("RC-8", lambda x: x["checks"]["weaker_structure"].update(attempts=0)),
            ("RC-9", lambda x: x["records"]["outcome"].pop()),
            ("RC-10", lambda x: x["runs"].pop("tokend")),
            ("RC-10", lambda x: x.update(scope="fixture")),
            ("RC-10", lambda x: x["runs"]["normal"]["gateway"]["samples"][0].update(outcome="error")),
        ):
            with self.subTest(key=key):
                self.stage()
                self.change(key, edit)
                with self.assertRaisesRegex(ValueError, key):
                    self.check()

    def test_route_plan_binds_the_profile_before_sampling(self):
        path = self.root / "RC-10.plan"
        plan = read(path)
        for selected, other in (("production", "test-environment"), ("test-environment", "production")):
            with self.subTest(profile=selected):
                self.change_route(lambda current, runs: current.update(profile=selected))
                review.inspect(self.root, "RC-10", self.identity, qualification=selected)
                with self.assertRaisesRegex(ValueError, "profile"):
                    review.inspect(self.root, "RC-10", self.identity, qualification=other)
                # Replacing the plan alone cannot move the original capture to another profile.
                write(path, plan | {"profile": other})
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    review.inspect(self.root, "RC-10", self.identity, qualification=other)

    def test_route_plan_requires_a_known_profile_even_with_fresh_hashes(self):
        path = self.root / "RC-10.plan"
        plan = read(path)
        del plan["profile"]
        for patch in ({}, {"profile": None}, {"profile": "unknown"}):
            with self.subTest(change=patch):
                pin = write(path, plan | patch)
                self.change("RC-10", lambda capture: capture.update(plan_sha256=pin))
                with self.assertRaisesRegex(ValueError, "profile"):
                    review.inspect(self.root, "RC-10", self.identity, qualification="production")

    def test_route_requires_successes_on_the_same_attempts_and_honours_outage_budgets(self):
        report = self.check()["measurements"]["RC-10"]
        self.assertEqual(report["normal"]["paired_successes"], 100)
        self.assertEqual(report["tokend"]["paired_successes"], 0)
        self.assertEqual(report["tokend"]["gateway"]["timeouts"], 100)

        def different_successes(capture):
            # Both arms have 100 successes, only 99 of them on the same attempts.
            baseline = capture["runs"]["normal"]["baseline"]["samples"]
            baseline[0]["outcome"] = "denied"
            baseline[-1]["outcome"] = "ok"

        self.change("RC-10", different_successes)
        with self.assertRaisesRegex(ValueError, "RC-10"):
            self.check()

    def test_release_review_replays_sources_even_when_compact_route_meets_every_budget(self):
        def change_one_observation(capture):
            capture["runs"]["normal"]["gateway"]["samples"][0]["elapsed_ns"] = 1501

        def legacy_capture(capture):
            del capture["sources_sha256"]
            capture["schema"] = "tatarus.route-capture.v1"

        self.change("RC-10", change_one_observation)
        with self.assertRaisesRegex(ValueError, "monitored arm records"):
            review.inspect(self.root, "RC-10", self.identity)
        self.stage()
        self.change("RC-10", legacy_capture)
        with self.assertRaisesRegex(ValueError, "observed route sources"):
            review.inspect(self.root, "RC-10", self.identity)
        self.stage()
        monitor = self.root / "normal-gateway.monitor"
        monitor.write_bytes(monitor.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            review.inspect(self.root, "RC-10", self.identity)

    def test_qualification_reopens_https_arm_files_and_their_post_run_monitors(self):
        capture = read(self.root / "RC-10.capture")
        entries = []
        for condition, pair in capture["runs"].items():
            for side, observation in pair.items():
                name = f"{condition}-{side}"
                monitor = self.root / f"{name}.monitor"
                timing = {"started_at": "2026-12-17T00:00:10Z", "finished_at": "2026-12-17T00:00:11Z",
                          "warmup_attempts": 0, "endpoint_sha256": "b" * 64, "server_leaf_sha256": "e" * 64,
                          "protocol": "https-mtls-http1.1-fresh-connection", "fault_evidence_sha256": None,
                          "python_version": "3.12.0", "release_authorized": False}
                arm = {"schema": "tatarus.route-arm.v1", "plan_sha256": capture["plan_sha256"], "arm": side,
                       "condition": condition, "observation": observation, "collection": timing}
                entries.append({"file": name, "sha256": write(self.root / name, arm),
                                "window": {"arm": side, "condition": condition,
                                           "unavailable": [] if condition == "normal" else [condition],
                                           "from_utc": "2026-12-17T00:00:00Z", "through_utc": timing["finished_at"],
                                           "evidence_file": monitor.name,
                                           "evidence_sha256": hashlib.sha256(monitor.read_bytes()).hexdigest()}})
        pin = write(self.root / "RC-10.sources", {"schema": "tatarus.route-arms.v2", "arms": entries})
        self.change("RC-10", lambda capture: capture.update(sources_sha256=pin))
        self.assertEqual(review.inspect(self.root, "RC-10", self.identity)[2]["normal"]["paired_successes"], 100)
        (self.root / "revocation-gateway.monitor").write_bytes(b"altered fixture observations")
        with self.assertRaisesRegex(ValueError, "monitor evidence"):
            review.inspect(self.root, "RC-10", self.identity)

    def test_route_outage_budget_miss_is_reported_and_refuses_review(self):
        # A smaller baseline p99 alone can make the measured added p99 excessive.
        def change(capture):
            for sample in capture["runs"]["tokend"]["baseline"]["samples"]:
                sample["elapsed_ns"] -= 1

        self.change("RC-10", change)
        plan = read(self.root / "RC-10.plan")
        capture = read(self.root / "RC-10.capture")
        report = review.route_latency.compare(plan, capture, capture["plan_sha256"])
        self.assertIs(report["release_authorized"], False)
        self.assertEqual(report["runs"]["normal"]["budget_failures"], [])
        self.assertEqual(report["runs"]["tokend"]["budget_failures"],
                         ["max_p99_difference_ns", "max_paired_delta_p99_ns"])
        with self.assertRaisesRegex(ValueError, "RC-10"):
            self.check()

    def change_route(self, edit):
        """Edit the plan and the runs together, as one consistent and freshly pinned measurement."""
        plan = read(self.root / "RC-10.plan")

        def change(capture):
            edit(plan, capture["runs"])
            capture["plan_sha256"] = write(self.root / "RC-10.plan", plan)
            route_sources(self.root, plan, capture)

        self.change("RC-10", change)

    def set_adapters(self, *, armed):
        self.deployment = deploy(self.root, armed=armed)
        self.identity["deployment_sha256"] = self.deployment.sha256
        self.stage()

    def test_unarmed_receipts_cannot_pass_a_bundle_or_individual_review(self):
        self.set_adapters(armed=False)
        with self.assertRaisesRegex(ValueError, "RC-9 requires armed security adapters"):
            self.check()
        # Keep the receipt capture, profile and cluster pins internally consistent.
        # The deployment itself cannot have produced these receipts.
        for profile in ("production", "test-environment"):
            cluster = self.root / "cluster"
            write(cluster, read(cluster) | {"profile": profile})
            capture, index = self.root / "RC-9.capture", self.root / "RC-9"
            pin = write(capture, read(capture) | {"profile": profile})
            write(index, read(index) | {"capture_sha256": pin})
            review.inspect(self.root, "RC-9", self.identity, qualification=profile)
            args = ["--deployment", str(self.root / "deployment"), "--image-inventory", str(self.root / "images"),
                    "--environment", "lab", "--commit", self.identity["commit"], "--proofs", str(self.root),
                    "--profile", profile, "--claim", "RC-9"]
            with self.subTest(profile=profile), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(review.main(args), 1)
                self.assertIn("RC-9 requires armed security adapters", err.getvalue())
                self.assertEqual(out.getvalue(), "")

    def test_a_route_that_serves_a_call_without_what_it_needs_is_refused(self):
        self.check()
        for name in ("processor", "tokend", "wal-quorum", "revocation", "connector", "backend", "opa", "openfga"):
            # One served call of a hundred stays within every budget of the plan.
            with self.subTest(name=name):
                self.change_route(lambda _, runs: runs[name]["gateway"]["samples"][0].update(outcome="ok"))
                with self.assertRaisesRegex(ValueError, f"^RC-10 shows calls served without {name}$"):
                    self.check()
                self.change_route(lambda _, runs: runs[name]["gateway"]["samples"][0].update(outcome="denied"))
        self.check()

    def test_a_route_that_stops_with_one_log_replica_is_refused(self):
        def stop(name):
            def edit(plan, runs):
                # The reviewed budgets allow the outage. The claim does not.
                plan["budgets"][name].update(min_paired_successes=0, max_gateway_errors=101)
                for sample in runs[name]["gateway"]["samples"][:1]:
                    sample["outcome"] = "timeout"
            return edit

        for name in ("wal-0", "wal-1", "wal-2"):
            with self.subTest(name=name):
                self.stage()
                self.change_route(stop(name))
                with self.assertRaisesRegex(ValueError, f"^RC-10 shows too few calls served without {name}$"):
                    self.check()

    def test_the_route_plan_names_the_dependencies_of_the_deployment_and_no_other(self):
        def rename(old, new):
            def edit(plan, runs):
                plan["dependencies"][plan["dependencies"].index(old)] = new
                for named in (plan["budgets"], runs):
                    named[new] = named.pop(old)
            return edit

        def only(*names):
            def edit(plan, runs):
                plan["dependencies"] = list(names)
                for named in (plan["budgets"], runs):
                    for name in named.keys() - {"normal", *names}:
                        del named[name]
            return edit

        def add(name):
            def edit(plan, runs):
                plan["dependencies"].append(name)
                for named in (plan["budgets"], runs):
                    named[name] = named["tokend"]
            return edit

        def refused(edit):
            self.change_route(edit)
            with self.assertRaisesRegex(ValueError, "exactly the dependencies of the deployed route"):
                review.collect(self.root, self.identity, self.deployment, selected=("RC-10",))

        self.set_adapters(armed=False)
        review.collect(self.root, self.identity, self.deployment, selected=("RC-10",))
        names = read(self.root / "RC-10.plan")["dependencies"]
        for edit in (only("tokend"), rename("tokend", "mint"), add("opa"),
                     *(only(*(other for other in names if other != name)) for name in names)):
            self.stage()
            refused(edit)
        self.set_adapters(armed=True)
        for name in ("opa", "openfga", "vault", "receipt-ledger"):
            self.stage()
            names = read(self.root / "RC-10.plan")["dependencies"]
            refused(only(*(other for other in names if other != name)))

    def test_a_vault_or_ledger_outage_needs_a_figure_and_no_particular_outcome(self):
        self.check()

        def stop(plan, runs):
            for name in ("vault", "receipt-ledger"):
                plan["budgets"][name].update(min_paired_successes=0, max_gateway_errors=101)
                for sample in runs[name]["gateway"]["samples"]:
                    sample["outcome"] = "timeout"

        self.change_route(stop)
        measured = self.check()["measurements"]["RC-10"]
        self.assertEqual([measured[name]["gateway"]["successes"] for name in ("vault", "receipt-ledger")], [0, 0])

    def test_the_manifest_and_the_images_must_be_of_the_candidate(self):
        for change in ({"commit": "a" * 40}, {"deployment_sha256": "0" * 64}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "of another candidate"):
                review.collect(self.root, self.identity | change, self.deployment)

    def test_parent_lifetime_is_measured_from_its_own_issue_time(self):
        raw = read(self.root / "RC-3.capture")["observations"]
        first = raw["hops"][0]
        first.update(issued_ms=59_000, expires_ms=60_000)
        review.delegation(raw)
        for change in ({"parent_expires_ms": 60_002}, {"parent_issued_ms": 59_001},
                       {"parent_issued_ms": True}, {"parent_issued_ms": 0}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "lifetime"):
                review.delegation(raw | {"hops": [first | change]})
        del first["parent_issued_ms"]
        with self.assertRaises(ValueError):
            review.delegation(raw)

    def test_parent_is_checked_separately_from_destination_policy(self):
        raw = read(self.root / "RC-3.capture")["observations"]
        first = raw["hops"][0]
        # A different audience uses its own reviewed grant, even for renamed scopes.
        review.delegation(raw)
        next_hop = dict(first, id="next", parent_audience="connector",
                        parent_scopes=["read"], issued_ms=2, granted_scopes=["annotate"])
        raw["hops"].append(next_hop)
        with self.assertRaisesRegex(ValueError, "parent"):
            review.delegation(raw)
        next_hop["granted_scopes"] = ["read"]
        review.delegation(raw)
        for mutation in ({"parent_audience": "gateway"}, {"parent_scopes": ["annotate"]}, {"parent_issued_ms": 2}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                review.delegation(raw | {"hops": [first, next_hop | mutation]})
        raw["root_scopes"]["connector"] = []
        with self.assertRaisesRegex(ValueError, "root"):
            review.delegation(raw)

    def test_returning_to_an_audience_preserves_its_last_grant(self):
        raw = read(self.root / "RC-3.capture")["observations"]
        first = raw["hops"][0]
        raw["root_scopes"]["gateway"].append("change")
        back = dict(first, id="back", issued_ms=2, parent_audience="connector",
                    parent_scopes=["read"], expected_audience="gateway", audiences=["gateway"],
                    permitted_scopes=["lookup", "change"], granted_scopes=["lookup"])
        again = dict(first, id="again", issued_ms=3, parent_issued_ms=2)
        raw["hops"].extend([back, again])
        review.delegation(raw)
        for index, wider in ((1, "change"), (2, "annotate")):
            hops = raw["hops"][:index + 1]
            hops[-1] = hops[-1] | {"granted_scopes": [wider]}
            with self.subTest(hop=index), self.assertRaisesRegex(ValueError, "grant"):
                review.delegation(raw | {"hops": hops})

    def test_exchange_depth_and_agent_budget_are_independent(self):
        raw = read(self.root / "RC-3.capture")["observations"]
        first = raw["hops"][0]
        kinds = ["agent", "agentic_tool", "agent", "tool", "model"] + ["tool"] * 4
        hops = []
        for index, kind in enumerate(kinds, 1):
            destination = f"target{index}"
            raw["root_scopes"][destination] = ["read"]
            hop = dict(first, id=f"hop{index}", issued_ms=index, callee_kind=kind,
                       expected_audience=destination, audiences=[destination])
            if hops:
                hop.update(parent_audience=hops[-1]["expected_audience"], parent_scopes=["read"],
                           parent_issued_ms=hops[-1]["issued_ms"])
            hops.append(hop)
        for depth in (3, 4, 8):
            review.delegation(raw | {"hops": hops[:depth]})
        with self.assertRaisesRegex(ValueError, "depth"):
            review.delegation(raw | {"hops": hops})
        for kind in ("agent", "agentic_tool", "unknown", None):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                review.delegation(raw | {"hops": hops[:3] + [hops[3] | {"callee_kind": kind}]})
        del hops[0]["callee_kind"]
        with self.assertRaisesRegex(ValueError, "callee kind"):
            review.delegation(raw | {"hops": hops[:4]})

    def test_independent_arrivals_can_precede_the_final_dispatch_or_reach_the_deadline(self):
        path = self.root / "RC-6.00"
        data = read(path)
        for arrival in (80, 281):
            for row in data["drills"]:
                for sample in row["gateways"].values():
                    sample["last_arrival_ns"] = arrival
            self.change("RC-6", lambda entry: entry.update(days=[write(path, data)]))
            maxima = self.check()["measurements"]["RC-6"]["maxima"]
            self.assertEqual(maxima["last_dispatch_ns"], 81)
            self.assertEqual(maxima["last_arrival_ns"], arrival)

    def test_idle_stale_gateway_and_explicit_boundary_are_separate(self):
        path = self.root / "RC-6.00"
        data = read(path)
        data["drills"][0]["gateways"]["east"] = boundary()["stale"] | {"existing_reads": 0}
        data["drills"][1]["gateways"]["west"] = boundary()["unverified"]
        self.change("RC-6", lambda entry: entry.update(days=[write(path, data)]))
        report = self.check()["measurements"]["RC-6"]
        self.assertEqual(report["connected_pairs"], 2)
        self.assertEqual(report["other_pairs"], {"stale": 1, "unverified": 1})
        self.change("RC-6", lambda entry: entry["boundary_receipt"]["boundary"]["stale"].update(
            existing_reads=1))
        with self.assertRaisesRegex(ValueError, "RC-6"):
            self.check()

    def test_final_review_rechecks_boundary_even_when_the_capture_digest_matches(self):
        # Both the outer capture and its index are rewritten on every edit.
        end = 60_000 + 2 * release_drills.MINUTE_MS
        valid = boundary_receipt(self.identity, end - 1)
        self.change("RC-6", lambda row: row.update(boundary_receipt=valid))
        self.assertEqual(self.check()["measurements"]["RC-6"]["read_boundary_gateways"], 2)
        for replacement in (
            boundary(),
            {k: v for k, v in valid.items() if k != "profile"},
            dict(valid, schema="tatarus.drill-boundary.v1"),
            dict(valid, scope="fixture"),
            dict(valid, profile="test-environment"),
            dict(valid, candidate=dict(self.identity, commit="e" * 40)),
            dict(valid, candidate=dict(self.identity, deployment_sha256="1" * 64)),
            dict(valid, candidate=dict(self.identity, environment="other")),
            dict(valid, observed_ms=59_999),
            dict(valid, observed_ms=end),
            dict(valid, observed_ms=60_000.0),
        ):
            self.change("RC-6", lambda row: row.update(boundary_receipt=replacement))
            with self.subTest(receipt=replacement), self.assertRaisesRegex(ValueError, "RC-6"):
                self.check()

    def test_annotation_requires_an_independent_approval_binding(self):
        for key in ("operation", "audience", "body_sha256"):
            with self.subTest(key=key):
                self.stage()
                self.change("RC-5", lambda x: x["operations"]["annotation"]["verified_approval"].update(
                    {key: "d" * 64}))
                with self.assertRaisesRegex(ValueError, "RC-5"):
                    self.check()

    def test_missing_or_failed_approval_and_recovery_controls_are_inconclusive(self):
        for claim, name in (("RC-5", "without_approval"), ("RC-5", "wrong_approval_origin"),
                            ("RC-7", "dependent_while_unknown"), ("RC-7", "dependent_after_restart"),
                            ("RC-7", "duplicate_effect")):
            for missing in (True, False):
                with self.subTest(claim=claim, name=name, missing=missing):
                    self.stage()
                    self.change(claim, lambda x: x["checks"].pop(name) if missing
                                else x["checks"][name].update(accepted=1))
                    with self.assertRaisesRegex(ValueError, claim):
                        self.check()

    def test_evidence_must_join_across_exercises(self):
        self.change("RC-7", lambda x: x.update(operation="unrelated"))
        with self.assertRaisesRegex(ValueError, "RC-9"):
            self.check()

    def test_separate_recovery_write_requires_its_own_approval(self):
        self.change("RC-9", lambda x: x["records"]["approval"].remove("retry"))
        with self.assertRaisesRegex(ValueError, "RC-9 lacks approval"):
            self.check()

    def test_recovery_can_share_the_rc5_annotation_but_cannot_use_the_read(self):
        def remove_separate_drill(data):
            for operations in data["records"].values():
                operations.remove("retry")

        self.change("RC-9", remove_separate_drill)
        self.change("RC-7", lambda x: x.update(operation="annotation"))
        self.check()
        self.change("RC-7", lambda x: x.update(operation="read"))
        self.change("RC-9", lambda x: x["records"]["approval"].append("read"))
        with self.assertRaisesRegex(ValueError, "RC-7 recovery must exercise an annotation"):
            self.check()

    def test_unrelated_records_are_outside_the_reviewed_cohort(self):
        def add_unrelated(data):
            for ids in data["records"].values():
                ids.append("unrelated")

        self.change("RC-9", add_unrelated)
        with self.assertRaisesRegex(ValueError, "RC-9"):
            self.check()

    def test_indices_and_attachments_must_match_exactly(self):
        for name in ("RC-10.plan", "RC-1.capture", "RC-6.00", "RC-2"):
            path = self.root / name
            original = path.read_bytes()
            with self.subTest(name=name), self.assertRaises(ValueError):
                path.write_bytes(original + (b' ' if "." in name else b'{}'))
                self.check()
            path.write_bytes(original)
        path = self.root / "RC-1"
        path.write_bytes(b'{"claim":"RC-1",' + path.read_bytes()[1:])
        with self.assertRaises(ValueError):
            self.check()

    def test_matched_route_fixture_cannot_qualify(self):
        path = self.root / "RC-10.plan"
        plan = read(path) | {"scope": "fixture"}
        pin = write(path, plan)
        self.change("RC-10", lambda capture: capture.update(scope="fixture", plan_sha256=pin))
        capture = read(self.root / "RC-10.capture")
        summary = review.route_latency.compare(plan, capture, pin)
        self.assertIs(summary["release_authorized"], False)
        with self.assertRaisesRegex(ValueError, "RC-10"):
            self.check()

    def test_other_candidate_and_fixture_do_not_count(self):
        for edit in ({"scope": "fixture"}, {"candidate": self.identity | {"environment": "other"}}):
            index = read(self.root / "RC-1")
            path = self.root / "RC-1.capture"
            data = read(path) | {"scope": "measured"} | edit
            index["capture_sha256"] = write(path, data)
            write(self.root / "RC-1", index)
            with self.assertRaisesRegex(ValueError, "RC-1"):
                self.check()


class TestEnvironmentSeries(unittest.TestCase):
    def setUp(self):
        self.manifest = {"start_ms": 60_000, "days": ["7" * 64], "deadline_ns": 200,
                         "boundary_receipt": boundary_receipt({}, 60_000, "test-environment"),
                         "profile": "test-environment"}
        self.data = day({}, self.manifest["start_ms"], 60)

    def evaluate(self):
        return release_drills.evaluate(self.manifest, {}, lambda i, pin: self.data,
                                       qualification="test-environment")

    def test_each_gateway_must_meet_the_bound_on_its_own_sixty_samples(self):
        sample = self.data["drills"][17]["gateways"]["east"]
        sample.update(last_dispatch_ns=999_999_999, first_deny_ns=1_000_000_001)
        result = self.evaluate()
        self.assertEqual(result["drills"], 60)
        self.assertEqual(result["connected_pairs"], 120)
        self.assertIs(result["supports_thirty_day_claim"], False)
        self.assertEqual(result["last_dispatch_by_gateway"]["east"]["p99_ns"], 999_999_999)
        self.assertEqual(result["last_dispatch_by_gateway"]["west"]["p99_ns"], 81)
        # Pooling 120 pairs would hide this single dispatch at the limit.
        sample["last_dispatch_ns"] = 1_000_000_000
        with self.assertRaisesRegex(ValueError, "p99 misses one second"):
            self.evaluate()

    def test_changed_roster_or_disconnected_sample_cannot_fill_the_window(self):
        row = self.data["drills"][0]
        row["gateways"]["west"] = boundary()["stale"]
        with self.assertRaisesRegex(ValueError, "connected sample per gateway"):
            self.evaluate()
        self.data["rosters"]["partial"] = ["west"]
        row["roster"] = "partial"
        row["gateways"] = {"west": row["gateways"]["east"]}
        with self.assertRaisesRegex(ValueError, "connected sample per gateway"):
            self.evaluate()

    def test_short_window_rejects_reused_or_untagged_boundary_receipts(self):
        for receipt in (
            boundary_receipt({}, 60_000),
            boundary_receipt({}, 59_999, "test-environment"),
            boundary_receipt({}, 61 * 60_000, "test-environment"),
            boundary(),
        ):
            self.manifest["boundary_receipt"] = receipt
            with self.subTest(receipt=receipt), self.assertRaises(ValueError):
                self.evaluate()

    def test_each_read_probe_needs_a_real_outcome_for_each_observed_gateway(self):
        self.assertEqual(self.evaluate()["read_boundary_gateways"], 2)
        receipt = self.manifest["boundary_receipt"]
        for change in (
            lambda b: b.pop("read_probes"),
            lambda b: b["read_probes"].pop("west"),
            lambda b: b["read_probes"].update(other=b["read_probes"]["west"]),
            lambda b: b["read_probes"]["east"]["stale"].update(age_ms=5000.0),
            lambda b: b["read_probes"]["west"]["control"].update(age_ms=4998),
            lambda b: b["read_probes"]["west"]["unverified"].update(age_ms=0),
            lambda b: b["stale"].update(existing_reads=1),
        ):
            receipt["boundary"] = boundary()
            change(receipt["boundary"])
            with self.assertRaises(ValueError):
                self.evaluate()
        for state in ("stale", "unverified", "control"):
            for tree in ("existing", "new"):
                for values in (dict(attempts=0, accepted=0, stale_freshness=0),
                               dict(attempts=True), dict(attempts=2),
                               dict(accepted=0, stale_freshness=0),
                               dict(accepted=1, stale_freshness=1),
                               dict(accepted=int(state != "control"), stale_freshness=int(state == "control"))):
                    receipt["boundary"] = boundary()
                    receipt["boundary"]["read_probes"]["west"][state][tree].update(values)
                    with self.subTest(state=state, tree=tree, values=values), self.assertRaises(ValueError):
                        self.evaluate()

    def test_stale_reads_anywhere_in_the_fleet_invalidate_the_window(self):
        self.data["drills"][9]["gateways"]["west"] = boundary()["stale"] | {"existing_reads": 1}
        with self.assertRaisesRegex(ValueError, "admitted new work"):
            self.evaluate()

    def test_requires_consecutive_utc_minutes_and_both_boundary_checks(self):
        self.manifest["start_ms"] -= 1
        with self.assertRaisesRegex(ValueError, "UTC minute"):
            self.evaluate()
        self.manifest["start_ms"] += 1
        for state in ("stale", "unverified"):
            self.manifest["boundary_receipt"]["boundary"] = boundary()
            self.manifest["boundary_receipt"]["boundary"][state]["writes"] = 1
            with self.subTest(state=state), self.assertRaisesRegex(ValueError, "admitted new work"):
                self.evaluate()


class Series(unittest.TestCase):
    def test_drills_import_without_the_qualifiers_search_path(self):
        subprocess.run([sys.executable, "-I", "-B", release_drills.__file__], check=True)

    def test_all_thirty_days_include_outliers_and_separate_stale_population(self):
        pins = [f"{d:064x}" for d in range(30)]
        manifest = {"start_ms": 60_000, "days": pins, "deadline_ns": 200,
                    "boundary_receipt": boundary_receipt({}, 60_000), "profile": "production",
                    "renewals_sha256": "a" * 64}

        def load(index, pin):
            self.assertEqual(pin, pins[index])
            data = day({}, 60_000 + 86_400_000 * index, 1440)
            data["drills"][0]["gateways"]["west"] = boundary()["stale"]
            data["drills"][1]["gateways"]["west"].update(
                last_dispatch_ns=2_000_000_000, first_deny_ns=2_000_000_100,
                last_arrival_ns=2_000_000_050)
            return data

        result = release_drills.evaluate(manifest, {}, load, include_series=True)
        self.assertEqual(result["connected_pairs"], 86400 - 30)
        self.assertEqual(result["other_pairs"], {"stale": 30})
        self.assertEqual(result["last_dispatch"]["p99_ns"], 81)
        self.assertEqual(result["maxima"]["last_dispatch_ns"], 2_000_000_000)
        self.assertEqual(len(result["slowest_by_drill"]), 43200)
        self.assertEqual(result["slowest_by_drill"][1]["gateway"], "west")

    def test_incomplete_or_out_of_bounds_samples(self):
        with patch.object(release_drills.profile, "PRODUCTION_DRILL_DAYS", 1), \
                patch.object(release_drills.profile, "PRODUCTION_DRILL_MINUTES", 2):
            manifest = {"start_ms": 60_000, "days": ["7" * 64], "deadline_ns": 200,
                        "boundary_receipt": boundary_receipt({}, 60_000), "profile": "production",
                        "renewals_sha256": "a" * 64}
            for edit in (
                lambda d: d["drills"].pop(),
                lambda d: d["drills"][1].update(commit_ms=60_000),
                lambda d: d["drills"][1].update(last_mint_ns=1),
                lambda d: d["drills"][1]["gateways"].pop("west"),
                lambda d: d["drills"][1]["gateways"]["west"].update(last_arrival_ns=282),
                lambda d: d["drills"][1]["gateways"].update(
                    east=boundary()["stale"], west=boundary()["stale"]),
                lambda d: d["drills"][1]["gateways"]["west"].update(
                    last_dispatch_ns=10**9, first_deny_ns=10**9 + 1,
                    last_arrival_ns=10**9 + 10),
                lambda d: d.update(scope="fixture"),
            ):
                data = day({}, 60_000, 2)
                edit(data)
                with self.assertRaises(ValueError):
                    release_drills.evaluate(manifest, {}, lambda i, p: data)

    def test_production_requires_a_utc_minute_boundary(self):
        with patch.object(release_drills.profile, "PRODUCTION_DRILL_DAYS", 1), \
                patch.object(release_drills.profile, "PRODUCTION_DRILL_MINUTES", 2):
            manifest = {"start_ms": 60_001, "days": ["7" * 64],
                        "boundary_receipt": boundary_receipt({}, 60_001),
                        "deadline_ns": 200, "profile": "production", "renewals_sha256": "a" * 64}
            data = day({}, 60_001, 2)
            with self.assertRaisesRegex(ValueError, "UTC minute"):
                release_drills.evaluate(manifest, {}, lambda i, p: data)
