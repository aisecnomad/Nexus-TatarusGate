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


def commissioned_client(kube, fixture, logical_uids, *options, timeout=45):
    """Keep raw client output private to the calling diagnostic."""
    issued = json.loads(read_bounded(fixture / "pod-uids.json", 1 << 20))
    uid = logical_uids[commission.CHECKER]
    if issued[commission.CHECKER] != uid:
        raise RuntimeError("smoke client changed since identity issuance")
    script = (HERE / "read_smoke.py").read_bytes()
    command = commission.observer_kube(namespaced(kube))
    if timeout != 45:
        command = [*command, f"--request-timeout={timeout}s"]
    command = [
        *command, "exec", "-i", commission.CHECKER, "--",
        "python3", "-I", "-B", "-",
        "--secrets", "/identities",
        "--token-host", commission.service_host("tokend"),
        "--gateway-host", commission.service_host("gateway"),
        "--pod-uid", uid,
        "--record", "sample-1",
        *options,
    ]
    started = time.monotonic_ns()
    result = subprocess.run(
        command, input=script, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False
    )
    elapsed = time.monotonic_ns() - started
    try:
        payload = commission.strict_json(result.stdout) if len(result.stdout) <= 4096 else None
    except (ValueError, RecursionError):
        payload = None
    if result.returncode != 0 or not isinstance(payload, dict):
        return None, elapsed
    return payload, elapsed


def smoke(kube, fixture, logical_uids, body_sha256):
    """Use the commissioned MCP client and retain only its typed observation."""
    payload, elapsed = commissioned_client(
        kube, fixture, logical_uids, "--record-body-sha256", body_sha256
    )
    observation = commission.read_observation(payload or {})
    return {
        "ok": (
            payload is not None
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
    "RC-2": "No reviewed floor denial and evaluation error on this deployment.",
    "RC-3": "No complete delegation or binding observations at each hop.",
    "RC-4": "No human-approved task grant or successful annotation.",
    "RC-5": "No operation and request binding across all dispatch stages.",
    "RC-6": "Missing independent dispatch, mint and arrival times, stale and never-verified cases.",
    "RC-7": "No recovery exercise for an unrecorded write outcome.",
    "RC-8": "Missing reviewed publication evidence for the installed floor.",
    "RC-9": "No reconciliation of deployed WAL records and receipts.",
    "RC-10": "Missing fixed budgets, 100 paired samples and the full dependency outage matrix.",
}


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
            "auditor_to_all_wal_8443_allowed",
            "auditor_to_every_other_service_denied",
        )
    }
    # One truth value stands for the audit reader's listing. Its counts and digest stay local.
    audited = commission.export_confirms_read(receipt.get("audit_export"))
    return {
        "scope": "diagnostic",
        "profile": PROFILE,
        "source_commit": revision,
        "distribution_sha256": manifest_sha,
        "chart_sha256": chart_sha,
        "success": receipt.get("success") is True and read_succeeded(read) and all(isolation.values()) and audited,
        "read": read,
        "network_isolation": isolation,
        "audit_export_confirmed": audited,
        "release_authorized": False,
    }


def check_connectivity(kube, pods, image):
    """Confirm a live connector with the gateway labels before and after the denied path."""
    probe = commission.GATEWAY_PROBE
    target = pods[commission.stateful_pod_name("connector")]["status"]["podIP"]
    try:
        start_probe(kube, probe, "gateway", image)
        ns = namespaced(kube)
        states = [
            commission.tcp_probe(side, caller, target, 8443)
            for side, caller in ((ns, probe), (commission.observer_kube(ns), commission.CHECKER), (ns, probe))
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


def exercise(kube, fixture, images, receipt, private, settings_path, minutes, *, extra_checks=None, installation=None):
    ns = namespaced(kube)
    uids = json.loads(read_bounded(fixture / "pod-uids.json", 1 << 20))
    observed, gateway = commission.observed_identities(ns)
    if observed != uids:
        raise RuntimeError("commissioned Pod identities changed")
    pods = commission.snapshot(ns)
    commission.verified_pods(pods, uids, gateway, images)
    commission.service_ports(ns, pods, gateway, authority=extra_checks is not None)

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
    if installation is not None:
        candidate["deployment_sha256"] = installation["deployment_sha256"]
    if save_inventory(kube, private, candidate)["accepted"] is not True:
        raise RuntimeError("cluster inventory diagnostic failed")
    check_connectivity(kube, pods, images["client"])
    samples = read_samples(kube, fixture, uids, minutes)
    extra = None
    if extra_checks is not None:
        extra = extra_checks(kube, fixture, uids)
        # Fresh authenticated read verifies the seed, including its empty note list,
        # after the expected refusal and any transaction acknowledgements.
        read_samples(kube, fixture, uids, 0)
    final = commission.snapshot(ns)
    commission.verified_pods(final, uids, gateway, images)
    commission.service_ports(ns, final, gateway, authority=extra_checks is not None)
    report = {
        "schema": "tatarus.test-environment-diagnostic.v1",
        "scope": "diagnostic",
        "profile": PROFILE,
        "candidate": candidate,
        "cluster_inventory_checked": True,
        "connector_isolation_checked": True,
        "read_samples": samples,
        "claims": {name: {"status": "open", "reason": reason} for name, reason in OPEN_CLAIMS.items()},
        "accepted_claims": 0,
        "release_authorized": False,
    }
    if extra_checks is not None:
        report["claim_diagnostics"] = extra
    return report


def run(distribution, output, minutes=0, *, extra_checks=None, drill_timing=False, review_policy=False):
    """Commission a disposable installation shared by both diagnostic drivers."""
    os.umask(0o077)
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    revision = commission.output("git", "-C", str(REPO), "rev-parse", "--verify", "HEAD").decode().strip()
    if commission.output("git", "-C", str(REPO), "status", "--porcelain"):
        raise ValueError("run the diagnostic from a clean source revision")
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="tatarus-kind-diagnostic-") as temporary:
        private = Path(temporary)
        chart, archive, service, manifest_sha = commission.packaged(
            distribution.resolve(), revision, stage=private
        )
        images = {
            "services": service,
            "envoy": commission.public_image(commission.ENVOY),
            "client": commission.public_image(commission.CLIENT),
        }
        fixture = private / "fixture"
        fixture.mkdir(mode=0o700)
        authority = extra_checks is not None
        policy = None
        if review_policy:
            if not authority:
                raise ValueError("policy measurements require the claim driver")
            import claim_policy

            policy = claim_policy.InstalledReview(distribution.resolve(), revision, service,
                                                  commission.digest(chart), manifest_sha)
        roots, settings = commission.prepare_installation(fixture, images, authority=authority,
                                                          drill_timing=drill_timing, review=policy)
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
            commission.checked(*kube, "create", "namespace", commission.OBSERVERS_NAMESPACE)
            observers = commission.observer_kube(ns)
            commission.checked(*observers, "create", "-f", "-", input=json.dumps(checker).encode())
            # The audit reader exists before identities are issued too. It lists the
            # commissioned read's records once, and no diagnostic read after that.
            commission.create_auditor(observers, service, images["client"])
            commission.checked(
                os.environ.get("HELM", "helm"), "install", commission.RELEASE, chart,
                "--kubeconfig", kubeconfig, "--kube-context", context,
                "--namespace", commission.NAMESPACE, "-f", values_path,
                "--wait=hookOnly", "--timeout=2m",
            )
            result = commission.commission(ns, fixture, images, calico_lock, revision, roots, authority=authority, review=policy)
            receipt = read_receipt(result, revision, manifest_sha, commission.digest(chart))
            if extra_checks is not None:
                receipt["floor_sha256"] = result["installed_policy"]["floor_sha256"]
                receipt["write_authority"] = commission.confirmed_refusals(result.get("write_authority"))
            write_json(output / "commissioned-read.json", receipt)
            if not receipt["success"]:
                raise SystemExit("the commissioned read diagnostic failed")
            installation = None
            if extra_checks is not None:
                import claim_installation

                installation = claim_installation.run(kube, fixture, distribution, receipt)
            report = exercise(kube, fixture, images, receipt, private, values_path, minutes,
                              extra_checks=extra_checks, installation=installation)
            if installation is not None:
                after = claim_installation.run(kube, fixture, distribution, receipt,
                                               candidate=report["candidate"], policy=policy)
                outcomes = after.pop("evidence_checks")
                if after != installation or set(outcomes) != set(report["claims"]):
                    raise RuntimeError("deployment changed or claim checks incomplete")
                report["installation"] = installation
                for claim, outcome in outcomes.items():
                    report["claims"][claim]["evidence_check"] = outcome
                if policy is not None:
                    measured = json.loads(policy.public_report())
                    for check in measured["checks"]:
                        row = report["claims"][check["claim"]]
                        if row["evidence_check"] != "missing-index":
                            raise RuntimeError("measured claim missing from final inventory review")
                        row["reason"] = ("Deployed measurements passed the checker. "
                                         "Independent acceptance review is pending.")
                    report["policy_review"] = measured
    # A failed diagnostic or cleanup never leaves a successful run report.
    write_json(output / "run-report.json", report)


def main():
    parser = argparse.ArgumentParser(description="Run read-only kind diagnostics. No qualification is recorded.")
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sample-minutes", type=int, default=0,
                        help="additional minutes of smoke reads, from 0 to 60")
    args = parser.parse_args()
    if not 0 <= args.sample_minutes <= 60:
        parser.error("--sample-minutes must be between 0 and 60")
    run(args.distribution, args.output, args.sample_minutes)
    print("Read and isolation diagnostics passed. All ten claims remain open.")


if __name__ == "__main__":
    main()
