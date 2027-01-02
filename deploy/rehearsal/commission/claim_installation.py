"""Read the live Helm release and validate the complete namespace against its build.

Only the deployment digest and aggregate inventory counts enter public results.
The optional source dictionary is private and must stay with the reviewers.
The caller verifies the two observer Pods separately, in their own namespace.
"""

import os
import re
import subprocess

from claim_captures import PROFILE, qualify_1a as review
from qualify_kind import cluster_kube, commission, namespaced, read_bounded, sha256_bytes


cluster = review.cluster_record
manifest = review.deployment_manifest
REFUSED = "commissioned deployment inventory refused"
SOURCE_LIMITS = {"distribution.json": 1 << 20, "values.json": 1 << 20,
                 "deployment.json": cluster.MAX_REPORT_BYTES, "nodes.json": cluster.MAX_REPORT_BYTES,
                 "pods.json": cluster.MAX_REPORT_BYTES}


def _document(cmd, limit=1 << 20):
    rc, data = commission.bounded_output(cmd, limit, 35)
    if rc != 0 or len(data) > limit:
        raise ValueError
    return cluster.parse(data)


def _context(kube, fixture):
    """Both entry points use the explicit kubeconfig of this disposable cluster."""
    config = fixture.parent / "kubeconfig"
    if (not config.is_absolute() or not isinstance(kube, list) or len(kube) not in (7, 9)
            or not re.fullmatch("kind-tg-read-[0-9a-f]{16}", kube[4])):
        raise ValueError
    command = cluster_kube(config, kube[4])
    ns = ["--namespace", commission.NAMESPACE]
    supplied = [*kube[:2], os.fspath(kube[2]), *kube[3:]]
    if supplied not in (command, [*command, *ns], [*command[:5], *ns, *command[5:]]):
        raise ValueError
    return command


def _workload_uids(pods, *, check_restarts=False, retained=False):
    """Validate release identities and readiness without reading credential fixtures."""
    gateway = commission.RELEASE + "-gateway"
    workloads = {gateway, *(commission.stateful_pod_name(r) for r in commission.STATEFUL_ROLES)}
    found = {}
    for pod in cluster.listed(pods, "Pod"):
        role = cluster.workload(pod, commission.RELEASE)
        key = gateway if role == "gateway" else commission.stateful_pod_name(role)
        meta = pod["metadata"]
        if (key not in workloads or (role != "gateway" and key != meta["name"])
                or not cluster.text(meta["uid"]) or meta["uid"] in found.values() or not cluster.ready(pod)):
            raise ValueError
        if check_restarts or retained:
            statuses = (commission.container_statuses(pod).values() if retained
                        else pod["status"]["containerStatuses"])
            for status in statuses:
                if (status.get("ready") is not True or type(status.get("restartCount")) is not int
                        or status["restartCount"] != 0):
                    raise ValueError
        found[key] = meta["uid"]
        workloads.remove(key)
    if workloads:
        raise ValueError
    return found


def _identities(pods, fixture, *, check_restarts=False, retained=False):
    """Verify the same assigned UIDs, including the gateway's generated Pod name."""
    uids = commission.strict_json(read_bounded(fixture / "pod-uids.json", 1 << 20))
    found = _workload_uids(pods, check_restarts=check_restarts, retained=retained)
    if (set(uids) != {*found, commission.CHECKER, commission.AUDITOR}
            or not all(cluster.text(uid) for uid in uids.values()) or len(set(uids.values())) != len(uids)
            or any(uids[key] != uid for key, uid in found.items())):
        raise ValueError


def _check_overrides(actual, expected):
    """Helm supplies default map entries but preserves explicit lists and scalars."""
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            raise ValueError
        for key, value in expected.items():
            _check_overrides(actual[key], value)
    elif manifest.encode(actual) != manifest.encode(expected):
        raise ValueError


def _check_values(values, fixture):
    settings = commission.strict_json(read_bounded(fixture.parent / "values.json", 1 << 20))
    if not isinstance(settings, dict) or not settings:
        raise ValueError
    _check_overrides(values, settings)
    for caller in ("client", "tokenEntry", "walReader"):
        if (values[caller] != settings[caller] or not values[caller]["podLabels"]
                or values[caller]["namespaceLabels"] != {"kubernetes.io/metadata.name": commission.OBSERVERS_NAMESPACE}
                or commission.OBSERVERS_NAMESPACE == commission.NAMESPACE):
            raise ValueError
    for name, pin in (("trust-root-sha256.txt", values["trustRootsSha256"]),
                      ("wal-access-sha256.txt", values["walAccess"]["sha256"])):
        if read_bounded(fixture / name, 128).decode("ascii").strip() != pin:
            raise ValueError


def assess(proofs, candidate, deployment):
    """Run every claim independently so one missing capture cannot hide the others.

    The checker first validates this candidate's private inventory, then its
    adapters and evidence. A missing cluster file or malformed capture is an
    error. A claim that joins others is read with them and is missing without
    them. Even a complete capture still needs cross-claim review.
    """
    outcomes = {}
    for claim in review.acceptance.RELEASE_1A:
        selected = review.joined(claim)
        try:
            review.collect(proofs, candidate, deployment, selected=selected, qualification=PROFILE)
        except FileNotFoundError as error:
            if error.filename not in [str(proofs / name) for name in selected]:
                raise
            outcomes[claim] = "missing-index"
        except ValueError as error:
            if claim != "RC-9" or deployment.adapters or str(error) != (
                    "RC-9 requires armed security adapters for receipts"):
                raise
            outcomes[claim] = "receipt-adapters-disabled"
        else:
            outcomes[claim] = "requires-joint-review"
    return outcomes


def _summary(nodes, pods, deployment):
    summary = cluster.check(nodes, pods, PROFILE, deployment)
    return {"profile": PROFILE, "deployment_sha256": deployment.sha256, "nodes": summary["nodes"],
            "log_replica_nodes": summary["log_replica_nodes"], "workloads": len(summary["containers"]),
            "containers": sum(map(len, summary["containers"].values()))}


def _check_source(source):
    if (type(source) is not dict or source.keys() != SOURCE_LIMITS.keys()
            or any(type(data) is not bytes or not 0 < len(data) <= SOURCE_LIMITS[name]
                   for name, data in source.items())):
        raise ValueError


def replay(source):
    """Recheck one private snapshot offline. Source authentication is separate."""
    try:
        _check_source(source)
        inventory = source["distribution.json"]
        values, nodes, pods = (cluster.parse(source[name]) for name in ("values.json", "nodes.json", "pods.json"))
        if (manifest.encode(values) != source["values.json"] or manifest.encode(nodes) != source["nodes.json"]
                or manifest.encode(pods) != source["pods.json"]):
            raise ValueError
        raw = manifest.describe(inventory, values, nodes, commission.RELEASE, commission.NAMESPACE)
        if raw != source["deployment.json"]:
            raise ValueError
        deployment = manifest.check(raw, inventory)
        result = _summary(nodes, pods, deployment)
        _workload_uids(pods, retained=True)
        return result, deployment
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError, OverflowError):
        pass
    raise RuntimeError(REFUSED)


def _snapshot(kube, fixture, distribution, receipt, *, before_read=False, candidate=None, policy=None, source=None):
    """Check identity, real Helm values, placement and every live and staging container."""
    try:
        stage = "private inventory destination"
        if source is not None and (type(source) is not dict or source):
            raise ValueError
        stage = "context and build"
        command = _context(kube, fixture)
        inventory = read_bounded(distribution / "distribution.json", 1 << 20)
        if not before_read and (receipt["success"] is not True or receipt["release_authorized"] is not False):
            raise ValueError
        if (sha256_bytes(inventory) != receipt["distribution_sha256"]
                or manifest.read_images(inventory)[:2] != (receipt["source_commit"], receipt["chart_sha256"])):
            raise ValueError
        if not before_read and ("profile" in receipt or receipt["scope"] == "diagnostic"):
            if receipt["profile"] != PROFILE or receipt["scope"] != "diagnostic":
                raise ValueError
        elif receipt["service_image"] != cluster.parse(inventory)["oci_image"]:
            raise ValueError
        stage = "Helm release"
        values = _document([os.environ.get("HELM", "helm"), "get", "values", commission.RELEASE,
                            "--kubeconfig", command[2], "--kube-context", command[4],
                            "--namespace", commission.NAMESPACE, "--all", "-o", "json"])
        stage = "installed settings"
        _check_values(values, fixture)
        stage = "node list and manifest"
        nodes = _document([*command, "get", "nodes", "-o", "json"], cluster.MAX_REPORT_BYTES)
        raw = manifest.describe(inventory, values, nodes, commission.RELEASE, commission.NAMESPACE)
        deployment = manifest.check(raw, inventory)
        # Never filter out a caller, diagnostic Pod, extra container or old workload.
        stage = "workload inventory"
        pods = _document([*namespaced(command), "get", "pods", "-o", "json"], cluster.MAX_REPORT_BYTES)
        result = _summary(nodes, pods, deployment)
        stage = "Pod UID validation"
        _identities(pods, fixture, check_restarts=before_read or policy is not None, retained=source is not None)
        if candidate is not None:
            stage = "evidence review"
            proofs = fixture.parent
            if policy is not None:
                if (candidate != policy.candidate or deployment != policy.deployment or result != policy.before
                        or policy.proofs != fixture.parent / "qualification"):
                    raise ValueError
                policy.recheck()
                proofs = policy.proofs
            result["evidence_checks"] = assess(proofs, candidate, deployment)
        if source is not None:
            stage = "private inventory capture"
            documents = {"distribution.json": inventory, "deployment.json": raw, "values.json": manifest.encode(values),
                         "nodes.json": manifest.encode(nodes), "pods.json": manifest.encode(pods)}
            _check_source(documents)
            source.update(documents)
        return result, deployment
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, IndexError, AttributeError,
            RecursionError, OverflowError):
        pass
    raise RuntimeError(f"{REFUSED} during {stage}")


def snapshot(kube, fixture, distribution, build, *, source=None):
    """Pin the exact installed build before issuing any call. No result is inferred."""
    if set(build) != {"source_commit", "service_image", "chart_sha256", "distribution_sha256"}:
        raise RuntimeError(REFUSED)
    return _snapshot(kube, fixture, distribution, build, before_read=True, source=source)


def run(kube, fixture, distribution, receipt, *, candidate=None, policy=None):
    """Validate the post-read receipt and the live deployment together."""
    return _snapshot(kube, fixture, distribution, receipt, candidate=candidate, policy=policy)[0]
