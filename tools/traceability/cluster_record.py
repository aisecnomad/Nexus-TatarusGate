"""Refuse a rehearsal cluster as the deployment behind a Release 1a observation.

A rehearsal cluster such as kind runs each node as a container on one machine.
Those nodes share one kernel, so one host failure takes every replica with it
and no network separates them. This check reads the node and Pod inventory the
collector saved from the cluster under test and refuses such a cluster.

    kubectl get nodes -o json > cluster.nodes
    kubectl get pods --namespace NAMESPACE -o json > cluster.pods

It contacts no service. It cannot establish who saved the files or that they
describe the cluster the observations came from. Virtual machines on one
physical host each run their own kernel and pass.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
from reference_rig import MAX_REPORT_BYTES, hex_value, require  # noqa: E402
import qualification_profile as profile  # noqa: E402

SCHEMA = "tatarus.cluster-record.v1"
# deploy/helm/tatarusgate/templates/workloads.yaml labels each log replica Pod.
REPLICA_LABEL = ("app.kubernetes.io/component", "wal")
REPLICAS = 3
# The standalone node check can omit Pods. Every supplied document, including
# JSON null, must go through the Pod inventory validator.
_PODS_OMITTED = object()
# The kubelet reports these from the machine it runs on. Containers on one
# host read the same kernel boot ID, whatever their own names and addresses.
MACHINE_FACTS = (
    ("bootID", "share a running kernel (the same bootID), so they are containers on one machine"),
    ("machineID", "report the same machineID"),
    ("systemUUID", "report the same systemUUID"),
)


def text(value) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.isprintable() and len(value) <= 253


def listed(document, kind: str) -> list[dict]:
    """Return the objects of one `kubectl get KIND -o json` listing."""
    require(isinstance(document, dict) and document.get("kind") == "List"
            and isinstance(document.get("items"), list), f"expected the list printed by kubectl get {kind.lower()}s")
    items = document["items"]
    for item in items:
        require(isinstance(item, dict) and item.get("kind") == kind
                and isinstance(item.get("metadata"), dict) and text(item["metadata"].get("name"))
                and isinstance(item.get("spec"), dict) and isinstance(item.get("status"), dict),
                f"malformed {kind} in the inventory")
    names = [item["metadata"]["name"] for item in items]
    require(len(set(names)) == len(names), f"duplicate {kind} name in the inventory")
    return items


def shared(values: list[str]) -> int:
    """Count the nodes whose value another node also reports."""
    return sum(n for n in Counter(values).values() if n > 1)


def ready(node: dict) -> bool:
    conditions = node["status"].get("conditions")
    require(isinstance(conditions, list) and all(isinstance(c, dict) for c in conditions),
            "malformed Node conditions in the inventory")
    states = [c.get("status") for c in conditions if c.get("type") == "Ready"]
    return states == ["True"]


def check_nodes(document, qualification: str = profile.PRODUCTION) -> tuple[list[str], set[str]]:
    """Return the reasons this node inventory is refused, and the node names."""
    qualification = profile.require_profile(qualification)
    nodes = listed(document, "Node")
    refusals = []
    if len(nodes) < REPLICAS:
        refusals.append(f"the path needs {REPLICAS} machines for its {REPLICAS} log replicas; "
                        f"the inventory lists {len(nodes)} node(s)")
    facts = {name: [] for name, _ in MACHINE_FACTS}
    made_by_kind = unready = 0
    for node in nodes:
        info = node["status"].get("nodeInfo")
        require(isinstance(info, dict), "a Node reports no nodeInfo")
        for name in ("kubeletVersion", "containerRuntimeVersion", "kernelVersion"):
            require(text(info.get(name)), f"a Node reports no {name}")
        for name in facts:
            # An absent fact is refused, not treated as distinct from every other node.
            require(text(info.get(name)), f"a Node reports no {name}")
            facts[name].append(info[name].strip().lower())
        provider = node["spec"].get("providerID")
        require(provider is None or isinstance(provider, str), "malformed Node providerID")
        made_by_kind += isinstance(provider, str) and provider.lower().startswith("kind://")
        unready += not ready(node)
    if made_by_kind and not profile.allows_kind(qualification):
        refusals.append(f"{made_by_kind} node(s) were created by kind (providerID kind://), "
                        "which runs every node as a container on one machine")
    if unready:
        refusals.append(f"{unready} node(s) are not Ready")
    if not profile.allows_kind(qualification):
        for name, meaning in MACHINE_FACTS:
            if count := shared(facts[name]):
                refusals.append(f"{count} nodes {meaning}")
    return refusals, {node["metadata"]["name"] for node in nodes}


def check_replicas(document, nodes: set[str]) -> list[str]:
    """Return the reasons the log replicas' placement is refused."""
    pods = listed(document, "Pod")
    require(all(text(pod["metadata"].get("namespace")) for pod in pods)
            and len({pod["metadata"]["namespace"] for pod in pods}) <= 1,
            "save the Pods of the one release namespace")
    key, value = REPLICA_LABEL
    replicas = []
    for pod in pods:
        labels = pod["metadata"].get("labels", {})
        require(isinstance(labels, dict), "malformed Pod labels in the inventory")
        if labels.get(key) == value:
            replicas.append(pod)
    if len(replicas) != REPLICAS:
        return [f"expected the chart's {REPLICAS} log replica Pods ({key}={value}); found {len(replicas)}"]
    refusals = []
    placed = []
    for pod in replicas:
        node = pod["spec"].get("nodeName")
        require(node is None or isinstance(node, str), "malformed Pod nodeName")
        placed.append(node)
    stopped = sum(pod["status"].get("phase") != "Running" for pod in replicas)
    if stopped:
        refusals.append(f"{stopped} log replica(s) are not Running")
    unknown = sum(node not in nodes for node in placed)
    if unknown:
        refusals.append(f"{unknown} log replica(s) run on a node the inventory does not list")
    if len(set(placed)) != REPLICAS:
        refusals.append(f"the {REPLICAS} log replicas run on {len(set(placed))} node(s); each needs its own machine")
    return refusals


def check(nodes, pods=_PODS_OMITTED, qualification: str = profile.PRODUCTION) -> dict:
    """Refuse with every reason at once, so one fix does not hide the next."""
    qualification = profile.require_profile(qualification)
    refusals, names = check_nodes(nodes, qualification)
    summary = {"nodes": len(names), "profile": qualification}
    if pods is not _PODS_OMITTED:
        refusals += check_replicas(pods, names)
        summary["log_replica_nodes"] = REPLICAS
    require(not refusals, "; ".join(refusals))
    return summary


def inspect(proofs: Path, candidate: dict, document, qualification: str = profile.PRODUCTION) -> dict:
    """Check the inventory that PROOFS/cluster commits to for this candidate.

    `document(path, pin=None)` returns the parsed JSON and its SHA-256, as
    `qualify_1a.document` does for every other file in PROOFS.
    """
    qualification = profile.require_profile(qualification)
    index, pin = document(proofs / "cluster")
    require(isinstance(index, dict)
            and index.keys() == {"schema", "candidate", "scope", "profile",
                                 "nodes_sha256", "pods_sha256"}
            and index["schema"] == SCHEMA and index["candidate"] == candidate
            and index["scope"] == "measured" and index["profile"] == qualification
            and hex_value(index["nodes_sha256"], 64) and hex_value(index["pods_sha256"], 64),
            "wrong cluster record for this deployment")
    nodes, _ = document(proofs / "cluster.nodes", index["nodes_sha256"])
    pods, _ = document(proofs / "cluster.pods", index["pods_sha256"])
    return {"record_sha256": pin, **check(nodes, pods, qualification)}


def members(pairs) -> dict:
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate member in the inventory")
        result[name] = value
    return result


def load(path: Path):
    """Read one bounded regular file, without following a final symlink or waiting on a pipe."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open(path, flags), "rb") as source:
        require(stat.S_ISREG(os.fstat(source.fileno()).st_mode), "expected a regular file")
        data = source.read(MAX_REPORT_BYTES + 1)
    require(len(data) <= MAX_REPORT_BYTES, "inventory exceeds 32 MiB")
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=members,
        parse_constant=_reject_constant,
    )


def _reject_constant(token: str):
    raise ValueError(f"unsupported JSON constant: {token}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--nodes", type=Path, required=True, help="kubectl get nodes -o json")
    parser.add_argument("--pods", type=Path, help="kubectl get pods --namespace NAMESPACE -o json")
    parser.add_argument("--profile", choices=profile.PROFILES, required=True)
    args = parser.parse_args(argv)
    try:
        nodes = load(args.nodes)
        summary = (check(nodes, qualification=args.profile) if args.pods is None
                   else check(nodes, load(args.pods), args.profile))
    except (ValueError, OSError, RecursionError) as error:
        message = str(error) if isinstance(error, ValueError) else "missing or unreadable input"
        print("Cluster inventory refused:", message, file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
