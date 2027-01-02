"""Refuse a rehearsal cluster as the deployment behind a Release 1a observation.

A rehearsal cluster such as kind runs each node as a container on one machine.
Those nodes share one kernel, so one host failure takes every replica with it
and no network separates them. This check reads the node and Pod inventory the
collector saved from the cluster under test and refuses such a cluster.

    kubectl get nodes -o json > cluster.nodes
    kubectl get pods --namespace NAMESPACE -o json > cluster.pods

For a deployment manifest it also records the image digest that every container
of the release runs, and refuses a container that the build's image inventory
does not list, or that runs anything else than the inventory says. It refuses a
Pod that differs from the chart's render of the manifest's values.

It contacts no service. It cannot establish who saved the files or that they
describe the cluster the observations came from. Virtual machines on one
physical host each run their own kernel and pass.
"""

from __future__ import annotations

import argparse
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
from reference_rig import MAX_REPORT_BYTES, hex_value, require  # noqa: E402
import qualification_profile as profile  # noqa: E402
import chart_pods  # noqa: E402
import chart_runtime_args  # noqa: E402

SCHEMA = "tatarus.cluster-record.v1"
# deploy/helm/tatarusgate/templates/workloads.yaml labels each log replica Pod.
REPLICA_LABEL = ("app.kubernetes.io/component", "wal")
REPLICAS = 3
# The sole permitted environment binding on the processor's staging container.
STAGE_POD_ENV = [{"name": "TATARUS_STAGE_POD_NAME",
                  "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.name"}}}]
IMAGE = re.compile(r"[^\s@]+@(sha256:[0-9a-f]{64})")
# A shared services image alone does not identify the program. These are the
# commands and first arguments in the chart's workloads.yaml and tg.roleArgs.
COMMANDS = {
    "gateway": ("/usr/local/bin/envoy", "-c"),
    "processor": ("/usr/local/bin/tatarus-extproc-server", "serve"),
    "opa": ("/opa", "run"),
    "receipt-ledger": ("/usr/local/bin/tatarusctl", "receipt-ledger"),
    "connector": ("/usr/local/bin/tatarus-connector", "serve"),
    "backend": ("/usr/local/bin/tatarus-connector", "backend"),
    "tokend": ("/usr/local/bin/tatarus-tokend", "serve"),
    "revocation": ("/usr/local/bin/tatarusctl", "serve"),
    "wal": ("/usr/local/bin/tatarus-wald", "serve"),
}
PILOT = "--engineering-approval-pilot"
APPROVAL_LISTEN = "--test-environment-approval-listen"
TEST_OPTIONS = {PILOT, APPROVAL_LISTEN, "--test-environment-evaluation-custody"}
# docs/release-1a-approval-pilot.md: what the pilot adds to the chart's
# processor arguments, and which of the chart's own values it sets again.
PILOT_ADDS = (PILOT, "--annotation-task", "--annotation-authority", "--approval-origin", "--approval-rp-id")
PILOT_SETS = ("--listen", "--token-service-address", "--working-certificates",
              "--envoy-client-certificate-chain", "--envoy-client-private-key")
PILOT_SWITCHES = ("--refresh-working-certificates", APPROVAL_LISTEN, "--test-environment-evaluation-custody")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
CALLER_FLAGS = {"--task-grant-caller", "--write-ceremony-caller"}
WRITE_AUTHORITY_FLAGS = {"--write-authority-listen", "--approval-desk-address"} | CALLER_FLAGS
RELYING_PARTY_FLAGS = {"--approval-origin", "--approval-rp-id"}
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


def kubelet_versions(document) -> list[str]:
    versions = []
    for node in listed(document, "Node"):
        info = node["status"].get("nodeInfo")
        require(isinstance(info, dict) and text(info.get("kubeletVersion")), "a Node reports no kubeletVersion")
        versions.append(info["kubeletVersion"])
    return versions


def image_digest(reference) -> str | None:
    """Return the digest in repository@sha256:... A tag alone can name other bytes tomorrow."""
    match = IMAGE.fullmatch(reference) if isinstance(reference, str) else None
    if match is None or match[1] == "sha256:" + "0" * 64:
        return None
    return match[1]


def workload(pod: dict, release: str) -> str | None:
    """Return which workload of the release a Pod belongs to, by the labels the chart sets."""
    labels = pod["metadata"].get("labels", {})
    require(isinstance(labels, dict) and all(isinstance(value, str) for value in labels.values()),
            "malformed Pod labels in the inventory")
    if (labels.get("app.kubernetes.io/name") != "tatarusgate"
            or labels.get("app.kubernetes.io/instance") != release):
        return None
    role, replica = labels.get("app.kubernetes.io/component"), labels.get("tatarusgate.io/replica")
    return role if replica is None else f"{role}-{replica}"


def named(parent: dict, key: str) -> dict[str, dict]:
    """Return the containers, or the container statuses, that a Pod lists under one key."""
    items = parent.get(key)
    if items is None:
        items = []
    require(isinstance(items, list) and all(isinstance(item, dict) and text(item.get("name")) for item in items),
            "malformed containers in the inventory")
    result = {item["name"]: item for item in items}
    require(len(result) == len(items), "duplicate container name in the inventory")
    return result


def active(kind: str, container: dict, status: dict) -> bool:
    """A Running Pod can still contain failed, unready or restarting containers."""
    state = status.get("state")
    if not isinstance(state, dict):
        return False
    if container["name"].startswith("stage-"):
        terminated = state.get("terminated")
        return (kind == "initContainer" and container.get("restartPolicy") is None
                and state.keys() == {"terminated"} and isinstance(terminated, dict)
                and type(terminated.get("exitCode")) is int and terminated["exitCode"] == 0)
    return (kind == "container" and status.get("ready") is True
            and state.keys() == {"running"} and isinstance(state["running"], dict))


def containers(pod: dict) -> dict[str, dict]:
    """Return every container of a Pod with the digest it names and the digest its node runs."""
    found = {}
    # Sidecars are init containers or regular ones. `kubectl debug` adds the third kind.
    for kind in ("initContainer", "container", "ephemeralContainer"):
        declared, reported = named(pod["spec"], kind + "s"), named(pod["status"], kind + "Statuses")
        require(reported.keys() <= declared.keys() and not declared.keys() & found.keys(),
                "a Pod's containers and their statuses disagree")
        for name, container in declared.items():
            status = reported.get(name, {})
            found[name] = {"names": image_digest(container.get("image")),
                           "runs": image_digest(status.get("imageID")),
                           "active": active(kind, container, status),
                           "command": container.get("command"),
                           "args": container.get("args")}
    return found


def given(args: list[str], option: list[str]) -> bool:
    """Whether a program is started with this option, once and with this value."""
    flag = option[0].partition("=")[0]
    names = {flag}
    if flag in ("--security-adapters", "--evaluation-adapters"):
        names = {"--security-adapters", "--evaluation-adapters"}
    if flag in ("--node-key", "--node-pkcs11"):
        names = {"--node-key", "--node-pkcs11"}
    if option[0] in ("--grant-counter-dir", "--grant-counter-postgres"):
        names = {"--grant-counter-dir", "--grant-counter-postgres"}
    positions = [i for i, arg in enumerate(args) if arg.partition("=")[0] in names]
    return len(positions) == 1 and args[positions[0]:positions[0] + len(option)] == option


def socket_address(value: str):
    """Return the IP address and nonzero port that a numeric listener names, or None."""
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([1-9][0-9]{0,4})", value)
    if match is None or int(match[3]) > 65535:
        return None
    try:
        address = ipaddress.ip_address(match[1] or match[2])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address, int(match[3])


def documented_pilot(args: list[str], chart: list[str]) -> bool:
    """Whether these are the chart's processor arguments with the documented approval pilot, and nothing else."""
    given_values, switches, rest = {}, set(), []
    words = iter(args)
    for arg in words:
        flag, inline, value = arg.partition("=")
        if flag in PILOT_ADDS + PILOT_SETS:
            if not inline:
                value = next(words, "")
            if flag in given_values:
                return False
            given_values[flag] = value
        elif arg in PILOT_SWITCHES:
            if arg in switches:
                return False
            switches.add(arg)
        else:
            rest.append(arg)
    unchanged, words = [], iter(chart)
    for arg in words:
        if arg in PILOT_SETS:
            next(words, None)
        # The pilot holds the sender's key, which the program refuses beside keyless binding.
        elif arg not in PILOT_SWITCHES + ("--keyless-egress-binding",):
            unchanged.append(arg)
    if (rest != unchanged or "--refresh-working-certificates" not in switches
            or given_values.keys() != set(PILOT_ADDS + PILOT_SETS)):
        return False
    paths = (PILOT, "--annotation-task", "--annotation-authority", "--working-certificates",
             "--envoy-client-certificate-chain", "--envoy-client-private-key")
    if not all(given_values[flag].startswith("/") for flag in paths):
        return False
    relying = given_values["--approval-rp-id"]
    origin = re.fullmatch(r"https://([a-z0-9.-]+)(?::[1-9][0-9]{0,4})?", given_values["--approval-origin"])
    if not (HOST.fullmatch(relying) and origin and HOST.fullmatch(origin[1])
            and (origin[1] == relying or origin[1].endswith("." + relying))):
        return False
    listen = socket_address(given_values["--listen"])
    token = socket_address(given_values["--token-service-address"])
    if listen is None or token is None or not token[0].is_loopback or listen == token:
        return False
    # Another Pod reaches the processor only through the documented second switch.
    return listen[0].is_loopback or (APPROVAL_LISTEN in switches and not listen[0].is_unspecified
                                     and not listen[0].is_multicast and str(listen[0]) != "255.255.255.255")


def connector_pilot(args: list[str], chart: list[str]) -> bool:
    """The chart's connector arguments, with or without the connector's own copy of the pilot's task."""
    rest, tasks = [], []
    words = iter(args)
    for arg in words:
        flag, inline, value = arg.partition("=")
        if flag == "--annotation-task":
            tasks.append(value if inline else next(words, ""))
        else:
            rest.append(arg)
    return rest == chart and len(tasks) <= 1 and all(task.startswith("/") for task in tasks)


def runs_pilot(args, deployment, qualification: str) -> bool:
    """Whether a processor may differ from the chart for the approval pilot, and does."""
    return (qualification == profile.TEST_ENVIRONMENT and deployment.adapters and isinstance(args, list)
            and any(isinstance(arg, str) and arg.partition("=")[0] == PILOT for arg in args))


def check_arguments(name: str, container: str, args: list[str], deployment, pilot: bool) -> list[str]:
    """Compare the whole argument list with the one that the chart renders from the manifest's values."""
    try:
        chart = chart_runtime_args.expected(name, container, deployment.values, deployment.release)
    except (ValueError, TypeError, KeyError, AttributeError):
        return [f"{name}/{container} arguments cannot be derived from the manifest's values"]
    accepted = args == chart
    if pilot:
        accepted = (documented_pilot if container == "processor" else connector_pilot)(args, chart)
    return [] if accepted else [f"{name}/{container} arguments differ from the chart"
                                + (" and the documented approval pilot" if pilot else "")]


def check_command(name: str, container: str, image: dict, deployment, qualification: str,
                  piloted: bool = False) -> list[str]:
    """Check the program, its mode and the options pinned by this deployment.

    `piloted` says that the processor of this cluster runs the approval pilot.
    """
    refusals = []
    binary, first = ("/usr/local/bin/tatarusctl", "stage-runtime") if container.startswith("stage-") else COMMANDS[container]
    encrypted = container == "receipt-ledger" and deployment.encrypted_ledger
    if encrypted:
        binary, first = "/usr/local/bin/tatarus-extproc-server", "audit-ledger"
    args = image["args"]
    # The chart passes literal arguments. Kubelet expands $(VAR) before
    # exec, so an inventory containing it cannot identify the options.
    if not isinstance(args, list) or not all(isinstance(arg, str) and "$(" not in arg for arg in args):
        args = []
    if image["command"] != [binary] or args[:1] != [first]:
        refusals.append(f"{name}/{container} is not started with the chart's command")
    if container in ("backend", "connector"):
        prefix = "--backend-" if container == "connector" else "--"
        peer = ["--backend-uid", "10013"] if container == "connector" else ["--connector-uid", "10012"]
        required = ([prefix + "socket", "/run/backend/private/records.sock"],
                    [prefix + "credential", "/run/tatarus/private/credential"], peer)
        if not all(given(args, option) for option in required):
            refusals.append(f"{name}/{container} differs from the private backend socket binding")
    if container == "opa" and args != [
        "run",
        "--server",
        "--addr=unix:///run/opa/private/opa.sock",
        "--unix-socket-perm=660",
        "--skip-version-check",
        "/run/opa/policy",
    ]:
        refusals.append(f"{name}/opa passes unexpected arguments")
    if encrypted:
        if args != ["audit-ledger", "serve", "--config", "/run/tatarus/config/ledger.json"]:
            refusals.append(f"{name}/receipt-ledger passes unexpected arguments")
    elif container == "receipt-ledger":
        expected_flags = {
            "--socket",
            "--processor-uid",
            "--socket-group",
            "--state-dir",
            "--trust-roots",
            "--trust-roots-sha256",
            "--node-chain",
            "--ledger-identity",
        }
        seen_flags = [arg.partition("=")[0] for arg in args[2::2]]
        if (
            args[:2] != ["receipt-ledger", "serve"]
            or len(args) != 2 + 2 * len(expected_flags)
            or set(seen_flags) != expected_flags
            or any("=" in arg for arg in args[2::2])
        ):
            refusals.append(f"{name}/receipt-ledger passes unexpected arguments")
    flags = {arg.partition("=")[0] for arg in args}
    if "--initialize-accounting" in flags:
        refusals.append("accounting initialization must finish before collecting deployment evidence")
    may_pilot = container == "processor" and runs_pilot(args, deployment, qualification)
    if flags & TEST_OPTIONS and not may_pilot:
        refusals.append(f"{name}/{container} uses approval pilot options outside an armed test environment")
    for probe, role, enabled in (
        ("delegation", "connector", deployment.delegation_check),
        ("publication", "processor", deployment.publication_check),
    ):
        flag = f"--test-environment-{probe}-check"
        observed = [arg for arg in args if arg.partition("=")[0] == flag]
        expected = enabled and container == role
        if observed != ([flag] if expected else []) or (expected and qualification != profile.TEST_ENVIRONMENT):
            refusals.append(f"{role} {probe} check differs from the test deployment")
    timing = [arg for arg in args if arg.partition("=")[0] == "--drill-timing"]
    if timing != (["--drill-timing"] if container == "revocation" and deployment.drill_timing else []):
        refusals.append("revocation drill timing differs from the manifest")
    options = deployment.options.get(container, ())
    if any(option[0] == "--write-authority-listen" for option in options):
        if flags & (TEST_OPTIONS | {"--annotation-authority", "--annotation-task", "--"}):
            refusals.append("processor mixes write authority with options outside the chart")
        # The chart emits a separate flag and literal value for every caller, in
        # order. Include even --flag=value so it cannot hide an extra principal.
        for flag in sorted(CALLER_FLAGS):
            actual = [args[i:i + 2] for i, arg in enumerate(args) if arg.partition("=")[0] == flag]
            if actual != [option for option in options if option[0] == flag]:
                refusals.append(f"processor has different {flag} enrollment than the manifest")
    else:
        # The standalone annotation host and the older approval pilot share
        # the origin and RP flags, but neither opens the mTLS authority port.
        legacy = container == "processor" and deployment.adapters and (
            PILOT in flags or "--annotation-authority" in flags)
        if flags & WRITE_AUTHORITY_FLAGS or (flags & RELYING_PARTY_FLAGS and not legacy):
            refusals.append(f"{name}/{container} declares write authority outside the manifest")
    if "--expected-desk-port" in flags and not any(opt[0] == "--expected-desk-port" for opt in options):
        refusals.append(f"{name}/{container} declares an approval Desk outside the manifest")
    for sensitive in ("--write-authority-listen", "--grant-counter-dir", "--grant-counter-postgres",
                      "--accounting-dir", "--revocation-journal-budget", "--journal-budget"):
        if sensitive in flags and not any(opt[0] == sensitive for opt in options):
            refusals.append(f"{name}/{container} declares {sensitive} outside the manifest")
    refusals += [f"{name} is not started with the manifest's {option[0]}"
                 for option in options if option[0] not in CALLER_FLAGS and not given(args, option)]
    # A reason above already refuses this container and says why.
    return refusals or check_arguments(name, container, args, deployment,
                                       may_pilot or piloted and container == "connector")


def check_workload(name: str, running: dict[str, dict], deployment, qualification: str,
                   piloted: bool) -> list[str]:
    """Return the reasons one Pod is refused. They name only what the chart itself names."""
    refusals = []
    images = deployment.containers[name]
    if extra := len(running.keys() - images.keys()):
        refusals.append(f"{name} has {extra} container(s) that the image inventory does not list")
    for container, digest in images.items():
        image = running.get(container)
        runs = {digest}
        if (name, container) == ("gateway", "gateway"):
            # containerd reports the image index for a container made from a platform
            # manifest in it, once the node also holds the index. The build read the
            # gateway's manifest out of this index, and the Pod must still name it.
            runs.add(deployment.envoy_index)
        if image is None:
            refusals.append(f"{name}/{container} is missing")
        elif None in (image["names"], image["runs"]):
            refusals.append(f"{name}/{container} is not identified by an image digest")
        elif image["names"] != digest or image["runs"] not in runs:
            refusals.append(f"{name}/{container} runs another image than the inventory lists")
        elif not image["active"]:
            expected = "a completed init container" if container.startswith("stage-") else "a ready running container"
            refusals.append(f"{name}/{container} is not {expected}")
        else:
            refusals += check_command(name, container, image, deployment, qualification, piloted)
    return refusals


def check_deployment(nodes, pods, deployment, qualification: str = profile.PRODUCTION) -> tuple[list[str], dict]:
    """Return the reasons this cluster is not the deployment, and the image every container runs.

    `deployment` is what deployment_manifest.load returns.
    """
    qualification = profile.require_profile(qualification)
    refusals = []
    if other := sum(version != deployment.kubernetes_version for version in kubelet_versions(nodes)):
        refusals.append(f"{other} node(s) run another Kubernetes version than the manifest names")
    machines = [node["metadata"]["name"] for node in listed(nodes, "Node")]
    found, extra, elsewhere = {}, 0, 0
    # Another Pod in the namespace can mount the release's Secrets, so it is refused as well.
    for pod in listed(pods, "Pod"):
        name = workload(pod, deployment.release)
        elsewhere += pod["metadata"].get("namespace") != deployment.namespace
        if name not in deployment.containers or name in found:
            extra += 1
            continue
        found[name] = containers(pod)
        refusals += chart_pods.differences(pod, name, deployment.values, deployment.release)
        if pod["spec"].get("hostNetwork", False) is not False:
            refusals.append(f"{name} uses the host network")
        if name == "connector" and named(pod["spec"], "containers").get("backend", {}).get("ports"):
            refusals.append("the socket-only backend declares a network port")
        if name == "processor":
            expected = f"{deployment.release}-processor-0"
            stage = named(pod["spec"], "initContainers").get("stage-inputs", {})
            args = stage.get("args")
            if (pod["metadata"]["name"] != expected or stage.get("env") != STAGE_POD_ENV
                    or stage.get("envFrom") or not isinstance(args, list)
                    or not all(isinstance(arg, str) for arg in args)
                    or not given(args, ["--require-pod-name", expected])):
                refusals.append("processor staging must be bound to the single assigned Pod")
        # A node still reports the images of a Pod that stopped.
        if (pod["status"].get("phase") != "Running" or pod["spec"].get("nodeName") not in machines
                or pod["metadata"].get("deletionTimestamp") is not None):
            refusals.append(f"{name} is not Running on a listed node")
    if elsewhere:
        refusals.append(f"{elsewhere} Pod(s) are not in the namespace the manifest names")
    if extra:
        refusals.append(f"{extra} Pod(s) are more than the one Pod of each workload in the image inventory")
    processor = found.get("processor", {}).get("processor", {})
    piloted = runs_pilot(processor.get("args"), deployment, qualification)
    for name in deployment.containers:
        refusals += (check_workload(name, found[name], deployment, qualification, piloted)
                     if name in found else [f"{name} has no Pod"])
    return refusals, {name: {container: image["runs"] for container, image in running.items()}
                      for name, running in found.items()}


def check(nodes, pods=_PODS_OMITTED, qualification: str = profile.PRODUCTION, deployment=None) -> dict:
    """Refuse with every reason at once, so one fix does not hide the next."""
    qualification = profile.require_profile(qualification)
    refusals, names = check_nodes(nodes, qualification)
    summary = {"nodes": len(names), "profile": qualification}
    if pods is not _PODS_OMITTED:
        refusals += check_replicas(pods, names)
        summary["log_replica_nodes"] = REPLICAS
    if deployment is not None:
        reasons, summary["containers"] = check_deployment(nodes, pods, deployment, qualification)
        refusals += reasons
    require(not refusals, "; ".join(refusals))
    return summary


def inspect(proofs: Path, candidate: dict, deployment, document,
            qualification: str = profile.PRODUCTION) -> dict:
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
    return {"record_sha256": pin, **check(nodes, pods, qualification, deployment)}


def members(pairs) -> dict:
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate member in the inventory")
        result[name] = value
    return result


def read(path: Path) -> bytes:
    """Read one bounded regular file, without following a final symlink or waiting on a pipe."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open(path, flags), "rb") as source:
        require(stat.S_ISREG(os.fstat(source.fileno()).st_mode), "expected a regular file")
        data = source.read(MAX_REPORT_BYTES + 1)
    require(len(data) <= MAX_REPORT_BYTES, "inventory exceeds 32 MiB")
    return data


def parse(data: bytes):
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
        nodes = parse(read(args.nodes))
        summary = (check(nodes, qualification=args.profile) if args.pods is None
                   else check(nodes, parse(read(args.pods)), args.profile))
    except (ValueError, OSError, RecursionError) as error:
        message = str(error) if isinstance(error, ValueError) else "missing or unreadable input"
        print("Cluster inventory refused:", message, file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
