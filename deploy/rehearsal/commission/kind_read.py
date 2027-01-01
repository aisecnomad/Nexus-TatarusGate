#!/usr/bin/env python3
"""Commission a newly created three-node kind + Calico cluster, verify NetworkPolicy isolation, check one ordinary read, and list its receipt log records as an enrolled audit reader."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RELEASE = "r1a"
NAMESPACE = "commissioned-read"
OBSERVERS_NAMESPACE = "commissioned-observers"
NODE = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
ENVOY = "docker.io/envoyproxy/envoy@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"
CLIENT = "docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
WALS = tuple(f"wal-{i}" for i in range(3))
STATEFUL_ROLES = ("processor", "connector", "tokend", "revocation", *WALS)
ROLES = ("gateway", *STATEFUL_ROLES)
CHECKER = f"{RELEASE}-smoke-client"
CHECKER_LABELS = {"tatarusgate.io/commission-caller": "true"}
GATEWAY_PROBE = f"{RELEASE}-gateway-network-probe"
PROCESSOR_PROBE = f"{RELEASE}-processor-network-probe"
CONNECTOR_PROBE = f"{RELEASE}-connector-network-probe"
AUDITOR = f"{RELEASE}-auditor"
AUDITOR_LABELS = {"tatarusgate.io/commission-auditor": "true"}
# The auditor Pod's containers in the order they run, each with the image it uses.
AUDITOR_CONTAINERS = (("wait", "client"), ("stage", "services"), ("export", "services"), ("reader", "client"))
DOMAIN = "spiffe://drill.example/"
# The smoke client calls the gateway under this identity.
AGENT_IDENTITY = DOMAIN + "ns/finance/sa/refund-agent"
PROCESSOR_IDENTITY = DOMAIN + "ns/gateway/sa/engine"
TOKEN_SERVICE_IDENTITY = DOMAIN + "ns/tatarus-system/sa/token-service"
WAL_IDENTITIES = tuple(DOMAIN + "ns/tatarus-system/sa/" + role for role in WALS)
# The fixture's signed WAL access document names this deployment.
WAL_DEPLOYMENT = "local-drill"
EXPORT_SCHEMA = "tatarusgate/wal-export/v1"
# The custody profile the audit reader's configuration selects, as the listing names it.
EXPORT_PROFILE = "production"
# How the fixture's trust roots say their keys are held.
ROOT_CUSTODY = "evaluation"
# The export command creates the last directory and writes records.json in it.
EXPORT_PARENT = "/export/private"
EXPORT_DIRECTORY = EXPORT_PARENT + "/wal"
# One read leaves four records. A listing this large is not the rehearsal's.
EXPORT_LIMIT = 1 << 20
# The kinds one governed read writes, and how many records of each.
READ_RECORDS = {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 2}
# Every kind of statement a receipt log holds.
STATEMENT_KINDS = (
    "task_grant",
    "dispatch_intent",
    "dispatch_outcome",
    "mint_record",
    "approval_use",
    "revocation_accepted",
)
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
TRANSACTION = re.compile(r"del-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
READ_REASONS = (
    "stale_freshness",
    "record_unavailable",
    "dependency_unavailable",
    "invalid_token",
    "unauthenticated",
    "route_forbidden",
    "policy_denied",
    "policy_error",
    "tool_unavailable",
    "invalid_target",
    "insufficient_scope",
    "overloaded",
    "rate_limited",
)
STAGES = (
    "authenticate",
    "verify_tokens",
    "admit",
    "validate",
    "authorize",
    "gate5",
    "inspect_request",
    "dispatch",
    "inspect_and_record",
)


def checked(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=kwargs.pop("timeout", 120), **kwargs)


def output(*args, **kwargs):
    return checked(*args, stdout=subprocess.PIPE, **kwargs).stdout


def public_image(reference):
    """Pull the reviewed OCI index by digest, selecting its unique Linux/amd64 manifest."""
    index = json.loads(output("docker", "buildx", "imagetools", "inspect", "--raw", reference))
    children = [
        item["digest"]
        for item in index["manifests"]
        if item.get("platform", {}).get("os") == "linux"
        and item["platform"].get("architecture") == "amd64"
    ]
    if len(children) != 1 or not DIGEST.fullmatch(children[0]):
        raise ValueError("expected exactly one Linux/amd64 manifest in " + reference)
    return reference.split("@")[0] + "@" + children[0]


def _snapshot_regular(source, target=None, limit=None):
    """Read or copy a regular file without following symlinks or blocking on FIFOs."""
    import stat

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    try:
        fd = os.open(source, flags)
    except OSError as error:
        raise ValueError(f"expected a regular file: {source.name}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (limit is not None and info.st_size > limit):
            raise ValueError(f"expected a bounded regular file: {source.name}")
        hasher = hashlib.sha256()
        total = 0
        chunks = [] if target is None else None
        writer = target.open("xb") if target is not None else None
        try:
            with os.fdopen(fd, "rb", closefd=False) as reader:
                while chunk := reader.read(1 << 20):
                    total += len(chunk)
                    if limit is not None and total > limit:
                        raise ValueError(f"file exceeded size limit: {source.name}")
                    hasher.update(chunk)
                    if writer is not None:
                        writer.write(chunk)
                    else:
                        chunks.append(chunk)
        finally:
            if writer is not None:
                writer.close()
        if total != info.st_size:
            raise ValueError(f"file changed while reading: {source.name}")
        return hasher.hexdigest(), None if target is not None else b"".join(chunks)
    finally:
        os.close(fd)


def digest(path):
    return _snapshot_regular(path)[0]


def packaged(dist, revision, stage=None):
    manifest = dist / "distribution.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("expected a regular distribution manifest")
    manifest_sha, raw = _snapshot_regular(manifest, limit=1 << 20)
    receipt = json.loads(raw)
    if (not re.fullmatch("[0-9a-f]{40}", revision)
            or receipt.get("binary_source_commit") != revision
            or receipt.get("packaging_source_commit") != revision
            or receipt.get("scope") != "engineering"
            or receipt.get("release_authorized") is not False
            or receipt.get("platform") != "linux/amd64"):
        raise ValueError("expected an unsigned Linux amd64 engineering build of this checkout")
    version = receipt["version"]
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        raise ValueError("invalid version in distribution receipt")
    image = receipt["oci_image"]
    if not re.fullmatch(r"ghcr\.io/aisecnomad/tatarusgate@sha256:[0-9a-f]{64}", image):
        raise ValueError("unexpected packaged image reference")
    chart = dist / f"tatarusgate-{version}.tgz"
    oci = dist / f"tatarusgate-{version}-linux-amd64.oci.tar"
    resolved = []
    for path in (chart, oci):
        if path.is_symlink() or not path.is_file():
            raise ValueError("distributed file digest mismatch: " + path.name)
        target = (stage / path.name) if stage is not None else None
        sha, _ = _snapshot_regular(path, target=target)
        if sha != receipt["files"][path.name]["sha256"]:
            raise ValueError("distributed file digest mismatch: " + path.name)
        resolved.append(target if target is not None else path)
    return resolved[0], resolved[1], image, manifest_sha


def install_calico(kubeconfig, context, private):
    lock = json.loads((HERE / "calico.lock.json").read_text(encoding="utf-8"))
    raw_manifest = private / "calico-upstream.yaml"
    checked(
        "curl",
        "--disable",
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "180",
        "--output",
        str(raw_manifest),
        lock["url"],
        timeout=200,
    )
    if digest(raw_manifest) != lock["sha256"]:
        raise ValueError("downloaded Calico manifest SHA-256 mismatch")
    manifest_text = raw_manifest.read_text(encoding="utf-8")
    seen_images = set(re.findall(r"^\s*image:\s*(\S+)\s*$", manifest_text, re.MULTILINE))
    if seen_images != set(lock["images"]):
        raise ValueError("Calico manifest image set differs from calico.lock.json")
    for image, pin in lock["images"].items():
        if not DIGEST.fullmatch(pin):
            raise ValueError("Calico image missing sha256 digest pin")
        manifest_text = manifest_text.replace(f"image: {image}\n", f"image: {image}@{pin}\n")
    pinned_manifest = private / "calico-pinned.yaml"
    pinned_manifest.write_text(manifest_text, encoding="utf-8")

    kctl = ["kubectl", "--kubeconfig", str(kubeconfig), "--context", context]
    checked(*kctl, "apply", "--server-side", "-f", str(pinned_manifest), stdout=subprocess.DEVNULL, timeout=240)
    checked(
        *kctl,
        "-n",
        "kube-system",
        "rollout",
        "status",
        "daemonset/calico-node",
        "--timeout=300s",
        stdout=subprocess.DEVNULL,
        timeout=320,
    )
    checked(
        *kctl,
        "-n",
        "kube-system",
        "rollout",
        "status",
        "deployment/calico-kube-controllers",
        "--timeout=180s",
        stdout=subprocess.DEVNULL,
        timeout=200,
    )
    checked(
        *kctl,
        "wait",
        "--for=condition=Ready",
        "nodes",
        "--all",
        "--timeout=180s",
        stdout=subprocess.DEVNULL,
        timeout=200,
    )
    checked(
        *kctl,
        "-n",
        "kube-system",
        "rollout",
        "status",
        "deployment/coredns",
        "--timeout=180s",
        stdout=subprocess.DEVNULL,
        timeout=200,
    )
    return lock


@contextmanager
def new_cluster(private):
    name = "tg-read-" + secrets.token_hex(8)
    if name in output("kind", "get", "clusters").decode().split():
        raise ValueError("generated cluster name is already in use")
    kubeconfig = private / "kubeconfig"
    topology = private / "cluster.yaml"
    topology.write_text(
        "kind: Cluster\n"
        "apiVersion: kind.x-k8s.io/v1alpha4\n"
        "networking:\n"
        "  disableDefaultCNI: true\n"
        "  podSubnet: 192.168.0.0/16\n"
        "nodes:\n"
        "  - role: control-plane\n"
        "  - role: worker\n"
        "  - role: worker\n",
        encoding="utf-8",
    )
    try:
        checked(
            "kind",
            "create",
            "cluster",
            "--name",
            name,
            "--image",
            NODE,
            "--config",
            topology,
            "--kubeconfig",
            kubeconfig,
            "--wait",
            "0s",
            timeout=300,
        )
        calico_lock = install_calico(kubeconfig, "kind-" + name, private)
        yield name, kubeconfig, calico_lock
    finally:
        checked("kind", "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig, timeout=180)


def authority_values(caller):
    """Open only the ceremony role to the checker, never the task issuer or Desk.

    The other selectors name distinct empty namespaces. The fixture issues
    no grant-issuer SVID and has no active verifier or notification service.
    """
    def isolated(role):
        return {"namespaceLabels": {"kubernetes.io/metadata.name": "commissioned-" + role},
                "podLabels": {"tatarusgate.io/role": role}}

    return {
        "processor": {"writeAuthority": {
            "enabled": True, "port": 9444,
            "approvalOrigin": "https://approve.drill.example", "approvalRpId": "approve.drill.example",
            "taskGrantSpiffeIds": [DOMAIN + "ns/authority/sa/grant-issuer"],
            "writeCeremonySpiffeIds": [AGENT_IDENTITY],
            "taskGrantCallers": isolated("grant-issuer"), "writeCeremonyCallers": caller,
        }},
        "tokend": {"approvalDesk": {
            "enabled": True, "port": 8444, "allowProcessorIntake": True,
            "ceremonyCallers": isolated("verifier"),
        }},
        "externalDependencies": {"notifier": {**isolated("notifier"), "port": 8443}},
    }


def values(service, envoy, roots, wal_access, *, drill_timing=False, authority=False):
    selectors = {
        "namespaceLabels": {"kubernetes.io/metadata.name": OBSERVERS_NAMESPACE},
        "podLabels": {"tatarusgate.io/commission-caller": "true"},
    }
    # The auditor Pod carries its own label and not the callers' one. The chart
    # opens the three WAL replicas to it and nothing else.
    reader = {
        "namespaceLabels": {"kubernetes.io/metadata.name": OBSERVERS_NAMESPACE},
        "podLabels": dict(AUDITOR_LABELS),
    }
    return {
        "images": {"services": service, "envoy": envoy},
        "imagePullPolicy": "Never",
        "trustDomain": "drill.example",
        "trustRootsSha256": roots,
        "issuer": "https://tokens.dev.example",
        "resource": "https://records.internal/mcp",
        "route": "records-v1",
        "revocationCluster": "local-drill",
        "revocationDrillTiming": drill_timing,
        "refreshWorkingCertificates": True,
        "walAccess": {"version": 1, "sha256": wal_access},
        "evaluationAdapters": True,
        "identities": {
            "agent": AGENT_IDENTITY,
            "gateway": DOMAIN + "ns/gateway/sa/envoy",
            "processor": PROCESSOR_IDENTITY,
            "envoyClient": DOMAIN + "ns/gateway/sa/envoy-client",
            "connector": DOMAIN + "ns/finance/sa/records-connector",
            "tokenService": TOKEN_SERVICE_IDENTITY,
            "revocation": DOMAIN + "ns/rehearsal/sa/authority",
            "wal": list(WAL_IDENTITIES),
        },
        "bootstrap": {
            "backend": True,
            "revocation": True,
            "notAfter": int((time.time() + 3600) * 1000),
        },
        "storage": {"size": "32Mi"},
        "wal": {
            "tolerations": [
                {
                    "key": "node-role.kubernetes.io/control-plane",
                    "operator": "Exists",
                    "effect": "NoSchedule",
                }
            ]
        },
        "client": selectors,
        "tokenEntry": selectors,
        "walReader": reader,
        **(authority_values(selectors) if authority else {}),
    }


def observer_kube(kube):
    """Use the same explicit cluster, with a different namespace for the two clients."""
    args = list(kube)
    if "--namespace" not in args:
        return [*args, "--namespace", OBSERVERS_NAMESPACE]
    index = args.index("--namespace") + 1
    if args.count("--namespace") != 1 or args[index] != NAMESPACE:
        raise ValueError("expected the release namespace")
    args[index] = OBSERVERS_NAMESPACE
    return args


def service_host(role):
    return f"{RELEASE}-{role}.{NAMESPACE}.svc.cluster.local"


def checker(image):
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": CHECKER, "labels": dict(CHECKER_LABELS)},
        "spec": {
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "enableServiceLinks": False,
            "nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "fsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "client",
                    "image": image,
                    "imagePullPolicy": "Never",
                    "command": ["python3", "-I", "-B", "-c", "import time; time.sleep(1800)"],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {"limits": {"cpu": "250m", "memory": "64Mi"}},
                    "volumeMounts": [{"name": "identities", "mountPath": "/identities", "readOnly": True}],
                }
            ],
            "volumes": [
                {
                    "name": "identities",
                    "secret": {
                        "secretName": RELEASE + "-client",
                        "defaultMode": 0o440,
                        "items": [
                            {"key": role + "." + f, "path": role + "/" + f}
                            for role in ("edge", "agent")
                            for f in ("ca.crt", "tls.crt", "tls.key")
                        ],
                    },
                }
            ],
        },
    }


def observer_policy(name, labels, targets):
    """Isolate a disposable observer before any credentials are provisioned."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name},
        "spec": {
            "podSelector": {"matchLabels": dict(labels)},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [
                {
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                    }],
                    "ports": [{"protocol": protocol, "port": 53} for protocol in ("UDP", "TCP")],
                },
                *[{
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
                        "podSelector": {"matchLabels": {
                            "app.kubernetes.io/name": "tatarusgate",
                            "app.kubernetes.io/instance": RELEASE,
                            "app.kubernetes.io/component": component,
                        }},
                    }],
                    "ports": [{"protocol": "TCP", "port": port}],
                } for component, port in targets],
            ],
        },
    }


def auditor_policy():
    """The one-shot audit Pod may contact cluster DNS and this release's WAL only."""
    return observer_policy(AUDITOR, AUDITOR_LABELS, [("wal", 8443)])


def checker_policy(*, authority):
    """Permit DNS, token issuance and Envoy, plus the optional approval endpoint."""
    targets = [("gateway", 8443), ("tokend", 8443)]
    if authority:
        targets.append(("processor", 9444))
    return observer_policy(CHECKER, CHECKER_LABELS, targets)


def create_checker(kube, pod, *, authority):
    if pod["metadata"] != {"name": CHECKER, "labels": CHECKER_LABELS}:
        raise ValueError("the observer policy requires the commissioned client labels")
    for resource in (checker_policy(authority=authority), pod):
        checked(*kube, "create", "-f", "-", input=json.dumps(resource).encode())


def create_auditor(kube, service, client):
    # The Helm release's egress rules select only its own workloads.
    for resource in (auditor_policy(), auditor(service, client)):
        checked(*kube, "create", "-f", "-", input=json.dumps(resource).encode())


def auditor(service, client):
    """Pod that lists the receipt log once, as the enrolled audit reader, when the harness releases it.

    The Pod exists before identities are issued, so its UID can be bound into its SVID.
    Its first init container holds the export back until the governed read is done.
    """
    # The loop ends once the marker exists and fails at its deadline. The two
    # seconds let the command that made the marker end before its container does.
    gate = (
        "import os, sys, time\n"
        "deadline = time.monotonic() + 1500\n"
        "while time.monotonic() < deadline:\n"
        "    if os.path.lexists('/gate/release'):\n"
        "        time.sleep(2)\n"
        "        sys.exit(0)\n"
        "    time.sleep(1)\n"
        "sys.exit(1)\n"
    )

    def container(name, image, command, limits, mounts):
        return {
            "name": name,
            "image": image,
            "imagePullPolicy": "Never",
            "command": command,
            "securityContext": {
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
            },
            "resources": {"limits": limits},
            "volumeMounts": mounts,
        }

    python = ["python3", "-I", "-B", "-c"]
    tatarusctl = "/usr/local/bin/tatarusctl"
    small = {"cpu": "250m", "memory": "64Mi"}
    large = {"cpu": "500m", "memory": "128Mi"}
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": AUDITOR, "labels": dict(AUDITOR_LABELS)},
        "spec": {
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "enableServiceLinks": False,
            "nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
            # One account for every container. No container names another.
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "fsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "initContainers": [
                # The harness runs its TCP probes here and creates the marker here.
                container("wait", client, [*python, gate], small, [{"name": "gate", "mountPath": "/gate"}]),
                # Copies the identity and the configuration, mode 0400, under the account
                # that reads them, and creates the state directory and the parent of the listing.
                container(
                    "stage",
                    service,
                    [
                        tatarusctl,
                        "stage-runtime",
                        "--copy-dir",
                        "/source/identity:/work/identity",
                        "--copy-dir",
                        "/source/config:/work/config",
                        "--mkdir",
                        "0700:/var/lib/tatarus/private",
                        "--mkdir",
                        "0700:" + EXPORT_PARENT,
                    ],
                    large,
                    [
                        {"name": "identity-source", "mountPath": "/source/identity", "readOnly": True},
                        {"name": "config-source", "mountPath": "/source/config", "readOnly": True},
                        {"name": "inputs", "mountPath": "/work"},
                        {"name": "state", "mountPath": "/var/lib/tatarus"},
                        {"name": "result", "mountPath": "/export"},
                    ],
                ),
            ],
            "containers": [
                # Runs once. restartPolicy Never keeps a failed export failed.
                container(
                    "export",
                    service,
                    [
                        tatarusctl,
                        "export-wal",
                        "--config",
                        "/run/tatarus/config/export.json",
                        "--output",
                        EXPORT_DIRECTORY,
                    ],
                    large,
                    [
                        {"name": "inputs", "mountPath": "/run/tatarus", "readOnly": True},
                        {"name": "state", "mountPath": "/var/lib/tatarus"},
                        {"name": "result", "mountPath": "/export"},
                    ],
                ),
                # Holds no key. The harness reads the listing through it. It outlives the
                # longest diagnostic run, which checks this Pod again an hour after the read.
                container(
                    "reader",
                    client,
                    [*python, "import time; time.sleep(10800)"],
                    small,
                    [{"name": "result", "mountPath": "/export", "readOnly": True}],
                ),
            ],
            "volumes": [
                {"name": "gate", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                {
                    "name": "identity-source",
                    "secret": {"secretName": RELEASE + "-auditor-identity", "defaultMode": 0o400},
                },
                {
                    "name": "config-source",
                    "configMap": {"name": RELEASE + "-auditor-config", "defaultMode": 0o400},
                },
                {"name": "inputs", "emptyDir": {"medium": "Memory", "sizeLimit": "4Mi"}},
                {"name": "state", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                {"name": "result", "emptyDir": {"medium": "Memory", "sizeLimit": "4Mi"}},
            ],
        },
    }


def component_probe_pod(name, component, image):
    """Unready Pod carrying exact component labels to verify live Calico egress/ingress policy."""
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "labels": {
                "app.kubernetes.io/name": "tatarusgate",
                "app.kubernetes.io/instance": RELEASE,
                "app.kubernetes.io/component": component,
            },
        },
        "spec": {
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "enableServiceLinks": False,
            "nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "probe",
                    "image": image,
                    "imagePullPolicy": "Never",
                    "command": ["python3", "-I", "-B", "-c", "import time; time.sleep(600)"],
                    "readinessProbe": {
                        "exec": {"command": ["python3", "-I", "-B", "-c", "raise SystemExit(1)"]},
                        "periodSeconds": 2,
                    },
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {"limits": {"cpu": "100m", "memory": "48Mi"}},
                }
            ],
        },
    }


def stateful_pod_name(role):
    return f"{RELEASE}-{role}-0"


def resolve_gateway_pod(pods):
    matches = [
        pod
        for pod in pods.values()
        if pod["metadata"].get("labels", {}).get("app.kubernetes.io/instance") == RELEASE
        and pod["metadata"].get("labels", {}).get("app.kubernetes.io/component") == "gateway"
        and pod["metadata"]["name"] != GATEWAY_PROBE
    ]
    if len(matches) != 1:
        raise RuntimeError(f"expected 1 gateway Deployment Pod, found {len(matches)}")
    return matches[0]


def fixtures(mode, directory, service, client, *, conformance=None):
    env = dict(
        os.environ,
        FIXTURE_OUTPUT=str(directory),
        FIXTURE_RELEASE=RELEASE,
        FIXTURE_NAMESPACE=NAMESPACE,
        FIXTURE_SERVICE_IMAGE=service,
        FIXTURE_CLIENT_IMAGE_SHA256=client.split("@sha256:")[1],
        FIXTURE_POD_UIDS=str(directory / "pod-uids.json"),
    )
    if conformance is not None:
        env["FIXTURE_CONFORMANCE_SHA256"] = conformance
    checked(
        "cargo",
        "run",
        "--quiet",
        "--locked",
        "-p",
        "tatarus-extproc-server",
        "--example",
        "commission_fixture",
        "--",
        mode,
        cwd=REPO,
        env=env,
        timeout=1500,
    )


def files(directory):
    return {file.name: file for file in sorted(directory.iterdir()) if file.is_file()}


def create_files(kube, kind, name, contents):
    args = ["create", kind]
    if kind == "secret":
        args.append("generic")
    if not contents:
        raise ValueError("empty Kubernetes input: " + name)
    checked(
        *kube,
        *args,
        f"{RELEASE}-{name}",
        *[f"--from-file={key}={path}" for key, path in contents.items()],
        stdout=subprocess.DEVNULL,
    )


def wait_ready(kube, pod_names):
    checked(
        *kube,
        "wait",
        "--request-timeout=245s",
        "--for=condition=Ready",
        "--timeout=240s",
        *["pod/" + name for name in pod_names],
        timeout=260,
    )


def unique_pod_keys(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("duplicate Kubernetes record member")
    return result


def snapshot(kube):
    # This joined snapshot is only for pinning identities and probing connectivity.
    # The deployment checker reads the release namespace directly and unfiltered.
    pods = {}
    for cmd, namespace in ((kube, NAMESPACE), (observer_kube(kube), OBSERVERS_NAMESPACE)):
        for pod in json.loads(output(*cmd, "get", "pods", "-o", "json"), object_pairs_hook=unique_pod_keys)["items"]:
            name = pod["metadata"]["name"]
            observer = name in (CHECKER, AUDITOR)
            if (name in pods or pod["metadata"]["namespace"] != namespace
                    or observer != (namespace == OBSERVERS_NAMESPACE)):
                raise RuntimeError("misplaced or duplicate commissioned workload")
            pods[name] = pod
    return pods


def observed_identities(kube):
    expected_stateful = {CHECKER, AUDITOR, *(stateful_pod_name(role) for role in STATEFUL_ROLES)}
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        pods = snapshot(kube)
        gw_candidates = [
            pod
            for pod in pods.values()
            if pod["metadata"].get("labels", {}).get("app.kubernetes.io/instance") == RELEASE
            and pod["metadata"].get("labels", {}).get("app.kubernetes.io/component") == "gateway"
        ]
        if len(gw_candidates) == 1 and expected_stateful.issubset(set(pods)):
            gw_pod = gw_candidates[0]
            logical_uids = {f"{RELEASE}-gateway": gw_pod["metadata"]["uid"]}
            for name in sorted(expected_stateful):
                logical_uids[name] = pods[name]["metadata"]["uid"]
            return logical_uids, gw_pod["metadata"]["name"]
        time.sleep(1)
    raise RuntimeError(
        "expected one gateway Deployment Pod, seven StatefulSet Pods, one smoke client, and one auditor"
    )


def container_statuses(pod):
    """Map each container of a Pod to its reported status, init containers included."""
    status = pod.get("status", {})
    return {
        item["name"]: item
        for key in ("initContainerStatuses", "containerStatuses")
        for item in status.get(key) or []
    }


def ended(status):
    """Return the exit code of a container that has ended, or None while it has not."""
    report = ((status or {}).get("state") or {}).get("terminated")
    return None if report is None else report.get("exitCode")


def check_auditor_spec(pod, uid, images):
    """Check the applied Pod before creating its Secret and at each observation."""
    spec = pod["spec"]
    account = spec.get("securityContext") or {}
    planned = auditor(images["services"], images["client"])["spec"]
    # The labels the chart's policies and the callers' selectors read. A label the
    # platform adds under another prefix opens no path.
    selected = {
        key: value
        for key, value in (pod["metadata"].get("labels") or {}).items()
        if key.startswith(("tatarusgate.io/", "app.kubernetes.io/"))
    }
    if (
        pod["metadata"]["uid"] != uid or pod["metadata"]["name"] != AUDITOR
        # The label is the Pod's network path. It carries this one and no caller's.
        or selected != AUDITOR_LABELS
        or spec.get("automountServiceAccountToken") is not False
        or spec.get("restartPolicy") != "Never"
        or spec.get("enableServiceLinks") is not False
        or any(account.get(key) != value for key, value in planned["securityContext"].items())
        or account.get("supplementalGroups") or account.get("sysctls")
        or any(spec.get(key) for key in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"))
        or spec.get("volumes") != planned["volumes"]
        or spec.get("ephemeralContainers")
    ):
        raise RuntimeError("auditor Pod identity or account changed")
    # Compare security-sensitive fields, allowing Kubernetes to default resources,
    # termination message paths and other unrelated fields.
    for group in ("initContainers", "containers"):
        declared = spec.get(group) or []
        if len(declared) != len(planned[group]):
            raise RuntimeError("unexpected containers: " + AUDITOR)
        for container, expected in zip(declared, planned[group]):
            if (any(container.get(key) != expected[key] for key in (
                    "name", "image", "imagePullPolicy", "command", "volumeMounts", "securityContext"))
                    or any(container.get(key) for key in (
                        "args", "env", "envFrom", "volumeDevices", "lifecycle", "restartPolicy",
                        "startupProbe", "readinessProbe", "livenessProbe"))):
                raise RuntimeError("unexpected containers: " + AUDITOR)


def verified_auditor(pod, uid, images, stage):
    """Verify the waiting init container or the completed export, preserving failure diagnostics."""
    check_auditor_spec(pod, uid, images)
    spec = pod["spec"]
    expected = {
        "waiting": ("Pending", {"wait": "running", "stage": "waiting", "export": "waiting", "reader": "waiting"}),
        "exported": ("Running", {"wait": "ended", "stage": "ended", "export": "ended", "reader": "running"}),
        "failed": (None, {}),
    }[stage]
    statuses = container_statuses(pod)
    if not set(statuses) <= {name for name, _ in AUDITOR_CONTAINERS}:
        raise RuntimeError("unexpected containers: " + AUDITOR)
    if expected[0] is not None and pod["status"].get("phase") != expected[0]:
        raise RuntimeError("auditor Pod is not " + stage)
    ids = {}
    for name, source in AUDITOR_CONTAINERS:
        actual = statuses.get(name) or {}
        state = actual.get("state") or {}
        wanted = expected[1].get(name)
        if wanted is not None and (
            (wanted == "waiting" and set(state) - {"waiting"})
            or (wanted == "running" and set(state) != {"running"})
            or (wanted == "ended" and (set(state) != {"terminated"} or ended(actual) != 0))
        ):
            raise RuntimeError("auditor Pod is not " + stage + ": " + name)
        if set(state) & {"running", "terminated"}:
            # A container that has run ran the pinned image, once.
            if actual.get("imageID", "").split("@")[-1] != images[source].split("@")[-1] or actual.get("restartCount") != 0:
                raise RuntimeError("container image or restart mismatch: " + AUDITOR + "/" + name)
            ids[name] = images[source]
    return {"uid": uid, "node": spec["nodeName"], "images": ids}


def verified_pods(pods, logical_uids, gateway_pod_name, images, auditor_stage="exported"):
    """Check every Pod's identity, readiness and images. A caller that comes after the
    commissioned read finds the auditor as its export left it, so that is the default."""
    expected_names = {CHECKER, AUDITOR, gateway_pod_name, *(stateful_pod_name(r) for r in STATEFUL_ROLES)}
    if set(pods) != expected_names:
        raise RuntimeError(f"Pod inventory changed: expected {sorted(expected_names)}, got {sorted(pods)}")
    receipt = {}
    for role in (*ROLES, "client"):
        if role == "client":
            actual_name = CHECKER
            logical_key = CHECKER
        elif role == "gateway":
            actual_name = gateway_pod_name
            logical_key = f"{RELEASE}-gateway"
        else:
            actual_name = stateful_pod_name(role)
            logical_key = actual_name
        pod = pods[actual_name]
        if pod["metadata"]["uid"] != logical_uids[logical_key] or not any(
            c["type"] == "Ready" and c["status"] == "True" for c in pod["status"]["conditions"]
        ):
            raise RuntimeError("Pod identity or readiness changed: " + actual_name)
        containers = {item["name"]: item for item in pod["status"]["containerStatuses"]}
        if role == "gateway":
            expected = {"gateway": images["envoy"]}
            if pod["spec"]["serviceAccountName"] != f"{RELEASE}-gateway" or pod["spec"]["securityContext"]["runAsUser"] != 10010:
                raise RuntimeError("gateway Pod does not run under its dedicated ServiceAccount and UID 10010")
        elif role == "processor":
            expected = {"processor": images["services"]}
            if pod["spec"]["serviceAccountName"] != f"{RELEASE}-processor" or pod["spec"]["securityContext"]["runAsUser"] != 10011:
                raise RuntimeError("processor Pod does not run under its dedicated ServiceAccount and UID 10011")
        elif role == "client":
            expected = {"client": images["client"]}
        elif role == "connector":
            expected = {"backend": images["services"], "connector": images["services"]}
        else:
            expected = {"wal" if role in WALS else role: images["services"]}
        if set(containers) != set(expected):
            raise RuntimeError("unexpected containers: " + actual_name)
        ids = {}
        for container, reference in expected.items():
            actual = containers[container]
            # A restarted process could lose the log of an earlier attempt
            # without the Pod UID changing. Never infer a single run from it.
            if type(actual.get("restartCount")) is not int or actual["restartCount"] != 0:
                raise RuntimeError("container restarted during commissioning: " + actual_name + "/" + container)
            if not actual["ready"] or actual["imageID"].split("@")[-1] != reference.split("@")[-1]:
                raise RuntimeError("container image or readiness mismatch: " + actual_name + "/" + container)
            ids[container] = reference
        receipt[role] = {"uid": logical_uids[logical_key], "node": pod["spec"]["nodeName"], "images": ids}
    if len({receipt[role]["node"] for role in WALS}) != 3:
        raise RuntimeError("WAL replicas did not occupy three distinct nodes")
    receipt["auditor"] = verified_auditor(pods[AUDITOR], logical_uids[AUDITOR], images, auditor_stage)
    return receipt


def public_pods(verified):
    return {role: {"images": info["images"]} for role, info in verified.items()}


def await_auditor(kube):
    """Wait, with a deadline, until the auditor Pod waits in its first init container."""
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        pod = json.loads(output(*kube, "get", "pod", AUDITOR, "-o", "json"))
        waiting = container_statuses(pod).get("wait")
        if ended(waiting) is not None or pod["status"].get("phase") in ("Failed", "Succeeded"):
            break
        if "running" in ((waiting or {}).get("state") or {}):
            return
        time.sleep(2)
    raise RuntimeError("the auditor Pod did not reach its waiting init container")


def verify_services(services, pods, gateway_name, release, *, authority=False):
    """Bind every Calico observation to the intended workload and named port."""
    expected_names = {f"{release}-{role}" for role in ROLES}
    if len(services) != len(ROLES) or {s["metadata"]["name"] for s in services} != expected_names:
        raise RuntimeError("expected just the eight chart Services in the dedicated namespace")
    ports = {}
    for service in services:
        name = service["metadata"]["name"]
        role = name.removeprefix(release + "-")
        component = "wal" if role in WALS else role
        spec = service["spec"]
        if (spec.get("type") != "ClusterIP" or spec.get("clusterIP") == "None"
                or spec.get("externalIPs") or spec.get("publishNotReadyAddresses")):
            raise RuntimeError(f"unexpected Service exposure for {name}")
        expected_selector = {
            "app.kubernetes.io/name": "tatarusgate",
            "app.kubernetes.io/instance": release,
            "app.kubernetes.io/component": component,
        }
        if role in WALS:
            expected_selector["tatarusgate.io/replica"] = role.split("-")[1]
        if role == "processor":
            expected_selector["statefulset.kubernetes.io/pod-name"] = f"{name}-0"
        if spec.get("selector") != expected_selector:
            raise RuntimeError(f"wrong Service selector for {name}")
        matched = [
            pod_name for pod_name, pod in pods.items()
            if expected_selector.items() <= pod["metadata"].get("labels", {}).items()
        ]
        wanted = gateway_name if role == "gateway" else f"{name}-0"
        if matched != [wanted]:
            raise RuntimeError(f"Service {name} must select only {wanted}")
        port = 9443 if role == "processor" else 8443
        expected = {"tls": port}
        if authority and role == "processor":
            expected["write-authority"] = 9444
        if authority and role == "tokend":
            expected["desk"] = 8444
        bindings = spec.get("ports", [])
        if (len(bindings) != len(expected)
                or {b.get("name") for b in bindings} != set(expected)
                or any(b.get("protocol") != "TCP" or b.get("nodePort")
                       or b.get("targetPort") != b["name"] or b.get("port") != expected[b["name"]]
                       for b in bindings)):
            raise RuntimeError(f"unexpected TLS Service port for {name}")
        listeners = [
            (container["name"], listener.get("name"), listener.get("protocol"),
             listener.get("containerPort"), listener.get("hostPort"))
            for container in pods[wanted]["spec"]["containers"]
            for listener in container.get("ports", [])
        ]
        wanted_ports = {(component, key, "TCP", number, None) for key, number in expected.items()}
        if len(listeners) != len(expected) or set(listeners) != wanted_ports:
            raise RuntimeError(f"wrong target container or TLS port for {name}")
        ports[role] = port
    return ports


def service_ports(kube, pods, gateway_name, *, authority=False):
    services = json.loads(output(*kube, "get", "services", "-o", "json"))["items"]
    return verify_services(services, pods, gateway_name, RELEASE, authority=authority)


def tcp_probe(kube, from_pod, host, port, container=None):
    """Return one of 'open', 'timeout', 'refused', or 'error' for a live TCP connect.

    `container` names the container to connect from, where the Pod's default one is not running.
    """
    probe_code = (
        "import errno, socket, sys\n"
        "try:\n"
        "    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3.0):\n"
        "        print('TATARUS_TCP_RESULT=open')\n"
        "except TimeoutError:\n"
        "    print('TATARUS_TCP_RESULT=timeout')\n"
        "except ConnectionRefusedError:\n"
        "    print('TATARUS_TCP_RESULT=refused')\n"
        "except OSError as exc:\n"
        "    if exc.errno == errno.ETIMEDOUT:\n"
        "        print('TATARUS_TCP_RESULT=timeout')\n"
        "    elif exc.errno == errno.ECONNREFUSED:\n"
        "        print('TATARUS_TCP_RESULT=refused')\n"
        "    else:\n"
        "        print('TATARUS_TCP_RESULT=error')\n"
    )
    source = [from_pod] if container is None else [from_pod, "-c", container]
    res = subprocess.run(
        [*kube, "exec", *source, "--", "python3", "-I", "-B", "-c", probe_code, host, str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=20,
        check=False,
    )
    markers = re.findall(rb"^TATARUS_TCP_RESULT=(open|timeout|refused|error)$", res.stdout, re.MULTILINE)
    if res.returncode != 0 or len(markers) != 1:
        raise RuntimeError(f"TCP probe exec failed in {from_pod} -> {host}:{port}")
    return markers[0].decode("ascii")


def verify_network_isolation(kube, pods, gateway_pod_name, client_image, *, authority=False):
    """Exercise live Calico L3/L4 NetworkPolicy across caller, auditor, gateway, processor, and connector pods."""
    ports = service_ports(kube, pods, gateway_pod_name, authority=authority)
    ips = {"gateway": pods[gateway_pod_name]["status"]["podIP"]}
    for role in STATEFUL_ROLES:
        ips[role] = pods[stateful_pod_name(role)]["status"]["podIP"]

    probe_specs = [
        (GATEWAY_PROBE, "gateway"),
        (PROCESSOR_PROBE, "processor"),
        (CONNECTOR_PROBE, "connector"),
    ]
    for probe_name, component in probe_specs:
        checked(
            *kube,
            "create",
            "-f",
            "-",
            input=json.dumps(component_probe_pod(probe_name, component, client_image)).encode(),
            stdout=subprocess.DEVNULL,
        )

    observed = {}
    try:
        for probe_name, _ in probe_specs:
            checked(
                *kube,
                "wait",
                "--for=jsonpath={.status.phase}=Running",
                f"pod/{probe_name}",
                "--timeout=120s",
                stdout=subprocess.DEVNULL,
                timeout=130,
            )

        def expect(label, src_pod, target_role, expected_state, *, port=None):
            # The auditor Pod waits in its first init container until the read is done.
            container = "wait" if src_pod == AUDITOR else None
            source = observer_kube(kube) if src_pod in (CHECKER, AUDITOR) else kube
            port = ports[target_role] if port is None else port
            state = tcp_probe(source, src_pod, ips[target_role], port, container)
            observed[label] = state
            if state != expected_state:
                raise RuntimeError(
                    f"Calico isolation check {label} ({src_pod} -> {target_role}:{port}) "
                    f"returned {state!r}, expected {expected_state!r}"
                )

        # Pre-check positive controls prove every target listener is live and reachable
        # by its authorized caller (including connector, revocation, and all three WAL replicas).
        expect("caller_to_gateway", CHECKER, "gateway", "open")
        expect("caller_to_tokend", CHECKER, "tokend", "open")
        expect("gateway_to_processor", GATEWAY_PROBE, "processor", "open")
        expect("gateway_to_connector", GATEWAY_PROBE, "connector", "open")
        expect("processor_to_connector", PROCESSOR_PROBE, "connector", "open")
        expect("processor_to_tokend", PROCESSOR_PROBE, "tokend", "open")
        expect("processor_to_revocation", PROCESSOR_PROBE, "revocation", "open")
        for wal in WALS:
            expect(f"processor_to_{wal}", PROCESSOR_PROBE, wal, "open")
        expect("connector_to_tokend", CONNECTOR_PROBE, "tokend", "open")
        # The audit reader's own path: the three WAL replicas and nothing else.
        for wal in WALS:
            expect(f"auditor_to_{wal}", AUDITOR, wal, "open")

        if authority:
            # A denied Desk connection is meaningful only while its intended
            # caller can reach the same listener on both sides of the test.
            expect("caller_to_authority", CHECKER, "processor", "open", port=9444)
            expect("processor_to_desk", PROCESSOR_PROBE, "tokend", "open", port=8444)
            expect("caller_to_desk_denied", CHECKER, "tokend", "timeout", port=8444)
            for label, src in (("gateway", GATEWAY_PROBE), ("connector", CONNECTOR_PROBE), ("auditor", AUDITOR)):
                expect(label + "_to_authority_denied", src, "processor", "timeout", port=9444)
                expect(label + "_to_desk_denied", src, "tokend", "timeout", port=8444)
            expect("post_caller_to_authority", CHECKER, "processor", "open", port=9444)
            expect("post_processor_to_desk", PROCESSOR_PROBE, "tokend", "open", port=8444)

        # Negative isolation probes MUST time out (Calico DROP), never connect or ECONNREFUSED.
        for target in ("processor", "connector", "revocation", *WALS):
            expect(f"caller_to_{target}_denied", CHECKER, target, "timeout")
        for target in ("gateway", "processor", "connector", "tokend", "revocation"):
            expect(f"auditor_to_{target}_denied", AUDITOR, target, "timeout")
        for target in ("tokend", "revocation", *WALS):
            expect(f"gateway_to_{target}_denied", GATEWAY_PROBE, target, "timeout")
        expect("processor_to_gateway_denied", PROCESSOR_PROBE, "gateway", "timeout")
        # With refresh enabled, tokend is the only chart service the connector Pod can reach.
        for target in ("gateway", "processor", "revocation", *WALS):
            expect(f"connector_to_{target}_denied", CONNECTOR_PROBE, target, "timeout")

        # Post-check positive controls confirm no listener exited during negative probes.
        expect("post_caller_to_gateway", CHECKER, "gateway", "open")
        expect("post_caller_to_tokend", CHECKER, "tokend", "open")
        expect("post_gateway_to_processor", GATEWAY_PROBE, "processor", "open")
        expect("post_gateway_to_connector", GATEWAY_PROBE, "connector", "open")
        expect("post_processor_to_connector", PROCESSOR_PROBE, "connector", "open")
        expect("post_processor_to_revocation", PROCESSOR_PROBE, "revocation", "open")
        for wal in WALS:
            expect(f"post_processor_to_{wal}", PROCESSOR_PROBE, wal, "open")
        expect("post_connector_to_tokend", CONNECTOR_PROBE, "tokend", "open")
        for wal in WALS:
            expect(f"post_auditor_to_{wal}", AUDITOR, wal, "open")
    finally:
        for probe_name, _ in probe_specs:
            checked(
                *kube,
                "delete",
                "pod",
                probe_name,
                "--ignore-not-found",
                "--wait=true",
                stdout=subprocess.DEVNULL,
                timeout=90,
            )

    return {
        "cni": "calico-v3.33.1",
        "ports": ports,
        "probes": observed,
        "caller_to_gateway_8443_allowed": True,
        "caller_to_processor_9443_denied": True,
        "caller_to_connector_8443_denied": True,
        "caller_to_revocation_8443_denied": True,
        "caller_to_all_wal_8443_denied": True,
        "gateway_to_processor_9443_allowed": True,
        "gateway_to_connector_8443_allowed": True,
        "gateway_to_tokend_8443_denied": True,
        "gateway_to_revocation_8443_denied": True,
        "gateway_to_all_wal_8443_denied": True,
        "processor_to_connector_8443_allowed": True,
        "processor_to_revocation_8443_allowed": True,
        "processor_to_all_wal_8443_allowed": True,
        "processor_to_gateway_8443_denied": True,
        "connector_to_tokend_8443_allowed": True,
        "connector_to_every_other_service_denied": True,
        "auditor_to_all_wal_8443_allowed": True,
        "auditor_to_every_other_service_denied": True,
    }


def read_observation(response):
    if not isinstance(response, dict):
        raise ValueError("invalid read receipt")
    result = {}
    for key in ("root_status", "gateway_status"):
        value = response.get(key)
        result[key] = value if type(value) is int and 100 <= value <= 599 else None
    for key in ("record_id_matched", "record_content_matched"):
        value = response.get(key)
        result[key] = value if type(value) is bool else None
    for key, codes in (("reason", READ_REASONS), ("stage", STAGES)):
        value = response.get(key)
        result[key] = value if type(value) is str and value in codes else None
    return result


class ExportRefused(Exception):
    """The audit reader's listing, or the run that made it, is not what one governed read leaves.

    Every message is fixed text of this file. None carries a value that a listing holds.
    `read_found` says whether the refused listing still held the read's records as one read leaves them.
    """

    def __init__(self, message, read_found=False):
        super().__init__(message)
        self.read_found = read_found


def strict_json(raw):
    """Parse UTF-8 JSON that names each member of an object once and whose numbers are integers."""

    def members(pairs):
        found = {}
        for key, value in pairs:
            if key in found:
                raise ValueError("a member is named twice")
            found[key] = value
        return found

    def refuse(_text):
        raise ValueError("a number is not an integer")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=members, parse_float=refuse, parse_constant=refuse)


def listed_writer(writer):
    """Whether a listing names a writer as the export does: its workload, and its pod or its key."""
    return (
        isinstance(writer, dict)
        and len(writer) == 2
        and isinstance(writer.get("workload"), str)
        and (isinstance(writer.get("pod_uid"), str) or isinstance(writer.get("key_id"), str))
    )


def counted(listing):
    """Count what a listing holds: its replicas, its verified records by kind, its unverified records.

    The result names kinds of this file only. A record of any other kind counts as "other",
    so that no text of a listing reaches the receipt. Returns an empty object for what
    does not have the outline of a listing.
    """
    if not isinstance(listing, dict):
        return {}
    heads, records, unverified = (listing.get(key) for key in ("heads", "verified", "unverified"))
    if not isinstance(heads, dict) or not isinstance(records, list) or not isinstance(unverified, list):
        return {}
    kinds = [record.get("kind") if isinstance(record, dict) else None for record in records]
    counts = {name: sum(1 for kind in kinds if isinstance(kind, str) and kind == name) for name in STATEMENT_KINDS}
    counts["other"] = len(kinds) - sum(counts.values())
    return {
        "replicas": len(heads),
        "records": {name: count for name, count in counts.items() if count},
        "unverified": len(unverified),
    }


def audit_export(raw, exit_code, access_sha256, roots_sha256, transaction, *, denial_only=False):
    """Check the audit reader's listing of one governed read or one isolated floor denial.

    The expectations follow the code that writes the records. The processor writes one
    dispatch intent before the call, for the agent that made it, and one outcome after
    it, under one node key. The Token Service writes one mint record for the root token
    and one for the token of the call. The gateway answers `initialize` itself, so the
    handshake before the call writes nothing. A read uses no task grant and no approval,
    and the rehearsal revokes nothing. Each record names the replicas that hold it. A
    replica numbers its records from 1, so its last position says that it holds no other.

    In the separate denial installation only the root token may have been minted.
    The result holds counts and one digest. It holds no member of a record.
    """
    if len(raw) > EXPORT_LIMIT:
        raise ExportRefused("the listing is larger than the listing of one read")
    try:
        listing = strict_json(raw)
        # The export command writes RFC 8785 canonical JSON. For the members of a
        # listing that is sorted names, no white space and integers.
        canonical = json.dumps(listing, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (ValueError, RecursionError):
        raise ExportRefused("the listing is not strict JSON") from None
    if canonical != raw:
        raise ExportRefused("the listing is not canonical JSON")
    form = ExportRefused("the listing does not have the form of a WAL export")
    if not isinstance(listing, dict) or set(listing) != {
        "at", "custody", "deployment", "heads", "profile", "schema", "trust_roots_sha256", "unverified", "verified"
    }:
        raise form
    heads, unverified, records = listing["heads"], listing["unverified"], listing["verified"]
    if (
        listing["schema"] != EXPORT_SCHEMA
        or type(listing["at"]) is not int
        or not isinstance(heads, dict)
        or not isinstance(unverified, list)
        or not isinstance(records, list)
    ):
        raise form
    if listing["deployment"] != WAL_DEPLOYMENT:
        raise ExportRefused("the listing is of another deployment")
    if listing["trust_roots_sha256"] != roots_sha256 or listing["custody"] != ROOT_CUSTODY:
        raise ExportRefused("the listing was verified under other trust roots than the commissioned ones")
    # The fixture's replicas and its audit reader keep the strict custody profile.
    if listing["profile"] != EXPORT_PROFILE:
        raise ExportRefused("the listing was made under another custody profile")
    if set(heads) != set(WAL_IDENTITIES):
        raise ExportRefused("the listing does not report exactly the three replicas")
    for identity, head in heads.items():
        if (
            not isinstance(head, dict)
            or set(head)
            != {"access_digest", "access_version", "conflicts_refused", "dropped_bytes_at_open", "last_position", "replica"}
            or head["replica"] != identity
            or any(type(head[key]) is not int for key in ("conflicts_refused", "dropped_bytes_at_open", "last_position"))
        ):
            raise form
        if type(head["access_version"]) is not int or head["access_version"] != 1 or head["access_digest"] != access_sha256:
            raise ExportRefused("a replica applies another access document than the commissioned one")
        if head["conflicts_refused"] or head["dropped_bytes_at_open"]:
            raise ExportRefused("a replica reports damage")
    if unverified:
        raise ExportRefused("the listing holds a record that did not verify")
    digests = set()
    found = {kind: [] for kind in READ_RECORDS}
    for record in records:
        if (
            not isinstance(record, dict)
            or set(record) != {"digest", "kind", "replicas", "statement", "writer"}
            or not isinstance(record["digest"], str)
            or not HEX64.match(record["digest"])
            or not isinstance(record["kind"], str)
            or not isinstance(record["replicas"], list)
            or not all(isinstance(replica, str) for replica in record["replicas"])
            or not isinstance(record["statement"], dict)
            or not listed_writer(record["writer"])
        ):
            raise form
        if record["digest"] in digests:
            raise ExportRefused("the listing holds one digest twice")
        digests.add(record["digest"])
        if record["kind"] not in found:
            raise ExportRefused("the listing holds a record of a kind that a read does not write")
        found[record["kind"]].append(record)

    if denial_only:
        _check_denied_records(records, transaction)
    else:
        _check_read_records(found, transaction)

    # Each replica must account for exactly the records in this listing.
    if any(record["replicas"] != sorted(WAL_IDENTITIES) for record in records):
        raise ExportRefused("a replica does not hold every listed record", read_found=not denial_only)
    if any(head["last_position"] != len(records) for head in heads.values()):
        raise ExportRefused("a replica's last position is not the number of listed records", read_found=not denial_only)
    if type(exit_code) is not int or exit_code != 0:
        raise ExportRefused("the export command did not exit with code 0", read_found=not denial_only)
    result = {
        "exit_code": exit_code,
        **counted(listing),
        "read_operation_found": not denial_only,
        "records_sha256": hashlib.sha256(raw).hexdigest(),
    }
    if denial_only:
        result["root_mint_only"] = True
    return result


def _check_denied_records(records, transaction):
    """Require the exact self-entry root issued for read_smoke.py, with no operation."""
    if len(records) != 1 or records[0]["kind"] != "mint_record":
        raise ExportRefused("a floor denial must leave exactly one root mint and no other records")
    _check_root(records[0], transaction)


def _check_root(mint, transaction):
    writer = mint["writer"]
    token = mint["statement"]
    # The fixture issues a Token Service node certificate without a Pod UID.
    if (
        writer["workload"] != TOKEN_SERVICE_IDENTITY
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", writer.get("key_id", ""))
        or token.get("node") != TOKEN_SERVICE_IDENTITY
    ):
        raise ExportRefused("the root mint was not written by the commissioned Token Service")
    if not isinstance(transaction, str) or not TRANSACTION.fullmatch(transaction) or token.get("txn") != transaction:
        raise ExportRefused("the root mint does not match the authenticated transaction")
    # MintRecord omits operation_id, request_digest and approval_h on a root.
    if (
        set(token) != {"actor", "audience", "hops_left", "jti", "kind", "node", "scope", "sub", "time", "txn"}
        or token["kind"] != "exchange"
        or token["actor"] != AGENT_IDENTITY
        or token["sub"] != DOMAIN + "ns/finance/sa/scheduler"
        or token["audience"] != "https://refund-agent.internal/a2a"
        or token["scope"] != ["a2a:invoke"]
        or type(token["hops_left"]) is not int or token["hops_left"] != 2
        or not isinstance(token["jti"], str)
        or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", token["jti"])
        or type(token["time"]) is not int or token["time"] <= 0
    ):
        raise ExportRefused("the mint does not match the commissioned root request")


def _check_read_records(found, transaction):
    if len(found["dispatch_intent"]) != 1:
        raise ExportRefused("the listing does not hold exactly one dispatch intent")
    intent = found["dispatch_intent"][0]
    call = intent["statement"]
    operation = call.get("operation_id")
    if not isinstance(operation, str) or not operation or call.get("tool") != "get_record":
        raise ExportRefused("the dispatch intent is not for the tool of the read")
    if call.get("actor") != AGENT_IDENTITY:
        raise ExportRefused("the dispatch intent does not name the agent of the read as its actor")
    if not isinstance(transaction, str) or not TRANSACTION.fullmatch(transaction) or call.get("txn") != transaction:
        raise ExportRefused("the dispatch intent does not match the authenticated read transaction")
    if intent["writer"]["workload"] != PROCESSOR_IDENTITY or call.get("node") != PROCESSOR_IDENTITY:
        raise ExportRefused("the dispatch intent was not written by the processor")

    if len(found["dispatch_outcome"]) != 1:
        raise ExportRefused("the listing does not hold exactly one dispatch outcome")
    outcome = found["dispatch_outcome"][0]
    end = outcome["statement"]
    if end.get("operation_id") != operation:
        raise ExportRefused("the dispatch outcome is for another operation than the intent")
    # An outcome stands when the instance that signed the intent signed it.
    if outcome["writer"] != intent["writer"] or end.get("node") != PROCESSOR_IDENTITY:
        raise ExportRefused("the dispatch outcome was not written by the writer of the intent")
    if end.get("outcome") != "committed" or end.get("response_withheld") is not False or "resolved_by" in end:
        raise ExportRefused("the dispatch outcome is not that of a completed and delivered read")

    mints = found["mint_record"]
    if len(mints) != 2:
        raise ExportRefused("the listing does not hold exactly two mint records")
    for mint in mints:
        token = mint["statement"]
        if mint["writer"]["workload"] != TOKEN_SERVICE_IDENTITY or token.get("node") != TOKEN_SERVICE_IDENTITY:
            raise ExportRefused("a mint record was not written by the Token Service")
        if token.get("kind") != "exchange" or not isinstance(call.get("txn"), str) or token.get("txn") != call["txn"]:
            raise ExportRefused("a mint record is not an exchange in the delegation tree of the read")
    # The root token is minted before any operation exists. The token of the call names it.
    root = [mint for mint in mints if "operation_id" not in mint["statement"]]
    called = [mint for mint in mints if mint["statement"].get("operation_id") == operation]
    if len(root) != 1 or len(called) != 1:
        raise ExportRefused("the mint records are not one for the root token and one for the operation of the read")
    token = called[0]["statement"]
    if (
        not isinstance(call.get("request_digest"), str)
        or token.get("request_digest") != call["request_digest"]
        or "sub" not in call
        or token.get("sub") != call["sub"]
    ):
        raise ExportRefused("the mint record of the read names another request or subject than the intent")

    # The signed mint records bind both audiences to this one tree. The
    # Registry marks this connector non-agentic, so no agent hop is spent.
    # A WAL timestamp does not establish token expiry or sender binding.
    _check_root(root[0], transaction)
    parent = root[0]["statement"]
    if (
        called[0]["writer"] != root[0]["writer"]
        or token.get("actor") != parent["actor"] or token["sub"] != parent["sub"]
        or token.get("audience") != "https://records.internal/mcp"
        or call.get("target") != token["audience"] or token.get("scope") != ["records:read"]
        or type(token.get("hops_left")) is not int or token["hops_left"] != parent["hops_left"]
        or type(token.get("time")) is not int or not parent["time"] <= token["time"] < parent["time"] + 60_000
        or not isinstance(token.get("jti"), str) or token["jti"] == parent["jti"]
        or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", token["jti"])
    ):
        raise ExportRefused("the signed exchange does not match the commissioned delegation")


def export_confirms_denial(observation):
    """The independent reader saw only the root. The client must also verify the floor refusal."""
    return (
        isinstance(observation, dict)
        and set(observation) == {"refusal", "exit_code", "replicas", "records", "unverified",
                                 "read_operation_found", "root_mint_only", "records_sha256"}
        and observation["refusal"] is None
        and type(observation["exit_code"]) is int and observation["exit_code"] == 0
        and type(observation["replicas"]) is int and observation["replicas"] == len(WALS)
        and observation["records"] == {"mint_record": 1}
        and type(observation["records"]["mint_record"]) is int
        and type(observation["unverified"]) is int and observation["unverified"] == 0
        and observation["read_operation_found"] is False
        and observation["root_mint_only"] is True
        and isinstance(observation["records_sha256"], str)
        and HEX64.fullmatch(observation["records_sha256"]) is not None
    )


def export_confirms_read(observation):
    """Whether the receipt's audit_export object says that the listing holds the read's records."""
    return (
        isinstance(observation, dict)
        and set(observation) == {"refusal", "exit_code", "replicas", "records", "unverified",
                                 "read_operation_found", "records_sha256"}
        and observation.get("refusal") is None
        and type(observation.get("exit_code")) is int
        and observation["exit_code"] == 0
        and type(observation["replicas"]) is int and observation["replicas"] == len(WALS)
        and observation.get("records") == READ_RECORDS
        and all(type(value) is int for value in observation["records"].values())
        and type(observation["unverified"]) is int and observation["unverified"] == 0
        and observation.get("read_operation_found") is True
        and isinstance(observation.get("records_sha256"), str)
        and HEX64.fullmatch(observation["records_sha256"]) is not None
    )


def bounded_output(command, limit, timeout):
    """Run a command and return its exit code with at most `limit` + 1 bytes of its output.

    The command is stopped at the deadline, and as soon as it has written more than the limit.
    """
    with subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as process:
        deadline = threading.Timer(timeout, process.kill)
        deadline.start()
        try:
            data = process.stdout.read(limit + 1)
            if len(data) > limit:
                process.kill()
            return process.wait(), data
        finally:
            deadline.cancel()


def release_auditor(kube):
    """Create the marker that ends the auditor's waiting init container."""
    checked(
        *kube,
        "exec",
        AUDITOR,
        "-c",
        "wait",
        "--",
        "python3",
        "-I",
        "-B",
        "-c",
        "open('/gate/release', 'x').close()",
        stdout=subprocess.DEVNULL,
        timeout=30,
    )


def export_exit_code(kube):
    """Wait, with a deadline, for the auditor's export container to end and return its exit code.

    The listing is read through the reader container, so the wait also ends only once that one runs.
    """
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        pod = json.loads(output(*kube, "get", "pod", AUDITOR, "-o", "json"))
        statuses = container_statuses(pod)
        if any(ended(statuses.get(name)) not in (None, 0) for name in ("wait", "stage")):
            raise ExportRefused("an init container of the auditor Pod failed")
        reading = (statuses.get("reader") or {}).get("state") or {}
        if "terminated" in reading:
            raise ExportRefused("the reader container of the auditor Pod ended")
        code = ended(statuses.get("export"))
        if code is not None and type(code) is not int:
            raise ExportRefused("the export container reported no exit code")
        if code is not None and "running" in reading:
            return code
        if pod["status"].get("phase") in ("Failed", "Succeeded"):
            raise ExportRefused("the auditor Pod ended without an export")
        time.sleep(2)
    raise ExportRefused("the export did not end, or its reader did not start, before the deadline")


def read_export(kube):
    """Return the bytes of the listing, read through the container that holds no key."""
    code = (
        "import os, stat, sys\n"
        "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)\n"
        "if not stat.S_ISREG(os.fstat(fd).st_mode):\n"
        "    sys.exit(3)\n"
        "with os.fdopen(fd, 'rb') as listing:\n"
        "    sys.stdout.buffer.write(listing.read(int(sys.argv[2]) + 1))\n"
    )
    status, raw = bounded_output(
        [
            *kube,
            "exec",
            AUDITOR,
            "-c",
            "reader",
            "--",
            "python3",
            "-I",
            "-B",
            "-c",
            code,
            EXPORT_DIRECTORY + "/records.json",
            str(EXPORT_LIMIT),
        ],
        EXPORT_LIMIT,
        60,
    )
    if len(raw) > EXPORT_LIMIT:
        raise ExportRefused("the listing is larger than the listing of one read")
    if status != 0:
        raise ExportRefused("the listing could not be read from the auditor Pod")
    return raw


def observe_export(kube, access_sha256, roots_sha256, transaction, *, denial_only=False, review=None):
    """Release the auditor after the call and return what the receipt keeps of its listing.

    Only a successful private review may retain the verified listing. The listing
    does not include the original WAL signatures. A refusal is recorded so that the receipt
    and the sanitized diagnostics still appear. A refused listing leaves its counts, which
    say what it held and name no record.
    """
    observation = {
        "refusal": None,
        "exit_code": None,
        "replicas": None,
        "records": None,
        "unverified": None,
        "read_operation_found": False,
        "records_sha256": None,
    }
    if denial_only:
        observation["root_mint_only"] = False
    raw = None
    try:
        release_auditor(kube)
        observation["exit_code"] = export_exit_code(kube)
        raw = read_export(kube)
        observation["records_sha256"] = hashlib.sha256(raw).hexdigest()
        observation.update(audit_export(
            raw, observation["exit_code"], access_sha256, roots_sha256, transaction, denial_only=denial_only
        ))
        if review is not None:
            review.records = strict_json(raw)["verified"]
            if getattr(review, "sources", None) is not None:
                review.sources.audit = raw
    except ExportRefused as refusal:
        observation["refusal"] = str(refusal)
        observation["read_operation_found"] = not denial_only and refusal.read_found
        if raw is not None and len(raw) <= EXPORT_LIMIT:
            try:
                observation.update(counted(strict_json(raw)))
            except (ValueError, RecursionError):
                # What cannot be parsed is not counted. The refusal stands either way.
                pass
    except subprocess.SubprocessError:
        observation["refusal"] = "a command against the auditor Pod failed"
    return observation


def import_images(name, archive, images):
    nodes = output("kind", "get", "nodes", "--name", name).decode().split()
    if len(nodes) != 3:
        raise RuntimeError("expected three kind nodes")
    for node in nodes:
        with archive.open("rb") as stream:
            checked(
                "docker",
                "exec",
                "-i",
                node,
                "ctr",
                "--namespace",
                "k8s.io",
                "images",
                "import",
                "--local",
                "--platform",
                "linux/amd64",
                "--base-name",
                "ghcr.io/aisecnomad/tatarusgate",
                "--digests",
                "-",
                stdin=stream,
                stdout=subprocess.DEVNULL,
                timeout=180,
            )
        for image in (images["envoy"], images["client"]):
            checked("docker", "exec", node, "crictl", "pull", image, stdout=subprocess.DEVNULL, timeout=200)
        for image in images.values():
            cr = json.loads(output("docker", "exec", node, "crictl", "inspecti", image))
            if image not in cr["status"]["repoDigests"]:
                raise RuntimeError("image missing on node: " + image)


def publication_observation(fixture, floor):
    """Join the ephemeral publisher's diagnostics to the exact signed input and mounted floor."""
    digest, _ = _snapshot_regular(fixture / "inputs/configs/processor/policy-bundle.json", limit=1 << 20)
    _, raw = _snapshot_regular(fixture / "publication-checks.json", limit=4096)
    expected = {
        "bundle_sha256": digest,
        "floor_sha256": floor["floor_sha256"],
        "corpus": "synthetic",
        "results": {"unchanged": "signed", "weaker_probe": "probe", "weaker_corpus": "recorded_input",
                    "weaker_structure": "subsumption"},
    }
    if strict_json(raw) != expected:
        raise RuntimeError("publication checks differ from the commissioned bundle or expected proof results")
    return expected


def confirmed_refusals(reply):
    expected = ("grant_refused", "unknown_ticket_refused")
    if (type(reply) is not dict or reply.keys() != set(expected)
            or any(reply[key] is not True for key in expected)):
        raise RuntimeError("write authority refusals were not confirmed")
    return dict.fromkeys(expected, True)


def commission(kube, fixture, images, calico_lock, revision, roots_sha256, *, denial_only=False, authority=False, review=None):
    sys.path.insert(0, str(HERE))
    from claim_floor import verify_installed_floor

    if authority and denial_only:
        raise ValueError("the separate floor control never starts the write authority")
    observers = observer_kube(kube)
    logical_uids, gateway_pod_name = observed_identities(kube)
    check_auditor_spec(snapshot(kube)[AUDITOR], logical_uids[AUDITOR], images)
    (fixture / "pod-uids.json").write_text(json.dumps(logical_uids), encoding="utf-8")
    fixtures("issue", fixture, images["services"], images["client"])
    certificates = fixture / "identities"
    if not (certificates / "ca-sha256.txt").is_file():
        raise RuntimeError("identity generation incomplete")
    config = fixture / "inputs/configs"
    secret = fixture / "inputs/secrets"
    # The auditor's Secret holds its SVID alone. The fixture gives it no other key.
    create_files(observers, "secret", "auditor-identity",
                 {name: certificates / "auditor" / name for name in ("ca.crt", "tls.crt", "tls.key")})
    for role in (*ROLES, "envoy-client"):
        material = files(certificates / role)
        if (secret / role).is_dir():
            material.update(files(secret / role))
        create_files(kube, "secret", role + "-identity", material)
    create_files(kube, "secret", "tokend-keystore", files(secret / "tokend-keystore"))
    if authority:
        master = secret / "tokend-approval-code-master" / "code-master.key"
        create_files(kube, "secret", "tokend-approval-code-master", {"code-master.key": master})
    create_files(
        observers,
        "secret",
        "client",
        {r + "." + key: path for r in ("agent", "edge") for key, path in files(certificates / r).items()},
    )
    credential = fixture / "backend-credential"
    credential.write_text(secrets.token_hex(32), encoding="utf-8")
    create_files(kube, "secret", "backend-credential", {"credential": credential})
    seed = fixture / "records.json"
    body = secrets.token_hex(32)
    seed.write_text(json.dumps([{"id": "sample-1", "body": body, "notes": []}]), encoding="utf-8")
    create_files(kube, "configmap", "backend-seed", {"records.json": seed})
    create_files(observers, "configmap", "auditor-config",
                 {name: config / "auditor" / name for name in ("access.json", "trust-roots.json", "export.json")})
    for role in ("tokend", "revocation", *WALS):
        create_files(kube, "configmap", role + "-config", files(config / role))
    wait_ready(observers, [CHECKER])
    wait_ready(kube, [stateful_pod_name(role) for role in ("tokend", "revocation", *WALS)])
    script = (HERE / "read_smoke.py").read_bytes()
    command = [
        *observers,
        "exec",
        "-i",
        CHECKER,
        "--",
        "python3",
        "-I",
        "-B",
        "-",
        "--secrets",
        "/identities",
        "--token-host",
        service_host("tokend"),
    ]

    def call(*flags):
        result = subprocess.run([*command, *flags], input=script, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=45, check=False)
        return result.returncode, result.stdout

    rc, contents = call("--keys")
    if rc or not isinstance(keys := json.loads(contents), list) or not keys:
        raise RuntimeError("could not retrieve the running Token Service's working certificates")
    for role in ("connector", "processor"):
        (config / role / "working-certificates.json").write_bytes(contents)
        create_files(kube, "configmap", role + "-config", files(config / role))
    all_pod_names = [gateway_pod_name, *(stateful_pod_name(r) for r in STATEFUL_ROLES)]
    wait_ready(kube, all_pod_names)
    # The auditor is never Ready before the read: it waits in its first init container.
    await_auditor(observers)
    current_pods = snapshot(kube)
    verified = verified_pods(current_pods, logical_uids, gateway_pod_name, images, "waiting")
    pin = {}
    if review is not None:
        review.predecessor = digest(fixture / "inputs/configs/processor/policy-bundle.json")
        pin["bundle_digest"] = review.predecessor
    floor = verify_installed_floor(kube, current_pods, logical_uids, images, revision, roots_sha256, **pin)
    isolation = verify_network_isolation(kube, current_pods, gateway_pod_name, images["client"], authority=authority)
    report = {
        "release_authorized": False,
        "observed_utc": datetime.now(timezone.utc).isoformat(),
        "scope": (
            ("one classified read denied at authorization" if denial_only else
             "a policy evaluation error and one authorized sample read")
            + ", Calico NetworkPolicy isolation check, and an enrolled audit reader's "
            "listing of the receipt log under evaluation custody, on a disposable three-node "
            "kind cluster on one host"
        ),
        "calico": calico_lock,
        "network_isolation": isolation,
        "pods": verified,
        "trust_roots_sha256": roots_sha256,
        "installed_policy": floor,
        "publication": publication_observation(fixture, floor),
        "working_certificates_sha256": hashlib.sha256(contents).hexdigest(),
    }
    deadline = time.monotonic() + 45
    health_checks = 0
    while time.monotonic() < deadline:
        health_checks += 1
        rc, contents = call("--health")
        if not rc:
            break
        time.sleep(1)
    else:
        raise RuntimeError("the Token Service did not confirm fresh revocation state")
    report["health_checks"] = health_checks
    health = json.loads(contents)
    key_life = health.get("working_key_valid_secs")
    if (
        health.get("revocation_current") is not True
        or type(health.get("catalog_version")) is not int
        or health["catalog_version"] != 1
        or type(key_life) is not int
        or key_life < 3600
    ):
        raise RuntimeError("invalid authenticated health response")
    report["health"] = {
        key: health[key] for key in ("catalog_version", "revocation_current", "working_key_valid_secs")
    }
    if authority:
        # Both refusals precede the audited read. A grant, approval or extra
        # dispatch would violate the exact record set the reader requires.
        rc, contents = call("--authority-check")
        if rc or len(contents) > 256:
            raise RuntimeError("write authority client failed")
        report["write_authority"] = confirmed_refusals(strict_json(contents))
    if review is not None:
        if denial_only:
            raise ValueError("policy review must use one installation")
        review.begin(kube, fixture)
    rc, contents = call(
        "--gateway-host",
        service_host("gateway"),
        "--pod-uid",
        logical_uids[CHECKER],
        "--record",
        "sample-1",
        "--report-transaction",
        *(["--policy-review"] if review is not None else []),
        *(["--expect-floor-denial"] if denial_only else [
            "--expect-evaluation-error", "--record-body-sha256", hashlib.sha256(body.encode()).hexdigest(),
        ]),
    )
    # Match the WAL listing to this read. Never emit the transaction in a public receipt.
    response = strict_json(contents) if not rc and len(contents) <= 4096 else {}
    read = report["read"] = read_observation(response)
    transaction = response.get("txn")
    authenticated = (not rc and isinstance(transaction, str) and TRANSACTION.fullmatch(transaction) is not None
                     and read["root_status"] == 200)
    if denial_only:
        expected = (authenticated and read["gateway_status"] == 403 and read["stage"] == "gate5"
                    and read["reason"] == "policy_denied"
                    and set(response) == {"root_status", "gateway_status", "txn", "reason", "stage"})
        confirms = export_confirms_denial
    else:
        report["evaluation_error_refused"] = response.get("evaluation_error_refused") is True
        expected = (authenticated and read["gateway_status"] == 200
                    and read["record_id_matched"] is True and read["record_content_matched"] is True
                    and report["evaluation_error_refused"])
        confirms = export_confirms_read
    # Never treat a failed call, stale token or missing reply as proof of a refusal.
    report["audit_export"] = (
        observe_export(
            observers,
            (fixture / "wal-access-sha256.txt").read_text(encoding="utf-8").strip(),
            report["trust_roots_sha256"],
            transaction,
            denial_only=denial_only,
            **({"review": review} if review is not None else {}),
        )
        if expected
        else None
    )
    report["success"] = expected and confirms(report["audit_export"])
    if not report["success"]:
        # Pod logs may contain credentials or record fields in arbitrary formats.
        print("Audit export did not confirm the read." if expected else "Authenticated read failed.",
              file=sys.stderr)
    final_pods = snapshot(kube)
    if report["audit_export"] is None:
        auditor_stage = "waiting"
    elif report["success"]:
        auditor_stage = "exported"
    else:
        auditor_stage = "failed"
    final = verified_pods(final_pods, logical_uids, gateway_pod_name, images, auditor_stage)
    if verify_installed_floor(kube, final_pods, logical_uids, images, revision, roots_sha256, **pin) != floor:
        raise RuntimeError("installed policy changed during commission")
    # The receipt names the image of each auditor container that ran.
    report["pods"]["auditor"] = final["auditor"]
    service_ports(kube, final_pods, gateway_pod_name, authority=authority)
    if review is not None and report["success"]:
        review.finish(kube, fixture, report, response)
    return report


def prepare_installation(fixture, images, *, denial_only=False, authority=False, drill_timing=False, review=None):
    """Select exactly one fixture and its matching chart settings before creating the cluster."""
    if denial_only and (authority or review is not None):
        raise ValueError("the separate floor control cannot exercise claims")
    service = images["services"]
    if review is not None:
        mode = "generate-authority-review" if authority else "generate-policy-review"
        fixtures(mode, fixture, service, images["client"], conformance=review.conformance_pin)
    else:
        mode = "generate-authority" if authority else "generate-floor-denial" if denial_only else "generate"
        fixtures(mode, fixture, service, images["client"])
    roots = (fixture / "trust-root-sha256.txt").read_text(encoding="utf-8").strip()
    wal_access = (fixture / "wal-access-sha256.txt").read_text(encoding="utf-8").strip()
    config = values(service, images["envoy"], roots, wal_access, drill_timing=drill_timing, authority=authority)
    if review is not None:
        config["testEnvironmentDelegationCheck"] = True
        config["testEnvironmentPublicationCheck"] = True
    return roots, config


def run_installation(private, chart, archive, images, revision, manifest_sha, *, denial_only, check_client, distribution, review=None, write_envoy=None):
    """Commission one disposable installation. Never change a live Registry to trigger a denial."""
    private.mkdir(mode=0o700)
    service = images["services"]
    fixture = private / "fixture"
    fixture.mkdir(mode=0o700)
    roots, config = prepare_installation(fixture, images, denial_only=denial_only, authority=check_client,
                                         drill_timing=check_client, review=review)
    settings = private / "values.json"
    settings.write_text(json.dumps(config), encoding="utf-8")
    with new_cluster(private) as (name, kubeconfig, calico_lock):
        import_images(name, archive, images)
        context = "kind-" + name
        kube = [
            "kubectl",
            "--kubeconfig",
            str(kubeconfig),
            "--context",
            context,
            "--namespace",
            NAMESPACE,
            "--request-timeout",
            "30s",
        ]
        checked(*kube, "create", "namespace", NAMESPACE)
        checked(*kube, "create", "namespace", OBSERVERS_NAMESPACE)
        observers = observer_kube(kube)
        create_checker(observers, checker(images["client"]), authority=check_client)
        create_auditor(observers, service, images["client"])
        checked(
            os.environ.get("HELM", "helm"),
            "install",
            RELEASE,
            chart,
            "--kubeconfig",
            kubeconfig,
            "--kube-context",
            context,
            "--namespace",
            NAMESPACE,
            "-f",
            settings,
            "--wait=hookOnly",
            "--timeout=2m",
        )
        receipt = commission(kube, fixture, images, calico_lock, revision, roots,
                             denial_only=denial_only, authority=check_client, review=review)
        receipt.update(source_commit=revision, distribution_sha256=manifest_sha,
                       chart_sha256=digest(chart), service_image=service)
        if receipt["success"] and check_client:
            # Keep the original read receipt unchanged. This regression is
            # confined to the disposable fixture and grants no claim credit.
            import claim_installation
            import claim_failover
            import qualify_claims
            import qualify_kind

            uids, gateway = observed_identities(kube)
            client = qualify_kind.cluster_kube(kubeconfig, context)
            before = claim_installation.run(client, fixture, distribution, receipt)
            candidate = {"commit": revision, "deployment_sha256": before["deployment_sha256"],
                         "environment": qualify_kind.ENVIRONMENT}
            if not qualify_kind.save_inventory(client, private, candidate)["accepted"]:
                raise RuntimeError("cluster inventory diagnostic failed")
            checks = qualify_claims.exercise_claims(client, fixture, uids, minutes=1, measure_latency=True)
            wal_diag = checks["wal_failover"]
            gw_diag = checks["gateway_after_ack"]
            if (wal_diag["reads_during_pause"] != wal_diag["replicas_exercised"]
                    or wal_diag["reads_after_resume"] != wal_diag["replicas_exercised"]
                    or gw_diag["other"] != 0):
                raise RuntimeError(
                    f"claim client regression failed: wal_failover={wal_diag} gateway_after_ack={gw_diag}"
                )
            qualify_kind.read_samples(client, fixture, uids, 0)
            final = snapshot(kube)
            verified_pods(final, uids, gateway, images)
            service_ports(kube, final, gateway, authority=True)
            after = claim_installation.run(client, fixture, distribution, receipt, candidate=candidate, policy=review)
            outcomes = after.pop("evidence_checks")
            if before != after or set(outcomes) != set(qualify_kind.OPEN_CLAIMS):
                raise RuntimeError("deployment changed or claim checks incomplete")
            # The commissioning receipt and original-Pod evidence are finalized before
            # deliberately replacing the Token Service process on the same private volume.
            receipt["token_service_restart"] = claim_failover.token_service_restart(client, fixture, uids)
            receipt["read_latency"] = checks["wal_failover"].pop("read_latency")
            receipt["read_latency"]["deployment_sha256"] = candidate["deployment_sha256"]
            print("Verified the installed workloads and ran all ten evidence checks.")
            print(json.dumps({"write_authority": checks["write_authority"],
                              "token_service_restart": receipt["token_service_restart"],
                              "gateway_after_ack": checks["gateway_after_ack"],
                              "wal_failover": checks["wal_failover"],
                              "read_schedule": {name: receipt["read_latency"][name] for name in
                                                ("spacing_ns", "concurrency", "paused_batches_per_replica",
                                                 "samples_per_pause")},
                              "read_latency": {condition: {"p99_ns": sample["p99_ns"], "successes": sample["successes"]}
                                               for condition, sample in receipt["read_latency"]["conditions"].items()}},
                             sort_keys=True))
        if receipt["success"] and write_envoy is not None:
            import write_pilot

            receipt["approved_write_pilot"] = write_pilot.run(kube, fixture, archive, service, write_envoy, review)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--report", type=Path, required=True, help="new path for a sanitized read receipt")
    parser.add_argument("--write-envoy", type=Path, help="pinned stock executable for the disposable approval pilot")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--qualification-report", type=Path, help="fresh CI path for partial test-environment review")
    mode.add_argument("--private-review-dir", type=Path, help="new absolute private directory for local reviewers")
    parser.add_argument("--check-private-review", action="store_true",
                        help="replay private sources in disposable storage during a pinned CI review")
    parser.add_argument("--check-claim-client", action="store_true",
                        help="check the refusal and one transaction on the disposable PR fixture")
    args = parser.parse_args()
    if args.check_private_review and not args.qualification_report:
        parser.error("--check-private-review requires --qualification-report")
    if args.write_envoy and not (args.qualification_report or args.private_review_dir):
        parser.error("run the policy, delegation and publication controls before the approval pilot")
    if args.report.exists() or args.report.is_symlink():
        raise ValueError("report path already exists")
    os.umask(0o077)
    sources = None
    if args.check_private_review or args.private_review_dir:
        sys.path.insert(0, str(HERE))
        import claim_private

        if args.private_review_dir:
            claim_private.preflight(args.private_review_dir, args.distribution, args.report)
        sources = claim_private.Sources()
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    revision = output("git", "-C", str(REPO), "rev-parse", "--verify", "HEAD").decode("ascii").strip()
    if output("git", "-C", str(REPO), "status", "--porcelain"):
        raise ValueError("commission from a clean source revision")
    with tempfile.TemporaryDirectory(prefix="tatarus-kind-read-") as temporary:
        private = Path(temporary)
        chart, archive, service, manifest_sha = packaged(
            args.distribution.resolve(), revision, stage=private
        )
        images = {"services": service, "envoy": public_image(ENVOY), "client": public_image(CLIENT)}
        review = None
        if args.qualification_report or args.private_review_dir:
            sys.path.insert(0, str(HERE))
            import claim_policy

            review = claim_policy.InstalledReview(
                args.distribution.resolve(), revision, service, digest(chart), manifest_sha,
                sources=sources, operator=args.private_review_dir is not None)
        inputs = (chart, archive, images, revision, manifest_sha)
        receipt = run_installation(private / "read", *inputs, denial_only=False,
                                   check_client=args.check_claim_client, distribution=args.distribution.resolve(),
                                   review=review, write_envoy=args.write_envoy)
        if receipt["success"]:
            denial = run_installation(private / "denial", *inputs, denial_only=True,
                                      check_client=False, distribution=args.distribution.resolve())
            if denial["installed_policy"] != receipt["installed_policy"]:
                raise RuntimeError("different signed floor in the denial control")
            receipt["floor_denial_control"] = denial
            receipt["success"] = denial["success"] is True
        if sources is not None and receipt["success"]:
            files = sources.freeze(review)
            if args.check_private_review:
                target = private / "review-check"
                pin = claim_private.save(target, files, revision, rehearsal=True)
                claim_private.verify(target, revision, pin, rehearsal=True)
                print("Verified private review replay in disposable storage.")
        # Only retain image identities in the receipt. UID continuity and separation of the
        # WAL nodes have already been checked against the private inventories.
        for installed in (receipt, receipt.get("floor_denial_control")):
            if installed and "pods" in installed:
                installed["pods"] = public_pods(installed["pods"])
        with args.report.open("x", encoding="utf-8") as out:
            json.dump(receipt, out, indent=2)
            out.write("\n")
    if not receipt["success"]:
        raise SystemExit("the commissioned read or its audit export failed; see the sanitized receipt")
    if args.private_review_dir:
        pin = claim_private.save(args.private_review_dir, files, revision)
        claim_private.verify(args.private_review_dir, revision, pin)
        print(f"Private review manifest SHA-256 {pin}")
    if args.qualification_report:
        review.publish(args.qualification_report)
    print(
        "Verified Calico NetworkPolicy isolation, the seeded record across all eight ready workloads, "
        "and the read's signed records on all three receipt log replicas through the audit reader."
    )


if __name__ == "__main__":
    main()
