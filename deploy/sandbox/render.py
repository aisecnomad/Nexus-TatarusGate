"""Render the isolated proxy-shim pilot for review. This tool never contacts Kubernetes."""

import argparse
import ipaddress
import json
import re

NAMESPACE = "tatarus-sandbox-pilot"
NAME_LABEL = "app.kubernetes.io/name"
NS_LABEL = "kubernetes.io/metadata.name"
WORKLOAD = "tatarus-sandbox-server"
# Narrow OCI profile. Both images require an explicit registry and digest.
IMAGE = re.compile(
    r"[a-z0-9]+(?:[.-][a-z0-9]+)*\.[a-z]+"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[0-9a-f]{64}"
)


def peer(name: str) -> dict:
    return {
        "namespaceSelector": {"matchLabels": {NS_LABEL: name}},
        "podSelector": {"matchLabels": {NAME_LABEL: name}},
    }


def isolation() -> dict:
    """Install in a new, empty namespace before admitting any workloads."""
    labels = {"pod-security.kubernetes.io/enforce": "restricted",
              "pod-security.kubernetes.io/enforce-version": "v1.37"}
    metadata = {"name": WORKLOAD, "namespace": NAMESPACE}
    return {"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Namespace",
         "metadata": {"name": NAMESPACE, "labels": labels}},
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
         "metadata": metadata, "spec": {
             "podSelector": {},
             "policyTypes": ["Ingress", "Egress"],
             "ingress": [{"from": [peer("tatarus-gateway")],
                          "ports": [{"protocol": "TCP", "port": 8443}]}],
             "egress": [{"to": [peer("tatarus-egress")],
                         "ports": [{"protocol": "TCP", "port": 8443}]}],
         }},
        {"apiVersion": "v1", "kind": "ServiceAccount",
         "metadata": metadata, "automountServiceAccountToken": False},
    ]}


def container(name: str, image: str, uid: int) -> dict:
    if len(image) > 320 or not IMAGE.fullmatch(image):
        raise ValueError("expected a digest-pinned image reference")
    quota = {"cpu": "250m", "memory": "128Mi"}
    return {
        "name": name, "image": image, "imagePullPolicy": "Always",
        "securityContext": {
            "runAsNonRoot": True, "runAsUser": uid, "runAsGroup": uid,
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
            "privileged": False, "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "resources": {"requests": quota, "limits": quota},
    }


def pod(server: str, shim: str, egress: str) -> dict:
    """Kata pilot. Signature and builder evidence are required at admission."""
    address = ipaddress.IPv4Address(egress)
    if (address.is_loopback or address.is_multicast or address.is_unspecified
            or address.is_reserved or address.is_link_local):
        raise ValueError("expected the operator's IPv4 egress Service address")
    if server.rpartition("@")[2] == shim.rpartition("@")[2]:
        raise ValueError("the two containers require distinct reviewed images")
    worker = container("tool", server, 21001)
    proxy = container("shim", shim, 21002)
    proxy.update({
        "ports": [{"name": "inbound", "containerPort": 8443}],
        "env": [
            {"name": "SPIFFE_ENDPOINT_SOCKET", "value": "unix:///run/spire/sockets/agent.sock"},
            {"name": "TATARUS_EGRESS", "value": f"{address}:8443"},
        ],
        "volumeMounts": [{"name": "identity", "mountPath": "/run/spire/sockets", "readOnly": True}],
    })
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"generateName": "mcp-", "namespace": NAMESPACE,
                     "labels": {NAME_LABEL: WORKLOAD}},
        "spec": {
            "os": {"name": "linux"}, "runtimeClassName": "kata",
            "restartPolicy": "Never", "enableServiceLinks": False,
            "serviceAccountName": WORKLOAD, "automountServiceAccountToken": False,
            "hostIPC": False, "hostPID": False, "hostNetwork": False,
            "shareProcessNamespace": False,
            # No allowed DNS traffic. The egress service resolves permitted
            # destinations itself after policy evaluation.
            "dnsPolicy": "None", "dnsConfig": {"nameservers": [str(address)]},
            "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
            "volumes": [{"name": "identity", "csi": {"driver": "csi.spiffe.io", "readOnly": True}}],
            "containers": [worker, proxy],
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True, dest="stage")
    sub.add_parser("isolation")
    workload = sub.add_parser("pod")
    for key in ("server", "shim", "egress"):
        workload.add_argument("--" + key, required=True)
    args = parser.parse_args()
    try:
        obj = isolation() if args.stage == "isolation" else pod(args.server, args.shim, args.egress)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(obj, indent=2))


if __name__ == "__main__":
    main()
