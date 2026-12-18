#!/usr/bin/env python3
"""Verify isolated Envoy Deployment and StatefulSet volume, initContainer, and Secret boundaries."""

import copy
from pathlib import Path
import sys
import yaml


def named(items, expected):
    matches = [item for item in items if item.get("name") == expected]
    if len(matches) != 1:
        raise ValueError(f"expected one {expected!r}, found {len(matches)}")
    return matches[0]


def mount_names(container):
    mounts = container.get("volumeMounts") or []
    names = [mount["name"] for mount in mounts]
    if len(names) != len(set(names)):
        raise ValueError(f"duplicate volumeMounts in {container['name']}")
    return set(names)


def secret_map(pod):
    result = {}
    for volume in pod.get("volumes") or []:
        if "secret" in volume:
            sec = volume["secret"]
            if sec.get("defaultMode") != 0o400:
                raise ValueError(f"volume {volume['name']} does not enforce defaultMode 0400")
            result[volume["name"]] = sec["secretName"]
    return result


def check_gateway_pod(pod, release):
    if pod.get("serviceAccountName") != f"{release}-gateway":
        raise ValueError("gateway Deployment must use its dedicated ServiceAccount")
    if pod.get("securityContext", {}).get("runAsUser") != 10010:
        raise ValueError("gateway Deployment pod must run as UID 10010")
    volumes = pod.get("volumes") or []
    if {v["name"] for v in volumes} != {
        "envoy-config",
        "envoy-client-source",
        "gateway-source",
        "gateway-private",
    }:
        raise ValueError("unexpected volume set in gateway Deployment")
    secrets = secret_map(pod)
    if secrets != {
        "gateway-source": f"{release}-gateway-identity",
        "envoy-client-source": f"{release}-envoy-client-identity",
    }:
        raise ValueError(f"unexpected Secrets in gateway Deployment: {secrets}")

    init_containers = pod.get("initContainers") or []
    if [c["name"] for c in init_containers] != ["stage-gateway"]:
        raise ValueError("gateway Deployment must have only stage-gateway initContainer")
    stage = init_containers[0]
    if stage.get("securityContext", {}).get("runAsUser") != 10010:
        raise ValueError("stage-gateway must run as UID 10010")
    if mount_names(stage) != {"gateway-private", "gateway-source", "envoy-client-source"}:
        raise ValueError("unexpected mounts in stage-gateway")

    containers = pod.get("containers") or []
    if [c["name"] for c in containers] != ["gateway"]:
        raise ValueError("gateway Deployment must run only the gateway container")
    gateway = containers[0]
    if gateway.get("securityContext", {}).get("runAsUser") != 10010:
        raise ValueError("gateway container must run as UID 10010")
    if mount_names(gateway) != {"gateway-private", "envoy-config"}:
        raise ValueError("unexpected mounts in gateway")
    for mount in gateway.get("volumeMounts") or []:
        if mount.get("readOnly") is not True:
            raise ValueError(f"gateway mount {mount['name']} must be readOnly")


def check_stateful_secrets(statefulsets, release):
    expected_uids = {
        "processor": 10011,
        "connector": 10012,
        "tokend": 10014,
        "revocation": 10015,
        "wal-0": 10020,
        "wal-1": 10021,
        "wal-2": 10022,
    }
    expected_secrets = {
        "processor": {
            "identity-source": f"{release}-processor-identity",
            "envoy-client-source": f"{release}-envoy-client-identity",
        },
        "connector": {
            "identity-source": f"{release}-connector-identity",
            "backend-source": f"{release}-backend-credential",
        },
        "tokend": {
            "identity-source": f"{release}-tokend-identity",
            "keystore-source": f"{release}-tokend-keystore",
        },
        "revocation": {"identity-source": f"{release}-revocation-identity"},
        "wal-0": {"identity-source": f"{release}-wal-0-identity"},
        "wal-1": {"identity-source": f"{release}-wal-1-identity"},
        "wal-2": {"identity-source": f"{release}-wal-2-identity"},
    }
    if {doc["metadata"]["name"] for doc in statefulsets} != {
        f"{release}-{role}" for role in expected_uids
    }:
        raise ValueError("unexpected StatefulSet names")
    for doc in statefulsets:
        role = doc["metadata"]["name"].removeprefix(f"{release}-")
        pod = doc["spec"]["template"]["spec"]
        if pod.get("serviceAccountName") != f"{release}-{role}":
            raise ValueError(f"{role} must use dedicated ServiceAccount {release}-{role}")
        if pod.get("securityContext", {}).get("runAsUser") != expected_uids[role]:
            raise ValueError(f"{role} UID mismatch")
        if secret_map(pod) != expected_secrets[role]:
            raise ValueError(f"unexpected Secrets on {role}: {secret_map(pod)}")
        for container in (pod.get("initContainers") or []) + (pod.get("containers") or []):
            cmd = container.get("command") or []
            if any(part in ("/bin/sh", "sh", "/bin/bash", "bash") for part in cmd):
                raise ValueError(f"{role}/{container['name']} invokes a shell instead of distroless binary")


def check_regressions(gateway_pod, release):
    # Mutating either container mounts, initContainer mounts, or backing Secret
    # names must fail closed (closing N3 and N7).
    for group, container, volume in (
        ("containers", "gateway", "gateway-source"),
        ("initContainers", "stage-gateway", "envoy-config"),
    ):
        changed = copy.deepcopy(gateway_pod)
        named(changed[group], container)["volumeMounts"].append(
            {"name": volume, "mountPath": "/unexpected", "readOnly": True}
        )
        try:
            check_gateway_pod(changed, release)
        except ValueError as exc:
            if f"unexpected mounts in {container}" not in str(exc):
                raise
        else:
            raise AssertionError(f"{container} accepted an unexpected volume mount")

    swapped = copy.deepcopy(gateway_pod)
    named(swapped["volumes"], "gateway-source")["secret"]["secretName"] = f"{release}-processor-identity"
    try:
        check_gateway_pod(swapped, release)
    except ValueError as exc:
        if "unexpected Secrets in gateway Deployment" not in str(exc):
            raise
    else:
        raise AssertionError("gateway Deployment accepted processor-identity Secret")


if __name__ == "__main__":
    with Path(sys.argv[1]).open(encoding="utf-8") as source:
        docs = [doc for doc in yaml.safe_load_all(source) if doc]
    deployments = [doc for doc in docs if doc.get("kind") == "Deployment"]
    statefulsets = [doc for doc in docs if doc.get("kind") == "StatefulSet"]
    if len(deployments) != 1 or deployments[0]["metadata"]["name"] != "review-gateway":
        raise ValueError("expected exactly 1 Deployment named review-gateway")
    if len(statefulsets) != 7:
        raise ValueError(f"expected 7 StatefulSets, found {len(statefulsets)}")
    for workload in deployments + statefulsets:
        selector = workload["spec"]["template"]["spec"].get("nodeSelector")
        if selector != {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"}:
            raise ValueError(f'{workload["metadata"]["name"]} missing linux/amd64 nodeSelector')
    gateway_template = deployments[0]["spec"]["template"]["spec"]
    check_gateway_pod(gateway_template, "review")
    check_stateful_secrets(statefulsets, "review")
    check_regressions(gateway_template, "review")
    print("gateway pod separation, exact Secret bindings, distroless commands, and node selectors verified")
