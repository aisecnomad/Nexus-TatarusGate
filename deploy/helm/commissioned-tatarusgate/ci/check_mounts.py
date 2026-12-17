"""Verify the commissioned gateway's key separation on Helm's rendered Pod."""

import copy
import sys
from pathlib import Path

import yaml


def named(items, name):
    matches = [item for item in items if item.get("name") == name]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {name}")
    return matches[0]


def check_mounts(pod):
    # Check names, paths and modes together. Secret names only appear under
    # volumes. Searching the Envoy container's text cannot detect a new mount.
    gateway = named(pod["containers"], "gateway")
    staging = named(pod["initContainers"], "stage-gateway")
    processor = named(pod["containers"], "processor")
    args = processor["args"]
    if args[args.index("--sender-identity") + 1] != "spiffe://tatarus.example/ns/gateway/sa/envoy-client":
        raise ValueError("incorrect forwarding identity")
    for container, expected in (
        (gateway, {("gateway-private", "/run/tatarus", True),
                   ("envoy-config", "/etc/tatarus", True)}),
        (staging, {("gateway-private", "/work", False),
                   ("gateway-source", "/source/gateway", True),
                   ("envoy-client-source", "/source/envoy-client", True)}),
    ):
        mounts = container["volumeMounts"]
        actual = {(m["name"], m["mountPath"], m.get("readOnly", False)) for m in mounts}
        if actual != expected or len(mounts) != len(expected):
            raise ValueError(f'unexpected mounts in {container["name"]}')

    for container in pod["initContainers"] + pod["containers"]:
        mounts = {mount["name"] for mount in container.get("volumeMounts", ())}
        if "gateway-private" in mounts and container["name"] not in {"stage-gateway", "gateway"}:
            raise ValueError("private gateway stage is shared outside Envoy")

    volumes = pod["volumes"]
    if named(volumes, "gateway-private")["emptyDir"]["medium"] != "Memory":
        raise ValueError("Envoy private stage must be memory-backed")
    if named(volumes, "envoy-config")["configMap"]["name"] != "review-gateway-bootstrap":
        raise ValueError("unexpected Envoy configuration source")
    for volume, identity in (("identity-source", "processor"),
                             ("envoy-client-source", "envoy-client"),
                             ("gateway-source", "gateway")):
        source = named(volumes, volume)["secret"]
        if source["secretName"] != f"review-{identity}-identity" or source["defaultMode"] != 0o400:
            raise ValueError(f"incorrect identity or default mode for {volume}")


def check_regressions(pod):
    # Both changes leave the literal processor Secret name outside the
    # gateway container. Neither may be accepted by the structural check.
    for group, container, volume in (("containers", "gateway", "inputs"),
                                      ("initContainers", "stage-gateway", "identity-source")):
        changed = copy.deepcopy(pod)
        named(changed[group], container)["volumeMounts"].append(
            {"name": volume, "mountPath": "/unexpected", "readOnly": True}
        )
        try:
            check_mounts(changed)
        except ValueError as exc:
            if str(exc) != f"unexpected mounts in {container}":
                raise
        else:
            raise AssertionError(f"{container} accepted a processor volume")


if __name__ == "__main__":
    with Path(sys.argv[1]).open(encoding="utf-8") as source:
        gateway, = (doc for doc in yaml.safe_load_all(source) if doc
                    and doc["kind"] == "StatefulSet" and doc["metadata"]["name"] == "review-gateway")
    template = gateway["spec"]["template"]["spec"]
    check_mounts(template)
    check_regressions(template)
    print("gateway volume isolation verified")
