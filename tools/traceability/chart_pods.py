"""The Pod that templates/workloads.yaml renders for each qualified workload.

A digest names the program. The rest of the Pod decides what that program reads
and may do: a volume over its directory, a variable, a hook, a probe or a
privilege. `differences` compares each of those with the chart, and refuses any
member of a Pod or a container that it does not know. `chart_runtime_args` is
the same mirror of the chart for the argument lists.

The scheduler and the API server add members of their own. Only those that
choose a machine, or repeat a Kubernetes default, are let through.
"""

from __future__ import annotations

import json

# Volumes whose Secret or ConfigMap an operator names. A renewal replaces the
# name, so the deployment manifest does not hold it.
RENEWABLE = frozenset({
    "gateway-source", "envoy-client-source", "identity-source", "config-source", "opa-policy-source",
    "ledger-source", "ledger-secret", "backend-source", "seed", "keystore-source", "approval-code-master-source",
})
OBJECT_NAME = {"secret": "secretName", "configMap": "name"}
# They choose the machine, or the moment, and change nothing that runs on it.
PLACEMENT = frozenset({
    "nodeName", "nodeSelector", "affinity", "tolerations", "topologySpreadConstraints", "schedulerName",
    "priority", "priorityClassName", "preemptionPolicy", "imagePullSecrets", "terminationGracePeriodSeconds",
})
CONTAINER_LISTS = ("initContainers", "containers", "ephemeralContainers")
# The Kubernetes default of each, which is what the chart gets by setting nothing.
POD_DEFAULTS = {"restartPolicy": "Always", "dnsPolicy": "ClusterFirst", "hostNetwork": False, "hostPID": False,
                "hostIPC": False, "shareProcessNamespace": False, "hostUsers": True}
# A refusal names a member only by a name that Kubernetes gives it.
POD_MEMBERS = frozenset(POD_DEFAULTS) | {
    "activeDeadlineSeconds", "automountServiceAccountToken", "dnsConfig", "enableServiceLinks", "hostAliases",
    "hostname", "os", "overhead", "readinessGates", "resourceClaims", "resources", "runtimeClassName",
    "schedulingGates", "securityContext", "serviceAccount", "serviceAccountName", "setHostnameAsFQDN", "subdomain",
}
CONTAINER_MEMBERS = frozenset({
    "env", "envFrom", "lifecycle", "livenessProbe", "ports", "readinessProbe", "resizePolicy", "resources",
    "restartPolicy", "restartPolicyRules", "securityContext", "startupProbe", "stdin", "stdinOnce",
    "terminationMessagePath", "terminationMessagePolicy", "tty", "volumeDevices", "volumeMounts", "workingDir",
})
PROBES = ("livenessProbe", "readinessProbe", "startupProbe")
PROBE_DEFAULTS = {"initialDelaySeconds": 0, "timeoutSeconds": 1, "periodSeconds": 10, "successThreshold": 1,
                  "failureThreshold": 3}
MESSAGES = {"terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File"}
# Each of these annotations replaces a confinement that the securityContext sets.
PROFILE_ANNOTATIONS = ("container.apparmor.security.beta.kubernetes.io/",
                       "container.seccomp.security.alpha.kubernetes.io/", "seccomp.security.alpha.kubernetes.io/")
# What an admission default can add to a container's requests and limits.
COMPUTE = frozenset({"cpu", "memory", "ephemeral-storage"})
UIDS = {"gateway": 10010, "processor": 10011, "connector": 10012, "tokend": 10014, "revocation": 10015,
        "wal-0": 10020, "wal-1": 10021, "wal-2": 10022}


def _object(value) -> dict:
    return value if isinstance(value, dict) else {}


def _lockdown(user: int | None = None) -> dict:
    context = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    return context if user is None else {"runAsUser": user, **context}


def _mount(name: str, path: str, read_only: bool = False, private: bool = False) -> dict:
    mount = {"name": name, "mountPath": path}
    if private:
        mount["subPath"] = "private"
    if read_only:
        mount["readOnly"] = True
    return mount


def _tcp(port: str, **settings) -> dict:
    return {"tcpSocket": {"port": port}, "periodSeconds": 5, **settings}


def _check_socket(path: str) -> dict:
    return {"exec": {"command": ["/usr/local/bin/tatarusctl", "check-socket", "--path", path]}, "periodSeconds": 5}


def _port(name: str, number: int) -> dict:
    return {"name": name, "containerPort": number, "protocol": "TCP"}


def _secret(name: str, *keys: str) -> dict:
    source = {"secretName": name, "defaultMode": 0o400}
    if keys:
        source["items"] = [{"key": key, "path": key} for key in keys]
    return {"secret": source}


def _config(name: str, *keys: str) -> dict:
    source = {"name": name, "defaultMode": 0o400}
    if keys:
        source["items"] = [{"key": key, "path": key} for key in keys]
    return {"configMap": source}


def _memory(size: str) -> dict:
    return {"emptyDir": {"medium": "Memory", "sizeLimit": size}}


def _claim(name: str) -> dict:
    return {"persistentVolumeClaim": {"claimName": name}}


def expected(role: str, values: dict, release: str) -> dict:
    """The Pod of one workload, as far as the chart decides what runs in it."""
    if role not in UIDS:
        raise ValueError("unknown qualified workload")
    spiffe = _object(values.get("spiffeCsi"))
    enabled = spiffe.get("enabled") is True
    socket = ([_mount("spiffe-workload-api", spiffe.get("mountPath", "/run/spire/sockets"), True)]
              if enabled else [])
    csi = ({"spiffe-workload-api": {"csi": {"driver": spiffe.get("driver", "csi.spiffe.io"), "readOnly": True}}}
           if enabled else {})
    client = values.get("envoyClientSecret") or f"{release}-envoy-client-identity"
    name = f"{release}-{role}"
    identity = _object(values.get("identitySecrets")).get(role) or f"{name}-identity"
    uid = UIDS[role]
    if role == "gateway":
        pod = {
            "initContainers": {"stage-gateway": {
                "securityContext": _lockdown(uid),
                "volumeMounts": [_mount("gateway-private", "/work"),
                                 _mount("gateway-source", "/source/gateway", True),
                                 _mount("envoy-client-source", "/source/envoy-client", True)],
            }},
            "containers": {"gateway": {
                "ports": [_port("tls", 8443)],
                "readinessProbe": _tcp("tls"),
                "securityContext": _lockdown(uid),
                "volumeMounts": [_mount("gateway-private", "/run/tatarus", True),
                                 _mount("envoy-config", "/etc/tatarus", True), *socket],
            }},
            "volumes": {
                "envoy-config": {"configMap": {"name": f"{name}-bootstrap", "defaultMode": 0o644}},
                "envoy-client-source": _secret(client, "tls.crt", "tls.key"),
                "gateway-source": _secret(identity),
                "gateway-private": _memory("4Mi"),
                **csi,
            },
        }
    else:
        pod = _stateful(role, values, release, identity, client, socket)
        pod["volumes"].update(csi)
    gid = 12000 if role == "connector" else 12001 if "opa" in pod["containers"] else uid
    pod["serviceAccountName"] = name
    pod["securityContext"] = {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": gid, "fsGroup": gid,
                              "fsGroupChangePolicy": "OnRootMismatch", "seccompProfile": {"type": "RuntimeDefault"}}
    return pod


def _stateful(role: str, values: dict, release: str, identity: str, client: str, socket: list) -> dict:
    """The Pod of one StatefulSet, with the volumes its claim templates give it."""
    name = f"{release}-{role}"
    service = "wal" if role.startswith("wal-") else role
    claims = _object(values.get("existingClaims"))
    bootstrap = _object(values.get("bootstrap"))
    desk = _object(_object(values.get("tokend")).get("approvalDesk"))
    processor = _object(values.get("processor"))
    authority = _object(processor.get("writeAuthority"))
    sidecars = _object(values.get("securitySidecars"))
    armed = role == "processor" and bool(values.get("securityAdaptersConfig"))
    encrypted = armed and sidecars.get("enabled") is True
    connector = role == "connector"

    stage = [_mount("inputs", "/work")]
    if role == "processor":
        stage.append(_mount("envoy-client-source", "/source/envoy-client", True))
    stage += [_mount("identity-source", "/source/identity", True), _mount("config-source", "/source/config", True)]
    served = [_mount("inputs", "/run/tatarus", True)]
    if armed:
        served += [_mount("opa-socket", "/run/opa/private", True, private=True),
                   _mount("receipt-ledger-socket", "/run/receipt-ledger/private", True, private=True)]
    volumes = {
        "inputs": _memory("32Mi"),
        "identity-source": _secret(identity),
        "config-source": _config(_object(values.get("configMaps")).get(role) or f"{name}-config"),
        "state": _claim(claims.get(role) or f"state-{name}-0"),
    }
    main = {"ports": [_port("tls", 9443 if role == "processor" else 8443)],
            "readinessProbe": _tcp("tls"), "securityContext": _lockdown()}
    inits = {"stage-inputs": {"securityContext": _lockdown(), "volumeMounts": stage}}
    containers = {service: main}

    if connector:
        stage.append(_mount("backend-source", "/source/backend", True))
        served.append(_mount("socket", "/run/backend", True))
    else:
        stage.append(_mount("state", "/var/lib/tatarus"))
        served.append(_mount("state", "/var/lib/tatarus/private", private=True))
    main["volumeMounts"] = served + socket

    if role == "processor":
        inits["stage-inputs"]["env"] = [{"name": "TATARUS_STAGE_POD_NAME", "valueFrom": {"fieldRef": {
            "apiVersion": "v1", "fieldPath": "metadata.name"}}}]
        keys = ("tls.crt",) if processor.get("keylessEgressBinding") is True else ("tls.crt", "tls.key")
        volumes["envoy-client-source"] = _secret(client, *keys)
        if authority.get("enabled") is True:
            main["ports"].append(_port("write-authority", authority.get("port", 9444)))
    if role == "tokend":
        stage.append(_mount("keystore-source", "/source/keystore", True))
        volumes["keystore-source"] = _secret(values.get("tokenKeyStoreSecret") or f"{release}-tokend-keystore")
        if desk.get("enabled") is True:
            stage.append(_mount("approval-code-master-source", "/source/approval-code-master", True))
            volumes["approval-code-master-source"] = _secret(
                desk.get("codeMasterSecret") or f"{release}-tokend-approval-code-master", "code-master.key")
            main["ports"].append(_port("desk", desk.get("port", 8444)))
            main["startupProbe"] = _tcp("desk", failureThreshold=36)
    if armed:
        _arm(inits, containers, volumes, values, release, claims, sidecars if encrypted else None)
    if connector:
        seeded = bootstrap.get("backend") is True
        inits["stage-backend"] = {"securityContext": _lockdown(10013), "volumeMounts": [
            _mount("backend-private", "/work"), _mount("backend-source", "/source/backend", True),
            _mount("socket", "/run/backend")]}
        containers["backend"] = {
            "readinessProbe": _check_socket("/run/backend/private/records.sock"),
            "securityContext": _lockdown(10013),
            "volumeMounts": [_mount("backend-private", "/run/tatarus", True), _mount("socket", "/run/backend"),
                             _mount("state", "/var/lib/tatarus"),
                             *([_mount("seed", "/seed", True)] if seeded else [])],
        }
        volumes["backend-private"] = _memory("1Mi")
        volumes["socket"] = _memory("1Mi")
        volumes["backend-source"] = _secret(
            values.get("backendCredentialSecret") or f"{release}-backend-credential", "credential")
        if seeded:
            volumes["seed"] = _config(values.get("backendSeedConfigMap") or f"{release}-backend-seed",
                                      "records.json")
    return {"initContainers": inits, "containers": containers, "volumes": volumes}


def _arm(inits, containers, volumes, values, release, claims, sidecars) -> None:
    """Add the OPA and receipt ledger sidecars of an armed processor. `sidecars` selects the encrypted one."""
    config = _mount("receipt-ledger-config", "/work")
    shared = _mount("receipt-ledger-socket", "/run/receipt-ledger")
    inits["stage-opa"] = {"securityContext": _lockdown(10018),
                          "volumeMounts": [_mount("opa-socket", "/run/opa")]}
    containers["opa"] = {"securityContext": _lockdown(10018), "volumeMounts": [
        _mount("opa-socket", "/run/opa/private", private=True),
        _mount("opa-policy-source", "/run/opa/policy", True)]}
    volumes["opa-socket"] = _memory("1Mi")
    volumes["opa-policy-source"] = _config(values.get("opaPolicyConfigMap") or f"{release}-opa-policy")
    volumes["receipt-ledger-config"] = _memory("4Mi")
    volumes["receipt-ledger-socket"] = _memory("1Mi")
    if sidecars is None:
        staged = [_mount("config-source", "/source/config", True),
                  _mount("receipt-ledger-state", "/var/lib/tatarus/receipt-ledger")]
        kept = [_mount("receipt-ledger-state", "/var/lib/tatarus/receipt-ledger/private", private=True)]
        volumes["receipt-ledger-state"] = _claim(
            claims.get("receipt-ledger") or f"receipt-ledger-state-{release}-processor-0")
    else:
        staged = [_mount("ledger-source", "/source/config", True), _mount("ledger-secret", "/source/secrets", True),
                  _mount("ledger-data", "/var/lib/ledger/data"), _mount("ledger-head", "/var/lib/ledger/head")]
        kept = [_mount("ledger-data", "/var/lib/ledger/data/private", private=True),
                _mount("ledger-head", "/var/lib/ledger/head/private", private=True)]
        volumes["ledger-source"] = _config(sidecars.get("ledgerConfigMap") or "ledger-config")
        volumes["ledger-secret"] = _secret(sidecars.get("ledgerSecret") or "ledger-secret")
        volumes["ledger-data"] = _claim(sidecars.get("ledgerDataClaim"))
        volumes["ledger-head"] = _claim(sidecars.get("ledgerHeadClaim"))
    inits["stage-receipt-ledger"] = {"securityContext": _lockdown(10019), "volumeMounts": [*staged, config, shared]}
    containers["receipt-ledger"] = {
        "readinessProbe": _check_socket("/run/receipt-ledger/private/ledger.sock"),
        "securityContext": _lockdown(10019),
        "volumeMounts": [_mount("receipt-ledger-config", "/run/tatarus", True),
                         _mount("receipt-ledger-socket", "/run/receipt-ledger/private", private=True), *kept],
    }


def _same(observed, wanted) -> bool:
    """Equality of JSON values. Python alone takes 1 for true."""
    return json.dumps(observed, sort_keys=True) == json.dumps(wanted, sort_keys=True)


def _absent(value) -> bool:
    return value is None or value is False or value in ("", [], {})


def _named(names, known) -> str:
    listed = sorted(name for name in names if name in known)
    if any(name not in known for name in names):
        listed.append("another member")
    return ", ".join(listed)


def _mounts(value):
    """Mounts in one order, without the members that repeat a default."""
    if not isinstance(value, list) or not all(isinstance(mount, dict) for mount in value):
        return value
    plain = [{key: item for key, item in mount.items()
              if not (key == "readOnly" and item is False or key == "mountPropagation" and item == "None")}
             for mount in value]
    return sorted(plain, key=lambda mount: json.dumps(mount, sort_keys=True))


def _ports(value):
    if not isinstance(value, list) or not all(isinstance(port, dict) for port in value):
        return value
    return sorted(({"protocol": "TCP", **port} for port in value),
                  key=lambda port: json.dumps(port, sort_keys=True))


def _probe(value):
    return {**PROBE_DEFAULTS, **value} if isinstance(value, dict) else value


def _resources(value, allowed: frozenset) -> bool:
    """Quantities do not change what runs. A claim or a device does."""
    if _absent(value):
        return True
    return (isinstance(value, dict) and value.keys() <= {"limits", "requests"}
            and all(isinstance(amounts, dict) and amounts.keys() <= allowed for amounts in value.values()))


def _container(observed: dict, wanted: dict, allowed: frozenset) -> set[str]:
    """The members of one container that the chart does not render so."""
    found = set()
    normal = {"volumeMounts": _mounts, "ports": _ports, **dict.fromkeys(PROBES, _probe)}
    for key in (observed.keys() | wanted.keys()) - {"name", "image", "imagePullPolicy", "command", "args"}:
        value, want = observed.get(key), wanted.get(key)
        if key in MESSAGES:
            if value not in (None, MESSAGES[key]):
                found.add(key)
        elif key == "resources":
            if not _resources(value, allowed):
                found.add(key)
        elif want is None:
            if not _absent(value):
                found.add(key)
        elif key in normal:
            if not _same(normal[key](value), normal[key](want)):
                found.add(key)
        elif not _same(value, want):
            found.add(key)
    return found


def _volume(name: str, observed: dict, wanted: dict) -> bool:
    kind = next(iter(wanted))
    if observed.keys() != {"name", kind} or not isinstance(observed[kind], dict):
        return False
    source, want = dict(observed[kind]), dict(wanted[kind])
    if kind in OBJECT_NAME:
        source.setdefault("defaultMode", 0o644)
        if source.get("optional") is False:
            del source["optional"]
        if name in RENEWABLE:
            given = source.get(OBJECT_NAME[kind])
            if not isinstance(given, str) or not given:
                return False
            want[OBJECT_NAME[kind]] = given
    if kind == "persistentVolumeClaim" and source.get("readOnly") is False:
        del source["readOnly"]
    return _same(source, want)


def _volumes(listed, wanted: dict) -> str:
    """The names of the volumes that the chart does not render so."""
    if not isinstance(listed, list) or not all(isinstance(v, dict) and isinstance(v.get("name"), str)
                                               for v in listed):
        return ", ".join(sorted(wanted))
    names = [volume["name"] for volume in listed]
    found = {name for name in wanted if names.count(name) != 1}
    found |= {volume["name"] for volume in listed
              if volume["name"] in wanted and not _volume(volume["name"], volume, wanted[volume["name"]])}
    refused = sorted(found)
    if any(name not in wanted for name in names):
        refused.append("another volume")
    return ", ".join(refused)


def differences(pod: dict, role: str, values: dict, release: str) -> list[str]:
    """Return the reasons one Pod of the inventory is not the chart's. Only chart names appear in them."""
    try:
        wanted = expected(role, values, release)
        allowed = {kind: frozenset(name for amounts in _object(given).values() for name in _object(amounts))
                   for kind, given in (("", values.get("resources")), (
                       "ledger", _object(values.get("securitySidecars")).get("ledgerResources")))}
    except (KeyError, TypeError, AttributeError):
        return [f"{role} cannot be compared with the chart, because the manifest's values are incomplete"]
    spec, metadata = pod["spec"], pod["metadata"]
    found = set()
    exact = {"serviceAccountName": wanted["serviceAccountName"], "securityContext": wanted["securityContext"],
             "automountServiceAccountToken": False, "enableServiceLinks": False}
    optional = {"serviceAccount": wanted["serviceAccountName"]}
    if role != "gateway":
        # The StatefulSet controller names each Pod and its Service.
        optional.update(hostname=metadata["name"], subdomain=f"{release}-{role}")
    for key, value in spec.items():
        if key in PLACEMENT or key in CONTAINER_LISTS or key == "volumes":
            continue
        if key in exact:
            if not _same(value, exact[key]):
                found.add(key)
        elif not (key in optional and _same(value, optional[key])
                  or key in POD_DEFAULTS and (value is None or _same(value, POD_DEFAULTS[key]))
                  or _absent(value)):
            found.add(key)
    found |= exact.keys() - spec.keys()
    annotations = _object(metadata.get("annotations"))
    refusals = []
    if found or any(key.startswith(PROFILE_ANNOTATIONS) for key in annotations):
        listed = _named(found, POD_MEMBERS) or "annotations"
        refusals.append(f"{role} differs from the chart's Pod in {listed}")
    if volumes := _volumes(spec.get("volumes"), wanted["volumes"]):
        refusals.append(f"{role} has volumes that differ from the chart: {volumes}")
    for group in ("initContainers", "containers"):
        for container in spec.get(group) or []:
            name = container.get("name")
            if name not in wanted[group]:
                continue  # The image inventory check names a missing, extra or moved container.
            names = allowed["ledger" if name == "receipt-ledger" and "ledger-data" in wanted["volumes"] else ""]
            if changed := _container(container, wanted[group][name], names | COMPUTE):
                refusals.append(f"{role}/{name} differs from the chart in {_named(changed, CONTAINER_MEMBERS)}")
    return refusals
