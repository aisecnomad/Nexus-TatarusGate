"""Check reported deployment state throughout a production RC-6 drill series.

Snapshots bind collector-supplied inventories to the candidate. They do not
authenticate the Kubernetes or issuer that supplied those inventories; an
independent reviewer must verify their provenance and the review records.
"""

from __future__ import annotations

import json
import sys
import time

from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cluster_record  # noqa: E402
import deployment_manifest  # noqa: E402
import qualification_profile as profile  # noqa: E402
from reference_rig import hex_value, require  # noqa: E402
from route_latency import fields  # noqa: E402

SCHEMA = "tatarus.renewal-evidence.v1"
MAX_STATES = 512
MAX_GAP_MS = 6 * 60 * 60 * 1_000
MINUTE_MS = 60_000


def encode(record) -> bytes:
    """Canonical UTF-8 JSON bytes used for the pinned review artifact."""
    return (json.dumps(record, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def effective_references(values, release: str) -> dict[str, str]:
    """Resolve chart defaults to the actual Secret and ConfigMap names."""
    require(isinstance(values, dict), "renewal values must be a Helm object")
    result = {}

    def value_at(path):
        value = values
        for component in path:
            if not isinstance(value, dict):
                return None
            value = value.get(component)
        return value

    def selected(path, default):
        value = value_at(path)
        require(value is None or value == "" or cluster_record.text(value),
                "invalid staged-input reference")
        name = value or default
        if name:
            require(cluster_record.text(name), "invalid staged-input reference")
            result[".".join(path)] = name

    suffixes = ("processor", "connector", "tokend", "revocation", "wal-0", "wal-1", "wal-2")
    for suffix in ("gateway", *suffixes):
        selected(("identitySecrets", suffix), f"{release}-{suffix}-identity")
    for suffix in suffixes:
        selected(("configMaps", suffix), f"{release}-{suffix}-config")
    for path, suffix in (("envoyClientSecret", "envoy-client-identity"),
                         ("backendCredentialSecret", "backend-credential"),
                         ("tokenKeyStoreSecret", "tokend-keystore")):
        selected((path,), f"{release}-{suffix}")
    if value_at(("bootstrap", "backend")):
        selected(("backendSeedConfigMap",), f"{release}-backend-seed")
    if value_at(("tokend", "approvalDesk", "enabled")):
        selected(("tokend", "approvalDesk", "codeMasterSecret"),
                 f"{release}-tokend-approval-code-master")
    if value_at(("approvalVerifier", "enabled")):
        selected(("approvalVerifier", "identitySecret"), f"{release}-approval-verifier-identity")
        selected(("approvalVerifier", "originSecret"), f"{release}-approval-verifier-origin")
    if value_at(("reconciler", "enabled")):
        for field, suffix in (("identitySecret", "identity"),
                              ("configMap", "config"),
                              ("checkpointKeySecret", "checkpoint-key")):
            selected(("reconciler", field), f"{release}-reconciler-{suffix}")

    def add(name, value):
        if value is None or value == "":
            return
        if isinstance(value, dict):
            for child, member in value.items():
                require(isinstance(child, str) and child, "invalid staged-input member")
                add(f"{name}.{child}", member)
        else:
            require(cluster_record.text(value), "invalid staged-input reference")
            result[name] = value

    inactive = set()
    if not value_at(("bootstrap", "backend")):
        inactive.add(("backendSeedConfigMap",))
    if not value_at(("tokend", "approvalDesk", "enabled")):
        inactive.add(("tokend", "approvalDesk", "codeMasterSecret"))
    if not value_at(("approvalVerifier", "enabled")):
        inactive.update({("approvalVerifier", "identitySecret"),
                         ("approvalVerifier", "originSecret")})
    if not value_at(("reconciler", "enabled")):
        inactive.update({("reconciler", "identitySecret"), ("reconciler", "configMap"),
                         ("reconciler", "checkpointKeySecret")})
    for path in deployment_manifest.RENEWED_PATHS - {("inputRevision",)} - inactive:
        value = values
        for component in path:
            if not isinstance(value, dict) or component not in value:
                break
            value = value[component]
        else:
            add(".".join(path), value)
    return result


def staged_references(values, release: str) -> set[str]:
    return set(effective_references(values, release))


# (consumer, source volume) -> (container, mount path, copy operation).
# A None operation means the running container reads the mounted source directly.
SOURCE_USAGE = {
    ("gateway", "gateway-source"): ("stage-gateway", "/source/gateway", ("--copy-dir", "/source/gateway:/work/identity")),
    ("gateway", "envoy-client-source"): ("stage-gateway", "/source/envoy-client", ("--copy-dir", "/source/envoy-client:/work/envoy-client")),
    ("processor", "envoy-client-source"): ("stage-inputs", "/source/envoy-client", ("--copy-dir", "/source/envoy-client:/work/envoy-client")),
    ("connector", "backend-source"): ("stage-backend", "/source/backend", ("--copy-file", "/source/backend/credential:/work/private/credential")),
    ("connector", "seed"): ("backend", "/seed", None),
    ("tokend", "keystore-source"): ("stage-inputs", "/source/keystore", ("--copy-dir", "/source/keystore:/work/keystore")),
    ("tokend", "approval-code-master-source"): ("stage-inputs", "/source/approval-code-master", ("--copy-file", "/source/approval-code-master/code-master.key:/work/approval/code-master.key")),
    ("approval-verifier", "identity-source"): ("stage-approval-verifier", "/source/identity", ("--copy-dir", "/source/identity:/work/identity")),
    ("approval-verifier", "origin-source"): ("stage-approval-verifier", "/source/origin", ("--copy-dir", "/source/origin:/work/origin")),
    ("reconciler", "identity-source"): ("stage-reconciler", "/source/identity", ("--copy-dir", "/source/identity:/work/identity")),
    ("reconciler", "config-source"): ("stage-reconciler", "/source/config", ("--copy-dir", "/source/config:/work/config")),
    ("reconciler", "checkpoint-key-source"): ("stage-reconciler", "/source/checkpoint-key", ("--copy-dir", "/source/checkpoint-key:/work/checkpoint-key")),
    ("processor", "opa-config"): ("opa", "/etc/tatarus/opa", None),
    ("processor", "ledger-config"): ("receipt-ledger", "/etc/tatarus/ledger", None),
    ("processor", "ledger-key"): ("receipt-ledger", "/run/tatarus/private", None),
}
for _role in ("processor", "connector", "tokend", "revocation", "wal-0", "wal-1", "wal-2"):
    SOURCE_USAGE[(_role, "identity-source")] = ("stage-inputs", "/source/identity", ("--copy-dir", "/source/identity:/work/identity"))
    SOURCE_USAGE[(_role, "config-source")] = ("stage-inputs", "/source/config", ("--copy-dir", "/source/config:/work/config"))


def source_usage(role, volume):
    require((role, volume) in SOURCE_USAGE, "unmapped staged-input volume")
    usage = [SOURCE_USAGE[(role, volume)]]
    if (role, volume) == ("connector", "backend-source"):
        usage.append(("stage-inputs", "/source/backend",
                      ("--copy-file", "/source/backend/credential:/work/private/credential")))
    return usage


STAGED_TARGET = {
    "stage-gateway": ("gateway-private", "gateway"),
    "stage-inputs": ("inputs", None),
    "stage-backend": ("backend-private", "backend"),
    "stage-approval-verifier": ("runtime-private", "approval-verifier"),
    "stage-reconciler": ("runtime-private", "reconciler"),
}


def stage_arguments(role, stage, values) -> list[str]:
    """Exact chart stage-runtime arguments, including bootstrap and mkdir flags."""
    args = ["stage-runtime"]
    if stage == "stage-gateway" and role == "gateway":
        return args + ["--copy-dir", "/source/gateway:/work/identity",
                       "--copy-dir", "/source/envoy-client:/work/envoy-client"]
    if stage == "stage-inputs" and role in (
            "processor", "connector", "tokend", "revocation", "wal-0", "wal-1", "wal-2"):
        args += ["--copy-dir", "/source/identity:/work/identity",
                 "--copy-dir", "/source/config:/work/config"]
        if role != "connector":
            args += ["--mkdir", "0700:/var/lib/tatarus/private"]
        if role == "processor":
            grant_counter = values.get("grantCounter") or {}
            require(isinstance(grant_counter, dict), "invalid grant counter values")
            if grant_counter.get("mode") == "dir":
                args += ["--mkdir", "0700:/var/lib/tatarus/private/grant-counters"]
            args += ["--copy-dir", "/source/envoy-client:/work/envoy-client"]
        if role == "revocation":
            args += ["--mkdir", "0700:/var/lib/tatarus/private/operator"]
            bootstrap = values.get("bootstrap") or {}
            require(isinstance(bootstrap, dict), "invalid bootstrap values")
            if bootstrap.get("revocation"):
                cutoff = bootstrap.get("notAfter")
                require(type(cutoff) is int and cutoff > 0, "invalid revocation bootstrap deadline")
                args += ["--bootstrap-journal", "/var/lib/tatarus/private/journal",
                         "--bootstrap-not-after", str(cutoff)]
        if role.startswith("wal-"):
            args += ["--mkdir", "0700:/var/lib/tatarus/private/log",
                     "--mkdir", "0700:/var/lib/tatarus/private/guard"]
        if role == "tokend":
            args += ["--copy-dir", "/source/keystore:/work/keystore"]
            tokend = values.get("tokend") or {}
            require(isinstance(tokend, dict), "invalid token service values")
            desk = tokend.get("approvalDesk") or {}
            require(isinstance(desk, dict), "invalid approval Desk values")
            if desk.get("enabled"):
                args += ["--copy-file", "/source/approval-code-master/code-master.key:/work/approval/code-master.key"]
        if role == "connector":
            args += ["--copy-file", "/source/backend/credential:/work/private/credential"]
        return args
    if stage == "stage-backend" and role == "connector":
        return args + ["--copy-file", "/source/backend/credential:/work/private/credential",
                       "--mkdir", "0710:/run/backend/private"]
    if stage == "stage-approval-verifier" and role == "approval-verifier":
        return args + ["--copy-dir", "/source/identity:/work/identity",
                       "--copy-dir", "/source/origin:/work/origin"]
    if stage == "stage-reconciler" and role == "reconciler":
        return args + ["--mkdir", "0700:/state/witness/private",
                       "--mkdir", "0700:/state/checkpoints/private",
                       "--mkdir", "0700:/state/output/private",
                       "--copy-dir", "/source/identity:/work/identity",
                       "--copy-dir", "/source/checkpoint-key:/work/checkpoint-key",
                       "--copy-dir", "/source/config:/work/config"]
    if stage == "stage-opa-socket" and role == "processor":
        return args + ["--mkdir", "0710:/socket/opa"]
    if stage == "stage-ledger-socket" and role == "processor":
        return args + ["--mkdir", "0710:/socket/ledger"]
    raise ValueError("unknown stage container for this deployment")


def backend_arguments(values) -> list[str]:
    args = ["backend", "--socket", "/run/backend/private/records.sock",
            "--credential", "/run/tatarus/private/credential",
            "--connector-uid", "10012", "--socket-group", "12000",
            "--state-dir", "/var/lib/tatarus/store"]
    bootstrap = values.get("bootstrap") or {}
    require(isinstance(bootstrap, dict), "invalid bootstrap values")
    if bootstrap.get("backend"):
        cutoff = bootstrap.get("notAfter")
        require(type(cutoff) is int and cutoff > 0, "invalid backend bootstrap deadline")
        args += ["--bootstrap-seed", "/seed/records.json", "--bootstrap-not-after", str(cutoff)]
    return args


def checked_mount(mounts, path, volume, read_only):
    require(isinstance(mounts, list), "staged-input consumer has no mounts")
    matches = [mount for mount in mounts if isinstance(mount, dict)
               and mount.get("mountPath") == path]
    require(len(matches) == 1 and matches[0].get("name") == volume
            and matches[0].get("readOnly", False) is read_only
            and "subPath" not in matches[0],
            "staged-input consumer does not mount the reviewed source")
    for mount in mounts:
        other = mount.get("mountPath") if isinstance(mount, dict) else None
        require(not (isinstance(other, str) and other != path and
                     (other.startswith(path.rstrip("/") + "/")
                      or path.startswith(other.rstrip("/") + "/"))),
                "unreviewed volume overlays a staged input")


def pod_sources(references: dict[str, str]) -> dict[str, list[tuple[str, str, str, str]]]:
    """Map each staged reference to its chart volume and consuming workload."""
    sources = {}

    def add(key, workload, volume, kind):
        if key in references:
            sources.setdefault(key, []).append((workload, volume, kind, references[key]))

    add("identitySecrets.gateway", "gateway", "gateway-source", "secret")
    add("envoyClientSecret", "gateway", "envoy-client-source", "secret")
    add("envoyClientSecret", "processor", "envoy-client-source", "secret")
    for role in ("processor", "connector", "tokend", "revocation", "wal-0", "wal-1", "wal-2"):
        add(f"identitySecrets.{role}", role, "identity-source", "secret")
        add(f"configMaps.{role}", role, "config-source", "configMap")
    for key, role, volume, kind in (
        ("backendCredentialSecret", "connector", "backend-source", "secret"),
        ("backendSeedConfigMap", "connector", "seed", "configMap"),
        ("tokenKeyStoreSecret", "tokend", "keystore-source", "secret"),
        ("tokend.approvalDesk.codeMasterSecret", "tokend", "approval-code-master-source", "secret"),
        ("approvalVerifier.identitySecret", "approval-verifier", "identity-source", "secret"),
        ("approvalVerifier.originSecret", "approval-verifier", "origin-source", "secret"),
        ("reconciler.identitySecret", "reconciler", "identity-source", "secret"),
        ("reconciler.configMap", "reconciler", "config-source", "configMap"),
        ("reconciler.checkpointKeySecret", "reconciler", "checkpoint-key-source", "secret"),
        ("securityPeers.opa.configMap", "processor", "opa-config", "configMap"),
        ("securityPeers.receiptLedger.configMap", "processor", "ledger-config", "configMap"),
        ("securityPeers.receiptLedger.keySecret", "processor", "ledger-key", "secret"),
    ):
        add(key, role, volume, kind)
    require(sources.keys() == references.keys(), "unmapped staged-input reference")
    return sources


def installed_sources(pods, deployment, sources, values) -> dict[str, str]:
    """Bind source names to live Pod volumes and return stable Pod UIDs."""
    installed = {}
    for pod in cluster_record.listed(pods, "Pod"):
        role = cluster_record.workload(pod, deployment.release)
        metadata, spec = pod["metadata"], pod["spec"]
        uid = metadata.get("uid")
        require(cluster_record.text(uid), "renewal Pod has no UID")
        require(role not in installed, "duplicate renewal Pod workload")
        installed[role] = uid
        volumes = spec.get("volumes")
        require(isinstance(volumes, list), "renewal Pod has no volume inventory")
        by_name = {}
        for volume in volumes:
            require(isinstance(volume, dict) and cluster_record.text(volume.get("name"))
                    and volume["name"] not in by_name, "invalid renewal Pod volume")
            by_name[volume["name"]] = volume
        containers = {}
        for field in ("initContainers", "containers"):
            for container in spec.get(field, []):
                require(isinstance(container, dict) and cluster_record.text(container.get("name"))
                        and container["name"] not in containers, "invalid renewal Pod container")
                containers[container["name"]] = container
        staged_targets = set()
        for mounts in sources.values():
            for consumer, volume, kind, name in mounts:
                if consumer == role:
                    mounted = by_name.get(volume, {}).get(kind)
                    member = "secretName" if kind == "secret" else "name"
                    require(isinstance(mounted, dict) and mounted.get(member) == name,
                            "renewal Pod mounts another staged source")
                    for stage, path, operation in source_usage(role, volume):
                        container = containers.get(stage)
                        require(isinstance(container, dict), "staged-input consumer is missing")
                        checked_mount(container.get("volumeMounts"), path, volume, True)
                        if operation is not None:
                            staged_targets.add(stage)
        for stage, container in containers.items():
            if not stage.startswith("stage-"):
                continue
            require(container.get("args") == stage_arguments(role, stage, values),
                    "staged-input stage arguments differ from the chart")
            if stage in staged_targets:
                require(stage in STAGED_TARGET, "unmapped staged-input destination")
                target, service = STAGED_TARGET[stage]
                service = ("wal" if role.startswith("wal-") else role) if service is None else service
                require(isinstance(by_name.get(target, {}).get("emptyDir"), dict),
                        "staged-input destination is not the chart's private volume")
                for owner, path, read_only in ((stage, "/work", False),
                                               (service, "/run/tatarus", True)):
                    owner_mounts = containers.get(owner, {}).get("volumeMounts")
                    try:
                        checked_mount(owner_mounts, path, target, read_only)
                    except ValueError as error:
                        raise ValueError("staged-input destination is not shared with its service") from error
        if role == "connector":
            require(containers.get("backend", {}).get("args") == backend_arguments(values),
                    "backend arguments differ from the pinned candidate")
    require(installed.keys() == deployment.containers.keys(),
            "renewal Pod inventory differs from the deployment")
    return installed


def verify(bundle, candidate, deployment, image_inventory: bytes, start_ms: int,
           end_ms: int, final_nodes=None, final_pods=None) -> dict:
    """Require bounded, ordered snapshots of the same installed candidate."""
    fields(bundle, {"schema", "candidate", "scope", "profile", "states"})
    require(bundle["schema"] == SCHEMA and bundle["candidate"] == candidate
            and bundle["scope"] == "measured" and bundle["profile"] == profile.PRODUCTION,
            "renewal evidence differs from the candidate")
    states = bundle["states"]
    require(isinstance(states, list) and 1 <= len(states) <= MAX_STATES,
            "missing or excessive renewal snapshots")
    previous_ms, previous_inputs, previous_names, previous_uids = None, None, None, None
    now_ms = time.time_ns() // 1_000_000
    reviewed = {}
    for index, state in enumerate(states):
        fields(state, {"observed_ms", "values", "nodes", "pods", "staged_inputs", "review"})
        observed = state["observed_ms"]
        require(type(observed) is int and observed >= 0
                and start_ms - MINUTE_MS <= observed <= min(end_ms + MAX_GAP_MS, now_ms),
                "renewal snapshot outside the drill window")
        if previous_ms is None:
            require(observed <= start_ms, "no deployment snapshot at the start of the series")
        else:
            require(previous_ms < observed and observed - previous_ms <= MAX_GAP_MS,
                    "missing or unordered renewal snapshot")
        if index != len(states) - 1:
            require(observed < end_ms, "only the final snapshot may follow the drill series")
        previous_ms = observed

        values, nodes, pods = state["values"], state["nodes"], state["pods"]
        require(isinstance(values, dict), "renewal values must be a Helm object")
        manifest = deployment_manifest.describe(image_inventory, values, nodes,
                                                 deployment.release, deployment.namespace)
        require(deployment_manifest.check(manifest, image_inventory).sha256 == deployment.sha256,
                "deployment candidate changed during the drill series")
        cluster_record.check(nodes, pods, profile.PRODUCTION, deployment)

        inputs = state["staged_inputs"]
        names = effective_references(values, deployment.release)
        references = set(names)
        require(references and isinstance(inputs, dict) and inputs.keys() == references
                and all(hex_value(digest, 64) and digest != "0" * 64
                        for digest in inputs.values()),
                "missing, extra or invalid staged-input digest")
        sources = pod_sources(names)
        uids = installed_sources(pods, deployment, sources, values)
        review = state["review"]
        fields(review, {"reviewer", "record_sha256"})
        require(cluster_record.text(review["reviewer"])
                and hex_value(review["record_sha256"], 64)
                and review["record_sha256"] != "0" * 64,
                "missing staged-input review record")
        fingerprint = encode({"names": names, "digests": inputs, "reviewer": review["reviewer"]})
        record = review["record_sha256"]
        require(record not in reviewed or reviewed[record] == fingerprint,
                "changed staged inputs reused a review record")
        reviewed[record] = fingerprint
        if previous_inputs is not None:
            for key in references:
                if (inputs[key], names[key]) != (previous_inputs.get(key), previous_names.get(key)):
                    require(all(uids[role] != previous_uids[role]
                                for role, _, _, _ in sources[key]),
                            "changed staged input did not replace its consuming Pod")
        previous_inputs, previous_names, previous_uids = inputs, names, uids
    require(previous_ms >= end_ms, "no deployment snapshot after the drill series")
    require((final_nodes is None) == (final_pods is None),
            "incomplete final cluster comparison")
    if final_nodes is not None:
        require(states[-1]["nodes"] == final_nodes and states[-1]["pods"] == final_pods,
                "final renewal snapshot differs from the reviewed cluster inventory")
    return {"snapshots": len(states), "first_ms": states[0]["observed_ms"],
            "last_ms": states[-1]["observed_ms"]}
