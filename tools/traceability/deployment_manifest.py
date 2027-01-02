"""Write and check the manifest that identifies one Release 1a deployment.

Every capture carries the SHA-256 of this file as `deployment_sha256`. The file
holds the digests of the chart and of the build's image inventory, the values
the release runs with, and the Kubernetes version. It holds no Pod UID, no
certificate and no name of a Secret or ConfigMap, so a renewal does not make
another candidate. The same deployment always gives the same bytes.

    helm get values RELEASE --namespace NAMESPACE --all -o json > values.json
    kubectl get nodes -o json > cluster.nodes
    kubectl get pods --namespace NAMESPACE -o json > cluster.pods

The image inventory is the `distribution.json` of a signed build. This check
contacts no service and reads no signature. Verify the build first.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci"), str(HERE.parents[1] / "deploy" / "distribution")]
import cluster_record  # noqa: E402
import manifest as build_record  # noqa: E402
import qualification_profile as profile  # noqa: E402
from reference_rig import hex_value, positive_integer, require  # noqa: E402

SCHEMA = "tatarus.deployment-manifest.v1"
FIELDS = {"schema", "release", "namespace", "kubernetes_version", "chart_sha256",
          "image_inventory_sha256", "values"}
# A renewal stages Secrets and ConfigMaps under new names and changes
# inputRevision to restart the Pods that read them.
RENEWED = frozenset({
    "identitySecrets", "configMaps", "backendCredentialSecret", "backendSeedConfigMap",
    "opaPolicyConfigMap",
    "tokenKeyStoreSecret", "envoyClientSecret", "inputRevision",
    "tokend.approvalDesk.codeMasterSecret",
    "approvalVerifier.identitySecret", "approvalVerifier.originSecret",
    "reconciler.identitySecret", "reconciler.configMap", "reconciler.checkpointKeySecret",
    "securitySidecars.ledgerConfigMap", "securitySidecars.ledgerSecret",
})
RENEWED_PATHS = frozenset(tuple(key.split(".")) for key in RENEWED)
RENEWED_PREFIXES = frozenset(path[:i] for path in RENEWED_PATHS for i in range(1, len(path)))
# A CSI driver serves the files of this directory. Outside /run, or over a
# runtime mount there, they could replace a program, a library or a signed input.
SOCKET_DIRECTORY = re.compile(r"/run(?!/(?:tatarus|opa|receipt-ledger|backend)(?:/|$))"
                              r"(?:/\.{0,2}[A-Za-z0-9_-][A-Za-z0-9._-]*)+")
# Optional parts of the chart whose containers the image inventory does not list.
KEPT_OFF = ("approvalVerifier", "reconciler")


@dataclass(frozen=True)
class Deployment:
    """What the cluster of one deployment has to show."""

    sha256: str
    commit: str
    release: str
    namespace: str
    kubernetes_version: str
    # The image digest of each container, by workload.
    containers: dict[str, dict[str, str]]
    # The options a workload's program is started with.
    options: dict[str, list[list[str]]]
    # Whether the processor consults OPA, OpenFGA, Vault and the receipt ledger.
    adapters: bool
    # The digest of each program inside the services image.
    programs: dict[str, str]
    # Whether the revocation authority emits the isolated exercise's timing records.
    drill_timing: bool
    delegation_check: bool = False
    publication_check: bool = False
    encrypted_ledger: bool = False
    # The manifest's Helm values. The cluster record derives each Pod from them.
    values: dict = field(default_factory=dict)
    # The digest of the Envoy image index, which holds the gateway's manifest.
    envoy_index: str = ""


def encode(record: dict) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode("ascii")


def lasting(values, parent=()):
    """Drop renewed references and nulls, which Helm may print or omit."""
    if not isinstance(values, dict):
        return values
    # Track only prefixes of known paths. A dotted label is a single key.
    result = {}
    for name, value in values.items():
        path = parent + (name,) if parent is not None else None
        if value is not None and path not in RENEWED_PATHS:
            result[name] = lasting(value, path if path in RENEWED_PREFIXES else None)
    return result


def read_images(inventory: bytes) -> tuple[str, str, dict, dict, dict]:
    """Return the commit, chart digest, base containers, adapter containers, and programs of a build."""
    record = cluster_record.parse(inventory)
    try:
        commits = {record["binary_source_commit"], record["packaging_source_commit"]}
        chart = record["files"][f"tatarusgate-{record['version']}.tgz"]["sha256"]
        containers = {workload: {name: cluster_record.image_digest(image) for name, image in images.items()}
                      for workload, images in record["containers"].items()}
        adapters = {name: cluster_record.image_digest(image)
                    for name, image in record["security_adapter_containers"].items()}
        programs = record["programs"]
        binaries = {path[4:]: entry["sha256"] for path, entry in record["files"].items()
                    if path.startswith("bin/")}
        services = cluster_record.image_digest(record["oci_image"])
        index = cluster_record.image_digest(record["envoy_index"])
        opa_index = cluster_record.image_digest(record["opa_index"])
        opa_image = cluster_record.image_digest(record["opa_image"])
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("the image inventory is not the distribution.json of a build") from error
    require(len(commits) == 1 and all(hex_value(commit, 40) for commit in commits),
            "the image inventory does not name one source commit")
    require(hex_value(chart, 64) and isinstance(programs, dict) and programs.keys() == set(build_record.SERVICES)
            and all(hex_value(digest, 64) for digest in programs.values()),
            "the image inventory has no digest for the chart or a program")
    require(programs == binaries, "the programs in the image inventory differ from the build's binaries")
    require(containers and all(images and None not in images.values() for images in containers.values()),
            "the image inventory lists a container without an image digest")
    require(adapters and None not in adapters.values(),
            "the image inventory lists a security adapter container without an image digest")
    # Both the manifest and the Pod inventory could omit the same workload. Check
    # against the build recipe, independently of anything the collector supplied.
    envoy = containers.get("gateway", {}).get("gateway")
    require(services and envoy and opa_image and opa_image != "sha256:" + "0" * 64
            and len({services, envoy, opa_image}) == 3
            and containers == build_record.containers(services, envoy)
            and adapters == build_record.adapter_containers(services, opa_image),
            "the image inventory does not list the chart's exact containers and image roles")
    require(index and index not in (services, envoy, opa_image)
            and record["envoy_index"].partition("@")[0] == record["containers"]["gateway"]["gateway"].partition("@")[0],
            "the image inventory needs distinct Envoy index and platform image digests from the same repository")
    require(opa_index and opa_index not in (services, envoy, opa_image, index)
            and record["opa_index"].partition("@")[0] == record["opa_image"].partition("@")[0],
            "the image inventory needs distinct OPA index and platform image digests from the same repository")
    return commits.pop(), chart, containers, adapters, programs


def describe(inventory: bytes, values, nodes, release: str, namespace: str) -> bytes:
    """Write the manifest of the release that `helm get values --all` and `kubectl get nodes` describe."""
    versions = set(cluster_record.kubelet_versions(nodes))
    require(len(versions) == 1, "the nodes do not all run one Kubernetes version")
    return encode({
        "schema": SCHEMA, "release": release, "namespace": namespace, "kubernetes_version": versions.pop(),
        "chart_sha256": read_images(inventory)[1], "image_inventory_sha256": hashlib.sha256(inventory).hexdigest(),
        "values": lasting(values),
    })


def _enrolled(ids, domain):
    """The chart and SpiffeId::parse require exact, canonical workload IDs."""
    prefix = f"spiffe://{domain}/"
    require(isinstance(ids, list) and ids and all(
        isinstance(identity, str) and len(identity) <= 2048 and identity.startswith(prefix)
        and all(segment not in (".", "..") and re.fullmatch(r"[a-zA-Z0-9._-]+", segment)
                for segment in identity[len(prefix):].split("/"))
        for identity in ids) and len(set(ids)) == len(ids), "invalid or repeated write authority identity")
    return set(ids)


def _caller_namespace(selector, *, optional=False):
    namespaces = selector.get("namespaceLabels", {})
    pods = selector.get("podLabels", {})
    if optional and namespaces == pods == {}:
        return None
    require(all(isinstance(labels, dict) and labels and
                all(cluster_record.text(k) and isinstance(v, str) for k, v in labels.items())
                for labels in (namespaces, pods)), "write authority requires namespace and Pod selectors")
    return namespaces.get("kubernetes.io/metadata.name")


def _write_authority_options(values, release, namespace):
    """Pin the chart's dedicated mTLS control plane. No approval is inferred."""
    processor = values.get("processor", {})
    require(isinstance(processor, dict), "invalid processor settings")
    if "writeAuthority" not in processor:  # Older chart.
        return []
    control = processor["writeAuthority"]
    require(isinstance(control, dict) and type(control.get("enabled")) is bool,
            "write authority requires a boolean switch")
    if not control["enabled"]:
        return []
    desk = values["tokend"]["approvalDesk"]
    require(desk["enabled"] and desk.get("allowProcessorIntake") is True,
            "write authority requires processor intake on the Token Service approval Desk")
    port = control["port"]
    require(type(port) is int and 1024 <= port <= 65535 and port != 9443, "invalid write authority port")
    origin, rp = control["approvalOrigin"], control["approvalRpId"]
    # RelyingParty::new requires canonical DNS labels. Helm additionally pins the exact origin host.
    require(isinstance(rp, str) and len(rp) <= 253 and "." in rp and not rp.replace(".", "").isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in rp.split(".")),
            "invalid write authority relying party")
    match = isinstance(origin, str) and re.fullmatch(r"https://" + re.escape(rp) + r"(?::([1-9][0-9]{0,4}))?", origin)
    require(match and (not match[1] or int(match[1]) <= 65535), "write authority origin must match the relying party")
    domain, roles = values["trustDomain"], values["identities"]
    require(isinstance(domain, str) and re.fullmatch(r"[a-z0-9.-]{1,255}", domain)
            and isinstance(roles["wal"], list) and len(roles["wal"]) == 3, "invalid write authority trust settings")
    enrolled = _enrolled([roles["agent"], roles["gateway"], roles["processor"], roles["envoyClient"],
                          roles["connector"], roles["tokenService"], roles["revocation"], *roles["wal"]], domain)
    issuers = _enrolled(control["taskGrantSpiffeIds"], domain)
    agents = _enrolled(control["writeCeremonySpiffeIds"], domain)
    require(issuers.isdisjoint(enrolled | agents) and agents.isdisjoint(enrolled - {roles["agent"]}),
            "write authority caller roles overlap each other or an infrastructure identity")
    grant = _caller_namespace(control["taskGrantCallers"])
    ceremony = _caller_namespace(control["writeCeremonyCallers"])
    intake = _caller_namespace(desk.get("intakeCallers", {}), optional=True)
    verifier = _caller_namespace(desk["ceremonyCallers"])
    notifier = values["externalDependencies"]["notifier"]
    _caller_namespace(notifier)
    require(type(notifier["port"]) is int and 1 <= notifier["port"] <= 65535, "invalid approval notifier port")
    if not values["evaluationAdapters"]:
        # Match tg.validate. An agent may initiate its ceremony from the client namespace.
        reserved = {namespace, *(_caller_namespace(values.get(name, {}), optional=True)
                                 for name in ("tokenEntry", "walReader"))}
        names = [grant, ceremony, verifier]
        if desk.get("intakeCallers", {}).get("podLabels"):
            names.append(intake)
        require(all(cluster_record.text(n) for n in names) and len(set(names)) == len(names)
                and reserved.isdisjoint(names) and grant != _caller_namespace(values["client"], optional=True),
                "write authority and approval Desk require distinct caller namespaces")
    return [
        ["--listen", "0.0.0.0:9443"], ["--trust-domain", domain], ["--envoy", roles["gateway"]],
        ["--token-service", roles["tokenService"]], ["--token-service-address", f"{release}-tokend:8443"],
        ["--write-authority-listen", f"0.0.0.0:{port}"],
        ["--approval-desk-address", f"{release}-tokend:{desk['port']}"],
        ["--approval-origin", origin], ["--approval-rp-id", rp],
        *[["--task-grant-caller", caller] for caller in control["taskGrantSpiffeIds"]],
        *[["--write-ceremony-caller", caller] for caller in control["writeCeremonySpiffeIds"]],
    ]


def check(manifest: bytes, inventory: bytes) -> Deployment:
    """Check a manifest against the image inventory it names, and return what its cluster has to show."""
    record = cluster_record.parse(manifest)
    require(isinstance(record, dict) and record.keys() == FIELDS and record["schema"] == SCHEMA
            and encode(record) == manifest
            and all(cluster_record.text(record[name]) for name in ("release", "namespace", "kubernetes_version")),
            "expected the exact file that deployment_manifest.py writes")
    require(record["image_inventory_sha256"] == hashlib.sha256(inventory).hexdigest(),
            "the manifest names another image inventory")
    commit, chart, containers, adapter_containers, programs = read_images(inventory)
    require(record["chart_sha256"] == chart, "the manifest names another chart than the image inventory")
    values = record["values"]
    require(lasting(values) == values, "the values hold a null or a name that a renewal replaces")
    try:
        images = {role: cluster_record.image_digest(image) for role, image in values["images"].items()}
        roots, access = values["trustRootsSha256"], values["walAccess"]
        version, pin = access["version"], access["sha256"]
        adapters, evaluation = values["securityAdaptersConfig"], values["evaluationAdapters"]
        desk = values["tokend"]["approvalDesk"]
        enabled, port = desk["enabled"], desk["port"]
        timing = values.get("revocationDrillTiming", False)
        switched_on = [part for part in KEPT_OFF if values.get(part, {}).get("enabled")]
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("the values are incomplete; save them with helm get values --all") from error
    require(not switched_on, f"a qualified deployment keeps {' and '.join(switched_on)} off")
    spiffe = values.get("spiffeCsi", {})
    require(isinstance(spiffe, dict), "invalid spiffeCsi settings")
    if spiffe.get("enabled"):
        mount = spiffe.get("mountPath")
        require(isinstance(mount, str) and SOCKET_DIRECTORY.fullmatch(mount),
                "spiffeCsi.mountPath must be a directory of its own under /run/")
    opa_index = cluster_record.image_digest(cluster_record.parse(inventory)["opa_index"])
    allowed_opa = {adapter_containers["opa"]} if adapters else {adapter_containers["opa"], opa_index}
    require(images.keys() == {"services", "envoy", "opa"}
            and images["services"] == containers["processor"]["processor"]
            and images["envoy"] == containers["gateway"]["gateway"]
            and images["opa"] in allowed_opa,
            "the values name other images than the image inventory")
    sidecars = values.get("securitySidecars", {})
    require(isinstance(sidecars, dict) and isinstance(sidecars.get("enabled", False), bool),
            "security sidecars require a boolean switch")
    encrypted = sidecars.get("enabled", False)
    if encrypted:
        data, head = sidecars.get("ledgerDataClaim"), sidecars.get("ledgerHeadClaim")
        require(adapters and cluster_record.text(data) and cluster_record.text(head) and data != head,
                "the encrypted receiver requires armed adapters and separate data and head claims")
        claims = values.get("existingClaims", {})
        require(isinstance(claims, dict) and not claims.get("receipt-ledger")
                and all(isinstance(name, str) for name in claims.values()),
                "encrypted ledger requires dedicated claims")
        # State from a previous installation can survive even after a workload
        # switches to an explicit PVC. Reserve both sets of names.
        protected = {f"state-{record['release']}-{role}-0" for role in containers}
        protected.add(f"receipt-ledger-state-{record['release']}-processor-0")
        protected.update(claims.values())
        require(data not in protected and head not in protected,
                "encrypted ledger requires dedicated claims")
    require(hex_value(roots, 64) and hex_value(pin, 64) and positive_integer(version)
            and "0" * 64 not in (roots, pin),
            "the values pin no trust roots or no WAL access document")
    require(isinstance(adapters, str) and evaluation is (not adapters)
            and (not adapters or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", adapters)),
            "the values must either arm the security adapters or state evaluation mode")
    publication = values.get("testEnvironmentPublicationCheck", False)
    require(isinstance(publication, bool) and (not publication or evaluation),
            "the publication check requires an isolated evaluation deployment")
    delegation = values.get("testEnvironmentDelegationCheck", False)
    require(isinstance(delegation, bool) and (not delegation or evaluation),
            "the delegation check requires an isolated evaluation deployment")
    require(isinstance(timing, bool) and (not timing or evaluation),
            "revocation drill timing requires an isolated evaluation deployment")
    require(isinstance(enabled, bool) and type(port) is int and 1024 <= port <= 65535 and port != 8443,
            "the approval Desk needs a boolean switch and a valid port distinct from the token port")
    # What tg.roleArgs and workloads.yaml in the chart make of these values.
    trusted = ["--trust-roots-sha256", roots]
    options = {
        "processor": [
            trusted, ["--wal-access-version", str(version)], ["--wal-access-sha256", pin],
            ["--security-adapters", "/run/tatarus/config/" + adapters] if adapters else ["--evaluation-adapters"],
        ],
        "connector": [trusted],
        "backend": [["--require-attribution"]],
        "tokend": [["--expected-token-port", "8443"]],
    }
    budget = values.get("revocationJournalBudget", "")
    require(isinstance(budget, str) and (not budget or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", budget)),
            "invalid revocation capacity plan filename")
    if budget:
        options["processor"].append(["--revocation-journal-budget", "/run/tatarus/config/" + budget])
        options["revocation"] = [["--journal-budget", "/run/tatarus/config/" + budget]]
    if adapters:
        options["processor"].append(["--accounting-dir", "/var/lib/tatarus/private/accounting"])
        containers = {workload: dict(roles) for workload, roles in containers.items()}
        containers["processor"].update(adapter_containers)
        options["opa"] = [
            ["--server"],
            ["--addr=unix:///run/opa/private/opa.sock"],
            ["--unix-socket-perm=660"],
            ["--skip-version-check"],
            ["/run/opa/policy"],
        ]
        domain = values.get("trustDomain")
        require(
            isinstance(domain, str)
            and 1 <= len(domain) <= 255
            and bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*", domain)),
            "invalid trustDomain for armed receipt-ledger",
        )
        if encrypted:
            options["receipt-ledger"] = [["serve"], ["--config", "/run/tatarus/config/ledger.json"]]
        else:
            options["receipt-ledger"] = [
                ["serve"],
                ["--socket", "/run/receipt-ledger/private/ledger.sock"],
                ["--processor-uid", "10011"],
                ["--socket-group", "12001"],
                ["--state-dir", "/var/lib/tatarus/receipt-ledger/private"],
                ["--trust-roots", "/run/tatarus/config/trust-roots.json"],
                trusted,
                ["--node-chain", "/run/tatarus/config/node-chain.json"],
                ["--ledger-identity", f"spiffe://{domain}/ns/audit/sa/receipt-ledger"],
            ]
    if "processorWalPkcs11Config" in values:
        signer = values["processorWalPkcs11Config"]
        require(isinstance(signer, str) and (not signer or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", signer)),
                "invalid processor WAL signing configuration name")
        options["processor"].append(["--node-pkcs11", "/run/tatarus/config/" + signer] if signer
                                    else ["--node-key", "/run/tatarus/identity/node.key"])
    gc_mode = ""
    if "grantCounter" in values:
        gc = values["grantCounter"]
        require(isinstance(gc, dict), "invalid grantCounter configuration")
        gc_mode = gc.get("mode", "")
        require(isinstance(gc_mode, str) and gc_mode in ("", "dir", "postgres"),
                "grantCounter.mode must be empty, dir or postgres")
        if gc_mode == "dir":
            options["processor"].append(["--grant-counter-dir", "/var/lib/tatarus/private/grant-counters"])
        elif gc_mode == "postgres":
            pg_cfg = gc.get("postgresConfig", "")
            require(isinstance(pg_cfg, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", pg_cfg)),
                    "grantCounter.postgresConfig must be a non-hidden regular file name")
            options["processor"].append(["--grant-counter-postgres", "/run/tatarus/config/" + pg_cfg])
    proc_cfg = values.get("processor")
    if proc_cfg is not None:
        require(isinstance(proc_cfg, dict), "invalid processor configuration")
        wa = proc_cfg.get("writeAuthority")
        if wa is not None:
            require(isinstance(wa, dict), "invalid processor.writeAuthority configuration")
            wa_enabled = wa.get("enabled", False)
            require(isinstance(wa_enabled, bool), "processor.writeAuthority.enabled must be boolean")
            if wa_enabled and not evaluation:
                require(bool(adapters), "processor.writeAuthority requires armed security adapters")
                require(gc_mode in ("dir", "postgres"),
                        "processor.writeAuthority requires a durable grantCounter.mode (dir or postgres)")
    if enabled:
        options["tokend"].append(["--expected-desk-port", str(port)])
    try:
        options["processor"].extend(_write_authority_options(values, record["release"], record["namespace"]))
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("incomplete write authority settings") from error
    return Deployment(
        sha256=hashlib.sha256(manifest).hexdigest(), commit=commit, release=record["release"],
        namespace=record["namespace"], kubernetes_version=record["kubernetes_version"],
        containers=containers, options=options, adapters=bool(adapters), programs=programs,
        encrypted_ledger=encrypted, drill_timing=timing, delegation_check=delegation, publication_check=publication,
        values=values, envoy_index=cluster_record.image_digest(cluster_record.parse(inventory)["envoy_index"]),
    )


def load(manifest: Path, inventory: Path) -> Deployment:
    """Read the manifest of a candidate and the image inventory of the build it came from."""
    try:
        return check(cluster_record.read(manifest), cluster_record.read(inventory))
    except (ValueError, RecursionError) as error:
        raise ValueError(f"deployment manifest refused: {error}") from error


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image-inventory", type=Path, required=True, help="distribution.json of the verified build")
    parser.add_argument("--values", type=Path, required=True,
                        help="helm get values RELEASE --namespace NAMESPACE --all -o json")
    parser.add_argument("--nodes", type=Path, required=True, help="kubectl get nodes -o json")
    parser.add_argument("--pods", type=Path, required=True, help="kubectl get pods --namespace NAMESPACE -o json")
    parser.add_argument("--expected-manifest", type=Path,
                        help="refuse if the installed deployment is no longer the pinned candidate")
    parser.add_argument("--release", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--profile", choices=profile.PROFILES, default=profile.PRODUCTION,
                        help="only test-environment permits the co-hosted approval pilot and evaluation custody")
    args = parser.parse_args(argv)
    try:
        inventory = cluster_record.read(args.image_inventory)
        values, nodes, pods = (cluster_record.parse(cluster_record.read(path))
                               for path in (args.values, args.nodes, args.pods))
        manifest = describe(inventory, values, nodes, args.release, args.namespace)
        # Do not describe a cluster that runs something else.
        refusals, _ = cluster_record.check_deployment(nodes, pods, check(manifest, inventory), args.profile)
        require(not refusals, "; ".join(refusals))
        if args.expected_manifest is not None:
            require(manifest == cluster_record.read(args.expected_manifest),
                    "deployment candidate changed since the pinned manifest")
    except (ValueError, OSError, RecursionError) as error:
        message = str(error) if isinstance(error, ValueError) else "missing or unreadable input"
        print("Deployment manifest refused:", message, file=sys.stderr)
        return 1
    print(manifest.decode("ascii"), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
