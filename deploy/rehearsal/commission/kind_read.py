#!/usr/bin/env python3
"""Commission a newly created three-node kind cluster and check one ordinary read."""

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
import tempfile
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RELEASE = "r1a"
NAMESPACE = "commissioned-read"
NODE = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
ENVOY = "docker.io/envoyproxy/envoy@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb"
CLIENT = "docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
WALS = tuple(f"wal-{i}" for i in range(3))
ROLES = ("gateway", "connector", "tokend", "revocation", *WALS)
CHECKER = f"{RELEASE}-smoke-client"
DOMAIN = "spiffe://drill.example/"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
READ_REASONS = ("stale_freshness", "record_unavailable", "dependency_unavailable", "invalid_token",
                "unauthenticated", "route_forbidden", "policy_denied", "policy_error", "tool_unavailable",
                "invalid_target", "insufficient_scope", "overloaded", "rate_limited")
STAGES = ("authenticate", "verify_tokens", "admit", "validate", "authorize", "inspect_request",
          "dispatch", "inspect_and_record")


def checked(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=kwargs.pop("timeout", 120), **kwargs)


def output(*args):
    return checked(*args, stdout=subprocess.PIPE).stdout


def public_image(reference):
    """Pull the reviewed OCI index by digest, selecting its unique Linux/amd64 manifest."""
    index = json.loads(output("docker", "buildx", "imagetools", "inspect", "--raw", reference))
    children = [item["digest"] for item in index["manifests"]
                if item.get("platform", {}).get("os") == "linux"
                and item["platform"].get("architecture") == "amd64"]
    if len(children) != 1 or not DIGEST.fullmatch(children[0]):
        raise ValueError("expected exactly one Linux/amd64 manifest in " + reference)
    return reference.split("@")[0] + "@" + children[0]


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def packaged(dist):
    receipt = json.loads((dist / "distribution.json").read_bytes())
    version = receipt["version"]
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version):
        raise ValueError("invalid version in distribution receipt")
    image = receipt["oci_image"]
    if not re.fullmatch(r"ghcr\.io/aisecnomad/tatarusgate@sha256:[0-9a-f]{64}", image):
        raise ValueError("unexpected packaged image reference")
    chart = dist / f"tatarusgate-{version}.tgz"
    oci = dist / f"tatarusgate-{version}-linux-amd64.oci.tar"
    for path in (chart, oci):
        if digest(path) != receipt["files"][path.name]["sha256"]:
            raise ValueError("distributed file digest mismatch: " + path.name)
    return chart, oci, image


@contextmanager
def new_cluster(private):
    # The random name and dedicated kubeconfig keep this check away from an operator's cluster.
    name = "tg-read-" + secrets.token_hex(8)
    if name in output("kind", "get", "clusters").decode().split():
        raise ValueError("generated cluster name is already in use")
    kubeconfig = private / "kubeconfig"
    topology = private / "cluster.yaml"
    topology.write_text("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n"
                        "- role: control-plane\n- role: worker\n- role: worker\n")
    # Cleanup also handles a partial creation. All commands constrain their own target.
    try:
        checked("kind", "create", "cluster", "--name", name, "--image", NODE, "--config", topology,
                "--kubeconfig", kubeconfig, "--wait", "4m", timeout=420)
        yield name, kubeconfig
    finally:
        checked("kind", "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig, timeout=180)


def values(service, envoy, roots, wal_pins):
    selectors = {"namespaceLabels": {"kubernetes.io/metadata.name": NAMESPACE},
                 "podLabels": {"tatarusgate.io/commission-caller": "true"}}
    return {
        "images": {"services": service, "envoy": envoy}, "imagePullPolicy": "Never",
        "trustDomain": "drill.example", "trustRootsSha256": roots, "issuer": "https://tokens.dev.example",
        "resource": "https://records.internal/mcp", "route": "records-v1", "revocationCluster": "local-drill",
        "identities": {
            "agent": DOMAIN + "ns/finance/sa/refund-agent", "gateway": DOMAIN + "ns/gateway/sa/envoy",
            "processor": DOMAIN + "ns/gateway/sa/engine",
            "envoyClient": DOMAIN + "ns/gateway/sa/envoy-client",
            "connector": DOMAIN + "ns/finance/sa/records-connector",
            "tokenService": DOMAIN + "ns/tatarus-system/sa/token-service",
            "revocation": DOMAIN + "ns/rehearsal/sa/authority",
            "wal": [DOMAIN + "ns/tatarus-system/sa/" + r for r in WALS],
        },
        "bootstrap": {"backend": True, "revocation": True}, "storage": {"size": "32Mi"},
        "adapterMode": "evaluation",
        "wal": {"accessVersion": wal_pins["accessVersion"], "accessSha256": wal_pins["accessSha256"],
                "tolerations": [{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists",
                                 "effect": "NoSchedule"}]},
        "client": selectors, "tokenEntry": selectors,
    }


def checker(image):
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": CHECKER, "labels": {"tatarusgate.io/commission-caller": "true"}},
        "spec": {
            "automountServiceAccountToken": False, "restartPolicy": "Never", "enableServiceLinks": False,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "client", "image": image, "imagePullPolicy": "Never",
                            "command": ["python3", "-I", "-B", "-c", "import time; time.sleep(1800)"],
                            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                "capabilities": {"drop": ["ALL"]}},
                            "resources": {"limits": {"cpu": "250m", "memory": "64Mi"}},
                            "volumeMounts": [{"name": "identities", "mountPath": "/identities", "readOnly": True}]}],
            "volumes": [{"name": "identities", "secret": {"secretName": RELEASE + "-client", "defaultMode": 0o440,
                         "items": [{"key": role + "." + f, "path": role + "/" + f}
                                   for role in ("edge", "agent") for f in ("ca.crt", "tls.crt", "tls.key")]}}],
        },
    }


def pod_name(role):
    return f"{RELEASE}-{role}-0"


def fixtures(mode, directory, service, client):
    env = dict(os.environ, FIXTURE_OUTPUT=str(directory), FIXTURE_RELEASE=RELEASE,
               FIXTURE_NAMESPACE=NAMESPACE, FIXTURE_SERVICE_IMAGE=service,
               FIXTURE_CLIENT_IMAGE_SHA256=client.split("@sha256:")[1],
               FIXTURE_POD_UIDS=str(directory / "pod-uids.json"))
    checked("cargo", "run", "--quiet", "--locked", "-p", "tatarus-extproc-server",
            "--example", "commission_fixture", "--", mode, cwd=REPO, env=env, timeout=1500)


def files(directory):
    return {file.name: file for file in sorted(directory.iterdir()) if file.is_file()}


def create_files(kube, kind, name, contents):
    args = ["create", kind]
    if kind == "secret":
        args.append("generic")
    if not contents:
        raise ValueError("empty Kubernetes input: " + name)
    checked(*kube, *args, f"{RELEASE}-{name}", *[f"--from-file={key}={path}" for key, path in contents.items()],
            stdout=subprocess.DEVNULL)


def wait_ready(kube, pods):
    checked(*kube, "wait", "--request-timeout=245s", "--for=condition=Ready", "--timeout=240s", *["pod/" + name for name in pods], timeout=260)


def snapshot(kube):
    return {pod["metadata"]["name"]: pod for pod in json.loads(output(*kube, "get", "pods", "-o", "json"))["items"]}


def observed_identities(kube):
    names = {CHECKER, *(pod_name(role) for role in ROLES)}
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        pods = snapshot(kube)
        if set(pods) == names:
            return {name: pods[name]["metadata"]["uid"] for name in sorted(pods)}
        time.sleep(1)
    raise RuntimeError("expected seven workload Pods and one smoke client")


def verified_pods(pods, uids, images):
    if set(pods) != set(uids):
        raise RuntimeError("Pod inventory changed")
    receipt = {}
    for role in (*ROLES, "client"):
        name = CHECKER if role == "client" else pod_name(role)
        pod = pods[name]
        if pod["metadata"]["uid"] != uids[name] or not any(
            c["type"] == "Ready" and c["status"] == "True" for c in pod["status"]["conditions"]
        ):
            raise RuntimeError("Pod identity or readiness changed: " + name)
        containers = {item["name"]: item for item in pod["status"]["containerStatuses"]}
        if role == "gateway":
            expected = {"gateway": images["envoy"], "processor": images["services"]}
        elif role == "client":
            expected = {"client": images["client"]}
        elif role == "connector":
            expected = {"backend": images["services"], "connector": images["services"]}
        else:
            expected = {"wal" if role in WALS else role: images["services"]}
        if set(containers) != set(expected):
            raise RuntimeError("unexpected containers: " + name)
        ids = {}
        for container, reference in expected.items():
            actual = containers[container]
            if not actual["ready"] or actual["imageID"].split("@")[-1] != reference.split("@")[-1]:
                raise RuntimeError("container image or readiness mismatch: " + name + "/" + container)
            ids[container] = reference
        receipt[role] = {"uid": uids[name], "node": pod["spec"]["nodeName"], "images": ids}
    if len({receipt[role]["node"] for role in WALS}) != 3:
        raise RuntimeError("WAL replicas did not occupy three distinct nodes")
    return receipt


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


def import_images(name, archive, images):
    nodes = output("kind", "get", "nodes", "--name", name).decode().split()
    if len(nodes) != 3:
        raise RuntimeError("expected three kind nodes")
    for node in nodes:
        with archive.open("rb") as stream:
            checked("docker", "exec", "-i", node, "ctr", "--namespace", "k8s.io", "images", "import",
                    "--local", "--platform", "linux/amd64", "--base-name", "ghcr.io/aisecnomad/tatarusgate",
                    "--digests", "-", stdin=stream, stdout=subprocess.DEVNULL, timeout=180)
        for image in (images["envoy"], images["client"]):
            checked("docker", "exec", node, "crictl", "pull", image, stdout=subprocess.DEVNULL, timeout=200)
        for image in images.values():
            cr = json.loads(output("docker", "exec", node, "crictl", "inspecti", image))
            if image not in cr["status"]["repoDigests"]:
                raise RuntimeError("image missing on node: " + image)


def commission(kube, fixture, images):
    ids = observed_identities(kube)
    (fixture / "pod-uids.json").write_text(json.dumps(ids))
    fixtures("issue", fixture, images["services"], images["client"])
    certificates = fixture / "identities"
    if not (certificates / "ca-sha256.txt").is_file():
        raise RuntimeError("identity generation incomplete")
    config = fixture / "inputs/configs"
    secret = fixture / "inputs/secrets"
    for role in (*ROLES, "processor", "envoy-client"):
        material = files(certificates / role)
        if (secret / role).is_dir():
            material.update(files(secret / role))
        create_files(kube, "secret", role + "-identity", material)
    create_files(kube, "secret", "tokend-keystore", files(secret / "tokend-keystore"))
    create_files(kube, "secret", "client", {r + "." + key: path for r in ("agent", "edge")
                                            for key, path in files(certificates / r).items()})
    credential = fixture / "backend-credential"
    credential.write_text(secrets.token_hex(32))
    create_files(kube, "secret", "backend-credential", {"credential": credential})
    seed = fixture / "records.json"
    body = secrets.token_hex(32)
    seed.write_text(json.dumps([{"id": "sample-1", "body": body, "notes": []}]))
    create_files(kube, "configmap", "backend-seed", {"records.json": seed})
    for role in ("tokend", "revocation", *WALS):
        create_files(kube, "configmap", role + "-config", files(config / role))
    wait_ready(kube, [CHECKER, *(pod_name(role) for role in ("tokend", "revocation", *WALS))])
    script = (HERE / "read_smoke.py").read_bytes()
    command = [*kube, "exec", "-i", CHECKER, "--", "python3", "-I", "-B", "-",
               "--secrets", "/identities", "--token-host", RELEASE + "-tokend"]

    def call(*flags):
        result = subprocess.run([*command, *flags], input=script, stdout=subprocess.PIPE, timeout=45, check=False)
        return result.returncode, result.stdout

    rc, contents = call("--keys")
    if rc or not isinstance(keys := json.loads(contents), list) or not keys:
        raise RuntimeError("could not retrieve the running Token Service's working certificates")
    for role in ("connector", "processor"):
        (config / role / "working-certificates.json").write_bytes(contents)
        create_files(kube, "configmap", role + "-config", files(config / role))
    wait_ready(kube, list(ids))
    report = {"release_authorized": False, "observed_utc": datetime.now(timezone.utc).isoformat(),
              "scope": "one authorized sample read on a disposable, single-host three-node kind cluster",
              "pods": verified_pods(snapshot(kube), ids, images),
              "trust_roots_sha256": (fixture / "trust-root-sha256.txt").read_text().strip(),
              "working_certificates_sha256": hashlib.sha256(contents).hexdigest()}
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
    if (health.get("revocation_current") is not True or type(health.get("catalog_version")) is not int
            or health["catalog_version"] != 1 or type(key_life) is not int or key_life < 3600):
        raise RuntimeError("invalid authenticated health response")
    report["health"] = {key: health[key] for key in ("catalog_version", "revocation_current", "working_key_valid_secs")}
    rc, contents = call("--gateway-host", RELEASE + "-gateway", "--pod-uid", ids[CHECKER], "--record", "sample-1",
                        "--record-body-sha256", hashlib.sha256(body.encode()).hexdigest())
    response = json.loads(contents)
    report["read"] = read_observation(response)
    report["success"] = not rc and report["read"]["gateway_status"] == 200 and report["read"]["root_status"] == 200 \
        and report["read"]["record_id_matched"] is True and report["read"]["record_content_matched"] is True
    verified_pods(snapshot(kube), ids, images)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--report", type=Path, required=True, help="new path for a sanitized read receipt")
    args = parser.parse_args()
    if args.report.exists() or args.report.is_symlink():
        raise ValueError("report path already exists")
    os.umask(0o077)
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    chart, archive, service = packaged(args.distribution.resolve())
    images = {"services": service, "envoy": public_image(ENVOY), "client": public_image(CLIENT)}
    with tempfile.TemporaryDirectory(prefix="tatarus-kind-read-") as temporary:
        private = Path(temporary)
        fixture = private / "fixture"
        fixture.mkdir(mode=0o700)
        fixtures("generate", fixture, service, images["client"])
        roots = (fixture / "trust-root-sha256.txt").read_text().strip()
        settings = private / "values.json"
        wal_pins = json.loads((fixture / "wal-pins.json").read_text())
        settings.write_text(json.dumps(values(service, images["envoy"], roots, wal_pins)))
        with new_cluster(private) as (name, kubeconfig):
            import_images(name, archive, images)
            context = "kind-" + name
            kube = ["kubectl", "--kubeconfig", str(kubeconfig), "--context", context,
                    "--namespace", NAMESPACE, "--request-timeout", "30s"]
            checked(*kube, "create", "namespace", NAMESPACE)
            checked(*kube, "create", "-f", "-", input=json.dumps(checker(images["client"])).encode())
            checked(os.environ.get("HELM", "helm"), "install", RELEASE, chart, "--kubeconfig", kubeconfig,
                    "--kube-context", context, "--namespace", NAMESPACE, "-f", settings, "--wait=hookOnly", "--timeout=2m")
            receipt = commission(kube, fixture, images)
            receipt.update(chart_sha256=digest(chart), service_image=service)
            with args.report.open("x") as out:
                json.dump(receipt, out, indent=2)
                out.write("\n")
    if not receipt["success"]:
        raise SystemExit("the commissioned read failed; see the sanitized receipt")
    print("Verified the seeded record through all seven ready workloads.")


if __name__ == "__main__":
    main()
