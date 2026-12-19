"""Run actual packaged service semantics in an isolated kind + Calico cluster.

All authority is newly generated test authority. A passing run is a bounded
engineering rehearsal, never the full Release 1a qualification contract.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

import yaml

ROOT = Path(__file__).resolve().parents[2]

# The chart this runner installs and reads. It was folded into
# deploy/helm/tatarusgate, whose values have another shape, and this runner and
# the fixture it loads were not moved with it (known limit DOC-6).
PER_SERVICE_CHART = ROOT / "charts/tatarusgate"


def require_per_service_chart(chart: Path = PER_SERVICE_CHART) -> None:
    """Stop before anything is created when the chart this runner is for is gone."""
    if not (chart / "Chart.yaml").is_file() or not (chart / "values.yaml").is_file():
        raise SystemExit(
            f"{chart.relative_to(ROOT)} is not in this checkout: the per-service chart was "
            "folded into deploy/helm/tatarusgate and this rehearsal was not ported to it. "
            "Nothing was created. Use deploy/rehearsal/commission/README.md instead "
            "(docs/kernel/known-limits.md, DOC-6)."
        )

SERVICES = {"extproc": "tatarus-extproc-server", "connector": "tatarus-connector",
            "tokend": "tatarus-tokend", "wald": "tatarus-wald", "ctl": "tatarusctl"}


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch(entry: dict, destination: Path, *, environment: dict[str, str]) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) or not entry["url"].startswith("https://"):
        raise ValueError("tool is not pinned to a SHA-256 HTTPS artifact")
    if destination.exists():
        raise ValueError("tool destination already exists")
    subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                    "--output", str(destination), entry["url"]], check=True, env=environment)
    if sha(destination) != entry["sha256"]:
        destination.unlink()
        raise ValueError("downloaded tool does not match its pin")
    destination.chmod(0o500)


def private_environment(output: Path, tools: Path, inherited: dict[str, str]) -> dict[str, str]:
    """Use only local transport/proxy configuration; never inherit caller authority."""
    keep = {"PATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy",
            "https_proxy", "all_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR",
            "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"}
    environment = {name: value for name, value in inherited.items() if name in keep}
    docker_host = inherited.get("DOCKER_HOST")
    if docker_host:
        if not docker_host.startswith("unix:///"):
            raise ValueError("only a local Unix Docker socket is permitted")
        environment["DOCKER_HOST"] = docker_host
    home = output / "private-home"
    home.mkdir(mode=0o700)
    environment.update({"HOME": str(home), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb",
                        "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
                        "KIND_EXPERIMENTAL_PROVIDER": "docker",
                        "PATH": str(tools) + os.pathsep + environment.get("PATH", os.defpath)})
    for variable, directory in {"DOCKER_CONFIG": "docker", "HELM_CONFIG_HOME": "helm-config",
                                "HELM_CACHE_HOME": "helm-cache", "HELM_DATA_HOME": "helm-data",
                                "XDG_CONFIG_HOME": "config", "XDG_CACHE_HOME": "cache",
                                "XDG_DATA_HOME": "data", "XDG_RUNTIME_DIR": "runtime"}.items():
        path = home / directory
        path.mkdir(mode=0o700)
        environment[variable] = str(path)
    return environment


def strict_object(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("artifact record is not a bounded regular file")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON member in artifact record")
            result[key] = value
        return result
    def constant(_value):
        raise ValueError("non-finite JSON number in artifact record")
    result = json.loads(path.read_bytes(), object_pairs_hook=pairs, parse_constant=constant)
    if not isinstance(result, dict):
        raise ValueError("artifact record is not an object")
    return result


def verify_inventory(root: Path, source: str) -> tuple[dict, Path]:
    """Require the complete downloaded inventory, including the selected chart."""
    record = strict_object(root / "engineering-build.json")
    hashes = record.get("sha256")
    source_record = record.get("source")
    if (record.get("schema") != "tatarusgate/engineering-ci-inventory/v1"
            or record.get("status") != "unsigned-unqualified" or not isinstance(source_record, dict)
            or source_record.get("commit") != source or not isinstance(hashes, dict)):
        raise ValueError("artifact source does not match the checked-out commit")
    actual = set()
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError("artifact tree contains a symlink or non-regular entry")
        if path.is_file() and path != root / "engineering-build.json":
            actual.add(path.relative_to(root).as_posix())
    if actual != set(hashes):
        raise ValueError("downloaded artifact files differ from the complete inventory")
    for relative, expected in hashes.items():
        relative_path = Path(relative)
        if (relative_path.is_absolute() or ".." in relative_path.parts
                or relative_path.as_posix() != relative
                or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected)):
            raise ValueError("invalid artifact inventory path or digest")
        path = root
        for part in relative_path.parts:
            path = path / part
            if path.is_symlink():
                raise ValueError("symlink parent in artifact inventory")
        if not path.resolve(strict=True).is_relative_to(root) or sha(path) != expected:
            raise ValueError("engineering artifact inventory mismatch")
    charts = list((root / "chart").glob("*.tgz"))
    if len(charts) != 1 or charts[0].relative_to(root).as_posix() not in hashes:
        raise ValueError("expected one inventoried packaged Helm chart")
    return record, charts[0]


def tcp_result(result: subprocess.CompletedProcess) -> bool:
    markers = re.findall(rb"^TATARUS_TCP_RESULT=([0-9]+)$", result.stdout, re.MULTILINE)
    if result.returncode or len(markers) != 1 or markers[0] not in (b"0", b"1"):
        raise RuntimeError("TCP probe failed to execute; no network-policy conclusion is valid")
    return markers[0] == b"0"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--fixture-helper", type=Path, required=True)
    parser.add_argument("--helm", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require_per_service_chart()
    artifact_root = args.artifacts.resolve(strict=True)
    distribution = artifact_root / "distribution"
    fixture_helper = args.fixture_helper.resolve(strict=True)
    helm = str(args.helm.resolve(strict=True))
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    evidence = output / "evidence"
    evidence.mkdir(mode=0o700)
    tools = output / "tools"
    tools.mkdir(mode=0o700)
    lock = json.loads((ROOT / "examples/release-1a/cluster-tools.lock.json").read_text())
    cluster = "tatarus-1a-" + secrets.token_hex(6)
    kubeconfig = output / "kubeconfig"
    namespace, release = "tatarus-system", "r1a"
    fixture = output / "fixture"
    forwards: list[subprocess.Popen] = []
    log_handles = []
    cluster_created = False
    owned_images: list[str] = []
    tool_env = private_environment(output, tools, dict(os.environ))
    tool_env.update({"TATARUS_RELEASE_1A_TEST_TRUST": "disposable-only",
                     "TATARUS_RELEASE_1A_FIXTURE_DIR": str(fixture),
                     "TATARUS_RELEASE_1A_RELEASE": release,
                     "TATARUS_RELEASE_1A_NAMESPACE": namespace,
                     "TATARUS_RELEASE_1A_TOKEN_ADDRESS": "127.0.0.1:19144",
                     "TATARUS_RELEASE_1A_GATEWAY_ADDRESS": "127.0.0.1:19143"})

    def run(command: list[str], *, timeout: int = 180, log: str | None = None,
            check: bool = True, data: bytes | None = None, stdin_path: Path | None = None) -> subprocess.CompletedProcess:
        with ExitStack() as stack:
            stream = stack.enter_context(stdin_path.open("rb")) if stdin_path else None
            result = subprocess.run(command, input=data, stdin=stream, capture_output=True, env=tool_env,
                                    timeout=timeout, check=False, cwd=ROOT)
        if log:
            (evidence / log).write_bytes(result.stdout + result.stderr)
        if check and result.returncode:
            # Never echo arbitrary command payloads or fixture input contents.
            raise RuntimeError(f"{Path(command[0]).name} failed ({result.returncode}); see {log or 'diagnostics'}")
        return result

    def kubectl(*parts: str, **kwargs) -> subprocess.CompletedProcess:
        return run([str(tools / "kubectl"), "--kubeconfig", str(kubeconfig),
                    "--context", "kind-" + cluster, *parts], **kwargs)

    def probe(name: str) -> dict:
        result = run([str(fixture_helper), "probe"], timeout=120, log=name + ".log")
        if result.stdout.splitlines() != [b"fixture-probe-ok"]:
            raise RuntimeError("probe did not report completion")
        record = json.loads((fixture / "probe.json").read_text())
        shutil.move(fixture / "probe.json", evidence / (name + ".json"))
        return record

    def diagnostics() -> None:
        if not cluster_created or not (tools / "kubectl").exists():
            return
        result = kubectl("-n", namespace, "get", "pods", "-o", "json", check=False, log="pods.json")
        if result.returncode:
            return
        for pod in json.loads(result.stdout).get("items", []):
            name = pod["metadata"]["name"]
            for container in pod["spec"].get("initContainers", []) + pod["spec"].get("containers", []):
                kubectl("-n", namespace, "logs", name, "-c", container["name"], "--tail=200",
                        check=False, log=f"{name}-{container['name']}.log")
        kubectl("-n", namespace, "get", "events", "--sort-by=.lastTimestamp", check=False, log="events.log")
        kubectl("-n", "kube-system", "get", "pods", "-o", "wide", check=False, log="system-pods.log")

    try:
        info = json.loads(run(["docker", "info", "--format", "{{json .SecurityOptions}}"], log="docker-security.json").stdout)
        if any("rootless" in item for item in info):
            raise RuntimeError("this rehearsal needs a rootful disposable Docker runner; it does not alter host delegation")
        for tool in ("kind", "kubectl", "envoy"):
            fetch(lock[tool], tools / tool, environment=tool_env)
        fetch(lock["calico"], tools / "calico-original.yaml", environment=tool_env)
        calico = (tools / "calico-original.yaml").read_text()
        seen_images = set(re.findall(r"^\s*image:\s*(\S+)\s*$", calico, re.MULTILINE))
        if seen_images != set(lock["calico"]["images"]):
            raise ValueError("Calico manifest image set differs from the reviewed lock")
        for image, digest in lock["calico"]["images"].items():
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError("Calico image has no digest pin")
            calico = calico.replace("image: " + image + "\n", "image: " + image + "@" + digest + "\n")
        (tools / "calico.yaml").write_text(calico)
        kind_config = {"kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4",
                       "networking": {"apiServerAddress": "127.0.0.1", "disableDefaultCNI": True,
                                      "podSubnet": "192.168.0.0/16"},
                       "nodes": [{"role": "control-plane"}]}
        (tools / "kind.yaml").write_text(yaml.safe_dump(kind_config))
        cluster_created = True  # Cleanup also covers a partially created cluster.
        run([str(tools / "kind"), "create", "cluster", "--name", cluster,
             "--kubeconfig", str(kubeconfig), "--config", str(tools / "kind.yaml"),
             "--image", lock["node_image"], "--wait", "0s"], timeout=240, log="kind-create.log")
        kubectl("apply", "--server-side", "-f", str(tools / "calico.yaml"), timeout=180, log="calico-apply.log")
        kubectl("-n", "kube-system", "rollout", "status", "daemonset/calico-node", "--timeout=240s",
                timeout=250, log="calico-ready.log")
        kubectl("wait", "--for=condition=Ready", "nodes", "--all", "--timeout=120s", timeout=130, log="node-ready.log")
        kubectl("version", "-o", "json", log="kubernetes-version.json")
        source = run(["git", "rev-parse", "HEAD"]).stdout.decode().strip()
        if not re.fullmatch(r"[0-9a-f]{40}", source):
            raise ValueError("source revision is not a full commit")
        run([sys.executable, "-I", "-B", str(ROOT / "tools/traceability/package_candidate.py"),
             "--verify", str(distribution)], timeout=180, log="distribution-verification.log")
        ci_record, chart = verify_inventory(artifact_root, source)
        packaged = strict_object(distribution / "distribution.json")
        if packaged.get("commit") != source:
            raise ValueError("candidate distribution belongs to a different source commit")
        runtime = json.loads((ROOT / "packaging/container/runtime.lock.json").read_text())["image"]
        if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", runtime):
            raise ValueError("runtime base is unpinned")
        run(["docker", "pull", "--platform", "linux/amd64", runtime], timeout=180, log="runtime-pull.log")
        images = {}
        binary_hashes = {}
        node = cluster + "-control-plane"
        for role, service in SERVICES.items():
            binary = distribution / "docker-contexts" / service / "binary"
            binary_hashes[service] = sha(binary)
            digest = packaged["images"][service]["manifest_digest"]
            repo = "docker.io/tatarusgate-engineering/" + service
            archive = distribution / "images" / (service + ".oci.tar")
            run(["docker", "exec", "-i", node, "ctr", "-n", "k8s.io", "images", "import", "--digests",
                 "--base-name", repo, "--index-name", repo + ":engineering", "-"],
                timeout=180, log="import-" + role + ".log", stdin_path=archive)
            listing = run(["docker", "exec", node, "ctr", "-n", "k8s.io", "images", "list"]).stdout.decode()
            matching = [line.split()[2] for line in listing.splitlines()
                        if line.split() and line.split()[0] == repo + "@" + digest]
            if matching != [digest]:
                raise RuntimeError("loaded image manifest differs from the verified candidate OCI digest")
            images[role] = {"repository": repo, "digest": digest}
        # Stock Envoy is external to the five service artifacts. Its exact upstream
        # binary and runtime base are pinned separately and recorded in the result.
        context = output / "image-envoy"
        context.mkdir()
        shutil.copyfile(tools / "envoy", context / "binary")
        binary_hashes["envoy"] = sha(tools / "envoy")
        (context / "Dockerfile").write_text(
            f'FROM {runtime}\nCOPY --chown=0:0 --chmod=0555 binary /usr/local/bin/envoy\n'
            'USER 65532:65532\nENTRYPOINT ["/usr/local/bin/envoy"]\n')
        envoy_repo = "docker.io/tatarusgate-rehearsal/envoy"
        tag = envoy_repo + ":" + cluster
        run(["docker", "build", "--network=none", "--pull=false", "-t", tag, str(context)], timeout=180, log="build-envoy.log")
        owned_images.append(tag)
        run([str(tools / "kind"), "load", "docker-image", "--name", cluster, tag], timeout=180, log="load-envoy.log")
        listing = run(["docker", "exec", node, "ctr", "-n", "k8s.io", "images", "list"]).stdout.decode()
        matching = [line.split()[2] for line in listing.splitlines() if line.split() and line.split()[0] == tag]
        if len(matching) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", matching[0]):
            raise RuntimeError("cannot bind stock Envoy image to a manifest digest")
        run(["docker", "exec", node, "ctr", "-n", "k8s.io", "images", "tag", tag, envoy_repo + "@" + matching[0]])
        images["envoy"] = {"repository": envoy_repo, "digest": matching[0]}
        (output / "images.json").write_text(json.dumps({"images": images}))
        exported = run([str(fixture_helper), "export"], timeout=60, log="fixture-export.log")
        if exported.stdout.splitlines() != [b"fixture-export-ok"]:
            raise RuntimeError("fixture exporter did not report completion")
        run([sys.executable, "-B", str(ROOT / "examples/release-1a/install_fixture_secrets.py"),
             "--fixture", str(fixture), "--kubeconfig", str(kubeconfig), "--context", "kind-" + cluster],
            log="fixture-install.log")
        helm_args = [helm, "upgrade", "--install", release, str(chart),
                     "--kubeconfig", str(kubeconfig), "--kube-context", "kind-" + cluster,
                     "--namespace", namespace, "-f", str(fixture / "values.json"), "-f", str(output / "images.json")]
        run([*helm_args, "--set", "suspend=true", "--set", "bootstrap.enabled=true"], log="helm-bootstrap.log")
        kubectl("-n", namespace, "wait", "--for=condition=complete", "--timeout=180s",
                "job/r1a-bootstrap-connector", "job/r1a-bootstrap-revocation", timeout=190, log="bootstrap-ready.log")
        run([*helm_args, "--set", "bootstrap.enabled=false", "--set", "suspend=false"], log="helm-activate.log")
        for component in ("wal-0", "wal-1", "wal-2", "revocation", "tokend", "connector", "gateway"):
            kubectl("-n", namespace, "rollout", "status", "statefulset/r1a-" + component, "--timeout=240s",
                    timeout=250, log=component + "-ready.log")
        for service, port in (("gateway", 19143), ("tokend", 19144)):
            handle = (evidence / (service + "-forward.log")).open("wb")
            log_handles.append(handle)
            forwards.append(subprocess.Popen([str(tools / "kubectl"), "--kubeconfig", str(kubeconfig),
                "--context", "kind-" + cluster, "-n", namespace, "port-forward", "--address", "127.0.0.1",
                "service/r1a-" + service, str(port) + ":8443"], stdout=handle, stderr=subprocess.STDOUT, env=tool_env))
        for _ in range(50):
            if all(b"Forwarding from" in (evidence / (service + "-forward.log")).read_bytes() for service in ("gateway", "tokend")):
                break
            if any(process.poll() is not None for process in forwards):
                raise RuntimeError("a loopback port forward stopped")
            time.sleep(0.2)
        else:
            raise RuntimeError("loopback port forwards did not become ready")
        before = probe("route-before-restart")
        agent_namespace = namespace + "-agents"
        helper = yaml.safe_load((PER_SERVICE_CHART / "values.yaml").read_text())["images"]["init"]
        helper_image = helper["repository"] + "@" + helper["digest"]
        agent = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "isolation-probe", "namespace": agent_namespace,
                 "labels": {"app.kubernetes.io/name": "tatarus-agent"}}, "spec": {
                 "automountServiceAccountToken": False, "restartPolicy": "Never",
                 "nodeSelector": {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
                 "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 2000, "seccompProfile": {"type": "RuntimeDefault"}},
                 "containers": [{"name": "probe", "image": helper_image, "command": ["/bin/sleep", "600"],
                 "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                 "resources": {"requests": {"cpu": "10m", "memory": "8Mi"}, "limits": {"cpu": "100m", "memory": "32Mi"}}}]}}
        kubectl("create", "-f", "-", data=json.dumps(agent).encode(), log="agent-probe-create.log")
        kubectl("-n", agent_namespace, "wait", "--for=condition=Ready", "pod/isolation-probe", "--timeout=120s",
                timeout=130, log="agent-probe-ready.log")
        # The allowed source uses the gateway policy labels but is intentionally
        # never Ready, so the gateway Service cannot route a real call to it.
        positive = json.loads(json.dumps(agent))
        positive["metadata"] = {"name": "connector-positive-control", "namespace": namespace,
                                "labels": {"app.kubernetes.io/name": "tatarusgate",
                                           "app.kubernetes.io/instance": release,
                                           "app.kubernetes.io/component": "gateway"}}
        positive["spec"]["containers"][0]["readinessProbe"] = {"exec": {"command": ["/bin/busybox", "false"]}, "periodSeconds": 1}
        kubectl("create", "-f", "-", data=json.dumps(positive).encode(), log="connector-control-create.log")
        kubectl("-n", namespace, "wait", "--for=jsonpath={.status.phase}=Running", "pod/connector-positive-control",
                "--timeout=120s", timeout=130, log="connector-control-running.log")
        gateway_host = "r1a-gateway." + namespace + ".svc.cluster.local"
        def tcp(probe_namespace: str, pod: str, host: str, port: int, log: str) -> bool:
            # A marker distinguishes a real nc connection failure from an API,
            # exec or missing-tool failure. Only nc 0/1 are meaningful outcomes.
            command = '/bin/busybox nc -z -w 3 "$1" "$2"; result=$?; printf "TATARUS_TCP_RESULT=%s\\n" "$result"; exit 0'
            result = kubectl("-n", probe_namespace, "exec", pod, "--", "/bin/sh", "-c", command,
                             "tcp-probe", host, str(port), check=False, timeout=15, log=log)
            return tcp_result(result)
        connector_ip = json.loads(kubectl("-n", namespace, "get", "pod", "r1a-connector-0", "-o", "json").stdout)["status"]["podIP"]
        if not tcp(agent_namespace, "isolation-probe", gateway_host, 8443, "gateway-positive-before.log"):
            raise RuntimeError("agent positive-control connection to gateway failed")
        if not tcp(namespace, "connector-positive-control", connector_ip, 8443, "connector-positive-before.log"):
            raise RuntimeError("allowed exact-connector positive control failed")
        if tcp(agent_namespace, "isolation-probe", connector_ip, 8443, "connector-direct-denied.log"):
            raise RuntimeError("agent bypassed the gateway and connected directly to the connector")
        if not tcp(namespace, "connector-positive-control", connector_ip, 8443, "connector-positive-after.log"):
            raise RuntimeError("connector denial was inconclusive: exact-target positive control failed")
        if not tcp(agent_namespace, "isolation-probe", gateway_host, 8443, "gateway-positive-after.log"):
            raise RuntimeError("negative probe was inconclusive: gateway positive control failed")
        kubectl("-n", namespace, "delete", "pod", "connector-positive-control", "--wait=true", timeout=60,
                log="connector-control-cleanup.log")
        claim_before = json.loads(kubectl("-n", namespace, "get", "pvc", "r1a-connector", "-o", "json").stdout)["metadata"]["uid"]
        pod_before = json.loads(kubectl("-n", namespace, "get", "pod", "r1a-connector-0", "-o", "json").stdout)["metadata"]["uid"]
        kubectl("-n", namespace, "delete", "pod", "r1a-connector-0", "--wait=true", timeout=90, log="connector-restart.log")
        pod_after = pod_before
        for _ in range(60):
            current = kubectl("-n", namespace, "get", "pod", "r1a-connector-0", "--ignore-not-found", "-o", "json").stdout
            if current.strip():
                pod_after = json.loads(current)["metadata"]["uid"]
                if pod_after != pod_before:
                    break
            time.sleep(0.5)
        if pod_after == pod_before:
            raise RuntimeError("replacement backend pod did not appear")
        kubectl("-n", namespace, "wait", "--for=condition=Ready", "pod/r1a-connector-0", "--timeout=180s",
                timeout=190, log="connector-recovered.log")
        claim_after = json.loads(kubectl("-n", namespace, "get", "pvc", "r1a-connector", "-o", "json").stdout)["metadata"]["uid"]
        if pod_before == pod_after or claim_before != claim_after:
            raise RuntimeError("restart did not replace the pod while retaining the PVC")
        after = probe("route-after-restart")
        if before["read_response_sha256"] != after["read_response_sha256"]:
            raise RuntimeError("backend state changed across restart")
        diagnostics()
        (evidence / "summary.json").write_text(json.dumps({
            "schema": "tatarusgate/disposable-cluster-rehearsal/v1", "status": "test-trust-unqualified", "qualified": False,
            "source_commit": source, "cluster": cluster, "node_image": lock["node_image"], "calico": lock["calico"],
            "images": images, "binary_sha256": binary_hashes, "chart_sha256": sha(chart),
            "candidate_distribution_sha256": sha(distribution / "distribution.json"),
            "engineering_inventory_sha256": sha(artifact_root / "engineering-build.json"),
            "execution_environment": "private-home-and-allowlisted-transport-environment", "authenticated_read": True,
            "missing_authorization_denied": True, "unapproved_write_denied": True,
            "agent_direct_connector_tcp_denied": True, "gateway_positive_controls": 2, "exact_connector_positive_controls": 2,
            "backend_pod_replaced": True, "backend_pvc_retained": True, "backend_read_preserved": True,
            "scope": "single-node disposable cluster; generated test trust and synthetic pod identities; no approved-write, multi-node durability, latency, or 30-day revocation qualification"
        }, indent=2) + "\n")
        print("Disposable kind + Calico service, isolation and restart rehearsal passed.")
        return 0
    finally:
        for process in forwards:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
        for handle in log_handles:
            handle.close()
        cleanup_errors = []
        if cluster_created:
            try:
                diagnostics()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                cleanup_errors.append("diagnostic collection failed")
            try:
                deleted = run([str(tools / "kind"), "delete", "cluster", "--name", cluster, "--kubeconfig", str(kubeconfig)],
                              timeout=120, check=False, log="cluster-cleanup.log")
                if deleted.returncode:
                    cleanup_errors.append("cluster deletion failed")
            except (OSError, subprocess.SubprocessError):
                cleanup_errors.append("cluster deletion failed")
        for image in owned_images:
            try:
                run(["docker", "image", "rm", image], timeout=60, check=False)
            except (OSError, subprocess.SubprocessError):
                cleanup_errors.append("rehearsal image cleanup failed")
        # Never retain generated authority in CI artifacts, including a failed run.
        try:
            if fixture.exists():
                shutil.rmtree(fixture)
        finally:
            if kubeconfig.exists():
                kubeconfig.unlink()
        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))



if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"deployment rehearsal failed: {error}", file=sys.stderr)
        sys.exit(1)
