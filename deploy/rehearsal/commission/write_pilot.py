"""Deploy one disposable, network-isolated approval pilot after RC-2, RC-3 and RC-8.

The harness hosts the processor, Token Service, supervisor and a simulated
WebAuthn client. The packaged connector, durable backend and stock Envoy
execute as separate processes. No cluster, operator or writer credentials
are copied into the Pod.
"""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

import kind_read as commission
from claim_installation import _context
import write_image


CASE = "approved::processes::approved_write_survives_a_backend_process_restart"
NAMESPACE = "commissioned-write"
POD = "approved-write"
LIMIT = 64 * 1024


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def harness():
    """Ask Cargo for the exact executable. Never glob an incremental directory."""
    messages = commission.output(
        "cargo", "test", "--locked", "-p", "tatarus-extproc-server", "--test", "token_exchange",
        "--no-run", "--message-format=json-render-diagnostics", cwd=commission.REPO, timeout=1200)
    programs = []
    for line in messages.splitlines():
        entry = commission.strict_json(line)
        if (entry["reason"] == "compiler-artifact" and entry["target"]["name"] == "token_exchange"
                and entry["target"]["kind"] == ["test"] and entry["profile"]["test"] is True):
            programs.append(Path(entry["executable"]))
    require(len(programs) == 1 and programs[0].is_absolute(), "missing unique write harness")
    return programs[0]


def install(node, image, archive):
    with archive.open("rb") as stream:
        commission.checked("docker", "exec", "-i", node, "ctr", "--namespace", "k8s.io",
                           "images", "import", "--local", "--platform", "linux/amd64",
                           "--base-name", write_image.IMAGE, "--digests", "-",
                           stdin=stream, stdout=subprocess.DEVNULL, timeout=180)
    status = commission.strict_json(commission.output("docker", "exec", node, "crictl", "inspecti", image))["status"]
    require(image in status["repoDigests"], "write harness image mismatch")


def resources(worker, image, pin):
    require(write_image.DIGEST.fullmatch(image.removeprefix(write_image.IMAGE + "@"))
            and image.startswith(write_image.IMAGE + "@") and commission.HEX64.fullmatch(pin),
            "unbound write harness")
    namespace = {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": NAMESPACE, "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}}
    policy = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
              "metadata": {"name": "no-network", "namespace": NAMESPACE},
              "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": []}}
    container = {
        "name": "pilot", "image": image, "imagePullPolicy": "Never", "command": ["/probe/harness"],
        "args": ["--exact", "--ignored", "--test-threads=2", "--color", "never", CASE],
        "env": [{"name": "TATARUS_CONNECTOR_BIN", "value": "/usr/local/bin/tatarus-connector"},
                {"name": "TATARUS_CONNECTOR_SHA256", "value": pin},
                {"name": "TATARUS_ENVOY_BIN", "value": "/probe/envoy"}],
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]}},
        "resources": {"requests": {"memory": "384Mi", "cpu": "250m"},
                      "limits": {"memory": "1536Mi", "cpu": "2"}},
        "volumeMounts": [{"name": "scratch", "mountPath": "/tmp"}],
    }
    spec = {
        "nodeSelector": {"kubernetes.io/hostname": worker},
        "automountServiceAccountToken": False, "enableServiceLinks": False,
        "restartPolicy": "Never", "activeDeadlineSeconds": 120, "terminationGracePeriodSeconds": 2,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                            "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [container], "volumes": [{"name": "scratch", "emptyDir": {"sizeLimit": "512Mi"}}],
    }
    return namespace, policy, {"apiVersion": "v1", "kind": "Pod",
                               "metadata": {"name": POD, "namespace": NAMESPACE}, "spec": spec}


def check_success(live, uid, worker, requested, log):
    metadata, spec, status = live["metadata"], live["spec"], live["status"]
    expected = requested["spec"]["containers"][0]
    (container,) = spec["containers"]
    (observed,) = status["containerStatuses"]
    require(all(spec["securityContext"].get(key) == value
                for key, value in requested["spec"]["securityContext"].items())
            and container["securityContext"] == expected["securityContext"]
            and container["volumeMounts"] == expected["volumeMounts"] and not container.get("envFrom")
            and not any(container.get(key) for key in ("ports", "lifecycle", "livenessProbe",
                                                       "readinessProbe", "startupProbe", "volumeDevices"))
            and metadata["uid"] == uid and metadata["namespace"] == NAMESPACE and metadata["name"] == POD
            and not metadata.get("deletionTimestamp") and status["phase"] == "Succeeded"
            and spec["nodeName"] == worker and spec["restartPolicy"] == "Never"
            and spec["automountServiceAccountToken"] is False and spec["enableServiceLinks"] is False
            and not spec.get("initContainers")
            and not spec.get("ephemeralContainers") and spec["volumes"] == requested["spec"]["volumes"]
            and all(not spec.get(key) for key in ("hostPID", "hostIPC", "hostNetwork"))
            and all(container[k] == expected[k] for k in ("args", "command", "env", "name", "image", "imagePullPolicy"))
            and observed["name"] == "pilot"
            and "@" in observed["imageID"]
            and observed["imageID"].rsplit("@", 1)[1] == expected["image"].rsplit("@", 1)[1]
            and type(observed["restartCount"]) is int and observed["restartCount"] == 0
            and type(observed["state"]["terminated"]["exitCode"]) is int
            and observed["state"]["terminated"]["exitCode"] == 0, "pilot Pod differed or restarted")
    lines = log.split(b"\n")
    require(len(log) <= LIMIT and lines.count(b"running 1 test") == 1
            and lines.count(f"test {CASE} ... ok".encode("ascii")) == 1
            and len([s for s in lines if s.startswith(b"test result:")]) == 1
            and any(re.fullmatch(rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+\.[0-9]+s", s) for s in lines),
            "missing exact approved write result")


def run(kube, fixture, archive, base, envoy, review):
    """Create resources only on the disposable cluster and after the prior reviews."""
    require(review is not None and [r["claim"] for r in review.reports] == ["RC-2", "RC-3"]
            and review.publication and review.publication["claim"] == "RC-8"
            and review.publication["accepted"] is False and review.publication["scope"] == "rehearsal"
            and review.build["service_image"] == base, "missing preceding deployment checks")
    client = _context(kube, fixture)
    cluster = client[4].removeprefix("kind-")
    worker = cluster + "-worker"
    nodes = commission.output("kind", "get", "nodes", "--name", cluster).decode().split()
    require(re.fullmatch("tg-read-[0-9a-f]{16}", cluster) and worker in nodes and len(nodes) == 3,
            "wrong pilot cluster")
    connector_pin = review.deployment.programs["tatarus-connector"]
    destination = fixture.parent / "pilot.tar"
    try:
        image = write_image.build(archive, base, harness(), envoy, destination)
        install(worker, image["image"], destination)
    finally:
        destination.unlink(missing_ok=True)
    objects = resources(worker, image["image"], connector_pin)
    uid = None
    for obj in objects:
        created = commission.strict_json(commission.output(
            *client, "create", "-f", "-", "-o", "json", input=json.dumps(obj).encode()))
        if obj["kind"] == "Namespace":
            labels = created["metadata"].get("labels") or {}
            require(labels.get("pod-security.kubernetes.io/enforce") == "restricted",
                    "pilot namespace lacks restricted Pod Security enforcement")
        elif obj["kind"] == "Pod":
            uid = created["metadata"]["uid"]
        elif obj["kind"] == "NetworkPolicy":
            policy = created["spec"]
            require(policy["podSelector"] == {} and set(policy["policyTypes"]) == {"Ingress", "Egress"}
                    and not policy.get("ingress") and not policy.get("egress"), "pilot network policy changed")
    require(isinstance(uid, str) and uid, "missing pilot identity")
    command = [*client, "--namespace", NAMESPACE]
    deadline = time.monotonic() + 145
    get_pod = [*command, "get", "pod", POD, "-o", "json"]
    while time.monotonic() < deadline:
        live = commission.strict_json(commission.output(*get_pod))
        require(live["metadata"]["uid"] == uid, "pilot replaced")
        phase = live["status"].get("phase")
        if phase == "Succeeded":
            break
        require(phase != "Failed", "deployed write rehearsal failed")
        time.sleep(1)
    else:
        raise RuntimeError("deployed write rehearsal timed out")
    code, output = commission.bounded_output([*command, "logs", POD, "-c", "pilot", "--tail=-1"], LIMIT, 30)
    require(type(code) is int and code == 0, "write rehearsal log missing")
    # kubectl logs addresses a name. Bracket it with reads of the same Pod
    # identity and verify the terminal status after collecting the output.
    final = commission.strict_json(commission.output(*get_pod))
    check_success(final, uid, worker, objects[-1], output)
    return {"schema": "tatarus.write-pilot.v1", "candidate": review.candidate,
            "scope": "isolated-engineering-pod", "approval": "simulated-webauthn",
            "base_image": base, "connector_sha256": connector_pin, "pilot": image, "test": CASE,
            "output_sha256": hashlib.sha256(output).hexdigest(), "success": True, "release_authorized": False}
