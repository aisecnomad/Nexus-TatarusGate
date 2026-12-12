"""Verify sidecar identity isolation in a fresh kind cluster, including live processes."""

import copy
import json
import subprocess
import sys
import time
from pathlib import Path

NAMESPACE = "tatarus-identity-pilot"
POLICY = "sidecar-identity.tatarusgate.dev"
PUBLISHER = "tatarus-sidecar-publisher"
WORKLOAD = "tatarus-sidecar-workload"
IMAGE = "docker.io/library/python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
TOKEN = "/run/tatarus/identity/token"
SOCKET = "/run/tatarus/socket/probe.sock"

SERVER = """
import os, socket, sys
os.umask(0o077)
server = socket.socket(socket.AF_UNIX)
server.bind(sys.argv[1])
server.listen(1)
while True:
    client, _ = server.accept()
    with client:
        client.sendall(b'S')
"""
RUNTIME_CHECK = """
import errno, os, socket, sys
role, token, path = sys.argv[1:]
uid = 20001 if role == 'agent' else 20002
assert os.getresuid() == (uid, uid, uid)
assert os.getresgid() == (uid, uid, uid)
assert set(os.getgroups()) <= {uid}
assert not os.path.lexists('/var/run/secrets/kubernetes.io/serviceaccount/token')
if role == 'sidecar':
    with open(token, 'rb') as stream:
        assert stream.read(1)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(3)
        client.connect(path)
        assert client.recv(1) == b'S'
else:
    assert not os.path.lexists(token) and not os.path.lexists(path)
    for change in (os.setgid, os.setuid):
        try:
            change(20002)
        except PermissionError as exc:
            assert exc.errno == errno.EPERM
        else:
            sys.exit('agent acquired the sidecar OS identity')
print(os.readlink('/proc/self/ns/pid'))
"""


def container(name, uid):
    return {"name": name, "image": IMAGE,
            "securityContext": {"runAsUser": uid, "runAsGroup": uid, "runAsNonRoot": True,
                                "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}}}


def probe_pod():
    agent = container("agent", 20001)
    agent["command"] = ["python", "-I", "-B", "-c", "import time; time.sleep(600)"]
    sidecar = container("sidecar", 20002)
    sidecar["command"] = ["python", "-I", "-B", "-c", SERVER, SOCKET]
    sidecar["volumeMounts"] = [
        {"name": "identity", "mountPath": "/run/tatarus/identity", "readOnly": True},
        {"name": "workload-socket", "mountPath": "/run/tatarus/socket"},
    ]
    sidecar["readinessProbe"] = {"exec": {"command": [
        "python", "-I", "-B", "-c", "import stat, os, sys; sys.exit(not stat.S_ISSOCK(os.stat(sys.argv[1]).st_mode))",
        SOCKET]}, "periodSeconds": 2}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "identity-probe"},
            "spec": {"os": {"name": "linux"}, "serviceAccountName": WORKLOAD,
                     "automountServiceAccountToken": False, "restartPolicy": "Never",
                     "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"},
                                         "supplementalGroupsPolicy": "Strict"},
                     "containers": [agent, sidecar], "volumes": [
                         {"name": "identity", "projected": {"sources": [{"serviceAccountToken": {
                             "audience": "tatarus-sidecar-pilot", "expirationSeconds": 600, "path": "token"}}]}},
                         {"name": "workload-socket", "emptyDir": {"medium": "Memory"}},
                     ]}}


def check(kubeconfig, context):
    if not context.startswith("kind-tatarus-sidecar-"):
        raise ValueError("expected a dedicated kind context")
    base = ["kubectl", "--kubeconfig", kubeconfig, "--context", context, "--request-timeout=45s"]
    impersonate = [f"--as=system:serviceaccount:{NAMESPACE}:{PUBLISHER}", "--as-group=system:authenticated"]

    def run(*args, body=None, require=True):
        result = subprocess.run([*base, *args], input=None if body is None else json.dumps(body),
                                text=True, capture_output=True, timeout=90)
        if require and result.returncode:
            raise RuntimeError(result.stderr[:1200])
        return result

    def create(obj, *, publisher=False, dry_run=False, require=True):
        flags = (impersonate if publisher else []) + (["--dry-run=server"] if dry_run else [])
        return run(*flags, "-n", NAMESPACE, "create", "-f", "-", body=obj, require=require)

    def refused(result, message):
        if result.returncode == 0 or POLICY not in result.stderr or message not in result.stderr:
            raise RuntimeError(f"expected {message!r}: {result.stderr[:1000]}")

    manifests = Path(__file__).resolve().parent / "identity"
    for file in ("policy.yaml", "binding.yaml"):
        run("create", "-f", str(manifests / file))
    namespace = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE, "labels": {
        "pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "v1.37"}}}
    run("create", "-f", "-", body=namespace)
    create({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "deny-network"},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}})
    run("-n", NAMESPACE, "create", "-f", str(manifests / "accounts.yaml"))
    # Permit exactly this probe's ephemeral update at RBAC so the policy must refuse it.
    create({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "probe"},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]},
                      {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"],
                       "resourceNames": ["identity-probe"]},
                      {"apiGroups": [""], "resources": ["pods/ephemeralcontainers"], "verbs": ["get", "patch"],
                       "resourceNames": ["identity-probe"]}]})
    run("-n", NAMESPACE, "create", "rolebinding", "probe", "--role=probe", f"--serviceaccount={NAMESPACE}:{PUBLISHER}")
    deadline = time.monotonic() + 45
    while True:
        policy = json.loads(run("get", "validatingadmissionpolicy", POLICY, "-o", "json").stdout)
        status = policy.get("status", {})
        if status.get("observedGeneration") == policy["metadata"]["generation"] and "typeChecking" in status:
            warnings = status["typeChecking"].get("expressionWarnings", [])
            if warnings:
                raise RuntimeError(f"policy type warnings: {warnings}")
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("policy did not finish type checking")
        time.sleep(0.5)

    pod = probe_pod()
    create(pod, dry_run=True)  # Namespace is outside the binding until its administrator opts in.
    run("label", "namespace", NAMESPACE, "tatarusgate.dev/sidecar-identity=enforced")
    deadline = time.monotonic() + 45
    while True:
        result = create(pod, dry_run=True, require=False)
        if result.returncode:
            refused(result, "trusted workload publisher")
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("binding did not take effect")
        time.sleep(0.5)
    create(pod, publisher=True, dry_run=True)

    def negative(path, value, message):
        changed = copy.deepcopy(pod)
        target = changed["spec"]
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        refused(create(changed, publisher=True, dry_run=True, require=False), message)

    mounts = pod["spec"]["containers"][1]["volumeMounts"]
    for mount in mounts:
        negative(["containers", 0, "volumeMounts"], [dict(mount, mountPath="/run/alias")], "reserves both identity mounts")
    for field in ("runAsUser", "runAsGroup"):
        negative(["containers", 0, "securityContext", field], 20002, "confined agent and sidecar")
    for field, value in (("shareProcessNamespace", True), ("automountServiceAccountToken", True),
                         ("serviceAccountName", PUBLISHER)):
        negative([field], value, "isolated Linux namespaces")
    omitted = copy.deepcopy(pod)
    del omitted["spec"]["automountServiceAccountToken"]
    refused(create(omitted, publisher=True, dry_run=True, require=False), "isolated Linux namespaces")
    sources = pod["spec"]["volumes"][0]["projected"]["sources"]
    extra_token = {"serviceAccountToken": {"audience": "different-recipient", "path": "second-token",
                                         "expirationSeconds": 600}}
    negative(["volumes", 0, "projected", "sources"], [*sources, extra_token], "scoped token projection")
    negative(["initContainers"], [container("startup", 20001)], "extra process containers")
    negative(["volumes", 0, "projected", "sources", 0, "serviceAccountToken", "audience"],
             "different-recipient", "scoped token projection")
    if json.loads(run("-n", NAMESPACE, "get", "pods", "-o", "json").stdout)["items"]:
        raise RuntimeError("dry runs persisted a pod")

    create(pod, publisher=True)
    run("-n", NAMESPACE, "wait", "--for=condition=Ready", "pod/identity-probe", "--timeout=70s")
    debug = container("debugger", 20002)
    debug["targetContainerName"] = "sidecar"
    result = run(*impersonate, "-n", NAMESPACE, "patch", "pod", "identity-probe", "--subresource=ephemeralcontainers",
                 "--type=merge", "-p", json.dumps({"spec": {"ephemeralContainers": [debug]}}), require=False)
    refused(result, "extra process containers")
    live = json.loads(run("-n", NAMESPACE, "get", "pod", "identity-probe", "-o", "json").stdout)
    if live["spec"].get("ephemeralContainers"):
        raise RuntimeError("the rejected debug container was persisted")
    namespaces = [run("-n", NAMESPACE, "exec", "identity-probe", "-c", name, "--", "python", "-I", "-B",
                      "-c", RUNTIME_CHECK, name, TOKEN, SOCKET).stdout.strip() for name in ("sidecar", "agent")]
    if not all(ns.startswith("pid:[") for ns in namespaces) or namespaces[0] == namespaces[1]:
        raise RuntimeError("containers did not have separate PID namespaces")
    print("Publisher isolation, protected mount and UID refusals, live token and local socket checks passed.")
    print("Ephemeral update refused and zero debug containers persisted.")


if __name__ == "__main__":
    check(*sys.argv[1:])
