"""Exercise the pilot's egress allowlist in the dedicated disposable kind rehearsal."""

import ipaddress
import json
import subprocess
import sys

PILOT = "tatarus-sidecar-pilot"
EGRESS = "tatarus-egress"
CONTROL = "tatarus-sidecar-control"
IMAGE = "docker.io/library/python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"

SERVER = """
import socketserver
import threading
class Reply(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"pilot-test")
servers = [socketserver.TCPServer(("0.0.0.0", port), Reply) for port in (8443, 8444)]
threading.Thread(target=servers[1].serve_forever, daemon=True).start()
servers[0].serve_forever()
"""
CLIENT = """
import errno
import socket
import sys
host, port, expected = sys.argv[1:]
try:
    sock = socket.create_connection((host, int(port)), timeout=2)
except OSError as exc:
    if expected == "deny" and (isinstance(exc, TimeoutError) or exc.errno in
        (errno.EACCES, errno.EPERM, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED)):
        sys.exit(0)
    raise
with sock:
    if expected == "deny":
        sys.exit("a prohibited TCP connection was established")
    with sock.makefile("rb") as stream:
        if stream.read(10) != b"pilot-test":
            sys.exit("unrecognised test responder")
"""


def rehearse(kubeconfig: str, context: str) -> None:
    if not context.startswith("kind-tatarus-sidecar-"):
        raise ValueError("expected a dedicated kind context")
    kubectl = ["kubectl", "--kubeconfig", kubeconfig, "--context", context, "--request-timeout=180s"]

    def run(*args, body=None):
        return subprocess.run([*kubectl, *args], check=True, text=True, input=body,
                              stdout=subprocess.PIPE, timeout=200).stdout

    for namespace in (EGRESS, CONTROL):
        run("create", "namespace", namespace)

    def pod(namespace, name, label, server=False):
        container = {
            "name": "probe", "image": IMAGE, "imagePullPolicy": "IfNotPresent",
            "command": ["python", "-I", "-B", "-c", SERVER if server else "import time; time.sleep(600)"],
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
        }
        if server:
            container["readinessProbe"] = {"tcpSocket": {"port": 8443}, "periodSeconds": 1}
        spec = {"apiVersion": "v1", "kind": "Pod",
                "metadata": {"namespace": namespace, "name": name,
                             "labels": {"app.kubernetes.io/name": label}},
                "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False,
                         "securityContext": {"runAsNonRoot": True, "runAsUser": 65532,
                                             "seccompProfile": {"type": "RuntimeDefault"}},
                         "containers": [container]}}
        run("create", "-f", "-", body=json.dumps(spec))

    # A control pod proves every candidate destination and port actually listens.
    pod(EGRESS, "permitted", "tatarus-egress", True)
    pod(EGRESS, "wrong-label", "other", True)
    pod(CONTROL, "wrong-namespace", "tatarus-egress", True)
    pod(CONTROL, "control", "probe")
    pod(PILOT, "agent", "probe")
    for namespace in (EGRESS, CONTROL, PILOT):
        run("wait", "-n", namespace, "--for=condition=Ready", "pod", "--all", "--timeout=150s")

    def address(namespace, name):
        value = run("get", "pod", "-n", namespace, name, "-o", "jsonpath={.status.podIP}")
        return str(ipaddress.IPv4Address(value))

    def probe(namespace, source, host, port, expected):
        run("exec", "-n", namespace, source, "--", "python", "-I", "-c", CLIENT, host, str(port), expected)

    allowed = address(EGRESS, "permitted")
    checks = [(allowed, 8443, "allow"), (allowed, 8444, "deny"),
              (address(EGRESS, "wrong-label"), 8443, "deny"),
              (address(CONTROL, "wrong-namespace"), 8443, "deny")]
    for host, port, expected in checks:
        probe(CONTROL, "control", host, port, "allow")
        probe(PILOT, "agent", host, port, expected)
        probe(CONTROL, "control", host, port, "allow")
    kindnet = json.loads(run("get", "-n", "kube-system", "daemonset", "kindnet", "-o", "json"))
    print(json.dumps({"cluster": context, "cni_images": [c["image"] for c in kindnet["spec"]["template"]["spec"]["containers"]],
                      "allowed": 1, "denied": 3, "control_connections": 8, "address_family": "IPv4"}))


if __name__ == "__main__":
    rehearse(*sys.argv[1:])
