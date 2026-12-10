"""Check admitted server objects and exercise Pod Security in a disposable kind cluster."""

import copy
import json
import subprocess
import sys

NAMESPACE = "tatarus-sidecar-pilot"


def check(kubeconfig, context):
    if not context.startswith("kind-tatarus-sidecar-"):
        raise ValueError("expected a dedicated kind context")
    kubectl = ["kubectl", "--kubeconfig", kubeconfig, "--context", context, "--request-timeout=20s"]

    def get(*args):
        proc = subprocess.run([*kubectl, "get", *args, "-o", "json"], capture_output=True, check=True)
        return json.loads(proc.stdout)

    policy = get("-n", NAMESPACE, "networkpolicy", "enforcement-point-only")["spec"]
    expected_destination = {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "tatarus-egress"}},
        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "tatarus-egress"}},
    }
    expected_rule = {"to": [expected_destination], "ports": [{"protocol": "TCP", "port": 8443}]}
    if policy != {"podSelector": {}, "policyTypes": ["Egress"], "egress": [expected_rule]}:
        raise RuntimeError("unexpected stored egress policy")
    if len(get("-n", NAMESPACE, "networkpolicy")["items"]) != 1:
        raise RuntimeError("unexpected additional network policy")

    container = {
        "name": "agent", "image": "registry.k8s.io/pause:3.10",
        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
    }
    base = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "admission-probe"},
            "spec": {"automountServiceAccountToken": False,
                     "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [container]}}

    def submit(pod, should_pass):
        result = subprocess.run([*kubectl, "create", "-n", NAMESPACE, "--dry-run=server", "-f", "-"],
                                input=json.dumps(pod), text=True, capture_output=True)
        if should_pass:
            result.check_returncode()
        elif result.returncode == 0 or "violates PodSecurity" not in result.stderr:
            raise RuntimeError("expected a Pod Security admission refusal: " + result.stderr[:512])

    submit(base, True)
    for field, value in (
        ("hostNetwork", True),
        ("volumes", [{"name": "host", "hostPath": {"path": "/var/empty"}}]),
    ):
        probe = copy.deepcopy(base)
        probe["spec"][field] = value
        submit(probe, False)
    # Kubernetes schema validation rejects privileged=true with escalation disabled.
    # Submit a valid pod so the test exercises the namespace admission rule.
    for fields in ({"privileged": True, "allowPrivilegeEscalation": True}, {"capabilities": {"drop": ["ALL"], "add": ["NET_ADMIN"]}},
                   {"capabilities": {"drop": ["ALL"], "add": ["NET_RAW"]}}):
        probe = copy.deepcopy(base)
        probe["spec"]["containers"][0]["securityContext"].update(fields)
        submit(probe, False)
    if get("-n", NAMESPACE, "pods")["items"]:
        raise RuntimeError("the admission-only drill must leave the namespace empty")
    print("Restricted pod admitted in dry run; all five disallowed configurations refused; zero pods persisted.")


if __name__ == "__main__":
    check(*sys.argv[1:])
