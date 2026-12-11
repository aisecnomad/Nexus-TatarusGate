# Sidecar pilot namespace

This baseline uses the Kubernetes v1.37 restricted Pod Security Standard and
selects every pod for egress isolation. Its sole egress rule permits TCP 8443
to the enforcement-point pods in the administrator-owned `tatarus-egress`
namespace. The namespace and pod selectors are in the same peer. DNS has no
egress exception, so provision the enforcement-point address explicitly.
Identify and authorize the destination by mTLS at the application layer.
Kubernetes permits traffic to a pod's local node even when a NetworkPolicy
isolates the pod. Node-local listeners and metadata endpoints require controls
and verification on the target platform.

Install into a fresh, empty pilot namespace. Keep workload creation disabled
until both creates succeed and the CNI has demonstrated packet enforcement.
Use an operator-controlled kubeconfig with an explicitly selected context.

```sh
kubectl --context "$PILOT_CONTEXT" create -f deploy/sidecar/namespace.yaml &&
kubectl --context "$PILOT_CONTEXT" create -f deploy/sidecar/egress.yaml
```

Reserve namespace administration, network policy and the enforcement-point
workload labels for administrators. Kubernetes combines egress permissions
across matching policies. Before rollback, stop admission of new workloads
and drain running workloads. Removing the last isolating policy can restore
unrestricted pod egress.

Verified CI runs the admission and traffic rehearsal on a fresh kind cluster. It checks a permitted
pod and five refused configurations through the API server, confirms the stored
policy, and checks that the dry runs created zero pods. The traffic rehearsal
uses disposable non-root pods and the cluster's kindnet CNI. It tests both
IPv4 pod addresses and Service cluster IPs. For each it checks one permitted
connection and three denials (wrong port, pod label or namespace). A control
pod connects to the same destination before and after each test. The job logs
the CNI image. IPv6 and production CNI configurations need their own evidence.
Also record
destination mTLS checks, sidecar-only identity and sockets, separate OS users,
redirection before startup, and traffic observed at the enforcement point.
Until that evidence exists the sidecar remains cooperative.

[Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/) ·
[Network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## Same-pod identity pilot

An administrator can opt a fresh Linux namespace into a second admission rule.
It admits direct Pods from the namespace's `tatarus-sidecar-publisher` service
account. Each Pod has exactly two confined containers. The agent runs as UID
and GID 20001 and mounts no volumes. The sidecar runs as UID and GID 20002
and exclusively mounts a projected service-account token and a memory-backed
directory for a local filesystem Unix socket. The projection requests a
600-second token for audience `tatarus-sidecar-pilot`. The recipient must
verify issuer, audience, expiration and workload identity.

The publisher is a privileged workload author. It must construct the sidecar
from an operator-approved immutable image, command and configuration. Reserve
publisher credentials, publisher impersonation, TokenRequest privileges and
sidecar exec/attach access for trusted operators. Give the workload account no
Kubernetes API privileges. Restrict node access and administration of the
namespace, RBAC, policy and binding. Ordinary Deployment and Job controllers
use their own identities and cannot publish Pods in this pilot.

Install the cluster-scoped policy and binding once using an administrator
context. In a fresh Restricted v1.37 namespace, configure and verify the egress
policy first, then create the workload accounts and opt the namespace in. Keep
workload submission closed during installation. An existing Pod keeps its
original mounts and privileges after a namespace label changes.

```sh
set -eu
kubectl --context "$PILOT_CONTEXT" create -f deploy/sidecar/identity/policy.yaml
kubectl --context "$PILOT_CONTEXT" create -f deploy/sidecar/identity/binding.yaml
kubectl --context "$PILOT_CONTEXT" -n "$PILOT_NAMESPACE" create -f deploy/sidecar/identity/accounts.yaml
kubectl --context "$PILOT_CONTEXT" -n "$PILOT_NAMESPACE" create role sidecar-publisher --verb=create --resource=pods
kubectl --context "$PILOT_CONTEXT" -n "$PILOT_NAMESPACE" create rolebinding sidecar-publisher \
  --role=sidecar-publisher --serviceaccount="$PILOT_NAMESPACE:tatarus-sidecar-publisher"
kubectl --context "$PILOT_CONTEXT" label namespace "$PILOT_NAMESPACE" tatarusgate.dev/sidecar-identity=enforced
```

Before opening admission, check policy type warnings and submit a compliant
server dry-run as the publisher. Repeat with an agent-side identity mount and
verify that the API returns the policy's mount refusal. Roll back by stopping
workload submissions and draining the namespace before changing its opt-in
label. Removing the cluster-wide binding affects every opted-in namespace.

Verified CI checks policy activation, publisher identity, token automounting,
UID/GID separation, mount aliases, extra containers and a live ephemeral
container update. It opens the token and exchanges a byte over the test socket
inside the sidecar. Inside the agent it verifies the absence of both paths and
of the default token, separate PID namespaces and failed UID/GID changes. No
token bytes are emitted. The test creates its own network-isolated namespace
and synthetic socket server. SPIFFE issuance and mTLS, connection redirection,
host-node traffic and supported production CNIs require deployment evidence.

[Admission policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/) ·
[Security context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) ·
[Projected volumes](https://kubernetes.io/docs/concepts/storage/projected-volumes/)
