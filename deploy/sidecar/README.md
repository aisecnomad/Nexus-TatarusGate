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
