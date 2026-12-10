# Sidecar pilot namespace

This baseline uses the Kubernetes v1.37 restricted Pod Security Standard and
selects every pod for egress isolation. Its sole egress rule permits TCP 8443
to the enforcement-point pods in the administrator-owned `tatarus-egress`
namespace. The namespace and pod selectors are in the same peer. DNS has no
egress exception, so provision the enforcement-point address explicitly.
Identify and authorize the destination by mTLS at the application layer.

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

The admission rehearsal runs on a fresh kind cluster. It checks a permitted
pod and five refused configurations through the API server, confirms the stored
policy, and checks that the dry runs created zero pods. The traffic rehearsal then uses disposable non-root pods and the cluster's
kindnet CNI. It compares eight control connections with one permitted connection
and three denied connections from the pilot (wrong port, pod label or namespace).
It records the CNI image and exercises IPv4 pod IPs. Service VIPs, IPv6 and
production CNI configurations need their own evidence. Also record
destination mTLS checks, sidecar-only identity and sockets, separate OS users,
redirection before startup, and traffic observed at the enforcement point.
Until that evidence exists the sidecar remains cooperative.

[Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/) ·
[Network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
