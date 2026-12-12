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

## The sidecar process

`tatarus-sidecar` (crate `crates/tatarus-sidecar`) is the data plane of the
boundary sidecar: an explicit forward proxy that the agent container is
pointed at, the generator of the nftables ruleset that makes it the agent's
only way out, and the runtime check of the three boundary conditions. One
JSON configuration file drives all three subcommands; `pod-with-sidecar.yaml`
carries a sample in its ConfigMap.

The sample illustrates a separate deployment design. The Restricted pilot
rejects its root init container and `NET_ADMIN`. The identity policy also
prohibits init containers and the sample's mounts, and the egress policy
excludes DNS and TCP 443. Keep the pilot controls intact. The sample still
needs an operator-approved network setup, admission checks, immutable images,
a credential provider and an Engine. The sidecar creates its own private
directory, so the network initializer never mounts its credential volume.

**Ports and shapes.** The proxy listens on `127.0.0.1:15001` (`listen_port`)
and on nothing else: the Pod's containers share one network namespace, so
loopback is reachable from the agent and from no other Pod. The agent's
`HTTPS_PROXY` and `HTTP_PROXY` name it. It serves HTTP/1.1 `CONNECT host:port`
(a TLS tunnel; the agent's TLS is never terminated) and plain requests to an
absolute `http://` URI. Hosts are DNS names only, at most 253 bytes, lowercase
DNS characters. Plain HTTP defaults to port 80. An IP literal, a `CONNECT`
without a port or with a body, an invalid port or an oversized head is
refused with `400`. A `Transfer-Encoding` header returns `411`, an oversized
body `413` and a head timeout `408`. All stop before the Engine is asked.
Plain requests are rebuilt from their parsed parts. `Proxy-Authorization`, `Proxy-Connection`,
every hop-by-hop header and anything named in `Connection` is removed, `Host`
is taken from the URI, and no byte the parser did not understand reaches the
destination.

**Decision.** Each connection stops at the first refusal. The compiled
allowlist (`rules`: exact domain and port) is checked first; a destination
outside it is `403` and the Engine is not asked. The Engine is then asked over
its Unix socket (`engine_socket`, `POST /v1/egress/authorize`, JSON
`{"v":1,"host","port","kind","method","agent_uid"}`; answer
`{"v":1,"decision":"allow"}` or `{"v":1,"decision":"deny","reason":"..."}`),
with the kernel's peer credentials checked against `engine_uid` before the
request is written. `deny` is `403`. An unreachable socket, the wrong peer
user, a late answer, a non-`200` status or a body that is not a decision is
`503`. Nothing is connected in either case, and the two are never confused:
`403` is policy, `503` is an outage. Only after `allow` is the name resolved,
and an address in loopback, private, link-local, shared, multicast,
unspecified or documentation space is refused with `403` unless the rule
carries `"internal": true`, so a name whose records the destination's owner
controls cannot aim the sidecar at the Pod network or the node. Connections
are capped (`limits.max_connections`, default 256) with `503` for the next one,
and each has a lifetime and an idle limit.

**Open streams.** The proxy repeats the original Engine request every minute
for both tunnels and plain HTTP streams (`limits.reauthorize_interval_ms`,
default and maximum 60000, minimum 1000). Each interval starts when the proxy asks.
The initial decision, DNS lookup and connection setup all consume time from
the first interval. If a check is due when setup finishes, the proxy waits
for it before sending a tunnel's `200` or forwarding any request bytes.
At this point a refusal returns `403` and an outage returns `503`.

During relay a denial closes both sockets without adding an HTTP status.
The record ends in `reauthorization_denied`. An error or an answer at or
after the deadline closes the stream with `reauthorization_unavailable`.
Each check has its own `limits.authority_timeout_ms` (default 2000). Checks
on one stream run serially. If a reply takes the entire interval, the proxy
waits one millisecond before asking again. It skips missed checks.

The record's `reauthorizations` field counts completed checks after the
initial decision, including a check that cut the stream. It excludes a
check still pending when the connection ended. The proxy relays without
parsing between checks. The ruleset governs the agent's own sockets.

Every connection ends in one record through the recorder, including an
`interrupted` outcome when the shutdown grace period expires. The binary writes
one JSON line to stdout with the parsed destination and request kind when
available, the outcome, proxy status, byte counts and the number of questions
put to the Engine after the first. It omits request headers, bodies, paths and
free-form reasons, and that includes the reason and detail of the two new
outcomes. Restrict access to these logs and monitor stderr for write failures.
They are operational logs, with no durability guarantee.

**Ruleset generation.** `tatarus-sidecar ruleset --config sidecar.json`
prints a deterministic `nft -f` ruleset and its SHA-256 on stderr. The chain
hooks `output` with policy `drop`: the agent's uid may reach
`127.0.0.1:<listen_port>` over `lo` and nothing else, DNS included, and every
other packet it sends is dropped before any connection-tracking rule is
reached, so a connection that something outside opens to the agent cannot be
used to send data back out past the proxy; established and related traffic is
then accepted; the sidecar's uid may send DNS and open TCP
connections to the ports the allowlist names (a rule without a port opens
every TCP port for the sidecar's uid, and the rendering says so); everything
else is dropped. The same rules in any order give the same text and digest.
The init container in the sample applies it with `NET_ADMIN` before the agent
starts and leaves the applied text on a shared volume.

**Boundary check.** `tatarus-sidecar check-boundary --config sidecar.json`
runs the three checks and exits non-zero if any fails; `serve` runs the same
checks and refuses to start on a failure. Separate identity: the process runs
as `sidecar_uid` and that uid is not `agent_uid`. Exclusive credentials: the
configuration claims it and `credential_dir` is a directory of mode `0700`
owned by `sidecar_uid`. Network isolation: `ruleset_path` is a regular file of
at most 1 MiB whose SHA-256 equals the digest of the ruleset this
configuration renders.

**Honest limits.** The proxy is user space. It decides and relays; it stops
nothing by itself. What stops the agent from opening its own sockets is the
nftables ruleset in the kernel, applied by the init container, and the sidecar
cannot verify that it was applied or is still in force: it runs without
`NET_ADMIN`, cannot read netfilter state, and checks only that the file the
init container left has the expected digest. The evidence that the rules are
in force is the init container's exit status and the admission policy that
keeps `NET_ADMIN` and `NET_RAW` out of the agent container. The identity check
is a uid comparison: whether the agent can become that uid is a property of
the Pod that must be independently enforced by admission. The process
cannot see this property. The proxy also cannot verify a workload identity
inside a TLS tunnel. The credential check sees a single directory. Other
copies require separate checks. The agent's uid is configuration, not a kernel fact: a TCP
connection on loopback carries no peer credentials. Plain `http://` requests
with `Transfer-Encoding` are refused rather than relayed, and the destination's
response is relayed unparsed. The CNI matrix for production clusters, the
Workload API delivery of the sidecar's SVID, the devcontainer proxy for coding
agents, and the writer of the state document that the Engine's egress
service reads remain open. `tatarus-engined` serves the egress endpoint, and
[its how-to](../../docs/how-to/run-the-egress-authority.md) says what a writer
must do. Until a deployment records these, the sidecar is cooperative.
