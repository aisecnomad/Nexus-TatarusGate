# TatarusGate engineering chart

This chart packages the **read-only standalone services** of Pre-Release 1a. It
uses stock Envoy, one trust domain, the first-party record connector and durable
state. It does not qualify Release 1a, enable approved writes, create production
identities, sign policy, or certify the cluster's network/storage controls.
Use the [installation guide](../../docs/how-to/install-pre-release-1a.md) and
[Release 1a contract](../../docs/release-contract.md) together with this reference.

## Topology and prerequisites

Seven singleton StatefulSets run Envoy plus the processor, the connector plus a
separate-UID Unix-socket backend, Token Service, revocation authority, and three
independently identified WAL replicas. The processor requires two WAL
acknowledgements. Configure the Token Service's signed inputs and JSON config for
the same replicas and quorum. Three pods alone do not prove independent failure
domains or availability. Fixed Linux amd64 node selectors match the distributed binaries.
No autoscaling is provided: in-memory runtime state and
single-writer stores must not be replicated by increasing a replica count.

Provide Kubernetes 1.31 or newer with Linux amd64 worker nodes, a CNI that enforces NetworkPolicy, a CSI driver
supporting the selected access mode, a dedicated enforcement namespace and a
separate existing agent namespace. The default access mode is
`ReadWriteOncePod`. Use `ReadWriteOnce` only after verifying single-writer fencing
on that storage. The account installing the chart needs permission to install
its agent egress policy in the agent namespace; runtime service accounts receive
no API permissions or API token. Apply Restricted Pod Security admission to both
namespaces. The chart never creates host mounts, privileged pods, external
Services or an Envoy admin listener.

Every image is required as `repository` and `digest: sha256:<64 lowercase hex>`;
mutable tags and missing pins are refused. Use the actual candidate image digests
from the distribution record. `tools/helm/render-values.yaml` is a **render-only
fixture** with nonexistent image names and sample pins. It must not be used as a
deployment configuration. Signed inputs are required in both modes.

The default processor requires `security-adapters.json` in the gateway Secret.
Supply a private file with the OPA, relationship, receipt spool and Vault
settings. The chart does not deploy these dependencies. Provision the OPA
socket, the [ledger receiver socket](../../docs/how-to/receipt-ledger-socket.md)
and separately reviewed network policies before activation. Supply both sockets
in the processor container through a deployment-specific volume overlay.
Keep them out of Envoy and verify the peer UIDs. Only the disposable fixture explicitly sets
`gateway.evaluationAdapters: true` to run without those adapters. That rehearsal
cannot establish adapter coverage or production readiness.

The chart denies egress for every pod in the dedicated agent namespace, then
allows the configured agent selector to reach only the gateway and designated
cluster DNS; gateway egress reaches only Token Service, connector, revocation,
WAL and DNS. The connector reaches Token Service only to refresh its verified working-key
certificates (and designated DNS); it reaches the backend over a private Unix
socket. WAL and revocation accept only their designated readers.
Other policies in the namespace are additive and can widen these permissions;
review the complete policy set and test actual traffic with the installed CNI.
DNS is an explicit exception, not a claim of general DNS exfiltration prevention.

## Enrolled Secrets and paths

Create Secrets out of band. Do not put private keys, credentials, signed task
proofs or Secret manifests in Helm values, command history or source control.
The chart creates no Secret. Source projections are declared mode `0400`.
On a read-only mount, the pod `fsGroup` may widen that projection to
group-read for the non-root initializer only. Runtime containers do not
mount those projections. They receive copies owned by their own UID with
mode `0400` under a `0700` private directory in memory. Public inputs
receive the same restrictive mode. Only the connector and backend receive
the backend credential, in separately owned files.

The standard TLS keys in the table mean `certificate-chain.pem`,
`private-key.pem` and `trust-bundle.pem`. PEM certificates must carry the correct
SPIFFE identity and pod binding. Bindings in gateway/token audit chains must
match their SVIDs. The chart does not claim that a static Secret establishes the
actual Kubernetes pod UID; enrollment and any pod replacement require a trusted
operator to establish that binding. Retain stable writer keys and the necessary
prior certificates for durable outcome recovery.

| Value | Required Secret keys | Runtime directory |
| --- | --- | --- |
| `gateway.existingSecret` | Listener TLS keys; `trust-roots.json`, `registry.dsse`, `working-certificates.json`, `policy.dsse`, `revocation-entry.pub`, `revocation-freshness.pub`, `node.key`, `node-chain.json` | `/etc/tatarusgate/gateway` |
| `gateway.envoyIdentitySecret` | Envoy edge TLS keys. Not the processor listener key and not the sender key | `/etc/tatarusgate/envoy` |
| `gateway.senderIdentitySecret` | Sender TLS keys only. A different key pair and SPIFFE ID from the processor listener | `/etc/tatarusgate/gateway-sender` for the processor, and `/etc/tatarusgate/envoy/sender` for Envoy |
| `connector.existingSecret` | TLS keys; `trust-roots.json`, `entry-catalog.dsse`, `decision-versions.json`, `working-certificates.json` | `/etc/tatarusgate/connector` |
| `connector.backendCredentialSecret` | `credential` | Private copies named `backend-credential` in connector/backend directories |
| `connector.backendSeedSecret` | `records.json` | Bootstrap Job only; never mounted into the gateway |
| `tokend.existingSecret` | TLS keys; `config.json`, `trust-roots.json`, `entry-catalog.dsse`, `node.key`, `node-chain.json`, `revocation-entry.pub`, `revocation-freshness.pub` | `/etc/tatarusgate/tokend` |
| `tokend.keyStoreSecret` | Every flat file of an existing `SoftwareKeyStore`, including `manifest.json` and its pinned key files | `/etc/tatarusgate/tokend/key-store` |
| `revocation.existingSecret` | TLS keys; `config.json`, `trust-roots.json`, `reader-policy.dsse`, `entry.key`, `freshness.key` | `/etc/tatarusgate/revocation` |
| `wal.replicas[N].existingSecret` | TLS keys; `config.json`, `trust-roots.json`, `access.dsse` | `/etc/tatarusgate/wal-N` |

The processor listener certificate stays in the processor container. Envoy's
connector-facing client certificate is the sender identity, and the processor
presents that same sender certificate when it exchanges a token. The entry
catalog must list `trust.sender` as a forwarding gateway and must not list
the processor listener identity for that role. The sender identity is also
not a WAL writer. `trust.sender`, `trust.gateway` and `trust.envoy` are three
SPIFFE IDs, and the three gateway Secrets are three different objects.

Gateway `node.key` and revocation signing keys are raw 32-byte Ed25519 seeds;
Token Service's WAL `node.key` is PKCS#8. Revocation entry and freshness keys must
be distinct. The keystore is the software/evaluation custody implementation; the
chart does not convert it into HSM custody. Never supply an unrelated key store
because its file layout happens to match.

Use the documented, strictly parsed service configurations:

- [Token Service configuration](../../docs/how-to/run-the-token-service.md):
  `bind` is `0.0.0.0:8443`; PEM identity/input paths use the table above;
  `state_dir` is `/var/lib/tatarusgate/tokend/state`; `key_store` uses the table.
  Configure `intent_feed` with the signed gateway writer grant, not just
  `receipt_wal`. Without the intent feed an operation exchange fails closed.
- [WAL replica configuration](../../docs/how-to/run-a-wal-replica.md): each replica
  binds `0.0.0.0:7000`; `state_dir` and `log_dir` are separate directories at
  `/var/lib/tatarusgate/wal-N/state` and `/var/lib/tatarusgate/wal-N/log`.
  `access` points at `access.dsse`. Each replica needs a distinct Secret, identity
  and PVC. Its signed access document names the exact deployment and readers.
  Set `wal.accessVersion` to its quoted positive decimal version and
  `wal.accessSha256` to the 64 lowercase hex characters of its verified payload
  digest. Use `SignedAccess::load` and `digest()` when deriving the pins. Hashing
  the DSSE envelope file gives a different digest. All replicas must share
  the reviewed policy for the gateway to count their acknowledgements.
- Revocation `config.json` is the `tatarusctl serve --network-config` format:
  `bind: "0.0.0.0:7100"`, PEM `identity`, `trust_roots`,
  `trust_roots_sha256` and `reader_policy`, with paths from the table.
  The signed reader policy must name this cluster and the gateway/Token Service.
  Its journal is `/var/lib/tatarusgate/revocation/journal.jsonl`, and its local
  operator socket/version state is under `/var/lib/tatarusgate/revocation/operator`.

For release name `r1a`, service DNS names within the enforcement namespace are
`r1a-tokend:8443`, `r1a-revocation:7100`, `r1a-connector:8443` and
`r1a-wal-0:7000` through `r1a-wal-2:7000`. The signed Registry inventory endpoint,
entry catalog and Token Service JSON must use these addresses and the identities
pinned in `trust`/`wal.replicas`. `gateway.route` is the Registry route ID
(for example `records-v1`), not the connector resource URI. Very long Helm release names are shortened with
a hash; inspect rendered Service names before signing configuration.

The shellless runtime images use a separately pinned Alpine 3.25.0 image only
for nonroot file preparation; binary verification/bootstrap runs in the matching
service image. The helper digest is recorded in `values.yaml`.

All service configuration and identity files are staged at pod startup. Updating
a Secret does **not** update that private copy. Renew identities before expiry
using a coordinated restart and, if the pod UID changes, reenrollment. Existing
binary reload support alone does not provide a Kubernetes certificate rotation
controller. The service fails closed if its identity or inputs expire. The chart
enables native authenticated working-certificate refresh for both processor and
connector; these Token Service signing certificates are separate from workload
SVID rotation.

## Explicit initial bootstrap and activation

The default `suspend: true` keeps all service replica counts at zero. For a
**new, never initialized** installation, provide enrolled inputs and image pins,
then explicitly enable bootstrap:

```sh
helm upgrade --install r1a ./charts/tatarusgate \
  --namespace tatarus-system --values deployment-values.yaml \
  --set suspend=true --set bootstrap.enabled=true
kubectl -n tatarus-system wait --for=condition=complete --timeout=120s \
  job/r1a-bootstrap-connector job/r1a-bootstrap-revocation
helm upgrade r1a ./charts/tatarusgate \
  --namespace tatarus-system --values deployment-values.yaml \
  --set bootstrap.enabled=false --set suspend=false
```

The backend bootstrap command seeds only a new state directory; the revocation
command creates only a new journal. Both refuse an existing store. Normal backend
startup verifies the durable snapshot with `backend-init` **without** a seed.
There is no automatic seed-on-missing-state behavior, including after volume loss.
Bootstrap is rejected unless all workloads are suspended. The bootstrap Jobs are
ordinary, single-attempt Jobs, not hooks that silently run again at upgrades.

The seven PVCs carry `helm.sh/resource-policy: keep`. Retaining a PVC does not
protect against an operator deleting or rolling back its contents. Keep backups,
independent checkpoints and writer identity material outside the deployment's
administrative boundary. Do not initialize an empty replacement volume and
resume an old identity: that would erase replay, consumed-approval or revocation
history. Follow the recovery runbooks and reconcile first.

The pod's `fsGroup` gives the nonroot initializer access to a new volume root;
`fsGroupChangePolicy: OnRootMismatch` avoids recurring recursive permission
changes on conforming drivers. Each initializer explicitly restores `0700` on
its service-owned **child** state directory. Runtime configuration points to
that child, never the group-writable volume root. Verify the CSI driver's actual
behavior; services refuse inappropriate state permissions. The backend uses UID
65533; other services use 65532. GID 2000 permits only the connector to traverse
its separately owned socket directory and use the `0660` socket. The connector
container does not mount the backend's durable data volume.

TCP probes establish only that startup completed far enough to bind a listener.
They do not certify verified heartbeats, signed policy semantics, WAL quorum or a
successful governed request. No unauthenticated health endpoint is introduced.
Run an authenticated `tools/call`, no-bypass probes, storage restart and outcome
recovery checks before accepting traffic. The installation guide describes the
remaining evidence, including the full RC-6 observation window.

## Trusted root-mint callers

To let an enrolled edge initiator obtain roots over its ordinary cluster route,
set `network.tokenInitiator.enabled=true` and provide its trusted namespace and
nonempty pod selector. The model-agent namespace is refused for this selector.
This grants network ingress to Token Service port 8443 only; the signed entry
catalog and mutual TLS still decide which endpoints and authority the initiator
may use. Supply the initiator namespace's matching egress policy independently.
The default is closed. Administrative port-forwarding in the disposable fixture
is explicitly test access, not a deployed edge-identity or user-session integration.

## Independent reconciliation and proof replay

Enable `network.auditReader` only with a separate namespace and a nonempty pod
selector. It grants that selector ingress to WAL port 7000 only. The independent
reader still needs its own SVID, a signed `WalAccess.readers` grant, its own
namespace egress policy and an independently retained checkpoint. The chart
neither creates nor stores its credentials or checkpoint witness.

`network.postgres` similarly enables narrowly selected egress from Token Service
to an existing PostgreSQL writer. It does not create a database, change the
Token Service replay mode, or qualify database durability. Configure and test
[durable proof replay](../../docs/how-to/token-proof-replay.md) separately before
using proof-bearing exchanges. Both optional network paths default off.

## Sender identity and WAL access

The processor validates the dedicated forwarding certificate against
`trust.sender`. Use the same SPIFFE ID in the signed entry catalog. The
`--sender-certificate-chain` and `--sender-private-key` flags are aliases for
the Envoy client certificate and key options. The listener key stays private.

Set `wal.accessVersion` and `wal.accessSha256` from the verified access
payload on all three replicas. Drain the gateway before rotating these pins.
The [WAL runbook](../../docs/how-to/run-a-wal-replica.md#change-the-grants)
explains the restart order.

## Verification

```sh
helm lint charts/tatarusgate -f tools/helm/render-values.yaml
python3 tools/helm/test_chart.py --helm /path/to/helm
helm package charts/tatarusgate --destination ./artifacts
```

The render tests check schema refusal, Secret boundaries, UID separation,
retained state, explicit bootstrap, fail-closed Envoy settings and the additive
NetworkPolicy connectivity matrix. These checks complement, and cannot replace,
a real cluster installation with the exact images, signed inputs and CNI.
