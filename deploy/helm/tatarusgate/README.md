# TatarusGate engineering chart

Version `0.1.0-pre.1a.1` installs a stock Envoy gateway for one buffered `POST /mcp` route, the external processor, the connector and its record store, the Token Service, three receipt WAL replicas and the revocation authority. The base chart configures a governed read path that requires commissioned identities and admitted callers; the standalone binaries also support the governed read pilot and an opt-in multi-pod write-ceremony profile (`processor.writeAuthority`, `tokend.approvalDesk`, `approvalVerifier.useTokendDesk`). Full multi-pod write qualification still awaits external IdP, notification, and hardware-custody verification. `annotate_record` does not complete on this chart ([known limit QL-19](../../../docs/kernel/known-limits.md#release-artifacts-and-qualification)). [Processor write authority](#processor-write-authority) · [Release 1a contract](../../../docs/release-contract.md) · [Annotation pilot](../../../docs/how-to/qualify-the-read-pilot.md#enroll-the-optional-annotation-task)

## What runs

This chart creates eight single-port ClusterIP Services. Replace `NAME` with the release name. Envoy resolves `NAME-processor:9443` for both gRPC filters and `NAME-connector:8443` for the upstream call. The processor runs in its own Pod.

| Service | Workload and containers | Persistent state |
| --- | --- | --- |
| `NAME-gateway:8443` | Deployment with stock Envoy (UID 10010) listening with mutual TLS. | None. Its staged identities use a memory volume. |
| `NAME-processor:9443` | StatefulSet with the external processor (10011). Armed adapters add same-Pod OPA (10018) and a receipt receiver (10019). | Version guards, accepted policy floor and signed outcome journal under `/var/lib/tatarus/private`. Armed adapters require separately initialized durable accounting. The encrypted receiver uses separate existing data and head claims. |
| `NAME-connector:8443` | StatefulSet with the connector (10012) and backend (10013) sharing only the local socket at `/run/backend/private/records.sock`. The backend owns the socket directory and grants traversal to GID 12000. | The backend alone mounts the volume containing `/var/lib/tatarus/store`. |
| `NAME-tokend:8443` | Token Service StatefulSet (10014). | Version guards and replay state as configured. The software key store is evaluation custody. |
| `NAME-revocation:8443` | Revocation StatefulSet (10015) with an mTLS reader and private operator socket. | `/var/lib/tatarus/private/journal` and the private operator directory. |
| `NAME-wal-0:8443`, `NAME-wal-1:8443`, `NAME-wal-2:8443` | Three StatefulSets, UIDs 10020–10022, each with its own selector, identity and access document. The processor requires two acknowledgements. | Each replica has its own volume. Use separate `/var/lib/tatarus/private/log` and `/var/lib/tatarus/private/guard` directories. |

Envoy uses its listener SVID when contacting the processor. The processor listens with a different key, and only the processor mounts that private key. Envoy's connector-facing TLS connection presents the envoy client certificate. By default (`processor.keylessEgressBinding: false`), the processor mounts that second key to present it to the Token Service so the exchanged token is bound to the certificate Envoy shows the connector. For strict zero-key-sharing isolation between Pods, set `processor.keylessEgressBinding: true` (and enroll both `identities.processor` and `identities.envoyClient` in the Token Service's signed `forwarding_gateways` catalog): the processor then mounts only Envoy's **public** certificate (`tls.crt`, never `tls.key`), authenticates to the Token Service under its own SVID, and asks the Token Service to cryptographically verify and bind child tokens (`cnf`) to Envoy's public certificate. The connector checks that binding. Envoy has no mount for the processor server key, audit key, backend credential, record volume or WAL, so a compromised Envoy cannot impersonate the processor. [Processor binding](../../../crates/tatarus-extproc-server/src/main.rs)

## Security services and durable initialization

Armed processor arguments include `--accounting-dir /var/lib/tatarus/private/accounting`.
The init container restores the directory's private mode but never initializes or
resets the accounting file. Follow the [one-time full-configuration ceremony](../../../docs/how-to/persist-gateway-accounting.md)
before ordinary resume. The deployment collector refuses `--initialize-accounting`
during evidence collection. One persistent local journal does not enable replicas.

Keep one processor StatefulSet at one replica. The processor Service selects
only `NAME-processor-0`. Before staging files, the init container checks the
actual Pod name supplied by Kubernetes against this same name. Scaling to more
ordinals leaves them unable to start the processor. Upgrade the chart and
services image together. An old staging binary rejects the new option. After
an accidental scale-out, restore one replica and confirm that ordinal zero
resumed the original claim and is the only ready endpoint.

This guard does not provide distributed locking or active-active failover.
Restrict changes to workloads, Pod labels, Services, storage and scale
subresources. Do not force-delete the writer or start a parallel release
with the same authority. Fence the old writer before recovering the Pod on
another node. The three WAL members replicate receipts, not session keys,
budgets or behaviour counts.

Only the staging init container mounts the processor, tokend, WAL, revocation, and
receipt-ledger whole state claims. It creates or repairs the owned `private` directory as mode
`0700`; the serving runtime containers mount only that `subPath` directly at
`/var/lib/tatarus/private` (or `/var/lib/tatarus/receipt-ledger/private` for the
standard receipt ledger). The filesystem ancestors of this bind mount come from
the read-only image, rather than the group-writable PVC root that Kubernetes prepares
for `fsGroup`. Existing state stays at the same location on the claim. Staging refuses
a symlink or a private directory owned by another UID; it does not change ownership,
erase state or reset accounting. Correct ownership offline before starting a restored
claim.

`securityAdaptersConfig` adds the local OPA and `tatarusctl receipt-ledger`
containers. To run the encrypted receiver in the same ledger role, also set
`securitySidecars.enabled=true`. Supply `ledgerConfigMap`, `ledgerSecret`,
`ledgerDataClaim` and `ledgerHeadClaim` under `securitySidecars`. The claims
must have independent custody. Leave `existingClaims.receipt-ledger` unset
in this mode. The two journal formats are distinct. Preserve the old writer's
journal and verify continuity before switching modes. The chart performs no
automatic migration. See [receiver commissioning](../../../docs/how-to/run-a-receipt-ledger.md)
for hardware custody, roster, explicit initialization, capacity planning and export.
Review the 3 GiB default memory limit against the configured reservation and
runtime headroom before installation.

The armed processor Pod uses `fsGroup: 12001`. Kubelet's setgid volume roots
let the staged socket directories inherit that shared group. The OPA and
ledger UIDs own their respective socket directories with mode `0710`. The
runtime containers mount only the `private` subpaths. The processor mounts
both read-only and has no access to ledger keys or data. The encrypted ledger
mounts the `private` subpath of each journal claim at
`/var/lib/ledger/data/private` and `/var/lib/ledger/head/private`, owned by
UID `10019` with mode `0700`. Only the init container sees their volume roots.
This layout keeps writable `fsGroup` roots out of the runtime paths checked by
the accounting and receiver guards. Keep the image's `/run` and `/var/lib`
ancestors owned by root with no group/world write permission; unsafe images or
incorrectly provisioned private children fail closed. Pods without security
sidecars retain their existing filesystem group.

Before mounting an existing initialized claim, fence its old writer and have
the storage administrator provision the claim root offline with the planned
filesystem group and setgid/group access, for example GID `12001` and mode
`2770` for a sidecar Pod. This is particularly necessary when enabling sidecars
on a processor previously using `fsGroup: 10011`. Preserve the private children's
documented UIDs, directory modes and original owner-only file modes, including
`0600` journal files. The root must already satisfy `OnRootMismatch` so kubelet
does not recursively change these files on the next mount. Ordinary Pod staging
does not repair journal file modes, change ownership or initialize/reset stores;
altered files must cause startup refusal and reviewed offline recovery.

CSI drivers that delegate filesystem-group handling can ignore
`fsGroupChangePolicy`. Verify the actual driver's ownership, setgid and mount
behavior, including that private file modes survive replacement, during live
qualification. The chart's policy and subpath layout do not guarantee that a
storage driver preserves those invariants. Do not grant init containers root
or extra capabilities to work around a driver that changes private state.

When the scheduled reconciler is enabled, its witness, checkpoint-store, output
and receipt-stream claims must all be distinct from both ledger claims. The
ledger Secret must also be separate from the enabled reconciler's identity and
checkpoint key, the approval verifier's identity and origin, and the Approval
Desk's code master. The chart checks both default names and explicit overrides.

Use the generated `image-values.yaml` with the verified OPA platform manifest.
The four additional container roles are listed in `distribution.json` in
`security_adapter_containers`. Retain independent verification of the OPA
image signature and vendor module with the candidate.

For a larger revocation history, `revocationJournalBudget` names a reviewed plan
in the authority and processor ConfigMaps. Set the Token Service's inline
`revocation.journal_budget` to the same plan as well. An undersized consumer
refuses history. [Capacity planning](../../../docs/how-to/size-revocation-history.md)
does not authorize deleting kills or resetting a journal.

## Prepare a namespace, storage and identities

Use a dedicated namespace with restricted Pod Security admission, an enforcing NetworkPolicy-capable CNI and a ReadWriteOnce StorageClass. The chart creates a tokenless service account per workload and no Kubernetes API grants. Place three WAL replicas on three schedulable node hostnames. For a three-node test cluster with one tainted control-plane node, supply a narrow `wal.tolerations` entry for `node-role.kubernetes.io/control-plane:NoSchedule`. Different virtual nodes on one machine share a failure domain.

Set `images.services` to the full registry reference and SHA-256 digest of your installed five-binary image. Use the unified [engineering distribution](../../distribution/README.md). The image needs all five programs under `/usr/local/bin`. The chart runs `tatarusctl stage-runtime` for staging and `tatarusctl check-socket` for backend readiness. Neither requires a shell. Individual per-service images lack the other programs. `images.envoy` defaults to the official stock Envoy 1.40.2 OCI index by digest. For qualification, load the distribution’s `image-values.yaml` to select its exact Linux amd64 Envoy manifest. For an offline cluster, preload that same manifest. Set `trustRootsSha256` to the independently checked digest of the actual signed roots file. These values are also checked by the calling services where applicable.

Configure `trustDomain`, `identities`, `issuer`, `resource`, `route` and `revocationCluster` to match the enrolled identities, signed Registry, entry catalog, floor and revocation documents. Enroll the connector in the Registry using a service DNS name routable to the connector on port 8443. Pin tool definitions and the connector SVID. The public resource URI must agree across the Registry, token catalog and connector. These are separate from the Kubernetes Service names.

The issuer must bind live workload SVIDs and node chains to the correct Pod UID. Coordinate issuance with the workload identity provider before sending traffic, including after replacement. Issuing static bearer identities in Helm values would place private material in release history. The chart only accepts references. Only a trusted namespace administrator should be able to replace these objects, alter release/workload labels or mount the private PVCs.

### External inputs

The default Secret and ConfigMap names use the `NAME` prefix. Override role-specific names with the `identitySecrets` and `configMaps` maps, keyed by `gateway`, `processor`, `connector`, `tokend`, `revocation`, or `wal-0` through `wal-2` as applicable. Each workload stages only its own sources into private memory-backed storage. Its private files are mode 0400 and owned by its process UID. Data keys must be normal, non-hidden file names. Secret projections request mode 0400. `fsGroup` remains so the non-root UID can create its state directory and can read the projection long enough to copy it; kubelet may add group read on that projection. The binaries open the staged copies, which stay mode 0400 and owned by the workload UID.

| Source | Required files and use |
| --- | --- |
| Secret `NAME-gateway-identity` | `tls.crt`, `tls.key` and `ca.crt` for the Envoy listener and its connection to the processor. Envoy does not use this key toward the connector. |
| Secret `NAME-envoy-client-identity` | `tls.crt` and `tls.key` for the certificate Envoy presents to the connector. By default the processor mounts the pair for token exchange. With `processor.keylessEgressBinding: true` it mounts only `tls.crt`. Register `identities.envoyClient` as a forwarding gateway and also register `identities.processor` for keyless mode. Override with `envoyClientSecret`. |
| Secret `NAME-processor-identity` | Processor server `tls.crt` and `tls.key`, `ca.crt`, and either the raw 32-byte evaluation audit seed `node.key` or the hardware token PIN file. The server certificate's SPIFFE ID is `identities.processor`. Only the processor mounts this private key. |
| ConfigMap `NAME-processor-config` | `trust-roots.json`, `registry.json`, `working-certificates.json`, `policy-bundle.json`, `node-chain.json`, plus the two raw Ed25519 public keys `entry.pub` and `freshness.pub`. Use ConfigMap `binaryData` for non-UTF-8 keys. The processor does not start without `working-certificates.json`, even when it then [fetches the current ones](#refresh-working-certificates). |
| Secret `NAME-connector-identity` | Connector `tls.crt`, `tls.key` and `ca.crt`. |
| ConfigMap `NAME-connector-config` | `trust-roots.json`, signed `catalog.json`, operator-pinned `versions.json`, and `working-certificates.json`. The connector reads the last one only with `refreshWorkingCertificates: false`. |
| Secret `NAME-backend-credential` | `credential`, using the backend's printable credential format. The connector and backend receive separate owner-only copies. Override with `backendCredentialSecret`. |
| ConfigMap `NAME-backend-seed` | `records.json` containing an initial JSON array of records. Mounted by the backend only on explicit first start. Override with `backendSeedConfigMap`. Keep customer data out of ConfigMaps. |
| Secret `NAME-tokend-identity` and ConfigMap `NAME-tokend-config` | PEM workload identity and private audit key in the Secret. Public inputs and `tokend.json` in the ConfigMap. |
| Secret `NAME-tokend-keystore` | A provisioned software key store's regular files, including `manifest.json` and its class keys. Override with `tokenKeyStoreSecret`. |
| Secret `NAME-revocation-identity` and ConfigMap `NAME-revocation-config` | `entry.key`, `freshness.key` and the PEM service identity in the Secret. Public inputs, independently pinned roots, signed reader policy and `network.json` in the ConfigMap. |
| Secret `NAME-wal-N-identity` and ConfigMap `NAME-wal-N-config` | PEM workload identity per replica. Supply the public inputs, independently pinned roots, signed access document and `wal.json` for that replica. |

For the operator-authored JSON service configs, use paths under `/run/tatarus/identity` for secret keys, `/run/tatarus/config` for the ConfigMap and `/run/tatarus/keystore` for the Token Service key store. Set the network listener to `0.0.0.0:8443`. Configure tokend with all three `NAME-wal-N:8443` endpoints and majority quorum 2, the receipt intent feed, the revocation reader at `NAME-revocation:8443`, and the trust pins for those identities. Configure the authority's signed reader policy with the enrolled processor and Token Service identities. WAL peer authentication must require the Pod UID. [Token Service configuration](../../../docs/how-to/run-the-token-service.md) · [WAL configuration](../../../crates/tatarus-wald/src/config.rs) · [Revocation network configuration](../../../crates/tatarusctl/src/network.rs)

The default network policy admits no gateway clients. Set **both** `client.namespaceLabels` and `client.podLabels` to select the intended client. This opens only TCP 8443. Mutual TLS must also match the exact URI SAN configured in `identities.agent`. The other rules select the gateway, processor, connector, token, revocation and WAL workloads of this release. Review [the connector Pod's egress](#refresh-working-certificates) before upgrading. Name resolution permits TCP/UDP 53 to CoreDNS Pods labelled `k8s-app=kube-dns` in `kube-system`. Adapt the DNS or external-dependency policy to your deployment if it uses node-local DNS or a separately authorized store. Protect the workload namespaces against label spoofing.

Unless `evaluationAdapters=true`, each non-empty `client.namespaceLabels`, `tokenEntry.namespaceLabels` and `walReader.namespaceLabels` must contain `kubernetes.io/metadata.name`, the namespace label that the API server sets and that cannot be relabelled. Any other namespace label can be added to an arbitrary namespace by whoever may label namespaces, so it does not name one namespace. The chart refuses a selector without it, a selector that names the release namespace, and two of `client`, `tokenEntry` and `walReader` that name the same namespace, whatever other labels the maps carry.

An independent edge initiator opens a delegation tree with `POST /v1/token/root` at `NAME-tokend:8443` (use `NAME-tokend.NAMESPACE.svc` across namespaces). To admit its Pod to the Token Service, set both selectors below in your values file. Empty maps are the default. Both selectors must match the same peer. If the edge namespace restricts egress, permit that connection there as well. The network policy controls TCP reachability. The Token Service separately requires a mutually authenticated workload identity with edge-initiator standing in its signed entry catalog. [Token Service admission](../../../docs/how-to/run-the-token-service.md)

```yaml
tokenEntry:
  namespaceLabels: {kubernetes.io/metadata.name: enrolled-edges}
  podLabels: {app.kubernetes.io/name: authorized-edge}
```

When the processor writes to three receipt WAL replicas, set `intent_feed.all_replicas` to true in
the [Token Service configuration](../../../docs/how-to/run-the-token-service.md).
Match `intent_feed.replica` to one exact member of `receipt_wal.replicas`.
The service reads every configured WAL member with independent mTLS sessions.
Its signed intent and outcome observations must reach the same quorum that
acknowledges writes. Authorise the Token Service as a reader on each member.
Older single-reader configurations still depend on the named replica.

A WAL reader such as [`tatarusctl reconcile-wal` or `tatarusctl export-wal`](../../../docs/how-to/reconcile-replicas.md) reads the receipt log from every replica, at `NAME-wal-0:8443`, `NAME-wal-1:8443` and `NAME-wal-2:8443` (use `NAME-wal-N.NAMESPACE.svc` across namespaces). By default only the processor and the Token Service of this release can connect to the three replicas. The optional `reconciler` job runs inside the release and has a rule of its own. To admit the Pod of a reader that this chart does not run, set both selectors below in your values file. Empty maps are the default, and the chart refuses one map without the other. Both selectors must match the same peer. Keep the reader's namespace for readers alone, because whoever creates Pods in it can give them these labels. If the reader's namespace restricts egress, permit that connection there as well. The rule opens TCP 8443 on the three replicas and on no other workload.

This rule only opens a network path. A replica still refuses a reader whose identity the signed WAL access document does not enrol. List the reader's SPIFFE ID under `readers` in that document. An enrolled reader sees every record, so enrol only an auditor you trust with the whole log. The same port accepts writes, so keep the key of every enrolled writer out of the reader's namespace. Enrolling a reader takes a higher version of the document, so `walAccess.version` and `walAccess.sha256` change with it. When no reader needs the path, empty both maps in the values file that sets them and upgrade with `--reset-values`. Helm merges maps, so empty maps in a later values file, or an upgrade with `--reuse-values`, leave the path open and report no error. Check that the `NAME-wal-traffic` NetworkPolicy no longer names the reader. [Access document](../../../docs/how-to/run-a-wal-replica.md#write-the-access-document) · [Change the grants](../../../docs/how-to/run-a-wal-replica.md#change-the-grants)

```yaml
walReader:
  namespaceLabels: {kubernetes.io/metadata.name: receipt-audit}
  podLabels: {app.kubernetes.io/name: receipt-reader}
```

Outside isolated evaluation, keep `walReader` separate from `approvalVerifier.ingress` too. The chart rejects a shared namespace even when the Pod labels differ. The chart controls ingress to the WAL replicas. Restrict the audit Pod's own egress to the three replicas and the DNS resolver in its namespace's NetworkPolicy. The disposable commissioning rehearsal installs that policy before creating its audit Pod.

An older release has no `walReader` value. The chart reads a missing value as the two empty maps, so an upgrade with `--reuse-values` keeps the path closed.

## Install, verify and recover

Prepare your independently reviewed, non-secret `engineering-values.yaml` and provision the Secret and ConfigMap references. The cluster operator chooses a suitable storage class with `storage.className` and capacity with `storage.size`. The per-workload PVCs survive Pod replacement and Helm uninstall. Use `existingClaims.<role>` for a separately provisioned claim, with `processor` naming the gateway processor's state and `connector` naming the backend store. Existing claims need a writable mount for the documented nonroot UID and must preserve ownership, private modes, file locks, rename and directory sync across replacement.

The chart reserves each generated PVC name (`state-<release>-<role>-0`) for its original role. That role can adopt the claim on reinstall. Other roles cannot use it, even if the original role now uses a different claim.

On fresh empty volumes, set `BOOTSTRAP_UNTIL_MS` to a reviewed near-term exclusive Unix timestamp in milliseconds and explicitly enable first-time initialization of the records and revocation journal. Each first attempt creates and syncs a marker and its parent on the claim before the service initializes the store or journal. If a Pod is replaced while bootstrap is enabled, it reopens existing state without the seed. If the target disappears after the marker exists, startup stops for recovery. An interrupted initial creation can leave the marker without complete state. Inspect or restore the claim before retrying. Omit both switches when restoring existing state.

```sh
set -eu
: "${BOOTSTRAP_UNTIL_MS:?Supply the approved bootstrap deadline in Unix milliseconds}"
helm install "$NAME" deploy/helm/tatarusgate --namespace "$NAMESPACE" \
  -f engineering-values.yaml --set bootstrap.backend=true --set bootstrap.revocation=true \
  --set "bootstrap.notAfter=$BOOTSTRAP_UNTIL_MS" --wait=watcher --timeout 10m
```

Confirm the seeded record and revocation journal. Disabling initialization replaces Pods. Arrange fresh identities bound to their new UIDs and retain the original storage. The example assumes the identity provider can provision replacements as they start. If this requires manual staging, follow the [commissioning sequence](../../rehearsal/commission/README.md) before waiting for readiness.

```sh
helm upgrade "$NAME" deploy/helm/tatarusgate --namespace "$NAMESPACE" \
  -f engineering-values.yaml --set bootstrap.backend=false --set bootstrap.revocation=false \
  --reset-values --wait=watcher --timeout 10m
kubectl -n "$NAMESPACE" get deployments,statefulsets,pods,pvc,svc \
  -l "app.kubernetes.io/instance=$NAME"
```

Set the bootstrap switches back to false after provisioning so that even a newly attached empty claim cannot be initialized accidentally. Missing material or invalid signatures keep services unavailable. Check Pod events for source volume or scheduling errors and service logs for configuration refusals. The init containers stage snapshots of the mounted inputs. A projected Secret update alone does not refresh them. Coordinate the processor server certificate, the envoy client certificate, trust pins, signed versions, expiry and WAL quorum throughout the rollout. The two private keys stay distinct.

A listening socket establishes process readiness. Verify an authorized buffered MCP read at the gateway and independently inspect the connector record, token mint and receipts before assigning traffic. Quorum and recovery behavior, isolation and performance require separate observations from this exact deployment. [Release qualification](../../../docs/how-to/qualify-release-1a.md)

### Refresh working certificates

The Token Service replaces its signing key every six hours and at every start. During [commissioning](../../rehearsal/commission/README.md), fetch `GET /v1/token/keys` over authenticated mutual TLS from the running Token Service. Stage the nonempty `certificates` array as `working-certificates.json` in the processor and connector ConfigMaps before starting those workloads. The processor requires this file in both modes.

**Manual refresh is the default** (`refreshWorkingCertificates: false`). The chart grants no egress to the connector Pod. Check for other NetworkPolicies that grant access to the same Pod. Both programs use their staged certificates. After every rotation or Token Service restart, the gateway refuses tokens signed with the new key until you restage both files.

When upgrading an older chart with `--reuse-values`, supply `--set refreshWorkingCertificates=false` to preserve isolation. The new schema requires a boolean and the older release may lack this value.

**To enable automatic refresh**, set `refreshWorkingCertificates: true` in your reviewed values file. Both programs fetch the certificates over mutual TLS before listening and every five seconds afterward. They verify the certificates against the pinned trust roots. If the first fetch fails, the container exits and Kubernetes restarts it. If a later fetch fails, each program keeps its last verified certificates until they expire.

Enabling automatic refresh allows the **entire connector Pod** to reach `NAME-tokend` on TCP 8443 and cluster DNS on TCP/UDP 53. This includes the init containers and the backend that mounts the records volume. The signed entry catalog must list the connector as a backend. The Token Service accepts that identity only on its key route. Review the cluster resolver's forwarding rules because DNS queries from any container in the Pod could carry data outside the cluster.

#### Restage certificates manually

The global `inputRevision` changes all eight Pod templates, including the Token Service. Reserve it for coordinated full rollouts.

1. Drain traffic and resolve outstanding operations. Obtain the current `certificates` array from the running Token Service over authenticated mutual TLS as in the [commissioning sequence](../../rehearsal/commission/README.md).
2. Create two new, versioned ConfigMaps containing the complete processor and connector inputs with the refreshed certificate file. Change only `configMaps.processor` and `configMaps.connector` in the reviewed steady-state values. Render and verify that the Token Service and all other Pod templates stay unchanged.
3. Preserve the backend volume, complete the [writer handover](../../../docs/how-to/recover-dispatch-outcomes.md) and provision identities bound to replacement Pod UIDs. Recheck the issuer's publication and repeat the governed read before resuming traffic.

### Offline inspection

For offline inspection, the following source checkout commands use intentionally unusable references. The packaged chart excludes the CI fixture. Supply real verified inputs for an install.

```sh
helm lint deploy/helm/tatarusgate --strict -f deploy/helm/tatarusgate/ci/render-values.yaml
helm template review deploy/helm/tatarusgate -f deploy/helm/tatarusgate/ci/render-values.yaml
python3 -I -B tools/helm/test_chart.py --helm "$(command -v helm)"
```

## WAL access pins and security adapters

Because the chart configures three receipt WAL replicas, you must set `walAccess.version` and `walAccess.sha256` to the version and lowercase SHA-256 digest of the signed WAL access document staged for `NAME-wal-0` through `NAME-wal-2`. All-zero placeholders are refused at template time.

By default `evaluationAdapters` is `false` and `securityAdaptersConfig` is empty, so rendering fails closed until you choose one mode explicitly:

- **Armed security adapters:** Place your adapter configuration file (for example `security-adapters.json`) in ConfigMap `NAME-processor-config` — which `stage-inputs` copies to `/run/tatarus/config/` with mode `0400` owned by UID `10011` — stage your Rego policy bundle in `opaPolicyConfigMap` (default `NAME-opa-policy`), and set `securityAdaptersConfig: security-adapters.json` (with `evaluationAdapters: false`). The chart automatically adds two UID-isolated sidecars to the processor Pod under shared GID `12001`:
  - `opa` (UID `10018`, digest-pinned static distroless `images.opa`) listening on `/run/opa/private/opa.sock` (`0660`), mounting only `opa-policy-source` read-only and its socket directory (zero Secrets).
  - `receipt-ledger` (UID `10019`, by default `tatarusctl receipt-ledger serve`) listening on `/run/receipt-ledger/private/ledger.sock` (`0660`, verified `SO_PEERCRED` for UID `10011`), persisting verified hash-chained receipts to its own `receipt-ledger-state` PVC (overrideable via `existingClaims.receipt-ledger`) with zero processor identity Secrets. The [encrypted mode](#security-services-and-durable-initialization) replaces this command and volume with its own configuration and separate data and head claims.
  Point `security-adapters.json` at `/run/opa/private/opa.sock` (UID `10018`) and `/run/receipt-ledger/private/ledger.sock` (UID `10019`), and use the distribution's `image-values.yaml` so `images.services`, `images.envoy`, and `images.opa` match the exact `linux/amd64` manifests checked by [release qualification](../../../docs/how-to/qualify-release-1a.md#the-cluster-record). External OpenFGA and Vault peers are admitted via `externalDependencies.openfga` and `externalDependencies.vault`.
- **Isolated engineering evaluation:** Set `evaluationAdapters: true` (never combined with `securityAdaptersConfig`) when exercising the governed read pilot without OPA, OpenFGA, receipt spool, or Vault adapters.

For an isolated revocation exercise, set `revocationDrillTiming: true` alongside `evaluationAdapters: true`. The revocation authority then logs the journal head and a local monotonic timestamp for each new durable kill. Timing is off by default. A commit timestamp alone cannot establish when a gateway stopped processing the transaction.

## Hardware audit keys

Set `processorWalPkcs11Config` to a file name in the processor ConfigMap to
select `--node-pkcs11`. The default empty value selects `--node-key`.
Configure the Token Service independently with `receipt_wal.node_pkcs11`.
Use separate provisioned node keys, the corresponding node certificates
and an owner-private PIN file in each identity Secret. The engineering image
does not supply an HSM driver. The operator must supply a reviewed image and
device access. See [Hardware audit signing](../../../docs/how-to/run-the-token-service.md#hardware-audit-signing).

## Optional parts that need services of your own

The approval verifier, hosted Desk, processor write authority, task-grant counter and scheduled reconciliation are off by default. Qualification of the write claims requires an approved write through deployed services.

Keep the verifier and the reconciliation off in a deployment that you [qualify](../../../docs/how-to/qualify-release-1a.md#the-cluster-record). The checker refuses every Pod in the release namespace that the image inventory of the build does not list, including the finished Pod of a job.

### Approval verifier

`approvalVerifier.enabled: true` installs the browser front end. Use a reviewed image from this revision. Choose either a separate mTLS Desk or the hosted Desk described below.

- Set `approvalVerifier.origin` to the browser's HTTPS relying-party origin and provide its `tls.crt` and `tls.key` in `originSecret`.
- Keep the workload certificate, key and CA in a separate `identitySecret`. Set `approvalVerifier.spiffeId` to exactly that identity and authorize it at the Desk for the ceremony role only. Take in tickets under another identity.
- For a separate Desk, set `approvalVerifier.deskService` to the Service name of the Desk and `deskSpiffeId` to its expected SPIFFE ID.
- For that separate service, under `externalDependencies.approvalDesk`, select the Desk's namespace by `kubernetes.io/metadata.name` and its Pods by `podLabels`. Its Service and its target use the same TCP `port`.
- Set both `approvalVerifier.ingress` selectors for the browser proxy.

To rotate one of its Secrets, put the new material in a new Secret and name it in `identitySecret` or `originSecret`, which restarts only the verifier. The readiness probe checks the listener only.

### Hosted approval Desk

Set `tokend.approvalDesk.enabled` to true and configure the [Token Service](../../../docs/how-to/run-the-token-service.md#hosted-approval-desk-opt-in) with the same listener ports. The chart pins token traffic to 8443 and the Desk to `tokend.approvalDesk.port` (default 8444). Use a separate port from 1024 through 65535. The startup probe checks only the TCP listener.

- Provision a distinct Secret named by `tokend.approvalDesk.codeMasterSecret` (default `<release>-tokend-approval-code-master`). The chart stages its `code-master.key` at `/run/tatarus/approval/code-master.key`. Supply 32 random bytes or 64 hex characters.
- Set the namespace and Pod selectors and port in `externalDependencies.notifier`. Pin the independent notifier identity in the service configuration.
- For a shared counter, configure `externalDependencies.postgres` with both selectors and the PostgreSQL port. Keep processor access off unless its grant writer also needs this database.
- For external intake callers, configure `tokend.approvalDesk.intakeCallers` with both `namespaceLabels` and `podLabels`. The separate `allowProcessorIntake` switch grants the processor network access to the Desk. Authorize its mTLS identity for intake in the Token Service configuration when using processor write authority.
- For the chart's browser verifier, set `approvalVerifier.useTokendDesk` to true and leave the separate Desk service, identity and external selectors empty. For an external verifier, set both selectors in `tokend.approvalDesk.ceremonyCallers`.
- In production, select each external caller namespace by `kubernetes.io/metadata.name`. Keep intake, ceremony, token entry, WAL readers and the release in distinct namespaces. Match the caller identities to their mTLS roles. Keep each ticket on one Token Service instance through redemption.

### Processor write authority

Enable `processor.writeAuthority.enabled` together with `tokend.approvalDesk.enabled` and `tokend.approvalDesk.allowProcessorIntake`. The processor installs signed task grants, submits approval holds to the Desk, and stages a write only after it confirms the human approval. On this chart it refuses to open a ceremony for `annotate_record`, which cannot complete here ([known limit QL-19](../../../docs/kernel/known-limits.md#release-artifacts-and-qualification)). Use an HTTPS relying-party origin and set `processor.writeAuthority.approvalRpId` to its host. Configure separate mTLS identities and both namespace and Pod selectors for the task-grant and ceremony callers. These callers reach the dedicated write-authority listener on port 9444 by default. The processor serves Envoy separately on port 9443.

Provide a trusted grant issuer, approval verifier, independent notification service and durable counters for the deployment. Approval-bound minting through these standalone services requires hardware-custody receipt signing in both the processor and the Token Service. The processor keeps installed grants and pending ceremonies in memory. Reinstall grants and begin fresh ceremonies after restarting it. [Approval service setup](../../../docs/how-to/service-approval-ceremony.md#standalone-verifier-service-and-token-servicehosted-desk) · [Hardware audit keys](#hardware-audit-keys) · [Task-grant limits](../../../docs/kernel/known-limits.md#task-grants)

### Task-grant counter

`grantCounter.mode` selects `dir` for a single writer on a private volume or `postgres` for processors that share a database. The write-authority listener accepts signed grants from the configured grant issuer. When a granted call uses a cumulative limit, the processor charges it against the configured counter. Reinstalling a grant after a restart keeps its prior charges. [Task-grant limits](../../../docs/kernel/known-limits.md#task-grants)

For `postgres`, first apply [`replay.sql`](../../../crates/tatarus-exchange-proof/sql/replay.sql) and then [`grant_counter.sql`](../../../crates/tatarus-exchange-proof/sql/grant_counter.sql) as the migration owner ([token proof replay](../../../docs/how-to/token-proof-replay.md)). Give the processor its own role with nothing but schema usage and execute on `debit_grant`. For WebAuthn, give the [authenticator counter](../../../docs/how-to/service-approval-ceremony.md) its own writer role distinct from both the replay and grant writers. A failed or uncertain transaction refuses the operation. The next request may reconnect, without replaying the transaction.

### Scheduled reconciliation

For hardware checkpoint signing, stage only the dedicated PIN file in
`reconciler.checkpointKeySecret`. Configure `checkpoint_pkcs11.pin_file` under
`/run/tatarus/checkpoint-key/` and install the reviewed module and device
access separately. See [auditor configuration](../../../docs/how-to/reconcile-replicas.md#run-the-packaged-auditor).

`reconciler.enabled: true` runs `tatarusctl reconcile-wal --auto-chain` as a CronJob. Before you enable it, mount separate witness, checkpoint and output claims. Create a `private` subdirectory on each, owned by UID 10017 with mode `0700`. For a supervised first run, mount those subpaths at `/var/lib/tatarus/witness`, `/var/lib/tatarus/checkpoints` and `/var/lib/tatarus/output`. Set `witness_dir` to `/var/lib/tatarus/witness` in the reviewed configuration and supply the separate read-only receipt stream, signing key and identity. Run once as UID 10017.

```sh
tatarusctl reconcile-wal --config /run/tatarus/config/reconciler.json \
  --initialize --checkpoint-store /var/lib/tatarus/checkpoints \
  --output /var/lib/tatarus/output/initial
```

Check the report, the retained checkpoint digest and the witness independently before you allow scheduled runs. If state is missing or inconsistent, stop and investigate. Do not reinitialize an existing deployment. The job has no time limit, and a run that hangs holds back every later one, so raise an alert when the newest report is older than two intervals.
