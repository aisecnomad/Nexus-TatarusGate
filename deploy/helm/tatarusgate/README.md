# TatarusGate engineering chart

Version `0.1.0-pre.1a.1` installs a stock Envoy gateway for one buffered `POST /mcp` route, the external processor, the connector and its record store, the Token Service, three receipt WAL replicas and the revocation authority. The standalone binaries support the governed read pilot. Approval staging for reversible writes still requires a trusted embedded processor host. The pre-release chart supplies neither that host nor release qualification. [Release 1a contract](../../../docs/release-contract.md) · [Annotation pilot](../../../docs/how-to/qualify-the-read-pilot.md#enroll-the-optional-annotation-task)

## What runs

All Services are namespace-local ClusterIP Services on TCP 8443. Substitute the Helm release name for `NAME`.

| Service | Containers | Persistent state |
| --- | --- | --- |
| `NAME-gateway` | Stock Envoy (UID 10010) accepts mutual TLS. The processor (10011) listens on Pod loopback 9443 for Envoy's authorization and processing filters. | Processor version guards, accepted policy floor and signed outcome journal under `/var/lib/tatarus/private`. The running Engine's budget ledger is in memory. |
| `NAME-connector` | Connector (10012) calls the backend (10013) through `/run/backend/private/records.sock`. Only these containers mount the socket. The parent is owned by the backend and grants traversal to GID 12000. | The backend alone mounts the volume containing `/var/lib/tatarus/store`. |
| `NAME-tokend` | Token Service (10014). | Version guards and replay state as configured. The standalone software key store is evaluation custody. |
| `NAME-revocation` | Revocation authority (10015) with an mTLS reader service and a private operator socket. | `/var/lib/tatarus/private/journal` and the private operator directory. |
| `NAME-wal-0` through `NAME-wal-2` | One WAL process per Pod, UIDs 10020–10022, with distinct workload identities and access documents. The processor requires two acknowledgements. | Each replica has its own volume. Use separate `/var/lib/tatarus/private/log` and `/var/lib/tatarus/private/guard` directories. |

Envoy uses its listener SVID when contacting the processor. The processor listens with a different key, and only the processor mounts that private key. Envoy's connector-facing TLS connection presents the envoy client certificate. The processor mounts that second key only to present it to the Token Service, so the exchanged token is bound to the certificate Envoy shows the connector. The connector checks that binding. Envoy has no mount for the processor server key, audit key, backend credential, record volume or WAL, so a compromised Envoy cannot impersonate the processor. [Processor binding](../../../crates/tatarus-extproc-server/src/main.rs)

## Prepare a namespace, storage and identities

Use a dedicated namespace with restricted Pod Security admission, an enforcing NetworkPolicy-capable CNI and a ReadWriteOnce StorageClass. The chart creates a tokenless service account per workload and no Kubernetes API grants. Place three WAL replicas on three schedulable node hostnames. For a three-node test cluster with one tainted control-plane node, supply a narrow `wal.tolerations` entry for `node-role.kubernetes.io/control-plane:NoSchedule`. Different virtual nodes on one machine share a failure domain.

Set `images.services` to the full registry reference and SHA-256 digest of your installed five-binary image. The multi-service image needs `/usr/local/bin/tatarus-{extproc-server,connector,tokend,wald}`, `/usr/local/bin/tatarusctl`, POSIX sh and the standard grep, mkdir, install and sync utilities. `images.envoy` defaults to the official stock Envoy 1.40.2 OCI index by digest. Preload by the same digest for an offline cluster. Set `trustRootsSha256` to the independently checked digest of the actual signed roots file. These values are also checked by the calling services where applicable.

Configure `trustDomain`, `identities`, `issuer`, `resource`, `route` and `revocationCluster` to match the enrolled identities, signed Registry, entry catalog, floor and revocation documents. Enroll the connector in the Registry using a service DNS name routable to the connector on port 8443. Pin tool definitions and the connector SVID. The public resource URI must agree across the Registry, token catalog and connector. These are separate from the Kubernetes Service names.

The issuer must bind live workload SVIDs and node chains to the correct Pod UID. Coordinate issuance with the workload identity provider before sending traffic, including after replacement. Issuing static bearer identities in Helm values would place private material in release history. The chart only accepts references. Only a trusted namespace administrator should be able to replace these objects, alter release/workload labels or mount the private PVCs.

### External inputs

The default Secret and ConfigMap names use the `NAME` prefix. Override role-specific names with the `identitySecrets` and `configMaps` maps, keyed by `gateway`, `processor`, `connector`, `tokend`, `revocation`, or `wal-0` through `wal-2` as applicable. Each workload stages only its own sources into private memory-backed storage. Its private files are mode 0400 and owned by its process UID. Data keys must be normal, non-hidden file names. Secret projections request mode 0400. `fsGroup` remains so the non-root UID can create its state directory and can read the projection long enough to copy it; kubelet may add group read on that projection. The binaries open the staged copies, which stay mode 0400 and owned by the workload UID.

| Source | Required files and use |
| --- | --- |
| Secret `NAME-gateway-identity` | `tls.crt`, `tls.key` and `ca.crt` for the Envoy listener and its connection to the processor. Envoy does not use this key toward the connector. |
| Secret `NAME-envoy-client-identity` | `tls.crt` and `tls.key` for the certificate Envoy presents to the connector. The processor mounts the same pair only for token exchange. This SPIFFE ID is `identities.envoyClient`, and the signed entry catalog lists it as the forwarding gateway. Override with `envoyClientSecret`. |
| Secret `NAME-processor-identity` | Processor server `tls.crt` and `tls.key`, `ca.crt`, and the raw 32-byte audit seed `node.key`. The server certificate's SPIFFE ID is `identities.processor`. Only the processor mounts this private key. |
| ConfigMap `NAME-processor-config` | `trust-roots.json`, `registry.json`, `working-certificates.json`, `policy-bundle.json`, `node-chain.json`, plus the two raw Ed25519 public keys `entry.pub` and `freshness.pub`. Use ConfigMap `binaryData` for non-UTF-8 keys. |
| Secret `NAME-connector-identity` | Connector `tls.crt`, `tls.key` and `ca.crt`. |
| ConfigMap `NAME-connector-config` | `trust-roots.json`, signed `catalog.json`, operator-pinned `versions.json`, and `working-certificates.json`. |
| Secret `NAME-backend-credential` | `credential`, using the backend's printable credential format. The connector and backend receive separate owner-only copies. Override with `backendCredentialSecret`. |
| ConfigMap `NAME-backend-seed` | `records.json` containing an initial JSON array of records. Mounted by the backend only on explicit first start. Override with `backendSeedConfigMap`. Keep customer data out of ConfigMaps. |
| Secret `NAME-tokend-identity` and ConfigMap `NAME-tokend-config` | PEM workload identity and private audit key in the Secret. Public inputs and `tokend.json` in the ConfigMap. |
| Secret `NAME-tokend-keystore` | A provisioned software key store's regular files, including `manifest.json` and its class keys. Override with `tokenKeyStoreSecret`. |
| Secret `NAME-revocation-identity` and ConfigMap `NAME-revocation-config` | `entry.key`, `freshness.key` and the PEM service identity in the Secret. Public inputs, independently pinned roots, signed reader policy and `network.json` in the ConfigMap. |
| Secret `NAME-wal-N-identity` and ConfigMap `NAME-wal-N-config` | PEM workload identity per replica. Supply the public inputs, independently pinned roots, signed access document and `wal.json` for that replica. |

For the operator-authored JSON service configs, use paths under `/run/tatarus/identity` for secret keys, `/run/tatarus/config` for the ConfigMap and `/run/tatarus/keystore` for the Token Service key store. Set the network listener to `0.0.0.0:8443`. Configure tokend with all three `NAME-wal-N:8443` endpoints and majority quorum 2, the receipt intent feed, the revocation reader at `NAME-revocation:8443`, and the trust pins for those identities. Configure the authority's signed reader policy with the enrolled processor and Token Service identities. WAL peer authentication must require the Pod UID. [Token Service configuration](../../../docs/how-to/run-the-token-service.md) · [WAL configuration](../../../crates/tatarus-wald/src/config.rs) · [Revocation network configuration](../../../crates/tatarusctl/src/network.rs)

The default network policy admits no gateway clients. Set **both** `client.namespaceLabels` and `client.podLabels` to select the intended client. This opens only TCP 8443. Mutual TLS must also match the exact URI SAN configured in `identities.agent`. The other rules select the gateway, connector, token, revocation and WAL workloads of this release. Name resolution permits TCP/UDP 53 to CoreDNS Pods labelled `k8s-app=kube-dns` in `kube-system`. Adapt the DNS or external-dependency policy to your deployment if it uses node-local DNS or a separately authorized store. Protect the workload namespaces against label spoofing.

Unless `evaluationAdapters=true`, each non-empty `client.namespaceLabels` and `tokenEntry.namespaceLabels` must contain `kubernetes.io/metadata.name`, the namespace label that the API server sets and that cannot be relabelled. Any other namespace label can be added to an arbitrary namespace by whoever may label namespaces, so it does not name one namespace. The chart refuses a selector without it, a selector that names the release namespace, and a `client` and `tokenEntry` that name the same namespace, whatever other labels the two maps carry.

An independent edge initiator opens a delegation tree with `POST /v1/token/root` at `NAME-tokend:8443` (use `NAME-tokend.NAMESPACE.svc` across namespaces). To admit its Pod to the Token Service, set both selectors below in your values file. Empty maps are the default. Both selectors must match the same peer. If the edge namespace restricts egress, permit that connection there as well. The network policy controls TCP reachability. The Token Service separately requires a mutually authenticated workload identity with edge-initiator standing in its signed entry catalog. [Token Service admission](../../../docs/how-to/run-the-token-service.md)

```yaml
tokenEntry:
  namespaceLabels: {kubernetes.io/metadata.name: enrolled-edges}
  podLabels: {app.kubernetes.io/name: authorized-edge}
```

## Install, verify and recover

Prepare your independently reviewed, non-secret `engineering-values.yaml` and provision the Secret and ConfigMap references. The cluster operator chooses a suitable storage class with `storage.className` and capacity with `storage.size`. The per-workload PVCs survive Pod replacement and Helm uninstall. Use `existingClaims.<role>` for a separately provisioned claim, with `processor` naming the gateway processor's state and `connector` naming the backend store. Existing claims need a writable mount for the documented nonroot UID and must preserve ownership, private modes, file locks, rename and directory sync across replacement.

The chart reserves each generated PVC name (`state-<release>-<role>-0`) for its original role. That role can adopt the claim on reinstall. Other roles cannot use it, even if the original role now uses a different claim.

On fresh empty volumes, explicitly enable first-time initialization of the records and revocation journal. Each first attempt creates and syncs a marker and its parent on the claim before the service initializes the store or journal. If a Pod is replaced while bootstrap is enabled, it reopens existing state without the seed. If the target disappears after the marker exists, startup stops for recovery. An interrupted initial creation can leave the marker without complete state. Inspect or restore the claim before retrying. Omit both switches when restoring existing state.

```sh
helm install "$NAME" deploy/helm/tatarusgate --namespace "$NAMESPACE" \
  -f engineering-values.yaml --set bootstrap.backend=true --set bootstrap.revocation=true \
  --wait --timeout 10m
helm upgrade "$NAME" deploy/helm/tatarusgate --namespace "$NAMESPACE" \
  -f engineering-values.yaml --set bootstrap.backend=false --set bootstrap.revocation=false \
  --wait --timeout 10m
kubectl -n "$NAMESPACE" get statefulsets,pods,pvc,svc \
  -l "app.kubernetes.io/instance=$NAME"
```

Set the bootstrap switches back to false after provisioning so that even a newly attached empty claim cannot be initialized accidentally. Missing material or invalid signatures keep services unavailable. Check Pod events for source volume or scheduling errors and service logs for configuration refusals. After authenticated input changes, increment `inputRevision` and use a controlled rollout. The init containers stage snapshots of the mounted inputs. A projected Secret update alone does not refresh them. Coordinate the processor server certificate, the envoy client certificate, trust pins, signed versions, expiry and WAL quorum throughout the rollout. The two private keys stay distinct.

A listening socket establishes process readiness. Verify an authorized buffered MCP read at the gateway and independently inspect the connector record, token mint and receipts before assigning traffic. Quorum and recovery behavior, isolation and performance require separate observations from this exact deployment. [Release qualification](../../../docs/how-to/qualify-release-1a.md)

For offline inspection, the example references below are intentionally unusable. Supply real verified inputs for an install.

```sh
helm lint deploy/helm/tatarusgate --strict -f deploy/helm/tatarusgate/ci/render-values.yaml
helm template review deploy/helm/tatarusgate -f deploy/helm/tatarusgate/ci/render-values.yaml
```

## WAL access pins and security adapters

Because the chart configures three receipt WAL replicas, you must set `walAccess.version` and `walAccess.sha256` to the version and lowercase SHA-256 digest of the signed WAL access document staged for `NAME-wal-0` through `NAME-wal-2`. All-zero placeholders are refused at template time.

By default `evaluationAdapters` is `false` and `securityAdaptersConfig` is empty, so rendering fails closed until you choose one mode explicitly:

- **Armed security adapters:** Place your adapter configuration file (for example `security-adapters.json`) in ConfigMap `NAME-processor-config` — which `stage-inputs` copies to `/run/tatarus/config/` with mode `0400` owned by UID `10011` — and set `securityAdaptersConfig: security-adapters.json` (mounting the local OPA and Audit Ledger receiver sockets and sealing key required by your deployment).
- **Isolated engineering evaluation:** Set `evaluationAdapters: true` (never combined with `securityAdaptersConfig`) when exercising the governed read pilot without OPA, OpenFGA, receipt spool, or Vault adapters.
