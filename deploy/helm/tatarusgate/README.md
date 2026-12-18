# TatarusGate engineering chart

Chart `0.1.0-1a.1` deploys the buffered MCP read route on Linux amd64. Stock Envoy 1.40.2 sends the client's certificate and request to the external authorizer and processor. The processor checks the signed Registry, policy, revocation view and inventory and exchanges authority through the Token Service. Three independent WAL processes use a quorum of two. The connector reaches its record store over a Unix socket.

This is a private engineering build. The standalone processor cannot stage a human approval and the standalone Token Service lacks the trusted-host approval adapter. Writes stay disabled. The embedding tests exercise the reversible annotation separately. Running this chart grants no release authorization or deployment evidence.

Before serving, set `gateway.evaluationAdapters=true` explicitly for this isolated engineering profile. This passes `--evaluation-adapters` to the processor and leaves the relationship gate, OPA advisor, receipt spool and Vault broker disabled. Keep the gateway disabled for workloads that require those adapters. Use a build of the processor with the matching adapter and WAL options.

## Prepare the environment

Use Helm 3.19 or compatible, Kubernetes 1.29 or newer, three Linux amd64 nodes, IPv4, a CNI that enforces both directions of NetworkPolicy, standard CoreDNS with the `k8s-app=kube-dns` label in `kube-system`, and a dedicated namespace. Review any other NetworkPolicies first. Kubernetes adds their permissions together. Restrict who can create Pods, set peer labels, read Secrets, mutate signed inputs or mount claims in these namespaces. The chart does not grant Kubernetes API permissions.

Use a CSI StorageClass with encrypted persistent storage, working fsync, directory sync, advisory locks and atomic rename. Bootstrap uses `fsGroup` on fresh volumes. Serving Pods omit it to preserve owner-only directories. The default provisions six separate ReadWriteOncePod claims of 4 GiB each. The three WAL replicas require distinct nodes. Ensure volume topology permits this placement after the short-lived initialization Jobs finish.

1. Copy `examples/engineering.yaml` to a private values file. Its digests and names are render-only placeholders. Set `image.repository` to the accessible registry and repository without a tag. Set `image.digest` to the verified **manifest** digest including `sha256:`. Use the matching Linux amd64 image from this build. Configure an existing `image.pullSecret` as necessary. The stock Envoy and Python init images are pinned independently. For air-gapped use, mirror the exact manifests and change the repository names.
2. Set `trustRootsSha256` to the SHA-256 from the key ceremony as 64 lowercase hex characters. The common trust domain, cluster identifier, issuer URI, connector resource URI, route and external peer identities must match the signed deployment. Set `clusterDomain` if Kubernetes uses a DNS suffix other than `cluster.local`.
3. Provide an existing signed revocation authority and an edge initiator authorized in the entry catalog. Both require workload identities. Configure the revocation Service and target port to be identical. Each external agent, edge and revocation Pod must have the configured ServiceAccount and a `tatarusgate.io/peer` label whose value is that ServiceAccount name. Authenticate workloads over mutual TLS independent of labels. Optional `auditor.namespace` and `auditor.serviceAccount` admit a similarly labeled reconciliation reader to the WAL. It also needs a signed reader grant.
4. For high-assurance proofs or cumulative limits, provision the synchronous PostgreSQL writer and migrations described in `docs/how-to/token-proof-replay.md`. Set `replay` to an object with `ip`, `port`, `namespace`, `serviceAccount`, `database` and `writer`. Use a literal external IPv4 address. Only the Token Service receives an egress rule for that address and port. With no writer, proof-required exchanges fail closed. The software key store is evaluation custody and refuses high-impact work.

## Identity and file contracts

For release `pilot` and namespace `gate`, the name prefix is `tg-pilot`. Use a release name of at most 24 characters without dots for predictable names. Longer names receive a hash suffix. Inspect the rendered objects for the exact names.

Each role has a ServiceAccount, ClusterIP Service and workload with the same name. Use SPIFFE URI `spiffe://<trustDomain>/ns/gate/sa/tg-pilot-<role>` for that workload. The roles are `envoy`, `processor`, `connector`, `token`, `wal-0`, `wal-1` and `wal-2`. Match external caller SPIFFE URIs to their configured namespaces and service accounts. Supply certificates with authenticated Pod identities wherever required. Have a trusted issuer or controller provision each generation for the actual Pod identity. It can create the named Secret while the Pod waits for its projected volume. Never reuse another Pod's UID.

Expose only `tg-pilot-envoy.gate.svc.cluster.local:8443` to authorized agent calls. Requests use TLS 1.3, HTTP/2 and `POST /mcp`. The Registry's inventory endpoint must name `tg-pilot-connector.gate.svc.cluster.local:8443` and the connector SPIFFE ID. The configured resource URI is the audience. Enroll the separate `tg-pilot-envoy-client` identity as a forwarding gateway and include the read tool in the signed backend's `read_only_tools`. Envoy uses its own identity for the listener and the processor connection. Envoy presents the dedicated client certificate to the connector. The processor uses that same client certificate for token exchange, which binds the token to the forwarding identity. Only the processor receives its own server key.

Provision immutable, versioned objects outside Helm. Keep all private material out of values, chart archives and logs. These names use the default suffixes.

| Object | Required contents |
| --- | --- |
| Secret `tg-pilot-seed-v1` | `records.json`, a JSON array such as `[{"id":"inv-1","body":"Invoice one","notes":[]}]`. Only the fresh-store Job mounts it. |
| Secret `tg-pilot-<role>-identity-v1` for each role | `tls.crt` leaf first, `tls.key`, `ca.crt` for the common trust domain. Include client and server usage as required by the role. |
| Secret `tg-pilot-envoy-client-identity-v1` | Dedicated `tls.crt` and `tls.key` for the forwarding identity. Issue a separate key pair from the processor and listener identities. |
| Secret `tg-pilot-processor-audit-v1` | `node.key` as a raw 32-byte Ed25519 seed and `node-chain.json` for the processor. |
| Secret `tg-pilot-token-audit-v1` | `node.key` as an Ed25519 PKCS#8 DER key and `node-chain.json` for the Token Service. |
| Secret `tg-pilot-token-keys-v1` | Every regular file of the flat `SoftwareKeyStore` directory including `manifest.json`. |
| Secret `tg-pilot-credential-v1` | `credential` containing 32 to 512 printable non-space ASCII characters of high-entropy random material. Only the connector and backend receive it. |
| ConfigMap `tg-pilot-signed-v1` | `trust-roots.json`, `entry-catalog.json`, `registry.json`, `policy.json`, `wal-access.json` and `versions.json`. Supply the raw 32-byte public keys `revocation-entry.pub` and `revocation-freshness.pub` in `binaryData`. Preserve exact bytes and keep each object within Kubernetes size limits. |
| ConfigMap `tg-pilot-working-w1` | `working.json` containing the array of signed working certificates of the running Token Service, obtained in step 2 below. |

`inputsRevision` selects the seed, signed configuration, backend credential, WAL identities and Token Service inputs. `gateway.identityRevision` selects the four gateway-facing identities and processor audit files. `gateway.workingRevision` selects the working certificate list only. Each application gets regular files owned by its runtime UID on read-only memory-backed storage. Raw projections for the serving path are readable inside their dedicated non-root init containers only. Protect the node, kubelet, init image and namespace as trusted infrastructure.

Check that the platform floor in the signed policy bundle exactly matches the shipped `release-1a.cedar`. `versions.json` independently pins the Registry and policy versions. Authorize the processor for `dispatch_intent` and `dispatch_outcome` and the Token Service for `mint_record` and `approval_use` in the signed WAL document. Grant the Token Service read access for the intent feed from `wal-0`. Enroll all three WAL identities in that document. See the repository's `docs/how-to/run-a-wal-replica.md`, `docs/how-to/run-the-token-service.md` and `crates/tatarus-connector/README.md`.

## Install in three stages

The examples assume the current context points to the intended engineering cluster and that the namespace, operator-supplied objects and registry are ready. Set `chart` to this directory or the verified chart archive.

```sh
set -eu
chart=./deploy/helm/tatarusgate
values=/absolute/path/to/private-values.yaml
helm lint --strict "$chart" -f "$values"
helm template pilot "$chart" -n gate -f "$values" --set bootstrap=true
```

1. Only on a new installation, create six claims and run the isolated initialization Jobs. No serving Pods start in this mode. The backend Job invokes `tatarus-connector init-store` once. An existing store or a nonempty volume fails initialization. Preserve failed volumes for diagnosis. Never bootstrap a restored volume.

```sh
helm install pilot "$chart" -n gate -f "$values" --set bootstrap=true \
  --wait --wait-for-jobs --timeout 12m
```

2. Start the three WAL replicas and the Token Service. Remove the one-time seed Secret after its Job is gone. For existing, pre-initialized claims, skip step 1, use `helm install` here and set `storage.create=false` in the private file. Claims must have the same names as the corresponding Services. Each has a private `0700` directory named `private` containing `state` for the processor, WAL and Token Service, or the existing seeded `records` directory for the connector. Use UID 65532 throughout except for the record volume, owned by UID 65531.

```sh
helm upgrade pilot "$chart" -n gate --reset-values -f "$values" \
  --set bootstrap=false,gateway.enabled=false --wait --timeout 10m
```

From the authorized edge client, use verified mutual TLS with the pinned Token Service SPIFFE ID at `tg-pilot-token.gate.svc.cluster.local:8443`. Check `GET /v1/token/health`, then capture the successful response to `GET /v1/token/keys` as `keys.json`. Keep only its nonempty `.certificates` array. Both verifiers check the signatures against their own trust roots.

```sh
jq -ce '.certificates | select(type == "array" and length > 0)' keys.json > working.json
kubectl -n gate create configmap tg-pilot-working-w1 --from-file=working.json \
  --dry-run=client -o json | jq '.immutable = true' | kubectl -n gate create -f -
```

3. Run `tatarus-wald check-config --config /etc/gate/config` for each replica using its staged inputs. Confirm all three report the same verified access version and payload digest. Set `wal.accessVersion` to the quoted decimal version and `wal.accessSha256` to the 64 lowercase hex digits following `sha256:`. Hashing the outer signed file gives a different value. Refresh both pins when rotating the signed access payload. The processor counts only acknowledgements matching the configured pair.

Enable the gateway. The Token Service keeps the same Pod template. Record the three WAL identities, working key and installed floor digest. Run an authenticated canary through stock Envoy before permitting other traffic. Startup and readiness probes establish TCP reachability only. Check signed heartbeats, quorum, inventory and the canary separately.

```sh
helm upgrade pilot "$chart" -n gate --reset-values -f "$values" \
  --set bootstrap=false,gateway.enabled=true,gateway.workingRevision=w1 \
  --wait --timeout 10m
```

## Rotation and recovery

The Token Service generates a fresh working key at startup and rotates it every six hours. Monitor the keys endpoint. For every change, publish a new immutable working ConfigMap and update `gateway.workingRevision` in the private file. This rolls only the processor and connector. Prepare a new `gateway.identityRevision` as well when replacing Pod-bound identities, including the forwarding client key shared by Envoy and the processor. Drain the route and follow `docs/how-to/recover-dispatch-outcomes.md` for writer identity changes before replacement. The writer binds the workload and Pod UID, or the workload and key without a Pod UID. The same PVC alone cannot transfer writer authority.

Updates to signed inputs or Token Service identity can restart the token signer. Repeat steps 2 and 3 after such changes. Never trust an old working list after restart. No live key synchronizer is installed. The three independent WAL Deployments have an eviction budget of two available. That budget does not serialize Helm rollouts. Drain first and verify all replicas before reopening. Operator reconciliation requires an independent checkpoint store and scheduled scans using `docs/how-to/reconcile-replicas.md`.

Uninstall retains chart-owned claims. Review recovery before reattaching them. Never reset the version guards, approval state, revocation heads or journal to resolve a startup failure. A missing, damaged or stale store requires operator recovery and reconciliation. The record backend uses its own UID, mounts the durable record volume exclusively and has no network listener. It shares the connector's Pod and host failure domain. Separate host recovery and the Release 1a contract tests remain deployment work.
