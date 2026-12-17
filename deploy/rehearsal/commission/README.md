# Commission an engineering read fixture

From the matching repository checkout on Linux, the Cargo example below generates a fresh evaluation keystore, two synthetic reviewer identities, one platform-admin identity, signed read-only Registry and catalog, proved Cedar platform floor and team policy, WAL grants for three replicas, revocation reader policy and role configurations. It uses the workspace lockfile and the repository's signing and certificate APIs. The private trust roots, SVIDs and authority keys belong to that single exercise. Each new run uses an empty, owner-only output directory.

Set the packaged service image and the caller image to the actual OCI manifest digests imported on the nodes. The caller image digest is 64 lowercase hexadecimal characters. Use the Helm release name and namespace for this run. The fixed workload trust domain is `drill.example`.

```bash
umask 077
export FIXTURE_OUTPUT="$(mktemp -d)"
export FIXTURE_RELEASE=r1aeng
export FIXTURE_NAMESPACE=engineering
export FIXTURE_SERVICE_IMAGE="docker.io/library/tatarusgate@$(cat /path/to/the/service.oci.digest)"
export FIXTURE_CLIENT_IMAGE_SHA256="$(cat /path/to/the/verified-client-manifest-sha256)"
cargo run --locked -p tatarus-extproc-server --example commission_fixture -- generate
cat "$FIXTURE_OUTPUT/trust-root-sha256.txt"
```

The fixture writes files under `inputs/configs/<role>` and `inputs/secrets/<role>`. The chart consumes these as release-named ConfigMaps and Secrets according to its installation guide. Stage ordinary public resources only after checking the root pin. Stage sensitive files as Secrets. The read route is `records-v1`, issuer is `https://tokens.dev.example`, resource is `https://records.internal/mcp` and revocation cluster is `local-drill`. Use the chart's role-specific workload names and port 8443, and the Kubernetes DNS suffix `svc.cluster.local`. The application audience and SVID names are fixed in the signed fixture.

| Chart identity | SPIFFE path under `spiffe://drill.example` |
| --- | --- |
| agent | /ns/finance/sa/refund-agent |
| gateway | /ns/gateway/sa/envoy |
| processor and forwarder | /ns/gateway/sa/engine |
| connector | /ns/finance/sa/records-connector |
| tokenService | /ns/tatarus-system/sa/token-service |
| revocation | /ns/rehearsal/sa/authority |
| wal, one per ordinal | /ns/tatarus-system/sa/wal-0 through wal-2 |
| smoke edge | /ns/tatarus-system/sa/gateway-edge |
| smoke reader | /ns/rehearsal/sa/reader-0 |

Arrange an authorized smoke-client Pod called `<release>-smoke-client`. After Kubernetes assigns Pod UIDs, record the seven StatefulSet Pod names and the smoke-client Pod name as a JSON object mapping each to its actual `metadata.uid`. Generate the SVIDs once per set of Pod instances.

```bash
export FIXTURE_POD_UIDS="$FIXTURE_OUTPUT/pod-uids.json"
cargo run --locked -p tatarus-extproc-server --example commission_fixture -- issue
```

Read the completion marker `trust-root-sha256.txt` for signed inputs and `identities/ca-sha256.txt` for issued identities before staging. If generation stops before the relevant marker appears, start in a new private directory.

The X.509 authority exists only in process memory. The leaf SVIDs under `identities/<role>` last three hours. Stage the processor's node key with its CA, and keep the forwarder certificate in its separate chart Secret. Provision the backend seed, backend credential, authorized client network policy, private storage and UID bindings according to the chart. The engineering software keystore belongs only to the Token Service. Replacements with new Pod UIDs require corresponding new identities and a coordinated trust update.

Start the WAL replicas, revocation authority and Token Service. Fetch `GET /v1/token/keys` over authenticated mTLS from the actual running Token Service. Put the returned JSON object's `certificates` array in the processor and connector configuration files named `working-certificates.json` before their final startup. The initial files contain a temporary signed bootstrap certificate. The Token Service generates its own active signing key at startup. A Token Service restart or key rotation requires another refresh.

The source-only smoke client uses the Python standard library. Run it from the authorized client workload with access to the engineering client SVIDs under `$IDENTITIES`. Its `--keys` form emits the public certificate list. Its read form reports the HTTP statuses and whether the returned record ID matched.

```bash
python3 -I -B read_smoke.py --secrets "$IDENTITIES" --token-host "$FIXTURE_RELEASE-tokend" --keys
python3 -I -B read_smoke.py --secrets "$IDENTITIES" --token-host "$FIXTURE_RELEASE-tokend" \
  --gateway-host "$FIXTURE_RELEASE-gateway" --pod-uid "$POD_UID" --record sample-1
```

An authorized edge can mint a short-lived root for the actual agent SVID and Pod UID. The agent presents it for `get_record` on a seeded record through the gateway. A successful application check compares the returned record ID with the seed. Keep bearer tokens in memory. Record concrete response statuses, replica acknowledgements, identities and content digests separately from the generated inputs. Independent custody, production operator approval and release qualification require their own evidence.

To rebuild the source-only handoff from the repository root, package only the three listed source files.

```bash
tar -czf engineering-fixture-source.tar.gz \
  crates/tatarus-extproc-server/examples/commission_fixture.rs \
  deploy/rehearsal/commission/read_smoke.py \
  deploy/rehearsal/commission/README.md
tar -tzf engineering-fixture-source.tar.gz
```

The archive is an overlay for the matching repository checkout. Its shared test helpers, crates and dependency lockfile come from that checkout.
