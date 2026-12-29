# Commission an engineering read fixture

## Run the three-node kind check

On a native Linux amd64 machine with Docker and buildx, install the repository's pinned Rust toolchain, kind v0.33.0, kubectl v1.37.0, Helm v4.3.3 and Python 3.11 or later. Use a clean checkout at the revision named by both source fields in the commissioned engineering distribution. The report includes this commit and the SHA-256 of the exact distribution manifest. Compare them to the separately reviewed run before accepting the observations. Run from the checkout root with a new path for the report.

```bash
python3 -I -B deploy/rehearsal/commission/kind_read.py /path/to/engineering-distribution \
  --report "$PWD/commissioned-read.json"
```

The runner creates a disposable cluster with a control plane and two workers. It verifies the package hashes, imports the service image into each node and selects the Linux amd64 manifests from the pinned Envoy and Python image indexes. It obtains nine distinct Pod UIDs from Kubernetes (eight service Pods and the smoke client) before issuing SVIDs, stages the signed inputs, and queries the running Token Service over mTLS. The gateway and connector start with its published working certificates. The smoke client checks authenticated revocation health before minting one root for its agent and reading one randomly seeded record.

Before network checks and again after the read, the runner verifies each of the eight ClusterIP Services selects only its intended Pod and routes to the correct named TLS container port. Service selectors and port checks complement the live Calico checks. A successful check requires HTTP 200 from both root mint and gateway, the exact record ID and body hash, an empty notes list, the expected ready containers and image IDs, and three distinct WAL nodes. The receipt records the actual read attempt. A refusal fails the check. The private working directory and cluster are removed when the runner exits. Only the sanitized JSON receipt is intended for upload. A single kind host supplies all three nodes. The test measures application behavior under the installed CNI. Independent fault domains and NetworkPolicy enforcement require separate evidence.

## Generate inputs manually

From the matching repository checkout on Linux, the Cargo example below generates a fresh evaluation keystore, two synthetic reviewer identities, one platform-admin identity, signed read-only Registry and catalog, proved Cedar platform floor and team policy, WAL grants for three replicas, revocation reader policy and role configurations. It uses the workspace lockfile and the repository's signing and certificate APIs. The private trust roots, SVIDs and authority keys belong to that single exercise. Each new run uses an empty, owner-only output directory.

Set the packaged service image and the caller image to the actual OCI manifest digests imported on the nodes. The caller image digest is 64 lowercase hexadecimal characters. Use the Helm release name and namespace for this run. The fixed workload trust domain is `drill.example`.

```bash
umask 077
export FIXTURE_OUTPUT="$(mktemp -d)"
export FIXTURE_RELEASE=r1aeng
export FIXTURE_NAMESPACE=engineering
export FIXTURE_SERVICE_IMAGE="ghcr.io/aisecnomad/tatarusgate@$(cat /path/to/the/service.oci.digest)"
export FIXTURE_CLIENT_IMAGE_SHA256="$(cat /path/to/the/verified-client-manifest-sha256)"
cargo run --locked -p tatarus-extproc-server --example commission_fixture -- generate
cat "$FIXTURE_OUTPUT/trust-root-sha256.txt"
```

The fixture writes files under `inputs/configs/<role>` and `inputs/secrets/<role>`. The chart consumes these as release-named ConfigMaps and Secrets according to its installation guide. Stage ordinary public resources only after checking the root pin. Stage sensitive files as Secrets. The read route is `records-v1`, issuer is `https://tokens.dev.example`, resource is `https://records.internal/mcp` and revocation cluster is `local-drill`. Use port 9443 for the processor and port 8443 for each other Service. Use the chart's role-specific Service names and the Kubernetes DNS suffix `svc.cluster.local`. The application audience and SVID names are fixed in the signed fixture.

| Chart identity | SPIFFE path under `spiffe://drill.example` |
| --- | --- |
| agent | /ns/finance/sa/refund-agent |
| gateway | /ns/gateway/sa/envoy |
| processor | /ns/gateway/sa/engine |
| envoyClient | /ns/gateway/sa/envoy-client |
| connector | /ns/finance/sa/records-connector |
| tokenService | /ns/tatarus-system/sa/token-service |
| revocation | /ns/rehearsal/sa/authority |
| wal, one per ordinal | /ns/tatarus-system/sa/wal-0 through wal-2 |
| smoke edge | /ns/tatarus-system/sa/gateway-edge |
| smoke reader | /ns/rehearsal/sa/reader-0 |

Arrange an authorized smoke-client Pod called `<release>-smoke-client`. After Kubernetes assigns Pod UIDs, record a JSON object with nine entries. Map each of the seven StatefulSet Pod names and the smoke-client Pod name to its actual `metadata.uid`. For the ninth entry, use the stable key `<release>-gateway` and the UID of the single running Envoy Deployment Pod with its generated name. An example of this mapping is [observed_identities](kind_read.py). Generate the SVIDs once per set of Pod instances.

```bash
export FIXTURE_POD_UIDS="$FIXTURE_OUTPUT/pod-uids.json"
cargo run --locked -p tatarus-extproc-server --example commission_fixture -- issue
```

Read the completion marker `trust-root-sha256.txt` for signed inputs and `identities/ca-sha256.txt` for issued identities before staging. If generation stops before the relevant marker appears, start in a new private directory.

The X.509 authority exists only in process memory. The leaf SVIDs under `identities/<role>` last three hours. Put the processor server certificate, its CA and its node key in the processor identity Secret. Put the envoy client certificate in the chart's separate envoy-client Secret. Do not copy the processor private key into Envoy. The entry catalog's forwarding gateway is the envoy client SPIFFE ID, not the processor. Provision the backend seed, backend credential, authorized client network policy, private storage and UID bindings according to the chart. The engineering software keystore belongs only to the Token Service. Replacements with new Pod UIDs require corresponding new identities and a coordinated trust update.

Start the WAL replicas, revocation authority and Token Service. Fetch `GET /v1/token/keys` over authenticated mTLS from the running Token Service. Put the returned JSON object's nonempty `certificates` array in the processor and connector configuration files named `working-certificates.json` before their final startup. This replaces the fixture's temporary signed bootstrap certificate. The processor requires the file even with automatic refresh enabled.

The chart defaults to manual refresh. [Restage both files](../../helm/tatarusgate/README.md#refresh-working-certificates) after each key rotation or Token Service restart. The `kind_read.py` rehearsal explicitly sets `refreshWorkingCertificates: true` so both programs follow key changes automatically. This allows the entire connector Pod, including the backend and init containers, to reach the Token Service and cluster DNS.

The source-only smoke client uses the Python standard library. Run it from the authorized client workload with access to the engineering client SVIDs under `$IDENTITIES`. Its `--keys` form emits the public certificate list. Its read form reports the HTTP statuses and whether the returned record ID matched.

```bash
python3 -I -B read_smoke.py --secrets "$IDENTITIES" --token-host "$FIXTURE_RELEASE-tokend" --keys
python3 -I -B read_smoke.py --secrets "$IDENTITIES" --token-host "$FIXTURE_RELEASE-tokend" \
  --gateway-host "$FIXTURE_RELEASE-gateway" --pod-uid "$POD_UID" --record sample-1
```

An authorized edge can mint a short-lived root for the actual agent SVID and Pod UID. The agent presents it for `get_record` on a seeded record through the gateway. A successful application check compares the returned record ID with the seed. Keep bearer tokens in memory. Record concrete response statuses, replica acknowledgements, identities and content digests separately from the generated inputs. Independent custody, production operator approval and release qualification require their own evidence.

To rebuild the source-only handoff, run the distribution builder or archive the five listed paths from the clean source checkout.

```bash
tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$(git show -s --format=%ct HEAD)" --mode=0644 \
  -cf - crates/tatarus-extproc-server/examples/commission_fixture.rs \
  deploy/rehearsal/commission/README.md deploy/rehearsal/commission/read_smoke.py \
  deploy/rehearsal/commission/kind_read.py deploy/rehearsal/commission/qualify_kind.py \
  deploy/rehearsal/commission/qualify_claims.py deploy/rehearsal/commission/claim_revocation.py \
  deploy/rehearsal/commission/claim_captures.py deploy/rehearsal/commission/claim_journal.py \
  deploy/rehearsal/commission/claim_collect.py deploy/rehearsal/commission/claim_write.py \
  deploy/rehearsal/commission/calico.lock.json | gzip -n > engineering-fixture-source.tar.gz
tar -tzf engineering-fixture-source.tar.gz
```

The archive is an overlay for the matching repository checkout. Its shared test helpers, crates and dependency lockfile come from that checkout.

## Optional read diagnostics

The manual [read diagnostics workflow](../../../.github/workflows/test-environment-qualification.yml)
reuses the engineering build and scans. It deploys the same scanned distribution
to a fresh cluster and runs [authenticated read diagnostics](qualify_kind.py).
Choose 0 to 60 additional minutes of read observations. The original client
Pod keeps the identity issued to it at commissioning.

Only the commissioned receipt and diagnostic report belong in the diagnostics
artifact. Raw inventories stay in the temporary working directory. The separate
reproducibility job builds the five programs twice and compares them. The
chart's service image holds the first set. Both builds share one runner, so they
are no evidence of builder independence.

These checks leave all ten claims open. Read timings do not establish durable
revocation times, paired route budgets or approved writes. Use the
[qualification procedure](../../../docs/how-to/qualify-test-environment-1a.md)
for claim evidence and independent review.

## Optional claim diagnostics

The [manual workflow](../../../.github/workflows/test-environment-claims.yml)
runs on protected main for the repository owner. It uses the same scanned
distribution as the commissioned rehearsal and starts a new disposable cluster.
No production credentials or external deployment are needed.

The client first confirms that the read-only policy refuses an unapproved
annotation. During each of 60 UTC minutes, it then reads the seeded record
and asks the local revocation authority to revoke that read's transaction.
The CLI checks each signed acknowledgement. For these drills only, the
isolated chart sets `revocationDrillTiming`. Each minute must have one
matching local timing record with the acknowledged sequence and hash.
The authority's monotonic clock is unsigned and local to the process.
A missing or late observation, changed workload identity, unexpected response
or failed cleanup fails the run.
A fresh read at the end checks the seed and the empty note list. Pull request
CI runs a one-minute regression on the original disposable fixture.

The two retained JSON files contain a diagnostic receipt and summary.
No credential is presented to the connector probe. No backend store is copied.
The harness measures acknowledgements only. It cannot prove backend journal
contents, time to refusal at the gateway, or a completed approved write.
All ten claims remain open. No acceptance file is written.

## Private offline inputs

Use the matching source checkout for the offline helpers. The engineering
archive records the fixture sources. Running the checker also requires the
repository's traceability tools.

For an isolated catalog exercise, point `FIXTURE_OUTPUT` at a new empty
directory with mode 0700 outside the checkout. Set `FIXTURE_SERVICE_IMAGE`
and `FIXTURE_CLIENT_IMAGE_SHA256` as for the read fixture. Run
`cargo run --locked -p tatarus-extproc-server --example commission_fixture -- generate-test-write`.
The separate mode produces a signed evaluation catalog, registry, access
policy, trust roots, three private task keys and their public pins. Check
`write-custody.json` with `claim_write.require_test_custody`. Keep all output
private and destroy it after the exercise. It cannot issue workload identities,
start a write service, grant a task or substitute for a person's approval.
The Helm rehearsal remains read-only.

- `claim_journal.parse_store` accepts private snapshot bytes and returns only
  counts. The checksum detects corruption. Provenance requires separate review.
- `claim_collect` checks the structure of individual observation records.
  The collector must independently establish which attempts were refused.
  Missing responses and transport errors are inconclusive.
- `claim_captures.stage_claim(proofs, candidate, claim, source, source_sha256, deployment=manifest_path, image_inventory=inventory_path)`
  checks a separately collected measurement against its reviewed digest,
  candidate, deployment manifest and test-environment cluster. Supply the
  verified build’s `distribution.json` as the image inventory. The temporary
  read diagnostic has an extra checker Pod and only checks topology, so its
  inventory cannot qualify a release. Use a private directory outside
  the checkout with the pinned cluster files and any required day file or
  route plan. Staging creates one new capture and returns its digest. It
  never writes a pass index. The complete review still needs independent
  evidence, the cross-claim checks in `qualify_1a.py` and the
  [qualification procedure](../../../docs/how-to/qualify-test-environment-1a.md).
