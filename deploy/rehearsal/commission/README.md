# Commission an engineering read fixture

## Run the three-node kind check

On a native Linux amd64 machine with Docker and buildx, install the repository's pinned Rust toolchain, kind v0.33.0, kubectl v1.37.0, Helm v4.3.3 and Python 3.11 or later. Use a clean checkout at the revision named by both source fields in the commissioned engineering distribution. The report includes this commit and the SHA-256 of the exact distribution manifest. Compare them to the separately reviewed run before accepting the observations. Run from the checkout root with a new path for the report.

```bash
python3 -I -B deploy/rehearsal/commission/kind_read.py /path/to/engineering-distribution \
  --report "$PWD/commissioned-read.json"
```

The runner creates two disposable installations in sequence, each with a control plane and two workers.
By default the first uses a read-only Registry. The second gives the same pinned read the additional
`code_execution` classification. There is no code execution handler. Both installations
use the same service image, chart, team policy and reviewed platform floor. Each gets
fresh evaluation keys, Pod identities and storage. The runner verifies the processor's
mounted bundle before and after the calls with `tatarusctl policy verify`. Two distinct
fixture signers must verify and the floor must match the Cedar blob of the exact build commit.

The first installation sends a read for the reserved fixture ID `policy-error` before
the ordinary read in the same MCP session. A test-only team rule triggers a Cedar integer
overflow on that input. The response must be HTTP 403 with `policy_error` at gate 5.
The ordinary read must succeed, leaving the four records described below. The auditor
checks the signed root and child audience, scope, actor, tree and hop budget. These
records omit token expiry and sender binding, which the mTLS exchange test checks separately.

The classified installation must return HTTP 403 with `policy_denied` at gate 5.
Its separate audit must find exactly the matching root mint on all three replicas.
A denial before policy, a transport failure, an unexpected dispatch or a missing replica
fails the run. The receipt holds this result under `floor_denial_control`.

Before mounting version 1, the fixture verifies the signed predecessor and attempts four
version 2 publications against its schema and teams. The unchanged floor must sign.
The three weaker candidates must fail at the probe, replay and structural checks respectively.
The report binds the outcomes to the generated bundle and installed floor by digest.
No candidate is installed. The replay corpus is synthetic and the two installations
have different Registries. These engineering controls leave RC-2, RC-3 and RC-8 open.

For each installation the runner follows the same commissioning procedure. It verifies the package hashes, imports the service image into each node and selects the Linux amd64 manifests from the pinned Envoy and Python image indexes. It obtains ten distinct Pod UIDs from Kubernetes (eight service Pods, the smoke client and the auditor) before issuing SVIDs, stages the signed inputs, and queries the running Token Service over mTLS. The gateway and connector start with its published working certificates. The smoke client checks authenticated revocation health before minting one root for its agent and requesting the randomly seeded record.

The runner creates the smoke client's NetworkPolicy before its Pod. The policy
denies ingress and limits egress to cluster DNS and the selected gateway and
Token Service endpoints. The opt-in write check also needs the processor's
approval endpoint. Keep this namespace dedicated to the rehearsal. Kubernetes
combines grants from every matching policy, so another grant may widen egress.
The rehearsal does not qualify an operator's agent namespace. Retain independent
evidence for RC-1 at that boundary, including backend isolation and credentials.

Before network checks and again after the read, the runner verifies each of the eight ClusterIP Services selects only its intended Pod and routes to the correct named TLS container port. Service selectors and port checks complement the live Calico checks. The positive control requires HTTP 200 from both root mint and gateway, the exact record ID and body hash, an empty notes list, the expected ready containers and image IDs, three distinct WAL nodes, and the audit reader's listing described below. The receipt records the actual read attempt. Any unexpected refusal fails the check. The private working directory and cluster are removed when the runner exits. Only the sanitized JSON receipt is intended for upload. A single kind host supplies all three nodes. The test measures application behavior under the installed CNI. Independent fault domains and NetworkPolicy enforcement require separate evidence.

After the read succeeds, the runner reads the deployed receipt log as an audit reader. A second Pod beside the smoke client, the auditor, exists before identities are issued, so its SVID names its Pod UID. Its identity is `spiffe://drill.example/ns/audit/sa/wal-reader`. The signed WAL access document enrols that identity as a reader and gives it no write grant. The Pod carries its own label, and the chart's `walReader` selectors open TCP 8443 on the three WAL replicas to that label. Until the read is done the Pod waits in an init container. From there the runner checks that each WAL replica accepts a connection and that the gateway, processor, connector, Token Service and revocation authority do not. The smoke client still reaches no WAL replica.

The runner then releases the Pod. An init container copies the SVID and the configuration with `tatarusctl stage-runtime`, and one container runs `tatarusctl export-wal` once. The runner reads `records.json` through a separate container that holds no key, parses it strictly and compares it with what one read writes. The command exits 0. All three replicas answer, apply the commissioned access document and report no damage. No record is unverified. The listing holds one dispatch intent for `get_record` and one committed outcome for the same operation, both written by the processor. It holds the Token Service's two mint records, one for the root token and one for that operation. It holds no other record kind and no digest twice, and each replica reports as many records as the listing holds. Any other finding fails the check. The receipt keeps the replica count, the record counts by kind, the number of unverified records, the exit code, whether the read's records were found and the SHA-256 of `records.json`. It keeps no record. A refusal is recorded in fixed words with the counts the runner could take, and the runner prints the auditor Pod's log with the other sanitized diagnostics.

This shows that an enrolled reader with its own identity and its own network path finds the read's signed records on all three replicas. It shows no more than that. The trust roots declare evaluation custody, and every key belongs to this one run. The rehearsal writes no receipts, so the listing joins no record to a receipt. One host supplies all three nodes. The listing is not signed. The step is an engineering observation and never the qualification of a release claim.

## Generate inputs manually

From the matching repository checkout on Linux, the Cargo example below generates a fresh evaluation keystore, two synthetic reviewer identities, one platform-admin identity, signed read-only Registry and catalog, proved Cedar platform floor and team policy, WAL grants for three replicas with one enrolled audit reader, revocation reader policy and role configurations. It uses the workspace lockfile and the repository's signing and certificate APIs. The private trust roots, SVIDs and authority keys belong to that single exercise. Each new run uses an empty, owner-only output directory.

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

The fixture writes files under `inputs/configs/<role>` and `inputs/secrets/<role>`. The chart consumes these as release-named ConfigMaps and Secrets according to its installation guide. The files under `inputs/configs/auditor` are for no chart role. They are the configuration of `tatarusctl export-wal` for the audit reader, with the trust roots and the access document it names. Stage ordinary public resources only after checking the root pin. Stage sensitive files as Secrets. The read route is `records-v1`, issuer is `https://tokens.dev.example`, resource is `https://records.internal/mcp` and revocation cluster is `local-drill`. Use port 9443 for the processor and port 8443 for each other Service. Use the chart's role-specific Service names and the Kubernetes DNS suffix `svc.cluster.local`. The application audience and SVID names are fixed in the signed fixture.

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
| audit reader | /ns/audit/sa/wal-reader |

Arrange an authorized smoke-client Pod called `<release>-smoke-client` and an auditor Pod called `<release>-auditor`. After Kubernetes assigns Pod UIDs, record a JSON object with ten entries. Map each of the seven StatefulSet Pod names, the smoke-client Pod name and the auditor Pod name to its actual `metadata.uid`. For the tenth entry, use the stable key `<release>-gateway` and the UID of the single running Envoy Deployment Pod with its generated name. An example of this mapping is [observed_identities](kind_read.py). Generate the SVIDs once per set of Pod instances.

```bash
export FIXTURE_POD_UIDS="$FIXTURE_OUTPUT/pod-uids.json"
cargo run --locked -p tatarus-extproc-server --example commission_fixture -- issue
```

Read the completion marker `trust-root-sha256.txt` for signed inputs and `identities/ca-sha256.txt` for issued identities before staging. If generation stops before the relevant marker appears, start in a new private directory.

The X.509 authority exists only in process memory. The leaf SVIDs under `identities/<role>` last three hours. Put the processor server certificate, its CA and its node key in the processor identity Secret. Put the envoy client certificate in the chart's separate envoy-client Secret. Do not copy the processor private key into Envoy. The entry catalog's forwarding gateway is the envoy client SPIFFE ID, not the processor. Provision the backend seed, backend credential, authorized client network policy, private storage and UID bindings according to the chart. The engineering software keystore belongs only to the Token Service. Replacements with new Pod UIDs require corresponding new identities and a coordinated trust update.

Start the WAL replicas, revocation authority and Token Service. Fetch `GET /v1/token/keys` over authenticated mTLS from the running Token Service. Put the returned JSON object's nonempty `certificates` array in the processor and connector configuration files named `working-certificates.json` before their final startup. This replaces the fixture's temporary signed bootstrap certificate. The processor requires the file even with automatic refresh enabled.

The chart defaults to manual refresh. [Restage both files](../../helm/tatarusgate/README.md#refresh-working-certificates) after each key rotation or Token Service restart. The `kind_read.py` rehearsal explicitly sets `refreshWorkingCertificates: true` so both programs follow key changes automatically. This allows the entire connector Pod, including the backend and init containers, to reach the Token Service and cluster DNS.

The pull-request rehearsal also measures reads from the commissioned checker Pod.
Its `commissioned-read.json` artifact contains `read_latency` for healthy operation
and for each WAL replica paused in turn. Healthy operation uses one batch of
100 reads. Each replica gets five separate pauses of 20 measured reads apiece.
The paused process cannot drain its TCP accept queue. Bounding each pause
leaves room for the mandatory TLS probe after sampling. The driver verifies
the same task, the other two replicas and TLS behavior around every pause,
then verifies recovery before continuing. A replica counts only if all five
corresponding control reads succeed. This measures repeated short outages.
A sustained two-minute outage needs a separate assessment.

Within each batch, four workers offer a read every 1150 ms. Each session
uses two of the caller's 120 discovery requests per minute.
Each read obtains a fresh root, negotiates an
MCP session, calls the tool and checks the seeded record. Latencies start at
the scheduled offer and include queueing, DNS, TLS and response verification
inside the Pod. Each ordered sample contains elapsed nanoseconds and a terminal
outcome. Each scheduled read has a ten-second deadline. A queued read that
has already expired records a timeout without minting a token. The nearest-rank
p99 includes all 100 samples per condition, including failed and timed-out reads. Use the
success count alongside it. An interrupted batch produces no measurement.
This fixture characterizes one workload. Release qualification also requires
a matched baseline, the full dependency matrix and budgets fixed in advance.
[RC-10 measurement procedure](../../../docs/how-to/measure-route-latency.md)

After the inventory and outage checks, the same PR rehearsal stops the verified
Token Service container in the disposable kind cluster. It waits for exactly
one kubelet restart on the original Pod, then obtains a fresh grant and checks
the seeded record through Envoy. The client verifies both reads, and the driver
requires different authenticated transaction IDs before and after the restart.
The IDs remain private. The receipt records elapsed time through that
successful read. This recovery exercises the existing Pod identity and volume.
A replacement Pod with a new identity needs separate commissioning.

The source-only smoke client uses the Python standard library. Run it from the authorized client workload with access to the engineering client SVIDs under `$IDENTITIES`. Its `--keys` form emits the public certificate list. Its read form reports the HTTP statuses and whether the returned record ID matched.

```bash
python3 -I -B read_smoke.py --secrets "$IDENTITIES" --token-host "$FIXTURE_RELEASE-tokend" --keys
python3 -I -B read_smoke.py --secrets "$IDENTITIES" --token-host "$FIXTURE_RELEASE-tokend" \
  --gateway-host "$FIXTURE_RELEASE-gateway" --pod-uid "$POD_UID" --record sample-1
```

An authorized edge can mint a short-lived root for the actual agent SVID and Pod UID. The agent presents it for `get_record` on a seeded record through the gateway. A successful application check compares the returned record ID with the seed. Keep bearer tokens in memory. Record concrete response statuses, replica acknowledgements, identities and content digests separately from the generated inputs. Independent custody, production operator approval and release qualification require their own evidence.

The audit reader lists the receipt log after the read. Give it a dedicated identity that has only the reader grant. Set the chart's `walReader` selectors to the namespace and the label of the auditor Pod. The rehearsal restricts auditor egress to cluster DNS and the release's WAL replicas. Check its image and mounts before issuing credentials. In that Pod, copy `identities/auditor` to `/run/tatarus/identity` and `inputs/configs/auditor` to `/run/tatarus/config`, and create the directory `/var/lib/tatarus/private`. The account that runs the command owns the copies and the directory, and no other account can read the key or enter the directory. The [auditor](kind_read.py) Pod makes them with `tatarusctl stage-runtime`. Then run the export once. Use a new output directory outside the state directory. Create its parent first, owned by the operator and protected from other writers.

```bash
tatarusctl export-wal --config /run/tatarus/config/export.json --output /export/private/wal
```

The command writes `records.json` in that directory. It exits 0 only when every record it read verified and no replica reports damage. The listing holds identifiers and digests and is not signed. Keep it with the same care as the generated inputs.

To rebuild the source-only handoff, run the distribution builder or archive the listed paths from the clean source checkout.

```bash
tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$(git show -s --format=%ct HEAD)" --mode=0644 \
  -cf - crates/tatarus-extproc-server/examples/commission_fixture.rs \
  deploy/rehearsal/commission/README.md deploy/rehearsal/commission/read_smoke.py \
  deploy/rehearsal/commission/kind_read.py deploy/rehearsal/commission/qualify_kind.py \
  deploy/rehearsal/commission/qualify_claims.py deploy/rehearsal/commission/claim_revocation.py \
  deploy/rehearsal/commission/claim_policy.py deploy/rehearsal/commission/claim_review.py \
  deploy/rehearsal/commission/write_image.py deploy/rehearsal/commission/write_pilot.py \
  deploy/rehearsal/commission/claim_delegation.py deploy/rehearsal/commission/claim_publication.py \
  deploy/rehearsal/commission/claim_installation.py deploy/rehearsal/commission/claim_failover.py \
  deploy/rehearsal/commission/claim_session.py deploy/rehearsal/commission/claim_private.py \
  deploy/rehearsal/commission/claim_captures.py deploy/rehearsal/commission/claim_journal.py \
  deploy/rehearsal/commission/claim_collect.py deploy/rehearsal/commission/claim_write.py \
  deploy/rehearsal/commission/claim_floor.py deploy/rehearsal/commission/calico.lock.json \
  | gzip -n > engineering-fixture-source.tar.gz
tar -tzf engineering-fixture-source.tar.gz
```

The archive is an overlay for the matching repository checkout. Its shared test helpers, crates and dependency lockfile come from that checkout.

## Optional read diagnostics

The manual [read diagnostics workflow](../../../.github/workflows/test-environment-qualification.yml)
reuses the engineering build and scans. It deploys the same scanned distribution
to a fresh cluster and runs [authenticated read diagnostics](qualify_kind.py).
Choose 0 to 60 additional minutes of read observations. The original client
Pod keeps the identity issued to it at commissioning. The audit reader runs
once, after the commissioned read. The rehearsal compares the listing with the
authenticated transaction in memory. Only the resulting boolean
`audit_export_confirmed` goes into the diagnostic receipt. On failure the
runner reports a fixed message and keeps raw Pod logs out of the build log.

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

The client first confirms that an unapproved annotation is refused. The read
fixture does not offer `annotate_record`, so without `--review-policy` this
exercises no policy or approval decision. During each of 60 UTC minutes, it
then reads the seeded record and asks the local revocation authority to revoke
that read's transaction.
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
  read diagnostic keeps both observers outside the release namespace.
  Use a private directory outside
  the checkout with the pinned cluster files and any required day file or
  route plan. Staging creates one new capture and returns its digest. It
  never writes a pass index. The complete review still needs independent
  evidence, the cross-claim checks in `qualify_1a.py` and the
  [qualification procedure](../../../docs/how-to/qualify-test-environment-1a.md).

## Review RC-2 and RC-3 on the installed candidate

On a PR or push the distribution workflow also supplies
`--qualification-report "$RUNNER_TEMP/policy-review.json"`. This mode binds
its evidence link to the GitHub Actions run, attempt and checked-out commit.
It first tests connector conformance from that checkout. Only the first
installation enables `testEnvironmentDelegationCheck` and admits a classified
annotation definition to the Registry for the denial control. The Token
Service catalog remains read-only and no connector write task is issued.
That Registry also states that the connector checks revocation with its
commit, which it does not. Without the statement the Registry refuses the
annotation before the floor is asked
([QL-18](../../../docs/kernel/known-limits.md#release-artifacts-and-qualification)).

On one installation and session the gateway must deny the annotation at
gate 5, refuse a policy evaluation error and permit the seeded read. The
auditor must find exactly the read's four verified records across all three
replicas. The separate classified-read installation is a regression check.
Its results never enter either claim.

The client reads the lifetime and sender of the root accepted by the
gateway. For a successful exchange, the isolated Token Service rechecks
the actual child against the verified parent and the destination grant.
On unsigned copies it requires the strict wire decoder to reject a second
audience and the pre-signing guard to reject an extra write scope and an
expiry one second beyond the parent. The checks never sign an expanded
grant. The runner joins both services to the same audited transaction and
child token. After a real spend the connector checks the signed child with
one verifier input changed at a time. It requires the precise error for an
unrelated audience, extra required scope, a clock past expiry, and a
different sender. It emits one bounded observation without bearer bytes.
The runner checks both certificate digests against the issued leaves and
joins the token IDs and times to the audited mints.

The runner checks the full installation before and after the calls and
runs the test-environment checker on each claim in order. It publishes the
capture and a machine proposal. It does not write the reviewer index named
`RC-2` or `RC-3`. Only the public summary and digests leave the private
working directory. Two maintainers recheck the candidate, build,
installation pins and control outcomes, then write that index if they
accept the capture. The diagnostic workflow and the full release gate stay
separate.

On PRs and pushes, `--check-private-review` also saves and rechecks
the source files in the runner's temporary directory. No private file is
an artifact. For an operator-witnessed run outside CI, use
[`--private-review-dir` and the offline verifier](../../../docs/how-to/qualify-test-environment-1a.md#retain-a-private-reviewer-copy).
This separate mode retains a fixed list of private inputs and proposals
with producer `operator-collector`. It excludes the generated keys,
bearer credentials, kubeconfig, Pod logs and reviewer indexes. The WAL
listing does contain transaction and token identifiers. Protect the copy
and authenticate its digest separately.

The same run records a tool-list decision for each of the two registered
tools and exercises a successor publication after RC-3. This uses the
packaged CLI and two temporary same-host policy signers. The separate
`publication_rehearsal` report must say `accepted: false`. It carries
the two input hashes, signed envelope hashes, and the refusal mechanism and digest of each of the three counterexamples.
See [the RC-8 procedure](../../../docs/how-to/qualify-test-environment-1a.md#review-the-rc-8-publication-exercise)
for the evidence a reviewer must keep and how to separate signer custody.

## Run the isolated write pilot

On a PR or push the workflow also passes `--write-envoy "$envoy"` with
the stock Linux amd64 binary. The runner compares its bytes to the
[pinned digest](../../../examples/envoy-baseline/main.go) before it can run.
This mode requires the RC-2 and RC-3 measurements and the RC-8 rehearsal
from the first installation. It does not change the installed read route.

The runner verifies the service archive, preserves its filesystem layers
and appends the candidate's test executable and Envoy. It imports this
new image by digest into one worker on the same disposable cluster. Only
the pilot Pod uses it. The Pod has a read-only root, an empty scratch
volume, no mounted service account token and deny-all network policy.
The processor, supervisor, Token Service, identity provider and notification
fixture run in the test harness. The approval uses a simulated authenticator.
Stock Envoy, the packaged connector and its durable record backend run as
separate processes in the Pod.

The [test](../../../crates/tatarus-extproc-server/tests/token_exchange/approved/processes.rs)
checks the approved note, repeats the request, and requires a gate 5
refusal. It kills and restarts the backend, compares the saved commitment
and single effect with the approved bytes, checks the fixture log recovery
and retracts the note. A replaced Pod, restart, image change, skipped test
or missing result fails the check.

Retain `approved-write-pilot.json` with `policy-review.json`. Compare their
candidate and connector digests. The pilot receipt identifies its separate
image and test. It contains no approval bytes or process logs. This is
engineering evidence only. A formal write still requires an actual human
approval and the [configured chart and WAL path](../../../docs/how-to/qualify-test-environment-1a.md).
