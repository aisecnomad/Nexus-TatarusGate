# Install an engineering candidate of Release 1a

Use these artifacts to rehearse the [one-cluster Release 1a path](../release-contract.md#the-path)
in an isolated environment. An engineering build is **unsigned and unqualified**,
unless the signing workflow made it on `main`: then it is unqualified and has
[signatures you can check](verify-pre-release-1a.md).
An archive, Debian package, image or chart does not establish any of the ten
deployment claims. The [acceptance matrix](../traceability/acceptance.md) and
[release verification](verify-release-distribution.md) remain separate.

The runtime consists of stock Envoy, `tatarus-extproc-server`,
`tatarus-tokend`, three `tatarus-wald` replicas, the revocation authority
served by `tatarusctl`, and `tatarus-connector`. The connector's backend
subcommand owns the records and their persistent commitment journal.
The backend is accessible through its authenticated Unix socket, not a
public TCP service. The gateway and workload must never receive that
socket or its credential.

## Build and verify the artifacts

The [engineering distribution workflow](../../.github/workflows/engineering-distribution.yml)
builds the five services from the exact checked-out commit and retains an
artifact named `pre-release-1a-<full-commit>`. It also runs for relevant
changes through Verified CI and can be started manually for a selected ref.
It publishes no registry image or GitHub release. Download only a completed,
successful run and record its repository, workflow revision and commit.
The workflow's short retention period is not an evidence archive; copy the
reviewed artifacts to your own immutable store. The download retains
`distribution/`, `candidate-build/candidate/`, `chart/`, `image-scans/` and
`engineering-build.json`. The candidate directory contains the five programs,
their build records and inventories.

To build locally, follow the [candidate builder prerequisites](review-release-candidate.md#prepare-the-inputs):
clean canonical source, the pinned native Linux amd64 Rust toolchain, a
reviewed preloaded Cargo cache and an output directory outside the checkout.
The builder locates rustup in the operator's `$HOME/.rustup` before creating
its private home. Export an absolute `RUSTUP_HOME` for a custom location.
Set `COMMIT` to the full revision and `BUILD_TOOLS`, `BUILD_OUT` and
`DIST_OUT` to new absolute paths outside the checkout. Run at that source
checkout's root.

```sh
set -eu
python3.12 -m venv "$BUILD_TOOLS"
"$BUILD_TOOLS/bin/python" -m pip install --require-hashes --only-binary=:all: \
  -r tools/ci/requirements-traceability.txt
"$BUILD_TOOLS/bin/python" -I -B tools/traceability/build_candidate.py \
  --commit "$COMMIT" --output "$BUILD_OUT"
"$BUILD_TOOLS/bin/python" -I -B tools/traceability/package_candidate.py \
  --candidate "$BUILD_OUT/candidate" --output "$DIST_OUT" --images
"$BUILD_TOOLS/bin/python" -I -B tools/traceability/package_candidate.py --verify "$DIST_OUT"
```

The packaging step consumes the candidate's existing bytes and verifies
their hashes and inventory subjects. It does not rebuild a service or
substitute a binary. Omit `--images` when preparing only the archive,
Debian package and Docker contexts. Use `--docker-host` when an explicit
local Docker socket is required. Cargo's frozen offline mode does not
sandbox build scripts; builder isolation is a separate control.

| Output in the distribution directory | Contents and use |
| --- | --- |
| `tatarusgate-<version>-linux-amd64.tar.gz` | Five executables under `bin/`, with build records and per-binary inventories under `share/tatarusgate/`. Extract to a new private directory and compare the executable hashes before use. |
| `tatarusgate_<version>_amd64.deb` | The same binaries under `/usr/bin/` and records under `/usr/share/tatarusgate/`. Requires Debian-compatible Linux amd64 with `libc6 >= 2.41-12+deb13u6` and `libgcc-s1`. It installs no credentials, service activation or maintainer scripts. |
| `docker-contexts/<service>/` | Fixed runtime build inputs for each service. Configuration, identities and state are supplied at runtime. |
| `images/<service>.oci.tar` | With `--images`, one OCI image archive per service, plus its image inventory. Use an OCI-compatible importer and verify the recorded manifest digest in the destination registry. |
| `images/<service>.docker.tar.gz` | The same image's Docker-load archive for local rehearsal. Load with `docker load --input ARCHIVE`; its local tag is `tatarusgate-engineering/<service>:<commit12>`. A local tag is not an immutable deployment reference. |
| `distribution.json`, `SHA256SUMS` | Source identity, artifact digests and engineering status. These are unsigned integrity records, not publisher authentication or release endorsements. |

The images use the digest-pinned, shellless distroless Debian runtime described in the
[packaging guide](../../packaging/README.md) and start one service as UID/GID `65532`.
The image entrypoint is `/usr/local/bin/<service>`; supply its subcommand
and configuration arguments. The backend process in the chart uses a
separate runtime UID so its Unix-socket peer check distinguishes it from
the connector. The package has no automatic service manager setup: use
the chart or a reviewed supervisor configuration. The default archive and
Debian version is `0.1.0~pre1a.g<commit12>`; the workflow packages the chart
as `0.1.0-pre.1a.<commit12>` with the full source revision as its app
version. Neither version format is a protected release tag.

Verify a distribution using verification code from a separately reviewed
source checkout. Matching checksums detect changed bytes; they cannot
authenticate an untrusted checksum file. The protected release's
[independent signatures and provenance](verify-release-distribution.md)
are still required before calling these artifacts a release.

The engineering workflow scans all five service images with the pinned
Trivy version and a current vulnerability database. It binds each full
report to the image's configuration digest, requires both its OS package
and Rust dependency inventory results, and rejects HIGH or CRITICAL
findings. The retained `image-scans/` directory contains every report,
database metadata and the summary. Review lower-severity and unclassified
findings as well: a passing threshold is not a claim of no vulnerabilities.
The scan describes those exact images and that database snapshot, not a
future rebuild, a deployment or every external dependency.

## Run the downloaded candidate in a disposable cluster

The [current Helm chart](../../deploy/helm/tatarusgate/README.md) uses a single
service image containing all five binaries. The per-service images above
remain useful for individual service evaluation. Do not put one of them
in `images.services`. The [retired rehearsal](../../examples/release-1a/README.md)
explains the migration.

Use the **commissioned** artifact of the same reviewed run. It includes the
unified distribution, a Calico read receipt and a distinct backend recovery
observation. The unified image holds the five programs of the candidate above,
byte for byte, and has its own image digest. Each observation has its own
evidence scope. Verify the actual built revision, including any synthetic merge
commit, before selecting a download. Use a clean matching checkout and a
disposable Linux amd64 runner with a local Docker daemon and the
[commissioning prerequisites](../../deploy/rehearsal/commission/README.md).

For a signed run, complete [download and verification](verify-pre-release-1a.md)
first. In the same shell, keep `work`, `RUN` and `COMMIT` from that guide.
Use the verified archive directly. Stop on any error.

```sh
set -eu
umask 077
test "$(git rev-parse HEAD)" = "${COMMIT:?}"
test -z "$(git status --porcelain)"
python3 -I -B tools/ci/signed_distribution.py verify --commit "$COMMIT" \
  --downloads "$work/downloads" --signatures "$work/signatures" --cosign "$work/bin/cosign"
artifact="$work/downloads/commissioned-engineering-$COMMIT"
```

Only for a deliberately unsigned engineering rehearsal, obtain the
artifact with the following commands. Never use this path to continue
after a failed verification.

```sh
set -eu
umask 077
: "${RUN_ID:?Set the reviewed GitHub Actions run ID}"
: "${COMMIT:?Set the full built source commit}"
test "$(git rev-parse HEAD)" = "$COMMIT"
test -z "$(git status --porcelain)"
work="$(mktemp -d "$HOME/tatarus-1a.XXXXXXXX")"
artifact="$work/unsigned"
gh run download "$RUN_ID" --repo aisecnomad/Nexus-TatarusGate \
  --name "commissioned-engineering-$COMMIT" --dir "$artifact"
```

Continue with the artifact selected above.

```sh
set -eu
tar -xf "$artifact/engineering-distribution.tar" -C "$work"
dist="$work/engineering-distribution"
(cd "$dist" && sha256sum --check --strict SHA256SUMS)
export CARGO_TARGET_DIR="$work/target"
python3 -I -B deploy/rehearsal/commission/kind_read.py "$dist" \
  --report "$work/local-read.json"
```

The runner requires the binary and packaging revisions in the engineering
manifest to match the checkout. It creates a temporary cluster and observes
a seeded read, Service bindings and selected NetworkPolicy outcomes. An
enrolled audit reader then lists that read's records from the three WAL
replicas with `tatarusctl export-wal`, and the runner checks the listing.
Compare `local-read.json` with the original `commissioned-read.json`.
Expect different workload UIDs and trust material. Inspect
`backend-recovery.json` separately for the store replacement test.
A successful exercise leaves independent review, approved writes, the
rolling 30-day revocation series and deployment latency checks open.

## Prepare the deployment inputs

Use synthetic records and identities for an engineering rehearsal. Prepare
the following under the deployment's change process before starting traffic.
The chart and packages do not generate signers or business authority.

| Input | Required binding or protection |
| --- | --- |
| Candidate | Full source commit, all five binary digests, package digests and immutable image digests. Preserve the build record and inventories. |
| Identities | One trust domain and separately issued service identities. Envoy's connector-facing certificate is the processor's sender identity: the same key the processor presents to the Token Service, and a different key pair and SPIFFE ID from the processor listener certificate. The entry catalog lists that sender as a forwarding gateway. The listener identity remains the WAL writer and is not mounted into Envoy. |
| Signed inputs | Trust roots pinned independently, the signed Registry and entry catalog, the exact shipped platform floor, tool pins, working certificates and the signed WAL access document. |
| Backend | A connector-only credential, a private socket, synthetic seed records for the first start, and persistent storage for the backend snapshot. |
| Durable state | Per-writer gateway outcome journal, version guards, revocation state, per-replica WAL volumes and the backend snapshot. Keep state attached to its original writer identity. |
| Replay protection | The configured durable proof-replay store when enabling routes that carry an agent proof. Memory replay state cannot establish restart protection. |
| Collection | Independent backend arrival records, client observations, service and image inventory, a synchronized time source and a reviewed latency and revocation collection plan. |
| Reconciliation | Reader identity, independently pinned checkpoint history, protected report storage and an operator-owned scan schedule. |

Follow the [Token Service configuration](run-the-token-service.md),
[WAL replica configuration](run-a-wal-replica.md),
[backend setup](../../crates/tatarus-connector/README.md),
[proof replay configuration](token-proof-replay.md) and
[approval ceremony](service-approval-ceremony.md). Use the exact binary's
`--help` when constructing arguments. A configuration accepted by a library
does not establish that the standalone executable exposes that feature.

Tokend and WAL configuration files must be regular files owned by the
runtime account and protected from group or other writes. Their state
directories must be private, normally mode `0700`. Projected Kubernetes
Secrets and ConfigMaps are not directly suitable for those configuration
files: use a private, owned copy. Do not apply `fsGroup` to these state
directories. Private keys and backend credentials require owner-only access.
Do not put private keys, tokens or backend credentials in Helm values,
rendered manifests, image layers, logs or artifact archives.

## Install the Helm chart

Use the chart and unified image from one reviewed commissioned distribution.
The [operator guide](../../deploy/helm/tatarusgate/README.md) specifies the required
Secret names, signed inputs, selectors, WAL access pins and adapter modes.
Keep private data out of Helm values. Verify the actual OCI digest after
import and pin both the service and stock Envoy images. Protect the agent,
edge initiator and release namespaces independently.

Envoy runs in a Deployment. Its external processor runs in a separate
StatefulSet and listens on TCP 9443. The other Services listen on TCP 8443.
The connector Pod includes a backend accessible over a private Unix socket.
Seven singleton StatefulSets use retained ReadWriteOnce storage by default.
Keep one writer per volume. Confirm that file ownership, exclusive locks,
atomic rename and directory synchronization work with the selected CSI
driver. The chart's init containers use the unified image for staging.
The chart supplies a governed read path. Its standalone processor cannot
stage a task grant, approval ticket and agent proof. Keep any opt-in,
single-process annotation pilot on an isolated engineering host with
disposable identities. Combining those identities in this deployment
would break its key separation and would not test independent custody.

By default the processor and connector use staged signing certificates
and the chart grants the connector Pod no egress. To enable automatic
refresh, set `refreshWorkingCertificates: true` in your values file. This
allows the entire connector Pod, including the backend and init containers,
to reach the Token Service on TCP 8443 and cluster DNS on TCP/UDP 53.

Set `CHART` to the packaged chart, `VALUES` to a reviewed values file and
`NAMESPACE` to the prepared release namespace. On **new, empty volumes**
only, choose a short initialization window and render both states for
review. Use new private output files outside the source tree.

```sh
set -eu
: "${BOOTSTRAP_UNTIL_MS:?Set a near-term deadline in Unix milliseconds}"
helm lint "$CHART" --strict -f "$VALUES"
helm template r1a "$CHART" --namespace "$NAMESPACE" -f "$VALUES" \
  --set bootstrap.backend=true --set bootstrap.revocation=true \
  --set "bootstrap.notAfter=$BOOTSTRAP_UNTIL_MS" > "$BOOTSTRAP_MANIFEST"
helm template r1a "$CHART" --namespace "$NAMESPACE" -f "$VALUES" \
  --set bootstrap.backend=false --set bootstrap.revocation=false > "$STEADY_MANIFEST"
```

Follow [install, verify and recover](../../deploy/helm/tatarusgate/README.md#install-verify-and-recover)
with that chart and values file. The backend initializes on its first
start and the revocation init container prepares the journal. Disable
both switches after provisioning. Never bootstrap a replacement volume
to work around a missing journal. Plan for replacement Pod UIDs and
coordinate new SVIDs before rolling out the steady-state manifest.

Check the installed resources against the retained render. Then write the
[deployment manifest](qualify-release-1a.md#the-deployment-manifest), which
compares every container with the image inventory of the build. Its digest
identifies this installation in each observation, so do this before you collect
any. With the default `refreshWorkingCertificates: false`,
[restage both inputs](../../deploy/helm/tatarusgate/README.md#refresh-working-certificates)
after each six-hour rotation and every Token Service restart. Keep the
Token Service running while restaging the files.
The global `inputRevision` changes all eight workload templates.
Preserve volumes and identity continuity.
For a Pod-bound writer, drain and complete a reviewed
handover before replacing the Pod. A retained volume alone cannot assign
a journal to a new writer.

## Start, verify and admit traffic

1. Install the network restrictions and persistent storage first. Record
   the CNI that actually enforces NetworkPolicy. Admission must prevent
   workloads from obtaining host networking, privileged execution or host
   mounts. A policy object alone does not prove packet isolation.
2. Start the WAL replicas and revocation authority, then tokend. Call
   `GET /v1/token/keys` over authenticated mTLS on the running Token Service.
   Stage the response's nonempty `certificates` array as `working-certificates.json`
   in the processor and connector ConfigMaps as in the
   [commissioning sequence](../../deploy/rehearsal/commission/README.md).
   The processor requires this file even with automatic refresh enabled.
   Start the connector and backend, then the processor and stock Envoy.
   Require current verified revocation state and WAL quorum. A TCP listener
   proves only that the process is listening. Verify signed inputs, policy,
   revocation and backend readiness separately.
3. Send a reviewed read through Envoy. Confirm its operation ID, request
   digest and audience at decision, intent, mint, dispatch and backend.
   Join its signed outcome and receipt. Check the actual backend journal,
   not just the gateway's HTTP status.
4. Keep writes disabled on this chart. On a separately equipped deployment,
   run the negative cases in the table below before admitting a write.
   Exercise a reversible annotation only with all required task authority,
   independent approval, sender proof and backend preconditions in place.
   Preserve its retraction evidence and exact operation identity.
5. Retain the installed manifest, Helm values without secrets, image
   digests, runtime inventory, config and floor digests, collection plan
   and raw observations together. Record failures and incomplete cases.

The standalone service limits in the [pilot guide](qualify-the-read-pilot.md)
still apply. In particular, merely installing an annotation task does not
provide a task grant, approval or agent proof. Do not treat a successful
read canary as qualification of a write route.

## Operate and recover

Keep one active writer for each backend snapshot, gateway journal and WAL
replica volume. Monitor storage capacity, refused requests, revocation age,
WAL acknowledgements, unreconciled operations and signed outcomes awaiting
quorum. Resolve an unknown result against the backend's original operation
before considering another attempt. An `unrecorded` outcome is not a reason
to retry the effect with a new operation ID.

For a planned upgrade, drain new calls and collect the current journal and
reconciliation state. Preserve the volumes, anti-rollback guards, replay
history and writer identity. Review and sign higher-version inputs when
the Registry or policy changes. Restore a compatible executable with
current signed inputs when rolling back; restoring old state can re-enable
a spent approval or accept a withdrawn configuration. A backend from before
the `refused` arrival kind does not open a ledger that holds such a line
([limit CN1](../kernel/known-limits.md#tatarus-connector)).

The chart passes `--bootstrap-seed` only with `bootstrap.backend=true`.
On recovery, reopen the same state directory with bootstrap disabled.
Never delete an existing snapshot to make startup succeed. The [backend recovery contract](../../crates/tatarus-connector/README.md#approval-and-recovery-contract)
defines how its journal confirms a committed effect. Recover the gateway's
[signed outcomes](recover-dispatch-outcomes.md) with the same writer and
volume, then [reconcile every WAL replica](reconcile-replicas.md).

For an explicit initialization step before opening a socket, use
`tatarus-connector backend-init --state-dir PATH --seed FILE`. It refuses
an existing state directory. On a subsequent start,
`tatarus-connector backend-init --state-dir PATH` checks the existing store
and refuses missing or corrupt state. Keep the bootstrap step separate
from normal startup; automatically seeding a missing volume can re-enable
authorizations that the lost snapshot had already consumed.

Do not replace an established checkpoint with a new first-scan baseline.
Stop on a history mismatch, missing state, changed writer, expired record
chain or unresolved backend effect. Preserve the failed attempt and
investigate before reopening traffic.

## Collect each contract claim

Use the [observation format and checker](qualify-release-1a.md). The
engineering artifacts make a deployment possible; the following
observations determine whether that exact deployment qualifies.

| Claim | Required deployment observation |
| --- | --- |
| RC-1 | Connector read and annotation reach the backend. Requests from the agent and proxy positions, both with and without a captured credential, produce no backend handler arrival. Verify the CNI and socket boundary independently. |
| RC-2 | Record the installed floor digest. A permitted call dispatches; a floor-forbidden call and an evaluation error do not, even under a team permit. |
| RC-3 | Record audience, scope, expiry and sender binding at every hop. Extra audience, wider scope, later expiry and wrong-key cases are refused. |
| RC-4 | The granted action dispatches. An action outside the task and a benign-inspector override do not. Record the actual approval, relationship and cumulative-counter authorities used by the deployment. |
| RC-5 | Compare the exact operation ID, request digest and audience independently at decision, intent, mint, dispatch and backend for both read and annotation. Changed bytes, destination or operation produce no effect. |
| RC-6 | Collect every drill/gateway pair for the complete rolling 30 days, plus the exact 5-second stale boundary and never-verified case. Record last mint, dispatch and independent backend arrival separately. |
| RC-7 | Remove intent quorum and observe no dispatch. After an effect, lose outcome quorum, observe the caller signal through Envoy, restart with the same writer and volume, then recover the same signed outcome with one backend effect. |
| RC-8 | Retain the floor publication probes, corpus and structural-subsumption results. A weaker candidate is not signed without the explicit two-signer exception. |
| RC-9 | Join intents, mints, approval uses, outcomes and receipts for the same successful cohort. Removing or altering each record type raises a finding. Preserve the independent checkpoint history. |
| RC-10 | Measure both caller-route arms under the reviewed workload, normally and with each deployed dependency failing in turn. Keep errors, timeouts and outliers in the population. |

A short rehearsal cannot replace RC-6's 30-day series. The separate
eight-CPU Phase 0 reference benchmark is not a prerequisite imposed on
every Release 1a deployment; RC-10 records the hardware actually measured.
Missing telemetry is inconclusive, not an observed absence. Publish no
latency number from a component benchmark as a route measurement.

Only update the [contract states](../release-contract.md) and acceptance
rows after the corresponding run and its conditions are recorded. The
[independent build and review](review-release-candidate.md) and
[signed distribution](verify-release-distribution.md) gates still apply to
a release. Engineering artifact availability does not satisfy them.
