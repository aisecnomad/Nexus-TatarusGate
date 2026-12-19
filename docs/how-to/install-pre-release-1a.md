# Install an engineering candidate of Release 1a

Use these artifacts to rehearse the [one-cluster Release 1a path](../release-contract.md#the-path)
in an isolated environment. An engineering build is **unsigned and unqualified**.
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
`engineering-build.json`. The candidate directory contains build records
and inventories; the executable bytes are in the distribution archives.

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

The required [disposable cluster rehearsal](../../.github/workflows/engineering-distribution.yml)
consumes the same verified images and packaged chart. It uses pinned kind,
Kubernetes and Calico inputs to exercise an authenticated read, missing
authorization and unapproved-write refusals, selected network-denial cases
with positive controls, and connector replacement on the retained volume.
Inspect `pre-release-1a-cluster-<full-commit>` for that run's result. The
[fixture guide](../../examples/release-1a/README.md) explains its development
CA, synthetic pod identities and other test-trust boundaries. This short
rehearsal is not an approved-write deployment, a latency qualification,
independent review or the 30-day revocation series.

## Run the downloaded candidate in a disposable cluster

> **Not runnable at this revision.** The runner in this section installs the
> per-service chart that was folded into
> [`deploy/helm/tatarusgate`](../../deploy/helm/tatarusgate/README.md). It was not
> ported to the consolidated chart and stops at start-up without creating
> anything ([known limit DOC-6](../kernel/known-limits.md#library-claims-that-are-not-a-live-control-tg-aud-077)).
> The rehearsal that Verified CI runs against the consolidated chart is the
> [commissioned `kind` exercise](../../deploy/rehearsal/commission/README.md).
> The procedure below is kept as the record of how the per-service rehearsal ran.

Use a dedicated Linux amd64 runner with a **local rootful Docker daemon**,
Python 3.12 with `venv`, Bash, curl, Git, the GitHub CLI and the native build
prerequisites for the repository's Rust 1.100.0 toolchain. The fixture and
probe are compiled locally; the deployed service binaries come from the
downloaded candidate. Allow network access to the pinned tool and image
sources. Do not use a production Docker daemon or a remote Docker context.

Select a successful reviewed workflow run and its full **built commit**.
For a pull-request run this can be a synthetic merge commit, not the pull
request's head. Check out that exact revision in a clean, separately
reviewed source copy. Set `RUN_ID` and `COMMIT` from the trusted run record,
then run the following from that checkout's root. Keep the complete
download: the runner rejects added, missing or changed inventory files.

```sh
set -eu
umask 077
: "${RUN_ID:?Set the reviewed GitHub Actions run ID}"
: "${COMMIT:?Set the full built source commit}"
test "$(git rev-parse HEAD)" = "$COMMIT"
test -z "$(git status --porcelain)"
REHEARSAL_DIR="$(mktemp -d "$HOME/tatarus-1a.XXXXXXXX")"
gh run download "$RUN_ID" --repo aisecnomad/Nexus-TatarusGate \
  --name "pre-release-1a-$COMMIT" --dir "$REHEARSAL_DIR/artifacts"
python3.12 -m venv "$REHEARSAL_DIR/python"
"$REHEARSAL_DIR/python/bin/python" -m pip install \
  --require-hashes --only-binary=:all: -r tools/ci/requirements-traceability.txt
"$REHEARSAL_DIR/python/bin/python" -I -B tools/traceability/package_candidate.py \
  --verify "$REHEARSAL_DIR/artifacts/distribution"
bash tools/helm/fetch_helm.sh "$REHEARSAL_DIR/helm"
rustup toolchain install 1.100.0 --profile minimal --no-self-update
export CARGO_TARGET_DIR="$REHEARSAL_DIR/target"
cargo +1.100.0 build --release --locked -p tatarus-extproc-server \
  --example chart_fixture --message-format=json \
  > "$REHEARSAL_DIR/chart-fixture-build.jsonl"
python3 - "$REHEARSAL_DIR" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
records = [json.loads(line) for line in
           (root / "chart-fixture-build.jsonl").read_text().splitlines()]
paths = [record["executable"] for record in records
         if record.get("reason") == "compiler-artifact"
         and record.get("target", {}).get("name") == "chart_fixture"
         and record.get("target", {}).get("kind") == ["example"]
         and record.get("executable")]
if len(paths) != 1:
    raise SystemExit("expected exactly one compiled chart_fixture executable")
(root / "chart-fixture-path").write_text(paths[0])
PY
FIXTURE_HELPER="$(cat "$REHEARSAL_DIR/chart-fixture-path")"
bash examples/release-1a/run-cluster.sh \
  "$REHEARSAL_DIR/artifacts" "$FIXTURE_HELPER" \
  "$REHEARSAL_DIR/helm/helm" "$REHEARSAL_DIR/python/bin/python" \
  "$REHEARSAL_DIR/cluster-run"
```

The runner downloads checksum-pinned kind, kubectl, Envoy and Calico inputs,
creates a private Kubernetes context and installs the packaged chart with
fresh disposable trust. It does not use the caller's kubeconfig, cloud
credentials or registry credentials. It starts the actual candidate services,
checks the read/refusal cases and selected CNI denials, and replaces the
connector pod while retaining its PVC. Inspect
`$REHEARSAL_DIR/cluster-run/evidence/summary.json` and the accompanying
diagnostics. A successful summary says `test-trust-unqualified` and
`qualified: false`.

The runner removes its cluster, generated signing material and kubeconfig
on exit; it retains the evidence directory. Treat a cleanup error as a
failed run and inspect the named disposable resources. To operate a longer
rehearsal with independently supplied identities, use the manual deployment
steps below instead. On a rootless-only host, use the documented
[Docker service rehearsal](../../examples/release-1a/README.md) or run this
same command on a disposable rootful runner. A Docker-only result does not
substitute for the CNI checks.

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

Use the versioned chart from the artifact's `chart/` directory or the
[`deploy/helm/tatarusgate`](../../deploy/helm/tatarusgate/README.md) source at the
same commit. Follow its Secret key inventory and fixed configuration
paths exactly. Set `CHART` to that chart, `VALUES` to reviewed values
containing only public configuration and existing Secret references, and
`NAMESPACE` to the pre-created enforcement namespace.

The chart deploys one gateway pod with stock Envoy and the processor,
one connector pod with its separate backend process, tokend, the
revocation authority and three individually identified WAL replicas.
Each StatefulSet is a singleton with retained state; this chart does not
make in-memory service state highly available. The chart currently
enables the standalone **read path**. The embedded approved-write
rehearsal is separate and the chart does not turn its trusted host APIs
into a deployed approval service.

Provision the separate agent namespace before installation. The installer
needs permission to create the chart's NetworkPolicies in both namespaces.
Review selectors, DNS access and any explicitly configured PostgreSQL
replay-store access against the actual environment. Every service image,
including stock Envoy, must be pinned by SHA-256 digest. Import the
reviewed image archives into your authenticated registry before selecting
those references. Docker import or registry conversion can change a
manifest's format and digest; verify the resulting image content and
record the actual registry digest instead of assuming the local tag or
an archive checksum is that digest. `distribution.json` records the
shared image configuration digest as well as the OCI manifest digest for
this comparison.

The storage driver must support exclusive writer attachment, file locks,
atomic rename and directory synchronization. The chart defaults to
`ReadWriteOncePod` and retains PVCs on uninstall. Its group-accessible
volume roots are only a bootstrap mechanism: non-root init containers
create owner-only child directories and copy configuration there. Runtime
state uses those private children. Verify ownership and mode on the actual
CSI driver; never relax a service's checks to accommodate a mount.
The chart pins a separate preparation image for these filesystem steps;
service runtime images contain no shell.

First render and review the explicit bootstrap. All service replicas stay
suspended while the two one-time jobs create new backend and revocation
state. Never bootstrap a replacement volume as a recovery shortcut.

```sh
set -eu
helm lint "$CHART" -f "$VALUES"
helm template r1a "$CHART" --namespace "$NAMESPACE" -f "$VALUES" \
  --set suspend=true --set bootstrap.enabled=true > "$BOOTSTRAP_MANIFEST"
helm upgrade --install r1a "$CHART" --namespace "$NAMESPACE" -f "$VALUES" \
  --set suspend=true --set bootstrap.enabled=true
kubectl --namespace "$NAMESPACE" wait --for=condition=complete --timeout=120s \
  job/r1a-bootstrap-connector job/r1a-bootstrap-revocation
```

Require both jobs to complete and investigate any failure before
continuing. Existing state makes initialization fail; it is not a reason
to remove a PVC. Render and retain the running manifest, then activate
the same release with bootstrap disabled:

```sh
set -eu
helm template r1a "$CHART" --namespace "$NAMESPACE" -f "$VALUES" \
  --set suspend=false --set bootstrap.enabled=false > "$DEPLOYMENT"
helm upgrade r1a "$CHART" --namespace "$NAMESPACE" -f "$VALUES" \
  --set suspend=false --set bootstrap.enabled=false
```

Compare the installed resources and actual image digests to the retained
manifest. Startup copies of Secrets do not refresh automatically; plan
SVID rotation and signed-input changes with coordinated restarts and the
same persistent state. Preserve the writer identity needed to replay
outcomes. A container restart preserves its pod UID; replacing a pod
does not. When the writer is pod-bound, drain and complete a reviewed
writer handover before replacing it. A StatefulSet name and a retained
PVC alone cannot make the old journal belong to a new writer. The chart's
TCP readiness probes do not authorize traffic.
Perform the authenticated checks below before opening the route.

Set the [sender and WAL access values](../../deploy/helm/tatarusgate/README.md)
before activation. The processor requires configured security adapters unless
the isolated evaluation mode is selected explicitly.

The chart separately enables native Token Service working-certificate
refresh. The processor uses `--refresh-working-certificates`; the
connector uses `--token-service-address`. Startup fetches the published
certificates over SPIFFE-pinned mutual TLS with a 250 ms deadline and
verifies their root, class, subject and current validity. Running
services refresh every five seconds and atomically replace the validated
set without resetting replay, budget, catalog or decision-version state.
A failed refresh retains the previous certificates only until their
original expiry. It does not provide immediate compromised-key retirement
during a publication outage; the existing certificate window can be up
to 12 hours. This mechanism does not rotate staged SVID Secrets or supply
a full SPIRE enrollment workflow.

## Start, verify and admit traffic

1. Install the network restrictions and persistent storage first. Record
   the CNI that actually enforces NetworkPolicy. Admission must prevent
   workloads from obtaining host networking, privileged execution or host
   mounts. A policy object alone does not prove packet isolation.
2. Start the WAL replicas and revocation authority, then tokend and the
   connector/backend, then the processor and stock Envoy. Require current
   verified revocation state and WAL quorum. A TCP listener proves only
   that the process is listening; it does not prove signed-input, policy,
   revocation or backend readiness.
3. Send a reviewed read through Envoy. Confirm its operation ID, request
   digest and audience at decision, intent, mint, dispatch and backend.
   Join its signed outcome and receipt. Check the actual backend journal,
   not just the gateway's HTTP status.
4. Run the negative cases in the table below before admitting a write.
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
a spent approval or accept a withdrawn configuration.

The backend uses `--seed` only on its first start. On recovery use the same
state directory without `--seed`; never delete an existing snapshot to
make startup succeed. The [backend recovery contract](../../crates/tatarus-connector/README.md#approval-and-recovery-contract)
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
