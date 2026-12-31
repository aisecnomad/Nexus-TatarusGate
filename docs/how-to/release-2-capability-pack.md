# Verify the Phase 4 and 5 integration candidate

Use a dedicated, clean Linux checkout with full parent history. The parent
commits in [the manifest](../../tools/ci/capability_pack.py) bind the
combined matrix, signed findings, admission, controller, framework adapters and FIPS transform.
The reviewed model and Envoy hashes are checked independently of the runner environment.
A change to those parents needs review and a fresh run. Keep all receipts
with the exact commit under test. A merge or rebuild creates a new candidate.

The governance group must include all ten controller passes on one binary.
Row 4 must cover the wrong approval type, single redemption, alternate root
access and renewal of a token issued before payment protection was enabled.

## What each run proves

- `python3 -B tools/ci/build_fips.py --regression` checks the FIPS build,
  runs ordinary workspace tests and separately executes every exact case
  under the [thirteen architecture rows](../../tools/ci/capability_matrix.py)
  and governance. It also compiles the staged Go controller with the
  race detector and checks ten exact rollout, admission, discovery and route
  publication tests. The Go test binary has its own digest and makes
  no FIPS claim. Install the workflow's Go toolchain and a C compiler.
  It inventories the external tests and release measurements in the manifest.
  Use the report option below to record their results.
- Adding `--capability-report` requires the external cases to run in the
  same staged workspace and target directory. A missing target, fixture,
  failed or skipped case, changed executable or wrong ancestry prevents
  publication. A previous report is never replaced. Record a failed run
  separately and retry with a fresh output path. Every ignored functional
  case in the compiled Rust harnesses must be classified. The registered
  external cases and release measurements in the manifest are executed here.
  `isolated_envoy_qualification` is classified and run by the isolated
  network-namespace workflow, not by this pack.
  `live::an_unmodified_mcp_client_reads_through_stock_envoy` needs the pinned
  client packages in [examples/mcp-client](../../examples/mcp-client/requirements.txt);
  it is classified here and run by the stock Envoy workflow.
  `approved::processes::approved_write_survives_a_backend_process_restart`
  needs the packaged connector and backend. The engineering distribution
  workflow runs it in the [isolated kind Pod](../../deploy/rehearsal/commission/README.md#run-the-isolated-write-pilot).
  A new or missing ignored case fails the run.

## Run the external cases

Use the toolchain and pinned bindgen in the
[build workflow](../../.github/workflows/fips-candidate.yml). Run as an
unprivileged user on a worker with loopback and Unix sockets, PostgreSQL
17+ server and matching client tools including `pg_dump` and `pg_restore`,
OpenSSL, curl and a disposable Docker daemon for the digest-pinned PostgreSQL
replay tests. Use Go 1.26.12 with `GOTOOLCHAIN=local` and set
`TATARUS_ENVOY_BIN` to the absolute path of the executable pinned by
[the stock Envoy 1.40.2 workflow](../../.github/workflows/envoy-wire-server.yml).
Set `TATARUS_SPIRE_ARCHIVE` to the absolute path of the Linux
amd64 musl archive pinned by the [SPIRE rehearsal](../../examples/spire-workload-api/rehearse.py).
Use the Linux amd64 OPA 1.4.2 static build, OpenFGA 1.23.0, OpenTelemetry
Collector 0.120.0 archive and OpenBao 2.7.3 pinned by the fixture script.
Set `TATARUS_OPA_BIN`, `TATARUS_OPENFGA_BIN`, `TATARUS_OTELCOL_BIN` and
`TATARUS_VAULT_BIN` to their absolute executable paths. Leave
`TATARUS_VAULT_POSTGRES_URL` unset. Each database lease test provisions
its own password-protected PostgreSQL cluster on loopback and stops it
after the test. Require all twenty adapter cases and verify the executable
digests in `adapter_sha256`.
Configure the checksum-verified binaries in
[`TATARUS_KUBE_FIXTURES`](reviewed-workload-admission.md) and all paths
and the model digest in the [media fixture guide](media-inspection.md).
Use controlled fixtures with no customer data or production credentials.

```sh
export TATARUS_DEVCONTAINER_IMAGE=docker.io/library/python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
docker pull "$TATARUS_DEVCONTAINER_IMAGE"
out="$(mktemp -d)"
python3 -B tools/ci/build_fips.py --target-dir "$out/build" \
  --regression --capability-report "$out/results.json"
```

The Linux FIPS workflow provisions [pinned disposable fixtures](../../tools/ci/phase5-fixtures.sh)
and saves a version 2 report after all checks pass. Inspect the result against
the manifest. Require every row from 1 through 13, the separate governance
group and one external pass for every required case in the manifest. Each named case must run once in
the targeted pass. The runner rejects zero matches, duplicate or skipped tests,
an ordinary library in place of a test binary and changed executable hashes.

Check memory persistence and erasure,
discovery replay and budget, admission through the API server, watch-store
authorisation and restore, and real recorded media conversion. Check
the five durable exchange-proof cases, native PostgreSQL replay, SPIRE
rotation and withdrawal, and SPIRE outage and recovery. Require all 15 stock
Envoy wire cases, concurrent listener discovery, the signed read, annotation,
outage and post-commit outcome recovery, grpc-go
interoperability, the relay read and mint outage, a network-isolated Docker
workspace read, ten live taint checks and the token service nonce restart
and session-loss check. The connector fixture runs the staged client and
service in separate containers with a read before and after a store restart.
The Envoy loopback fixture checks paired reads and inventory failures. These
local samples cannot establish deployed latency. Six of the live taint checks
cover [protected recordings](protected-recordings.md).
They exercise separate conversion and release decisions, durable MNPI taint
on withheld results, and refusal of late, mismatched or unacknowledged results.
Compare the commit, parents, OS, kernel, target and executable hashes against the
approved candidate. Retain the workflow run and fixture provenance with
the report. The report is unsigned and cannot certify an environment,
supply an independent audit or establish a deployment result.

## Release measurements

Hosted CI lists the pending measurements in
`release_measurements_pending`. It cannot establish timing on the reference
hardware. On a dedicated, quiet reference worker, use the same fixtures
and commit with a fresh target and report path.

```sh
export TATARUS_DEVCONTAINER_IMAGE=docker.io/library/python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
docker pull "$TATARUS_DEVCONTAINER_IMAGE"
out="$(mktemp -d)"
python3 -B tools/ci/build_fips.py --target-dir "$out/build" --regression \
  --release-measurements --capability-report "$out/release-results.json"
```

This uses the release test profile throughout. It measures signing, paired exchange,
hook cost, Cedar latency and buffered reads through stock Envoy with healthy and
unavailable inventory. The runner prints the measurements and publishes a report
with an empty pending list once every measurement passes.
Keep the raw timings and reference worker configuration with the result.

## Interpreting a candidate

The engineering matrix exercises spotlighting, fast-path detection, auditing,
Cedar, routing, converted media, MNPI, W3C context and receipts, identity,
delegation, data planes, mode restrictions and memory. The exact cases are
regression checks with different scopes. A passing row alone cannot certify
production latency, a deployed data plane, an enterprise provider or a managed
workstation. Require the same revision to pass Verified CI, including the native
framework tests, Node bridge, controller race tests and isolation checks.

For RMP-122 through RMP-125, retain the verified inventory and builder refusal
results alongside the controller's unchanged snapshot and xDS assertions,
the scanner budget and interrupted scan results and the API server persistence
checks. For RMP-126 retain the module startup and binary digest. For RMP-127
reconcile each row against deployment evidence. The [acceptance register](../traceability/acceptance.md)
remains authoritative. RMP-120 requires four consecutive weeks of soak evidence,
game-day records and an independent external red-team report. Never turn a CI
report into operational sign-off.

## Promotion and recovery

Apply `crates/tatarus-governance/sql/discovery-complete-generation.sql`
with the schema owner before upgrading the discovery writer and read-only
admission client. Keep promotion frozen until a complete, signed scan of
the active enforced generation commits. Monitor refused promotions, 503s,
outstanding discovery holds and ambiguous commits. Reconcile the durable
watermark before a retry. On rollback, freeze publication, drain the writer
and keep the new column, holds, access ledger and key-retirement state.
Do not resume promotion through an older reader that lacks the generation
check. Requalify the corrected candidate before opening promotion.
