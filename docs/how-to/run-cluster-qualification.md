# Run Release 1a live cluster qualification

Use [`tools/qualification/cluster_qualify.py`](../../tools/qualification/cluster_qualify.py) to
collect and validate live observations against a real multi-machine Kubernetes cluster (at least
three `Ready` nodes with distinct `bootID`, `machineID`, and `systemUUID`, running the three
`tatarus-wald` replicas on three separate nodes).

Use `--profile production` for every command. For the separate
[test-environment profile](qualify-test-environment-1a.md) follow its own procedure.
The production harness refuses `kind://` clusters and single-host container clusters via
[`cluster_record.py`](../../tools/traceability/cluster_record.py), never fabricates observations,
never translates missing RC-6 telemetry into `null`, never modifies
[`docs/traceability/acceptance.json`](../traceability/acceptance.json), and always outputs
`release_authorized: false`.

## Prerequisites

1. A real 3+ node Kubernetes cluster with an enforcing NetworkPolicy CNI, restricted Pod Security
   admission, and a ReadWriteOnce CSI driver.
2. Release 1a installed from the digest-pinned Helm chart
   ([`deploy/helm/tatarusgate`](../../deploy/helm/tatarusgate/README.md)) with the following settings.
   - `securityAdaptersConfig` armed (OPA, OpenFGA with optional `bearer_token`, receipt spool, Vault),
   - `grantCounter.mode=postgres` (after applying
     [`grant_counter.sql`](../../crates/tatarus-exchange-proof/sql/grant_counter.sql) and
     [`authenticator_counter.sql`](../../crates/tatarus-exchange-proof/sql/authenticator_counter.sql)),
   - `approvalVerifier.enabled=true` only for a separately reviewed external verifier integration,
   - `reconciler.enabled=true` only after the supervised initialization below. Keep keys and bearer credentials out of ConfigMaps.
3. The exact candidate `COMMIT` (40-hex), immutable rendered `DEPLOYMENT` manifest, `ENVIRONMENT`
   label, and a private `0700` `PROOFS` directory outside the Git checkout.

### Write-path limits

Neither `tokend` nor the external processor exposes a network Desk endpoint for the
external verifier image. The PostgreSQL authenticator counter has no shared WebAuthn
runtime caller. A rendered Service, a successful TCP connection or a provisioned counter
table does not demonstrate a human approval or a completed write. Leave the affected
claims open until a reviewed integration records a real approval, the resulting
annotation, the required refusals, and independent backend and audit evidence.

### Configure the optional verifier

Run a separately reviewed mTLS ticket service such as the verifier's `desk` subcommand.
Use an image built from this revision. Set `approvalVerifier.origin` to the browser's
HTTPS relying-party origin. Provide its `tls.crt` and `tls.key` in `originSecret`.
Keep the workload certificate, key and CA in a distinct `identitySecret`. Set
`approvalVerifier.spiffeId` to the exact workload identity and authorize it only
for the ceremony role at the Desk. Keep ticket intake under a separate identity.

Set `approvalVerifier.deskService` to the Service name and `deskSpiffeId` to its
expected SPIFFE ID. Under `externalDependencies.approvalDesk`, select the service
namespace using `kubernetes.io/metadata.name`, its pods using `podLabels`, and
the same TCP `port` for service and target. Set both ingress selectors for the
browser proxy. Roll the workload via `inputRevision` after rotating a staged secret.
A TCP readiness probe checks the listener only.

The chart does not install a signed annotation task or annotation authority.
Keep grants disabled unless the deployment independently provides those inputs.
Use a dedicated processor role with only schema usage and execute on `debit_grant`.
The authenticator role must be separate. A failed or uncertain transaction refuses
the operation. The next request may reconnect, without replaying the transaction.
Use the directory counter only with a single writer on a private durable volume.

### Initialize the reconciler

Before enabling the CronJob, mount separate witness, checkpoint and output claims.
Create a `private` subdirectory on each, owned by UID 10017 with mode `0700`. For the
supervised run mount those same subpaths at `/var/lib/tatarus/witness`,
`/var/lib/tatarus/checkpoints` and `/var/lib/tatarus/output`. Set `witness_dir` to
`/var/lib/tatarus/witness` in the reviewed configuration and supply the separate
read-only receipt stream, signing key and identity. Run once as UID 10017.

```sh
tatarusctl reconcile-wal --config /run/tatarus/config/reconciler.json \
  --initialize --checkpoint-store /var/lib/tatarus/checkpoints \
  --output /var/lib/tatarus/output/initial
```

Check the report, retained checkpoint digest and witness independently before allowing
scheduled `--auto-chain` runs. If state is missing or inconsistent, stop and investigate.
Do not reinitialize an existing deployment.

## Step 1 — Preflight cluster isolation record

```sh
set -eu
umask 077
python3 -I -B tools/qualification/cluster_qualify.py preflight \
  --profile production \
  --commit "$COMMIT" \
  --deployment "$DEPLOYMENT" \
  --environment "$ENVIRONMENT" \
  --proofs "$PROOFS" \
  --namespace "$NAMESPACE" \
  --context "$KUBE_CONTEXT"
```

This writes `PROOFS/cluster.nodes`, `PROOFS/cluster.pods`, and `PROOFS/cluster` only if the cluster
passes every multi-machine and WAL placement check in `cluster_record.py`. Use a new directory
for each deployment. The harness refuses to overwrite changed observations. Node and Pod
inventories may contain private data. Retain them outside Git and public CI artifacts. Have
a second reviewer compare the inventories against the provider records and confirm which
manifest and commit were actually deployed.

## Step 2 — Verify installed floor and stage RC-1..RC-9 captures

Check that the installed Cedar floor matches `release-1a.cedar` at `$COMMIT`.

```sh
python3 -I -B tools/qualification/cluster_qualify.py verify-floor \
  --profile production \
  --commit "$COMMIT" \
  --installed-floor "$INSTALLED_FLOOR_PATH"
```

Collect and authenticate the [observation fields](qualify-release-1a.md#observation-fields)
independently. Run from the reviewed repository root. Supply each raw `observations` object
for RC-1 through RC-9. Stage RC-6 only after the drill export described below. Invalid
inputs leave existing observations intact. Retain any failed runs separately.

```sh
python3 -I -B tools/qualification/cluster_qualify.py stage-capture \
  --claim RC-1 \
  --profile production \
  --commit "$COMMIT" \
  --deployment "$DEPLOYMENT" \
  --environment "$ENVIRONMENT" \
  --proofs "$PROOFS" \
  --observations "$RAW_RC1_OBS" \
  --evidence-url "https://evidence.example/runs/r1a#rc1" \
  --conditions "3-node Calico cluster, real connector + backend journal" \
  --write-index
```

## Step 3 — Rolling 30-day RC-6 drill ingestion and RC-10 paired latency

For [RC-6](collect-revocation-evidence.md), initialize a new private store with
`init --profile production` and register each independently collected production
roster before ingesting its minutes. Include `"profile": "production"` in the roster
and boundary documents. Use the Python helper
`cluster_qualify.record_rc6_minute(..., telemetry_complete=True)` only for complete
telemetry. Export after 43,200 consecutive closed UTC minutes plus the independent
`stale` (5,000 ms) and `unverified` boundary runs. Copy the exact exported files
`RC-6.00` through `RC-6.29` and `RC-6.capture` into `PROOFS`. Supply the capture's
`observations` object to `stage-capture --claim RC-6 --write-index`.

For [RC-10](measure-route-latency.md), review the synthetic cases and the measured
`tatarus.route-plan.v2` with `"profile": "production"` before collecting either arm. Pin `cluster_qualify.py` as
`collector_sha256` and keep the plan digest independently. Set `client` to a
`cluster_qualify.McpHttpsClient` with an explicit HTTPS path, CA file, client certificate,
owner-private key file and independently verified DER server leaf digest. Legacy MCP
`2025-11-25` uses a separate session per worker. Stateless MCP `2026-07-28` cases must
include the protocol version and client capabilities in `params._meta`. Both modes send
the original reviewed JSON bytes and require complete JSON responses.

For each baseline and gateway run under normal conditions and every declared outage,
supply the exact arm manifest digest, a unique run ID, and a private trace directory.
The caller manages warm-up and witnesses the outage through the final response.

```python
report = cluster_qualify.run_paired_latency_arm(
    plan_path=proofs / "RC-10.plan", plan_sha256=reviewed_plan_digest,
    arm=arm, condition=condition, run_id=run_id,
    deployment_sha256=arm_manifest_digest, invoke=client.invoke_case,
    case_payloads=payload_bytes_by_sha256,  # {sha256: bytes}
    schedule=scheduled_cases,  # [(attempt, offset_ns, sha256), ...]
    output_trace=traces / f"{run_id}.trace",
)
```

Use `route_capture.py` with the independent run windows to assemble the original
`RC-10.capture` and prepare the [RC-10 index](qualify-release-1a.md#files-in-proofs).
The plan sets concurrency. The wrapper limits each arm to 10,000 attempts, 32 workers
and a 60-second offer window.

## Step 4 — Offline cross-claim verification and signing preflight

```sh
python3 -I -B tools/qualification/cluster_qualify.py verify \
  --profile production \
  --commit "$COMMIT" \
  --deployment "$DEPLOYMENT" \
  --environment "$ENVIRONMENT" \
  --proofs "$PROOFS" \
  --include-series > "$OUT/observations.json"
```

After all ten claims pass and RC-5, RC-7 and RC-9 cover the same operations, continue with the release checks.

- [Candidate rebuild & two-maintainer review](review-release-candidate.md) (requires live `main`
  ruleset `28669761` passing `check_main_ruleset.py`),
- [Binary distribution verification](verify-release-distribution.md), and
- Container OCI archive + CycloneDX SBOM keyless signing verification via
  [`tools/traceability/release_image_signing.py`](../../tools/traceability/release_image_signing.py).
