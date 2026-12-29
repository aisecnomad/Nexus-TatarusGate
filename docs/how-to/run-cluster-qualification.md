# Run Release 1a live cluster qualification

Use [`tools/qualification/cluster_qualify.py`](../../tools/qualification/cluster_qualify.py) to
collect and validate live observations against a real multi-machine Kubernetes cluster (at least
three `Ready` nodes with distinct `bootID`, `machineID`, and `systemUUID`, running the three
`tatarus-wald` replicas on three separate nodes).

The harness refuses `kind://` clusters and single-host container clusters via
[`cluster_record.py`](../../tools/traceability/cluster_record.py), never fabricates observations,
never translates missing RC-6 telemetry into `null`, never modifies
[`docs/traceability/acceptance.json`](../traceability/acceptance.json), and always outputs
`release_authorized: false`.

## Prerequisites

1. A real 3+ node Kubernetes cluster with an enforcing NetworkPolicy CNI, restricted Pod Security
   admission, and a ReadWriteOnce CSI driver.
2. Release 1a installed from the digest-pinned Helm chart
   ([`deploy/helm/tatarusgate`](../../deploy/helm/tatarusgate/README.md)) with:
   - `securityAdaptersConfig` armed (OPA, OpenFGA with optional `bearer_token`, receipt spool, Vault),
   - `grantCounter.mode=postgres` (after applying
     [`grant_counter.sql`](../../crates/tatarus-exchange-proof/sql/grant_counter.sql) and
     [`authenticator_counter.sql`](../../crates/tatarus-exchange-proof/sql/authenticator_counter.sql)),
   - `approvalVerifier.enabled=true` for the reversible annotation write path,
   - `reconciler.enabled=true` after one supervised `tatarusctl reconcile-wal --initialize --checkpoint-store` run.
3. The exact candidate `COMMIT` (40-hex), immutable rendered `DEPLOYMENT` manifest, `ENVIRONMENT`
   label, and a private `0700` `PROOFS` directory outside the Git checkout.

## Step 1 — Preflight cluster isolation record

```sh
set -eu
umask 077
python3 -I -B tools/qualification/cluster_qualify.py preflight \
  --commit "$COMMIT" \
  --deployment "$DEPLOYMENT" \
  --environment "$ENVIRONMENT" \
  --proofs "$PROOFS" \
  --namespace "$NAMESPACE" \
  --context "$KUBE_CONTEXT"
```

This writes `PROOFS/cluster.nodes`, `PROOFS/cluster.pods`, and `PROOFS/cluster` only if the cluster
passes every multi-machine and WAL placement check in `cluster_record.py`.

## Step 2 — Verify installed floor and stage RC-1..RC-9 captures

Check that the installed Cedar floor matches `release-1a.cedar` at `$COMMIT`:

```sh
python3 -I -B tools/qualification/cluster_qualify.py verify-floor \
  --commit "$COMMIT" \
  --installed-floor "$INSTALLED_FLOOR_PATH"
```

Stage each live observation file (`RC-1` through `RC-9`) through `qualify_1a.py` validation (any
failing or incomplete observation is refused and deleted rather than left in `PROOFS`):

```sh
python3 -I -B tools/qualification/cluster_qualify.py stage-capture \
  --claim RC-1 \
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

- **RC-6:** Feed every UTC minute's verified kill-drill telemetry into
  [`revocation_capture.py`](../../tools/traceability/revocation_capture.py) using
  `cluster_qualify.record_rc6_minute(..., telemetry_complete=True)`. Missing telemetry is rejected
  as inconclusive. Export `RC-6.00`..`RC-6.29` and `RC-6.capture` only after 30 full calendar days
  (43,200 closed minutes) plus the separate `stale` (5,000 ms) and `unverified` boundary runs.
- **RC-10:** Use `cluster_qualify.McpHttpsClient` (supporting both MCP `2025-11-25` stateful
  sessions and `2026-07-28` stateless calls over TLS 1.3 with exact leaf pinning) with
  `run_paired_latency_arm()` against your pre-reviewed `PROOFS/RC-10.plan` (`tatarus.route-plan.v2`)
  for `normal` and every declared dependency failure arm.

## Step 4 — Offline cross-claim verification and signing preflight

```sh
python3 -I -B tools/qualification/cluster_qualify.py verify \
  --commit "$COMMIT" \
  --deployment "$DEPLOYMENT" \
  --environment "$ENVIRONMENT" \
  --proofs "$PROOFS" \
  --include-series > "$OUT/observations.json"
```

After all 10 claims pass independently and across the RC-5/RC-7/RC-9 cohort joins, proceed to:
- [Candidate rebuild & two-maintainer review](review-release-candidate.md) (requires live `main`
  ruleset `28669761` passing `check_main_ruleset.py`),
- [Binary distribution verification](verify-release-distribution.md), and
- Container OCI archive + CycloneDX SBOM keyless signing verification via
  [`tools/traceability/release_image_signing.py`](../../tools/traceability/release_image_signing.py).
