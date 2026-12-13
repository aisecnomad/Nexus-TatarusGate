# Check operational evidence

Use the [offline checker](../../tools/traceability/operations.py) to compare
an independently reviewed record with the [runbook index](runbooks.md)
or the recovery and soak targets. It reads a local record and the checked-out
runbooks. It cannot execute a drill, authenticate its evidence or change
[acceptance](../traceability/acceptance.md).

## Check one record

Get the record digest and deployment identity from the signed review
manifest. Keep originals and failed attempts in the evidence store.
Use the reviewed checkout that contains the runbooks used by the operators.

```sh
python3 -I tools/traceability/operations.py "$RECORD" --sha256 "$RECORD_SHA256" \
  --commit "$COMMIT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --environment "$ENVIRONMENT" --requirement "$REQUIREMENT" --scope "$SCOPE"
```

Exit 2 rejects malformed, mismatched or incomplete input. Exit 1 reports
missed targets in `review_required`. Exit 0 means the recorded values
satisfy the checks below. Every report sets `release_authorized` to false.
Even on exit 0 a reviewer must check the signatures, source records,
time synchronisation, exercise conditions and any corrective action.

## Input

Use a UTF-8 JSON object up to 32 MiB with the following five fields.
See [arithmetic fixtures](../../tools/traceability/test_operations.py)
for examples. Never submit test inputs as measured observations.

| Field | Meaning |
|---|---|
| `schema` | `tatarus.operations.v1` |
| `candidate` | Object with full Git `commit`, manifest `deployment_sha256` and `environment` |
| `scope` | `fixture` for calculator tests or `measured` for an actual exercise |
| `requirement` | `RMP-080`, `RMP-112` or `RMP-120` |
| `data` | Object for that requirement as defined below |

Use lowercase hexadecimal digests. Record UTC instants as integer Unix
milliseconds. Future instants are invalid. Record loss durations in
nonnegative whole milliseconds, rounding fractions upwards.

### RMP-080 · Reference rehearsals

Key `data` by the exact filenames from the 16-row runbook table, including
`.md`. Each value has four fields. Supply `runbook_sha256` of the page
bytes used in the drill, `receipt_sha256` of the dated execution record,
`completed_ms`, and `outcome` of `pass`, `fail` or `inconclusive`. Compare
all records against the reference deployment. Preserve earlier attempts.
A recorded failure counts as an execution that still requires review.

### RMP-112 · Regional recovery

Record `declared_ms`, `traffic_moved_ms`, `report_sha256` and `stores`.
Use exactly four store keys, each with `restored_ms` and `loss_ms`.
Record the database mapping in the report and measure each independently.

| Store | Recovery from declaration | Maximum data loss |
|---|---|---|
| `postgres_1`, `postgres_2` | 30 minutes each | 5 minutes each |
| `vault` | 30 minutes | 5 minutes of new grants |
| `policy_registry_configuration` | 30 minutes | None |

Traffic must move within 15 minutes of declaration. Use the latest
recovery time across policy, Registry and configuration. Check the
[regional runbook](regional-failover.md) and [DEP-207 through DEP-229](../traceability/requirements/19-deployment-availability-performance.yaml)
separately for revocations, root keys, receipt gaps, Valkey, pinned tenants
and reconciliation. Release 1a uses the [within-region restore](restore-from-backup.md)
and makes no regional failover claim.

### RMP-120 · Soak, game days and outside assessment

Provide `intervals`, `game_days` and `external_report_sha256`. Each ordered
interval has `start_ms`, `end_ms` and `report_sha256`. End instants are
exclusive. Intervals must join exactly, covering at least 28 consecutive
days. Each game day has `completed_ms` and a distinct `receipt_sha256`.
The checker requires records and an outside report digest. Verify the
approved game day schedule, continuous workload, telemetry completeness,
assessor independence, findings and disposition separately. RMP-120
remains a deliverable outside the 33 phase exit rows.
