# Check operational evidence

Use the [offline checker](../../tools/traceability/operations.py) to compare
an independently reviewed record with the [runbook index](runbooks.md)
or the recovery and soak targets. It checks a local record, its source
files and the checked-out runbooks. It cannot execute a drill,
authenticate its evidence or change
[acceptance](../traceability/acceptance.md).

## Check one record

Get the record digest and deployment identity from the signed review
manifest. Keep originals and failed attempts in the evidence store.
Use the reviewed checkout that contains the runbooks used by the operators.
For a measured exercise, obtain the source files and place them in a private,
read-only directory. For RMP-120 obtain the plan digest independently from
the schedule approved before the exercise. Use the following command in Bash.

```bash
options=(--scope measured --evidence-dir "$EVIDENCE_DIR")
if [[ "$REQUIREMENT" == RMP-120 ]]; then
  options+=(--plan-sha256 "$PLAN_SHA256")
fi
python3 -I tools/traceability/operations.py "$RECORD" --sha256 "$RECORD_SHA256" \
  --commit "$COMMIT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --environment "$ENVIRONMENT" --requirement "$REQUIREMENT" "${options[@]}"
```

Measured records now require their sources. Preserve a historical digest-only
record until its producer can provide the matching source files. Never
relabel measured data as a fixture. For the original calculator tests use
`--scope fixture` alone. Adding source options also exercises the file
checks with fixture-scoped documents.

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
The source checks compare the approved schedule with receipts and
measurements. Review workload realism, telemetry correctness, assessor
independence, findings and disposition separately. RMP-120
remains a deliverable outside the 33 phase exit rows.

## Prepare the measured sources

Store each referenced file under its lowercase SHA-256 digest with no
extension. Supply a distinct regular file per observation and per original.
The checker reads up to 32 MiB per object and 512 MiB across the source
directory references. It checks the bytes before parsing an observation.
It refuses empty files, symbolic links, repeated file digests and duplicate
JSON keys. Retain originals and sensitive reports in restricted storage.

Each receipt or report digest in the input points to a UTF-8 JSON object
with exactly these fields.

| Field | Value |
|---|---|
| `schema` | `tatarus.operations-source.v1` |
| `candidate`, `scope`, `requirement` | Copy the three fields of the reviewed record exactly |
| `kind` | `runbook`, `regional`, `plan`, `soak`, `game` or `outside` |
| `data` | The fields for this kind below |
| `source_sha256` | Digest of the raw original associated with the observation, omitted for `plan` |

The approved plan is itself a source object. Pass its digest separately.
For other kinds also include the original bytes, such as the assessor's
report, under the digest in `source_sha256`. The checker counts all
verified files. It computes from the structured observations and hashes
the opaque originals. A reviewer must authenticate the originals and
compare the extracted values with them. Files alone cannot prove who
signed a report, prove that the reports are complete or grant a pass.

Use stable identifiers of 1 to 128 lowercase ASCII letters, digits,
periods, underscores or hyphens. Start each with a letter or digit.
Counts are nonnegative integers. The
[source tests](../../tools/traceability/test_operations.py) assemble
small disposable examples for each kind.

### Runbook receipts

Use `kind` of `runbook`. Include `page` (the runbook filename),
`runbook_sha256`, `outcome` and `completed_ms` matching the index.
Add `started_ms`, the `reviewer` identifier and a boolean `targets_met`.
The report lists the elapsed time for every page. A missed target,
inconclusive outcome or failed exercise requires review.

### Regional report

Use `kind` of `regional`. Match `declared_ms` and `traffic_moved_ms` to
the main record. Include distinct `lost_region` and `recovery_region`
identifiers. Give the same four names in `stores`, each with its observed
`restored_ms`. For both databases and the vault supply `last_ack_ms`
before or at declaration and `recovered_through_ms`, the last continuous
point in that history recovered in the surviving region. Their difference
must reproduce the reported loss. For policy, Registry and configuration
supply `expected_sha256` and `applied_sha256` for comparable signed
inventories. A mismatch requires review even if reported loss is zero.

Record `fenced_ms`, `pinned_tenants_moved` (a count),
`revocations_replayed_ms`, `first_delegation_ms`, `limits_rebuilt_ms`,
`first_high_impact_ms` and `first_completed_ms` for the first completed
governed probe. Use null for `first_high_impact_ms` only if there was no
such call. A governed probe completed before either PostgreSQL database
was restored requires review. A probe between the two restore times
receives `primary_restore_unverified` because the numbered databases do
not identify the primary. Check the original database mapping to
confirm the primary was available for the probe (`DEP-172`).
Review any delayed fence, movement of pinned tenants or early
resumption of delegation or high-impact traffic. The first high-impact
call must wait for all four stores, traffic routing, delegation, revocation
replay and reconstruction of the running limits.

For `reconciliation` export the same nonempty cohort of successful
post-recovery probes from independent sources. Provide arrays `intents`,
`mints`, `outcomes`, `receipts` and `backend` containing SHA-256 digests
of the canonical operation IDs. Preserve duplicates. Also supply
`unresolved`, an array of operation digests still unresolved after the
drill, including uncertain in-flight operations. Duplicates, set differences
and unresolved operations require review. Retain failed attempts and all
other traffic for [full reconciliation](reconcile-replicas.md). Recover
an uncertain outcome from independent evidence before considering a retry.

### Soak plan, observations and assessment

Use the following four kinds for RMP-120.

| Kind | Required data |
|---|---|
| `plan` | `approved_ms` at or before the soak and games, distinct `operator_org` and `assessor_org` identifiers, positive `sample_ms`, positive `min_attempts` per sample and a nonempty `games` array |
| `soak` | The interval's `start_ms`, `end_ms` and ordered `attempts_per_sample` counts, one per full planned sample period |
| `game` | Scheduled `id`, matching `completed_ms` and `outcome` of `pass`, `fail` or `inconclusive` |
| `outside` | Approved `assessor_org`, `completed_ms` on or after plan approval, total `findings` and count `unresolved` |

Each entry in `games` needs a unique `id` and a completion window from
`start_ms` inclusive to `end_ms` exclusive. Supply one receipt per planned
exercise. Missing workload samples and incomplete schedules invalidate the
record. Below-plan traffic, unsuccessful games and unresolved findings
require review. Treat the original outside report and the disposition of
all findings as mandatory review inputs even when the counts reconcile.
