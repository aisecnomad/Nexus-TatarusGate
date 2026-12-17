# Compare Release 1a route latency

Measure and compare [RC-10](../release-contract.md#rc-10-latency-is-gated-on-the-deployed-route).
The [caller recorder](../../tools/traceability/route_capture.py) times an approved
client with and without the gateway. Its offline command assembles the paired
capture. If you already have a capture, use the calculator below.
The [isolated Envoy pilot](measure-read-pilot.md) has only a gateway arm.
Its outage samples cannot serve as a baseline.
The [Phase 0 reference rig](../ci-gates.md#paired-phase-0-reference-measurements)
measures a separate in-process path.

## Reproduce a comparison

Obtain the candidate identity and reviewed plan digest before collection.
Afterwards, get the capture digest from an independently verified manifest.
Use `fixture` for synthetic inputs and `measured` for observations.

```sh
python3 -I tools/ci/route_latency.py plan.json capture.json \
  --commit "$COMMIT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --environment "$ENVIRONMENT" --scope "$SCOPE" \
  --plan-sha256 "$PLAN_SHA256" --capture-sha256 "$CAPTURE_SHA256"
```

Exit 0 produces a JSON summary even when every call failed. Invalid inputs
give a nonzero exit and no report. Every report sets `release_authorized`
to false. The calculator sends no traffic and never updates the acceptance
matrix. For an offline check, run `python3 -I tools/ci/tests/test_route_latency.py`.
The [test fixture](../../tools/ci/tests/test_route_latency.py) builds both files.

## Prepare the plan

Use UTF-8 JSON objects up to 32 MiB each. Use lowercase hexadecimal
digests and integer timings. Keep payloads, identities of callers, keys
and access links out of the files. Names and version labels begin with
an ASCII letter or digit and allow letters, digits, dots, underscores,
plus signs and hyphens up to 128 characters.

| Plan field | Value |
| --- | --- |
| `schema`, `scope` | `tatarus.route-plan.v1` and the reviewed scope |
| `candidate` | [Acceptance identity](../traceability/acceptance.md) with the full 40-character Git `commit`, manifest `deployment_sha256` and `environment` name |
| `baseline_sha256`, `collector_sha256` | Digests of the distinct baseline deployment manifest and the collector executable |
| `rig`, `versions` | Hardware profile name and a nonempty map of software names to exact versions |
| `bundles` | Map each signed policy bundle SHA-256 to its nonnegative rule count |
| `request_mix`, `workload_sha256` | Workload profile name and ordered schedule digest described below |
| `attempts`, `concurrency`, `window_ms` | Positive sample count per arm, concurrency limit and duration of offered traffic |
| `warmup_ms`, `caches_warm` | Nonnegative warm-up duration excluded from sampling and boolean cache condition |
| `dependencies` | Nonempty list of distinct dependency names for this route. Reserve `normal` for the healthy run. |

Pin the full hardware, configuration, software, request mix and dependency
inventory in the review record. For each attempt, hash the approved case
fixture bytes. Use synthetic case identifiers and avoid low-entropy private
data. The schedule digest is SHA-256 over these ASCII lines in issue order,
with decimal integers, one space between fields and a final LF on every line.

```python
schedule.update(f"{attempt} {offset_ns} {case_sha256}\n".encode("ascii"))
```

## Record the caller

Use a reviewed checkout and the [qualification environment](qualify-release-1a.md).
The Python entry point accepts your existing caller as a function. The caller
controls the route, credentials and request deadline. No URL, executable,
outage command or credential comes from the plan. Use a separately authorised
baseline deployment. Keep the candidate's backend isolation in force.

For each of `normal` and the dependency names, run both `baseline` and `gateway`
under the same offered schedule. Use a fresh opaque run ID each time. Independently
monitor the deployment and dependency state before warm-up through final drain.
Prepare the same initial backend state, then run the planned warm-up with your client.
Pass a sequence of `(offset_ns, case_bytes)` pairs from the approved workload.
The recorder checks the entire sequence and its digest before the first call.

From a trusted driver with `tools/traceability` on its import path, call the
recorder once for each run. Pass paths as `pathlib.Path` objects. The deployment
and collector digests must come from what was actually installed and run.
Include the driver and recorder in the reviewed collector build.

```python
from route_capture import record_arm

trace_digest = record_arm(
    plan_path, plan_sha256,
    arm=arm, condition=condition, run_id=run_id,
    deployment_sha256=installed_manifest_digest,
    collector_sha256=running_collector_digest,
    schedule=approved_cases, invoke=client.call_to_completion,
    directory=private_trace_directory,
)
```

The callback receives the one-based attempt number and exact case bytes.
It must be safe at the planned concurrency. Return `ok`, `denied`, `error` or
`timeout` after consuming the response or establishing a terminal failure.
Use `denied` only for a verified policy refusal. The recorder counts
`TimeoutError` as `timeout` and other `OSError` exceptions as `error`. Other
exceptions invalidate the run. The driver must enforce deadlines and retain
its own transport log, including incomplete attempts.

The recorder offers work at the planned offsets on a monotonic clock, queues
excess calls and waits for the full offered window and every completion. It
creates `<run_id>.trace` exclusively in the private directory and returns its
SHA-256. It stores timing and case hashes without request or response contents.
Retain each trace even when the whole arm fails. Check the collector's own
capacity before using it at the planned rate.

## Assemble the capture

Obtain the independently reviewed observation file and digest for all runs.
Use a JSON object with `schema` equal to `tatarus.route-windows.v1`, the same
`scope` and `plan_sha256`, and `runs` keyed by unique run ID. For each run,
record exactly these fields.

| Field | Observation |
| --- | --- |
| `arm`, `condition` | The observed deployment arm and condition. Include every pair exactly once. |
| `trace_sha256`, `deployment_sha256` | Digests of the retained trace and the installed arm manifest. |
| `from_ns`, `through_ns` | Bounds of uninterrupted monitoring in the caller's monotonic clock domain. Include the warm-up, offered window and last completion. |
| `unavailable` | An empty list for normal operation or a list containing only the selected dependency for the whole interval. |

Verify clock alignment, cache state, warm-up traffic and actual outage transitions
independently. Reject gaps or changes in the monitored state. An HTTP failure by
itself cannot identify the dependency responsible. The [tests](../../tools/traceability/test_route_capture.py)
show the trace and window formats using fixtures only.

Use the reviewed candidate and plan pins and the authenticated window digest.
Set `TRACES` to the private directory containing the original traces and
`BASELINE` to the installed baseline manifest. Choose a new output path.

```sh
set -eu
umask 077
python3 -I -B tools/traceability/route_capture.py \
  --plan "$PROOFS/RC-10.plan" --plan-sha256 "$PLAN_SHA256" \
  --windows "$WINDOWS" --windows-sha256 "$WINDOWS_SHA256" --traces "$TRACES" \
  --commit "$COMMIT" --environment "$ENVIRONMENT" --scope "$SCOPE" \
  --deployment "$DEPLOYMENT" --baseline "$BASELINE" \
  --output "$PROOFS/RC-10.capture"
```

The command reads local files only. It checks the trace and manifest digests,
the observation intervals, peak simultaneous calls, scheduled workload and all
terminal outcomes. Save the report and its `windows_sha256` with the monitored
state records. Independently authenticate `capture_sha256` before using it
in the [RC-10 evidence index](qualify-release-1a.md#files-in-proofs).
The assembler preserves failures. The qualifier additionally requires
`measured` scope and a successful normal-load call in both arms. Neither
command grants release approval.

## Read the results

The capture has `schema` of `tatarus.route-capture.v1`, the same `candidate`
and `scope`, `plan_sha256` of the exact reviewed plan bytes, and `runs`.
Include one `normal` run and one run keyed by each dependency name with
only that dependency unavailable. Each run contains `baseline` and `gateway`
objects. Each holds its observed `deployment_sha256` and a `samples` array.
Keep the rig, offered schedule and backend state comparable.
Retain the collector traces and actual outage windows for independent review.

Each array contains one row per offered attempt in issue order. Include a
one-based `attempt`, nondecreasing planned `offset_ns` from zero up to but
excluding the end of the window, and the observed `case_sha256`. Record
positive monotonic `elapsed_ns` from scheduled offer to terminal result,
including queueing and timeouts. Record `outcome` as `ok`, `denied`, `error`
or `timeout`. Keep every failure and outlier. A missing observation invalidates
the comparison. Retain the failed attempt before collecting a fresh run.

The report gives nearest-rank p50, p95 and p99 over all attempts.
`p99_difference_ns` subtracts baseline p99 from gateway p99.
`paired_delta.p99_ns` takes p99 of individual gateway minus baseline
durations. Keep both, including negative values. Compare outcomes alongside
timings because an early refusal may be faster than a successful call.
`paired_successes` counts scheduled attempts that returned `ok` in both
arms. Qualification requires at least one such pair in the normal run.
An outage can have zero. All attempts contribute to the latency percentiles.

Throughput uses the full offered window plus any time needed to drain.
`errors` includes timeouts. `error_rate` divides this count by attempts
and excludes policy denials from the numerator. These are observed fractions.
A reviewer still needs to verify collection integrity, signatures, sampling
adequacy and whether every deployed dependency was covered before recording
any [acceptance evidence](../traceability/acceptance.md).
