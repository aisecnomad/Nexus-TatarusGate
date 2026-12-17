# Compare Release 1a route latency

Use this offline calculator for [RC-10](../release-contract.md#rc-10-latency-is-gated-on-the-deployed-route).
It reads paired measurements from the caller, with and without the gateway.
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

## Collect and read the results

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
