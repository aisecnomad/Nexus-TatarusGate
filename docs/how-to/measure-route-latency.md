# Compare Release 1a route latency

Use this offline calculator for [RC-10](../release-contract.md#rc-10-latency-is-gated-on-the-deployed-route).
It reads paired measurements from the caller, with and without the gateway.
The [bounded HTTPS collector](../../tools/ci/collect_route_latency.py) can
produce those measurements for an authorized engineering deployment.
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

## Collect actual HTTPS observations

Use `collect_route_latency.py` only with a reviewed synthetic workload and
the two deployments you operate. It sends each scheduled MCP `tools/call`
body unchanged over mutually authenticated HTTPS with TLS 1.3 or newer. Each attempt opens a
new HTTP/1.1 connection. Its timing includes executor queueing, connection
setup, TLS and the complete response; DNS resolves before sampling and is
excluded. This is the workload profile to record in the plan, not a claim
about a persistent HTTP/2 client.

The collector permits at most 10,000 attempts, 32 concurrent calls, a
60-second offered window and a warm-up setting of at most 10 seconds per
invocation. A call already in flight can extend the warm-up. A call
deadline is between 1 and 10,000 ms. The scheduled work drains after the
offered window; queueing and timeouts remain in the observations. If the
representative workload needs different bounds or transport behavior,
review a suitable collector and pin its code instead of extrapolating
these results.

Set the plan's `collector_sha256` to the independently reviewed collector
file. Create `schedule.json` with schema `tatarus.route-schedule.v1` and a
`samples` array containing only `attempt`, `offset_ns` and `case_sha256`
for every offered call. The rows must match the plan's workload digest.
Place each complete JSON-RPC request in `CASES/<case_sha256>.json` and
verify its digest. The collector checks duplicate JSON keys and preserves
the exact request bytes. Use no private customer data.

Warm-up repeats the same cases. Use read-only cases for this mode. For
an annotation workload set `warmup_ms` to zero and prepare equivalent
backend state for both arms explicitly: replaying a warm-up write can
consume its approval or idempotency key before the measured call. Record
that preparation with the plan.

Obtain the server's DER leaf-certificate SHA-256 independently, alongside
its CA and the client's certificate and private key. SPIFFE certificates
need not carry DNS SANs; the collector verifies the chain and the exact
leaf pin. It never follows redirects. An optional bearer token comes
from an owner-only file, never a command argument. Private inputs must
belong to the collector's user and have mode `0600` or stricter.

Collect one arm at a time using the same reviewed plan and schedule.
`DEPLOYMENT` must be the exact manifest for that arm. Set `ARM` to
`baseline` or `gateway`, and start with `CONDITION=normal`.

```sh
python3 -I -B tools/ci/collect_route_latency.py \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" --output "$ARM_OUT" \
  collect --schedule "$SCHEDULE" --schedule-sha256 "$SCHEDULE_SHA256" \
  --case-dir "$CASES" --arm "$ARM" --condition "$CONDITION" \
  --deployment-manifest "$DEPLOYMENT" --endpoint "$ENDPOINT" \
  --ca "$CA" --certificate "$CERTIFICATE" --key "$KEY" \
  --server-leaf-sha256 "$SERVER_LEAF_SHA256" --timeout-ms "$DEADLINE_MS"
```

Add `--authorization-file "$TOKEN_FILE"` when the route requires it.
Keep credentials valid for the complete collection window and retain any
expiry-induced refusals. Do not remove errors to make an expired run look
healthy. A successful HTTP status counts as `ok` only for a matching
JSON-RPC result without a protocol or MCP tool error.

For each dependency in the plan, the operator establishes the reviewed
failure condition separately and collects both arms again. Set
`CONDITION` to that dependency and add
`--fault-evidence "$FAULT_RECORD" --fault-evidence-sha256 "$FAULT_SHA256"`.
The file must independently establish which dependency failed and when.
The collector records its hash; it neither induces the outage nor proves
that the evidence is accurate. The normal condition refuses fault evidence.

Every output is a new owner-only file with schema `tatarus.route-arm.v1`.
It records both the endpoint hash and the authenticated server leaf
certificate digest. Preserve its digest, collection times and raw failure evidence. A second
invocation never overwrites it. Build a reviewed sibling manifest with
schema `tatarus.route-arms.v1` and an `arms` array of `file` and `sha256`
pairs. Include exactly one baseline and one gateway result for normal and
every declared dependency. Then assemble the original comparator format:

```sh
python3 -I -B tools/ci/collect_route_latency.py \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" --output "$CAPTURE" \
  assemble --arms "$ARMS" --arms-sha256 "$ARMS_SHA256"
```

The assembly step checks the complete condition/arm set, schedule and
deployment bindings, and requires the same endpoint and server leaf for
each arm across conditions. A certificate rotation during a comparison
requires a newly reviewed collection. Run the calculator above on the resulting capture,
then use the [Release 1a observation checker](qualify-release-1a.md).
Preserve the individual arm files and fault evidence for independent
review; their collection metadata is not copied into the comparator's
compact capture. All collection metadata keeps `release_authorized=false`.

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
