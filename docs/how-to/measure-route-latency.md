# Compare Release 1a route latency

Measure [RC-10](../release-contract.md#rc-10-latency-is-gated-on-the-deployed-route)
with the same workload on a baseline and a gateway route. Choose one
collector per reviewed plan. The [caller recorder](#record-the-caller)
wraps an existing client. The [bounded HTTPS collector](#collect-actual-https-observations)
sends scheduled requests to two authorized deployments. Each has its own
assembly procedure. Both produce a paired capture for the offline calculator.

The [isolated Envoy pilot](measure-read-pilot.md) covers only the gateway arm.
Its outage samples cannot serve as a baseline.
The [Phase 0 reference rig](../ci-gates.md#paired-phase-0-reference-measurements)
measures a separate in-process path.

## Reproduce a comparison

Obtain the candidate identity and reviewed plan digest before collection.
Afterwards, get the capture digest from an independently verified manifest.
Use `fixture` for synthetic inputs and `measured` for observations.

```sh
python3 -I -B tools/ci/route_latency.py plan.json capture.json \
  --commit "$COMMIT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --environment "$ENVIRONMENT" --scope "$SCOPE" \
  --plan-sha256 "$PLAN_SHA256" --capture-sha256 "$CAPTURE_SHA256"
```

Exit 0 produces a JSON summary even when every call failed. Invalid inputs
give a nonzero exit and no report. Every report sets `release_authorized`
to false. The calculator sends no traffic and never updates the acceptance
matrix. For an offline check, run `python3 -I -B tools/ci/tests/test_route_latency.py`.
The [test fixture](../../tools/ci/tests/test_route_latency.py) builds both files.

## Prepare the plan

Use UTF-8 JSON objects up to 32 MiB each. Use lowercase hexadecimal
digests and integer timings. Keep payloads, identities of callers, keys
and access links out of the files. Names and version labels begin with
an ASCII letter or digit and allow letters, digits, dots, underscores,
plus signs and hyphens up to 128 characters.

| Plan field | Value |
| --- | --- |
| `schema`, `scope` | `tatarus.route-plan.v2` and the reviewed scope |
| `profile` | For qualification, choose `production` or `test-environment` before reviewing the plan digest. Use the same value for `qualify_1a.py --profile`. |
| `candidate` | [Acceptance identity](../traceability/acceptance.md) with the full 40-character Git `commit`, the `deployment_sha256` of the [deployment manifest](qualify-release-1a.md#the-deployment-manifest) and the `environment` name |
| `baseline_sha256`, `collector_sha256` | Digests of the reviewed file that describes the baseline deployment and of the collector executable |
| `rig`, `versions` | Hardware profile name and a nonempty map of software names to exact versions |
| `bundles` | Map each signed policy bundle SHA-256 to its nonnegative rule count |
| `request_mix`, `workload_sha256` | Workload profile name and ordered schedule digest described below |
| `attempts`, `concurrency`, `window_ms` | Positive sample count per arm, concurrency limit and duration of offered traffic. The capture has to fit 32 MiB, so a plan with nine dependencies may hold at most 8,738 attempts and one with thirteen 6,241 |
| `warmup_ms`, `caches_warm` | Nonnegative warm-up duration excluded from sampling and boolean cache condition |
| `dependencies` | Nonempty list of distinct dependency names for this route. Reserve `normal` for the healthy run. A plan for the deployed route needs [these names](#cover-every-dependency). |

### Cover every dependency

A gateway that fails open answers faster, so no latency budget notices it. For
RC-10 the [observation checker](qualify-release-1a.md) therefore requires these
names in `dependencies`, no other name, and this outcome in the gateway arm.

| Name | Unavailable for the whole run | Calls in the gateway arm |
| --- | --- | --- |
| `processor` | The processing server | None succeeds |
| `tokend` | The Token Service | None succeeds |
| `wal-0`, `wal-1`, `wal-2` | That log replica alone | At least 100 succeed on the same attempts in both arms |
| `wal-quorum` | Any two log replicas | None succeeds |
| `revocation` | The revocation authority | None succeeds |
| `connector` | The connector | None succeeds |
| `backend` | The records backend | None succeeds |

Set `intent_feed.all_replicas` to true in the Token Service before measuring.
The commissioning fixture enables it. Verify the grants and mTLS identity on
each replica. With the single-reader default, losing the selected replica
prevents new exchanges ([TD20](../kernel/known-limits.md#tatarus-tokend)).
Use fresh operations during each outage and measure each replica separately.
The Token Service counts distinct matching copies of each signed intent
and outcome. Repeated observations from one member count once. An existing
record may have too few reachable copies after a second failure or before
repair. Check both the writer acknowledgements and the authenticated reader
observations. A historical observation cannot establish current availability.

A deployment that sets `securityAdaptersConfig` needs four more. One in evaluation
mode must leave them out. The [cluster record](qualify-release-1a.md#the-cluster-record)
of the first kind is refused for now.

| Name | Unavailable for the whole run | Calls in the gateway arm |
| --- | --- | --- |
| `opa` | The OPA advisor | None succeeds |
| `openfga` | The relationship store | None succeeds |
| `vault` | Vault | Any outcome. The first-party connector takes a token of the Token Service, so its route does not use Vault |
| `receipt-ledger` | The receiver of the receipt spool | Any outcome. Receipts wait in the spool until it is nearly full |

Start the warm-up more than five seconds after the revocation authority or the
relationship store stops. Until then the Token Service still accepts the last
signed revocation state, and the gateway can still answer a read from a cached
relationship. A call that succeeds in that time counts as served without the
dependency.

### Set the route budgets

Add a `budgets` object keyed by `normal` and exactly the names in
`dependencies`. Supply all six integer fields for each condition. Agree the
limits before sampling and retain the reviewed plan digest independently.
The capture pins the complete plan, including these limits.

| Field | Inclusive limit |
| --- | --- |
| `max_gateway_p99_ns` | Positive ceiling for gateway p99 in nanoseconds |
| `max_p99_difference_ns` | Nonnegative ceiling for gateway p99 minus baseline p99 |
| `max_paired_delta_p99_ns` | Nonnegative ceiling for the p99 of gateway minus baseline time per attempt |
| `min_paired_successes` | Minimum attempts successful in both arms, at least 100 for normal traffic and zero for an outage in which [no call may succeed](#cover-every-dependency) |
| `max_baseline_errors` | Maximum combined errors and timeouts in the baseline arm |
| `max_gateway_errors` | Maximum combined errors and timeouts in the gateway arm |

All counts must be between zero and `attempts`. For example, on a schedule
of 6,000 expected successes with at most 0.1% unmatched outcomes, set
`min_paired_successes` to 5,994. Set error limits separately because
a policy refusal loses a paired success without counting as a transport error.
Choose the limits for the actual workload, including expected refusals.

Below 100 observations, nearest-rank p99 always selects the maximum. The
100-pair floor only establishes minimum resolution. Collect enough data for
the required precision and justify the sample size in the review. Every
condition uses the same scheduled population, even if an outage results in
zero successful pairs. All attempts remain in the timing distributions.

The calculator still reads `tatarus.route-plan.v1` plans without budgets and
v2 plans without a profile for historical comparisons. Qualification requires a measured v2 plan
whose profile matches the review. The capture pins that choice through
`plan_sha256`. Collect new observations whenever the plan changes, including
its profile or limits. Never relabel an earlier capture.

### Bind the workload

Pin the full hardware, configuration, software, request mix and dependency
inventory in the review record. For each attempt, hash the approved case
fixture bytes. Use synthetic case identifiers and avoid low-entropy private
data. The schedule digest is SHA-256 over these ASCII lines in issue order,
with decimal integers, one space between fields and a final LF on every line.

```python
schedule.update(f"{attempt} {offset_ns} {case_sha256}\n".encode("ascii"))
```

## Record the caller

Use the [Python recorder](../../tools/traceability/route_capture.py) with a reviewed checkout and the [qualification environment](qualify-release-1a.md).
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
| `evidence_sha256` | For a profiled v2 plan, the digest of the independent monitor record. Save its nonempty raw bytes beside the traces as `<run_id>.monitor`. |

For qualification, keep the exact pinned window file as `$PROOFS/RC-10.sources`
and all named traces and monitor records in `$PROOFS`. The capture carries the
window file's digest. The release checker rereads these files, reconstructs
every scheduled observation, and checks it against the submitted capture.
For revocation and OpenFGA outages, observe the five-second cache interval
before warm-up.

Verify clock alignment, cache state, warm-up traffic and actual outage transitions
independently. Reject gaps or changes in the monitored state. An HTTP failure by
itself cannot identify the dependency responsible. The [tests](../../tools/traceability/test_route_capture.py)
show the trace and window formats using fixtures only.

Use the reviewed candidate and plan pins and the authenticated window digest.
Set `TRACES` to the private directory containing the original traces and
`BASELINE` to the reviewed file that describes the baseline. Choose a new output
path.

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
`measured` scope and checks all [route budgets](#set-the-route-budgets).
Neither command grants release approval.

## Collect actual HTTPS observations

Use [`collect_route_latency.py`](../../tools/ci/collect_route_latency.py) only with a reviewed synthetic workload and
the two deployments you operate. It sends each scheduled MCP `tools/call`
body unchanged over mutually authenticated HTTPS with TLS 1.3 or newer. Each attempt opens a
new HTTP/1.1 connection. Its timing includes executor queueing, connection
setup, TLS and the complete response; DNS resolves before sampling and is
excluded. This is the workload profile to record in the plan, not a claim
about a persistent HTTP/2 client. Before timing begins the collector derives
the mirrored headers from each reviewed request.

The collector permits at most 10,000 attempts, 32 concurrent calls, a
60-second offered window and a warm-up setting of at most 10 seconds per
invocation. Each case is at most 1 MiB and all distinct case bodies together
may use up to 64 MiB. The [size limit of the plan](#prepare-the-plan) can be lower.
A call already in flight can extend the warm-up. A call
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

Write each case as a `tools/call` request of MCP revision `2026-07-28`. Its
`params._meta` holds `io.modelcontextprotocol/protocolVersion` with that
revision and `io.modelcontextprotocol/clientCapabilities` as an object. The
collector sends the revision in `MCP-Protocol-Version` and repeats the method
and the tool name in `Mcp-Method` and `Mcp-Name`. The gateway compares the
three headers with the body and answers 400 when one is missing or differs.
A case without the revision, the capabilities or a tool name is refused
before sampling starts. The collector sends no `Mcp-Param-*` header, so it
cannot measure a tool whose pinned schema marks an argument with
`x-mcp-header`. Neither tool of the Release 1a connector does.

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

Add `--authority "$AUTHORITY"` unless the URI of the measured resource names
the endpoint's host and port. For the resource `https://records.internal/mcp`
behind `https://records.internal:8443/mcp`, pass `--authority records.internal`.
The chart's gateway passes the caller's authority on, and the connector serves
a tool call only for its own resource. It answers any other authority with a
404, which the collector records as `error`. The value is a host name or an
IPv4 address with an optional port. It is part of what was measured:
`endpoint_sha256` is the SHA-256 of the endpoint URL, or of the URL, a line
feed and the authority when one is set.

Add `--authorization-file "$TOKEN_FILE"` when the route requires it.
Keep credentials valid for the complete collection window and retain any
expiry-induced refusals. Do not remove errors to make an expired run look
healthy. A successful HTTP status counts as `ok` only for a matching
JSON-RPC result without a protocol or MCP tool error.

One token file is one delegation tree for the whole invocation, and a token
lasts at most 60 seconds. With the default behaviour limits the gateway
refuses the fourth call with identical arguments and the sixth consecutive
call to one tool in a tree with a 403, which the collector records as
`denied` ([known limit BM-1](../kernel/known-limits.md#the-behaviour-monitors-default-profile)).
Under those limits, a gateway arm that reads through one tool with one token
file holds at most five successes. A budgeted plan needs 100 paired successes
under normal conditions
([known limit QL-5](../kernel/known-limits.md#release-artifacts-and-qualification)).
A signed route can raise the limits for a read tool that opted into
`batched_reads`
([ADR 0034](../adr/0034-behaviour-limits-are-a-signed-route-setting.md)), to
at most 100 consecutive calls and ten with identical arguments. An arm of 100
reads then needs at least ten cases with different arguments, and has no room
for a warm-up call or for one counted call that fails. No such collection has
been run.

For separate delegation trees, use `--authorization-series "$PRIVATE_SERIES"`
and `--authorization-series-sha256 "$SERIES_PIN"` together in place of
`--authorization-file`. The collector reads a private JSON file, owned by
its user with mode 0600, no hard links and a maximum size of 32 MiB.
Keep it outside the checkout, reports and CI artifacts. Obtain the pin
independently from the issuing operator. Never put tokens on the command line.

| Field | Reviewed input |
| --- | --- |
| `schema` | `tatarus.route-authorization.v1` |
| `plan_sha256` | SHA-256 of the exact plan, which pins the ordered workload |
| `arm`, `condition` | One arm of one condition |
| `endpoint_sha256`, `server_leaf_sha256` | The same endpoint including any authority override, and independently pinned TLS leaf as in the arm |
| `bearers` | One distinct, unprefixed bearer string per attempt in schedule order, each at most 16,384 ASCII bytes |

Use a separate authorised issuer to supply a fresh, short-lived tree for
each synthetic read, bound to the caller, resource and intended scope.
Keep issuer keys away from the collector. Verify those bindings and tree
identities independently. Distinct bearer strings alone cannot establish
them. Use a new series for each invocation and dispose of it under the
credential policy after the run. Use zero scheduled warm-up and an offered
window that fits the remaining lifetimes, including queueing and drain.
Record the initial cache state. Minting and reading the file precede the
timed interval. Concurrency never changes the attempt-to-credential pairing.
The arm omits the credentials and their file digest. Authentication failures
remain measured. No new tokens are issued, retried or refreshed by this tool.

For each dependency in the plan, establish the reviewed failure condition
and collect each arm with `CONDITION` set to that dependency. For every
arm, including normal operation, have an independent observer monitor the
deployment and all named dependencies. Start monitoring before warm-up.
Keep the condition in effect until the collector returns. It stays active
through the entire offered window and the final response or timeout.
Synchronize the observer and collector UTC clocks and account for their
uncertainty when establishing the bounds. Keep the time-stamped source
observations in a private file. A gap or a second simultaneous outage
requires a fresh run.

Every output is a new owner-only file with schema `tatarus.route-arm.v1`.
It records the endpoint hash, authenticated server leaf digest and collection
times. After all arms finish, assemble a manifest with schema
`tatarus.route-arms.v2`. Put the manifest, arm files and observed-state
records in one private directory. The `arms` array holds exactly one entry
for each baseline and gateway condition. This example shows the gateway arm
during the connector outage.

```json
{
  "file": "connector-gateway.json",
  "sha256": "<SHA-256 of the completed arm>",
  "window": {
    "arm": "gateway",
    "condition": "connector",
    "unavailable": ["connector"],
    "from_utc": "2026-12-20T09:00:00Z",
    "through_utc": "2026-12-20T09:02:00Z",
    "evidence_file": "connector-gateway-monitor.jsonl",
    "evidence_sha256": "<SHA-256 of the independent monitor record>"
  }
}
```

Use the actual uninterrupted observation bounds. Record `[]` under
`unavailable` for a healthy run and exactly the chosen dependency for an
outage. The revocation and OpenFGA outage records must cover more than five
seconds before warm-up for cached state to expire. Have the observer review
the manifest against the source records, and obtain its digest independently.
The assembler verifies the monitor file's bytes and the reported UTC bounds.
The reviewer establishes what those bytes demonstrate about dependency
health. Keep the exact reviewed manifest as `$PROOFS/RC-10.sources` and all its
named arm and monitor files in `$PROOFS`. Run the assembler with the reviewed
manifest and its digest.

```sh
python3 -I -B tools/ci/collect_route_latency.py \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" --output "$CAPTURE" \
  assemble --arms "$ARMS" --arms-sha256 "$ARMS_SHA256"
```

Profiled measured plans require the v2 manifest. Earlier unprofiled or
fixture comparisons can still use `tatarus.route-arms.v1` with `file` and
`sha256` entries. That workflow supplies
`--fault-evidence "$FAULT_RECORD" --fault-evidence-sha256 "$FAULT_SHA256"`
before each outage collection. A profiled measured collection can also
retain this starting record alongside the independent post-run observation.

The assembly step checks the complete condition/arm set, schedule and
deployment bindings, and requires the same endpoint and server leaf for
each arm across conditions. A certificate rotation during a comparison
requires a newly reviewed collection. The collector does not notice one: every
later call fails the pin and counts as `error`. Compare the server's
certificate before and after each run. Run the calculator above on the resulting capture,
then use the [Release 1a observation checker](qualify-release-1a.md).
Preserve the individual arm files and fault evidence for independent
review; their collection metadata is not copied into the comparator's
compact capture. All collection metadata keeps `release_authorized=false`.

## Read the results

For qualification, the capture has schema `tatarus.route-capture.v2` and the
`sources_sha256` of the exact post-run inventory. The offline calculator
also reads historical `tatarus.route-capture.v1` comparisons. Both formats
retain the same `candidate` and `scope`, the `plan_sha256` of the reviewed
plan bytes, and `runs`.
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
arms. With a v2 plan, inspect `runs.<condition>.budget_failures` for every
condition. Each list names the missed limits. An empty list means the
observations meet those numerical limits. Any miss blocks RC-10 qualification,
even if the calculator itself exited successfully.

Throughput uses the full offered window plus any time needed to drain.
`errors` includes timeouts. `error_rate` divides this count by attempts
and excludes policy denials from the numerator. These are observed fractions.
A reviewer still needs to verify collection integrity, signatures, sampling
adequacy and that each dependency was away for its whole run before recording
any [acceptance evidence](../traceability/acceptance.md).
