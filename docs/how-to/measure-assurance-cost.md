# Measure the cost of a forwarded SVID proof

RMP-047 calls for a measured cost and a reproducible method. Compare the
endpoint-vouched default exchange with the forwarded, request-bound proof
profile on the [Phase 1 reference deployment](../phase-1.md). This comparison
covers that proof path only. The direct agent-to-service path has different
network costs.

## Capture two runs

Use the same candidate, eight-vCPU rig, three availability zones, replication
policy, client placement, load schedule, payload mix and warmed caches. Use
a benign evaluation route eligible for both modes and fresh identities for
each run. Never lower the required assurance of a production route. Exercise
the real endpoint, TLS, PostgreSQL replicated commit and receipt WAL
acknowledgement. Check positive and denied calls before timing. If a call
fails, retain the run for diagnosis and repeat the complete pair.

Use one collector and clock definition for both runs. Alternate the order
across repeated pairs. Predeclare the sample size, offered rate and warm-up.
Measure end-to-end latency at the caller using a monotonic clock. Record
agent signing and Token Service proof verification separately. Record service
CPU time using deltas of the same non-overlapping process or cgroup counters
from the start of the measured interval until all responses return. Report
which processes and database workers are included. Do not add spans that may
overlap or estimate CPU from wall time.

Use the following JSON fields in each capture. All durations are integer
nanoseconds. The [test fixture](../../tools/ci/tests/test_assurance_cost.py)
illustrates the format with synthetic values.

| Field | Contents |
| --- | --- |
| `schema`, `mode`, `revision` | `tatarus.assurance-run.v1`, either `default` or `svid-proof`, and the exact lower-case Git commit ID |
| `binary_sha256`, `common_config_sha256` | Digests of the binary manifest and shared configuration excluding only the mode selector |
| `workload_sha256`, `collector_sha256` | Digests of the workload plan including the pair schedule, and the collector |
| `rig` | Object with `id`, `vcpus`, `cpu_max` in cgroup v2 quota and period format, and an ordered `zones` array |
| `attempts`, `failures`, `cpu_ns` | All measured attempts, failures and total CPU interval across the declared scope |
| `samples` | One object per attempt with unique positive integer `pair`, `case_sha256` of the corresponding synthetic case definition, and the six durations below |

Each sample records `elapsed_ns`, `tls_rtt_ns`, `postgres_ack_ns`,
`wal_ack_ns`, `agent_sign_ns` and `token_verify_ns`. The last two measure
only the added proof and are zero for default mode. Use no live subjects,
tokens, keys, request bodies or raw customer identifiers in these files.

## Reproduce the publication

Obtain the revision and both file digests from the independently verified
capture manifest. Run the following from a clean checkout with those values
in the environment.

```sh
python3 -I tools/ci/assurance_cost.py default.json proof.json \
  --revision "$REVISION" --default-sha256 "$DEFAULT_SHA256" \
  --proof-sha256 "$PROOF_SHA256"
```

Publish the result with the reviewed manifest, hardware and kernel details,
region, topology, load schedule, CPU scope, measurement window, sample count
and variance across repetitions. Report each mode's nearest-rank p50, p95
and p99 and CPU-seconds per completed exchange. The paired deltas subtract
default from proof for each matched case **before** ranking. Negative deltas
are retained. The CPU delta uses the difference of totals per call.

A nonzero exit emits no measurements. Check the approved pins, sample count,
failure count, pair IDs, case digests, rig and required spans. Do not remove
outliers or regenerate pins to make a run pass. The tool checks supplied
measurements. It cannot attest to the physical rig, decide statistical
adequacy, sign a manifest or authorize phase exit.
