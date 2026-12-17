# Historical isolated Envoy engineering results

**The archived RC-10 results do not qualify for release.** The files here preserve the original run, including its mismatched workload.

The [recorded run](report.json) names source commit
`f910b7d48eab3b0dab5ec1df432c0c1add6adf9e` and tree
`dfccc50ab714db875c95689e95d881cf65df2119`. Its [manifest](deployment.json)
has SHA-256 `9a3a39f1d3527ee33de5882f33ea0a6b06318ebef5c5601db4e2a61b8a9b8317`.
Use this revision to audit the archive. Changes to the harness, including the
later sender-binding check, need fresh measurements.

The [harness](../../../tools/qualification/isolated-envoy/run.sh) uses three
Linux network namespaces on a single host. Stock Envoy 1.40.2 and the
connector share the proxy namespace. The record handler is an in-memory
backend in the connector process. These observations support engineering
review of the [Release 1a contract](../../release-contract.md). No deployment
pass or release approval follows from this run.

| Area | What the run records | Evidence still needed |
| --- | --- | --- |
| RC-1 through RC-5 | A workload read, request bindings, and refusals in the single-host topology | Verify the deployed authority, trust boundaries and approved write through a durable backend. |
| RC-6 | One gateway denied a batch of 12 samples in 121,191,418 ns after a kill. The mint count stayed at 14. | Exercise a previously authorized write after heartbeat loss and measure the full rolling 30-day population. |
| RC-7 | In-process WAL replica refusal | Observe recovery after a service restart, the caller signal and an independently verified single effect. |
| RC-8 | Floor publication probes | Verify the deployed publication path, corpus and structural checks. |
| RC-9 | Reconciliation with an operation ID copied from a WAL outcome and negative checks with records omitted | Collect and verify independent receipts and join the required records on the deployed route. |
| RC-10 | A sequential comparison with 12 samples in each arm | Capture the same predeclared schedule on a representative baseline and gateway, including dependency outages. |

The [timing summary](route-latency.json) reports a normal gateway p99 of
20.622 ms and a [handler baseline](baseline.json) p99 of 0.019 ms. The
difference was 20.603 ms. With 12 samples, the nearest-rank p95 and p99
both equal the maximum. The mismatched samples cannot establish whether
the gateway met its 15% design target.
The historical [plan](RC-10.plan) and [capture](RC-10.capture) use separate
start offsets per arm. The gateway requested invoices 001 through 012 but
labelled every request with the first case digest. The baseline repeatedly
read invoice 001. The comparator rejects these files with
`workload differs from plan`. Keep the original files out of candidate proof
sets, even though the archived plan and capture say `measured`.

## Replaying the engineering fixture

The current [runner](../../../tools/qualification/isolated-envoy/run.sh)
writes a new plan before collecting samples. It offers the same 12 reads
at five-millisecond intervals in every baseline and gateway arm. Each
case digest covers the exact canonical JSON request for that invoice and
request ID. The raw report retains actual start times separately. Latency
includes time queued after the scheduled offer, and throughput includes
any time needed to finish after the 60 ms window.

The [assembler](../../../tools/qualification/isolated-envoy/assemble.py)
checks every arm against the same plan with the standard
[route comparator](../../../tools/ci/route_latency.py). The new plan and
capture use `scope=fixture`. A successful comparison grants no release
approval and cannot satisfy the deployed RC-10 gate.
