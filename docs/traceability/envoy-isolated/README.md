# Isolated Envoy engineering results

The [recorded run](report.json) names source commit
`f910b7d48eab3b0dab5ec1df432c0c1add6adf9e` and tree
`dfccc50ab714db875c95689e95d881cf65df2119`. Its [manifest](deployment.json)
has SHA-256 `9a3a39f1d3527ee33de5882f33ea0a6b06318ebef5c5601db4e2a61b8a9b8317`.
Use this revision for comparisons. Changes to the harness, including the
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
both equal the maximum. The 15% design target was missed in this experiment.
The historical [plan](RC-10.plan) and [capture](RC-10.capture) use separate
start offsets per arm. They cannot satisfy the matched replay check and
must stay out of a candidate proof set.
