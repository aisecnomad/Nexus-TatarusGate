# Measure the stock Envoy read pilot locally

Use the [first-party pilot](qualify-the-read-pilot.md) to compare healthy
reads with refusals during an inventory outage on the same machine.
Both calls go through Envoy. This test measures elapsed time at the caller.
For added latency on the deployed route, use the separate
[RC-10 procedure](measure-route-latency.md).

## Collect a run

Use Bash on Linux x86-64, the pinned Rust toolchain and the stock Envoy
executable identified by [the wire workflow](../../.github/workflows/envoy-wire-server.yml).
Start in a clean checkout. The harness checks the Envoy file against the
[pinned digest](../../examples/envoy-baseline/main.go) before executing a
private copy. It creates disposable test identities and uses local listeners.

```bash
set -euo pipefail
export TATARUS_ENVOY_BIN=/absolute/path/to/envoy-linux-amd64
out="$(mktemp -d)"
export TATARUS_PILOT_REPORT="$out/read.json"
git rev-parse HEAD > "$out/revision"
rustc -Vv > "$out/compiler"
name=live::timing::measure_loopback_reads
cargo test --locked -p tatarus-extproc-server --test token_exchange \
  -- --exact --ignored --color never "$name" | tee "$out/test.log"
grep -Fx "test $name ... ok" "$out/test.log"
sha256sum "$TATARUS_PILOT_REPORT" "$TATARUS_ENVOY_BIN" Cargo.lock | tee "$out/SHA256SUMS"
python3 -m json.tool "$TATARUS_PILOT_REPORT"
```

Keep the output directory and digests with your host details, build flags,
CPU and storage conditions. Use a new path for each run. The test refuses
to replace an existing report. A timeout, unexpected status, wrong record,
unexpected backend read or mint, or failed log recovery invalidates the run.
Retain failed logs alongside successful runs.

## Interpret the samples

The client sends 100 pairs of requests serially. The harness prepares
100 independent test transactions before measurement. Each pair uses one
transaction and repeats the same MCP request for an invoice. First, the
authenticated inventory succeeds and the client expects HTTP 200. Then
the fixture returns HTTP 503 for
the inventory lookup and the client expects HTTP 503 with no further mint
or backend read. The next pair uses a new JSON-RPC ID. The harness counts the injected inventory outages so that an unrelated
503 cannot stand in for the expected refusal. Before each pair, it advances
the test clock by one millisecond and signs and verifies a new revocation
heartbeat outside the timed interval. A monotonic clock measures
each request from just before sending until the full response body arrives.

The JSON report keeps all nanosecond samples in issue order for each
condition, including the first connection. It gives nearest-rank p50, p95,
p99 and the maximum separately. The 99th percentile is the second slowest
of 100 observations. Repeat the run under comparable conditions before
interpreting a change. A quick refusal can reflect less work downstream.

The report uses the `tatarus.loopback-read-timing.v1` schema and sets
`release_authorized` to false. This small, serial workload covers one
simulated dependency failure. It supplies neither a baseline without the
gateway nor an observation of cluster performance.
