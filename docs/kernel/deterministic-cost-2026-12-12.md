# Phase 2 cost observations, 12 December 2026

Two local release runs covered 960,000 policy decisions. The slowest
small or typical p99 was 458.6 µs on the first run and 455.4 µs on the
second. Both were refunds held for approval. Every large-bundle case
exceeded 600 µs in both runs. Keep the reference measurement open under
[ADR 0028](../adr/0028-policy-evaluation-target.md).

The [observations](deterministic-cost-2026-12-12.json) contain the reported
rows, their units, test-source hashes and the dependency lock digest.
Both runs used Rust 1.100.0 on a shared Linux x86-64 host with an AMD EPYC
9V74. The benchmark sources and lock match `9aa28f4d490b11d56ef9c9845501e7b6e74bd3ac`.
Other work ran concurrently during part of run 1. Treat differences between
runs as observed spread. Neither run used the dedicated eight-vCPU rig.

## CPU for the enforcement hook

The [hook test](../../crates/tatarus-pep/tests/cost.rs) times 100,000
individual calls per case and measures process CPU in a separate two-second
batch per case. One microsecond of mean CPU per call equals one CPU-second
per million calls. Report the measured totals without subtracting controls.

| Case | Run 1 CPU-seconds per million | Run 2 CPU-seconds per million |
|---|---:|---:|
| Read allowed | 0.28 | 0.28 |
| High-impact call allowed | 0.27 | 0.27 |
| Model route allowed | 0.28 | 0.28 |
| Policy denial at gate 5 | 0.23 | 0.24 |
| Read dependencies alone | 0.05 | 0.05 |

The hook uses in-memory stand-ins. The high-impact row excludes real WAL
quorum and database work. Do not price the route from these CPU numbers.

## Policy evaluation

The [policy test](../../crates/tatarus-policy/tests/latency.rs) times 20,000
decisions for each of eight requests per bundle. Each cell spans the minimum
and maximum of eight separate p99 wall times. Pooling requests would hide
the cost of the approval check.

| Floor and team rule counts | Run 1 p99 range (µs) | Run 2 p99 range (µs) |
|---|---:|---:|
| Small, 4 and 8 | 78.6–265.6 | 63.7–264.3 |
| Typical, 24 and 48 | 205.9–458.6 | 172.0–455.4 |
| Large stress case, 96 and 384 | 811.8–3,757.9 | 708.0–1,821.0 |

The ordinary read in the typical bundle took 108.5 and 107.9 µs at the
median, with p99 of 220.3 and 209.0 µs. These durations include the Cedar
decision and the permit digest. Wall-time quantiles cannot be added to
the hook's mean CPU or combined into an end-to-end percentile.

## Evidence bytes and network calls

The seven [reference receipts](../../tests/fixtures/contracts/reference-receipts/reference-receipts.jsonl)
occupy 7,854 uncompressed bytes including line feeds. The range is 912–1,167
bytes. At the same mix that is 1,122,000,000 bytes per million receipts.
This is a serialization sample. It excludes WAL records, replication,
database pages, index overhead, compression and retention.

In the [paired listener fixture](https://github.com/aisecnomad/Nexus-TatarusGate/pull/352)
at `fc48d77ab5fd3e1d5b2fa2b0a7b0fc95fc57df2d`, each proxy produced one
backend call for each of two allows and zero calls for nine refusals.
The local replay used the development fork build and pinned Envoy 1.40.2.
The HTTP fixture counts backend requests only. It measures neither network
bytes nor the separate MCP inventory, mint and evidence traffic.

## Reproduce and complete the measurement

Run the functional checks before the timed tests. Leave the benchmark
environment variables unset for the default profile. Repeat the second
command twice. Use the JSON column names to compare like cases.

```sh
cargo test --release --locked -p tatarus-pep --test cost -p tatarus-policy --test latency
cargo test --release --locked -p tatarus-pep --test cost -p tatarus-policy --test latency -- --test-threads=1 --ignored --nocapture
python3 tests/check_contracts.py
wc -lc tests/fixtures/contracts/reference-receipts/reference-receipts.jsonl
```

The [Phase 2 cost model](../phase-2.md#3-deterministic-path-unit-costs--measurement-methodology-rmp-067)
still requires the reference workload. For each call class, record total CPU
per million completed calls, network bytes and RPCs per dependency, persisted
evidence and database bytes before and after replication, and all failures.
Keep fixed availability costs separate. Capture the production bundle,
exact release digests and matched baseline with those measurements.
