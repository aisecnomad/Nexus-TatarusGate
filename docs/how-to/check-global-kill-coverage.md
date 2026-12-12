# Check cross-cluster kill coverage

Use the disposable Rust fixture to check the global revocation model for
RMP-059 and RMP-065. From the repository root run

```sh
cargo test --locked -p tatarus-revocation-global --test kill_coverage
cargo test --locked -p tatarus-revocation-global
```

## What to observe

Create one `ClusterDrills` with the approved global tier and a fixed roster
of canonical cluster names. Derive the roster from deployment inventory
before starting. Never infer it from the nodes that answer. Start a separate
series if membership changes.

Every 60 seconds, issue a distinct test kill from each origin. Keep its
committed sequence. Check admission on the same target before the kill and
after the destination sync. At the observation cutoff call `record` once
per sequence with all available nodes and a trusted collection time. Submit
rounds in issue order per origin. A collection error invalidates the run.
Never resubmit a closed round to replace a failure. Use the same trusted
clock for collection and reporting. A clock rollback rejects collection
and withholds reports until time catches up, even after samples expire.

Read `report` for the trailing 30 days. For N configured clusters and K
drills, expect K × (N − 1) pairs. Absent nodes, wrong histories and impossible
application times count as missing with maximum latency. Check missing
count, maximum and continuity as well as p99. Every origin must be current.
A missing interval breaks continuity. A single 5,001 ms application fails
even if the percentile looks healthy. The older `record_sample` API still
accepts an aggregate for diagnostics. It cannot establish coverage.

## Recovery

A shorter or rewritten signed history withdraws freshness. Preserve the
original signed log, regional copies and local outboxes. Isolate the
inconsistent tier. Compare signed sequences, key identity and the last
known good prefix. Restore the original history and reconcile queued kills
before verifying a complete sync and testing admission again. Previously
observed denials remain local. Never clear an outbox to suppress a warning.

The tier, history witnesses and observations here are in memory. Only
configured outboxes persist. The timer runs from signed issuance to the
destination's first application, including any precommit wait. The tests
use synthetic timestamps. A deployment still needs durable commit times,
authenticated clocks, real first denials at every other cluster and
retained evidence for the full window. These tests establish no live SLO.
