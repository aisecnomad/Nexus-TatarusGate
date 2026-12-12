# Check cross-cluster kill coverage

Use the disposable Rust fixture to check the global revocation model for
RMP-059 and RMP-065. From the repository root run

```sh
cargo test --locked -p tatarus-revocation-global --test kill_coverage --test retained_history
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

### Retain a cluster checkpoint

Stop the old writer. Back up its queue and the signed tier together. Use
an encrypted persistent directory owned by the service account with mode
0700. Reserve `queue`, `queue.next`, `queue.checkpoint` and the guard's
`.lock` and `.tmp` sidecars. Call `with_durable_outbox` on a new node
with the same cluster identity before any sync or kill. First open imports
a valid legacy queue once. Legacy queues have no signed history witness,
so verify the original tier independently for that first sync. Never run
the old writer on the upgraded format.

The node immediately restores pending and overflow denials and any denials
seen only on a conflicting signed history. Those conflict records stay
local across restarts. They do not enter the outbox, advance the signed
prefix or count as applications in a drill. A separate explicit kill or
replay of the same target on the original history supersedes the local
record. Legacy queues cannot supply conflict records.

The node must replay the signed tier before admitting work. A complete
read, direct commit or outbox drain retains the signed prefix. A partial
read can advance the prefix but cannot grant freshness. The guard pins
the cluster and the exact snapshot. On restart, only a matching staged
file can finish an interrupted rename. Protect the whole directory
independently. Restoring or deleting both the queue and its guard together
can erase that protection.

Alert on `outbox_needs_alert()`. Treat `StorageFailure` or
`OutboxUnreadable` as an uncertain outcome. Isolate the node, preserve
unacknowledged requests and repair storage before reopening. Reconcile
with the original quorum. The drain recognizes an existing signed kill
by origin, target and issuance time. Check direct requests separately
against that log and reissue missing kills. Confirm a full sync, an empty
outbox and target denial before serving traffic. For rollback, drain on
the new version and keep the checkpoint intact. Resolve any conflict-only
denials before switching to an older reader. It needs a separate fresh
queue and cannot retain the history check across restarts.

### Qualification limits

The tier and drill observations remain in memory. Without a configured
outbox, a restart loses both local queue and history witness.
The timer runs from signed issuance to the
destination's first application, including any precommit wait. The tests
use synthetic timestamps. A deployment still needs durable commit times,
authenticated clocks, real first denials at every other cluster and
retained evidence for the full window. These tests establish no live SLO.
