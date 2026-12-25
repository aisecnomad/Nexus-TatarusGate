# Gateway Benchmark Results

What the gateway adds to a governed call, how soon a revocation stops one, what
a failing receipt log does to one, and how many benign reads it refuses. One
engineering run, on one machine, of the path a test can reach. It authorises no
release, and it is not the deployed evidence the
[Release 1a contract](release-contract.md) asks for.

The twelve [model-based suites](benchmarks.md) remain unmeasured: each needs a
model, most need the decision harness that page lists as prerequisite P1, and
none of that is in this repository yet. The
[deterministic engine checks](benchmark-results-deterministic.md) are a
separate measurement of the Engine alone.

## What is measured

The [harness](../crates/tatarus-extproc-server/tests/gateway_benchmark.rs) runs
the gateway the `tatarus-extproc-server` binary runs: its processing server and
deployment adapter, behind their own listener, over a signed Registry, a Token
Service credential, a revocation replica, the decision Engine on the Release 1a
floor with a team policy, and a receipt log of three replicas with a quorum of
two. A client speaks Envoy's two protocols to it, `ext_authz` and `ext_proc`,
over loopback with mutual TLS.

No code in the enforcement path is changed to take the timings. The server
reaches the deployment through one trait, and the harness puts a wrapper there
that reads a clock on each side of every call.

What that leaves out:

- **Envoy and the network.** The client is a test client on the same machine.
  It sends one call at a time. There is no concurrency, no load, and no
  connection set-up in any figure.
- **The Token Service and the backend.** The token exchange at gate 7 is a stub
  that answers at once, and the test answers for the backend. A real exchange
  is a network call the [specification](spec/architecture.md) budgets at up to
  15 ms.
- **The receipt log's disks.** The three replicas are scripted in memory. They
  acknowledge, refuse, stay silent or answer late as a scenario says.
- **A cluster.** The revocation figure starts when the Revocation service signs
  the kill and ends when the next call is refused, with the signed entry handed
  straight to the node's copy. Distribution to many nodes is not in it. The
  [loopback propagation rehearsal](../examples/revocation_latency.py) and the
  Kubernetes revocation drill in CI cover distribution, each on its own terms.
- **Inspection and writes.** Every call is a read of one record through one
  tool. The fast path, the deep path, approvals and task grants are not on it.

## Reading the figures

**Gates.** Gate 1 is the mutual TLS handshake, which happens once a connection
and is in no figure. Gates 2 and 3 are timed port by port. Gates 4 to 7 are one
call into the Engine, which validates the arguments against the pinned schema,
evaluates Cedar, charges the budget and consults the behaviour monitor before
it answers; the harness cannot split them without changing the Engine. The
dispatch intent is appended to the receipt log during the request phase,
outside the Engine's port: it is part of what the client saw for that phase
and has no row of its own.

**What the client saw** is larger than the sum of the ports. The difference is
the gRPC and TLS framing on both sides, the parsing of the body, the receipt
log append and the test client itself.

**Against the specification's targets.** The
[targets](spec/architecture.md) are for the reference rig, an 8-vCPU node at
10,000 requests a second. This run is one call at a time on a shared 4-vCPU
virtual machine, so it can show an order of magnitude and cannot show that a
target is met. With that said: the targets are under 1 ms at the 99th
percentile for gates 1 to 3, under 5 ms for gates 1 to 5, and at most 600 µs
for policy evaluation as a component.

**The receipt log, before and after the forward.** Without a quorum the
dispatch intent cannot be recorded, the call is refused with 503 and nothing
reaches the backend. Once the backend has answered, the rule is the other way
round by design: withholding the result would invite a retry of an effect that
has already happened. The result is released with the header
`x-tatarus-outcome-record: unrecorded` and the operation identifier, and the
intent recorded before the forward is what reconciliation has to go on. The
harness fails, and the runner refuses the report, if a call without a quorum
reaches the backend or an unrecorded outcome is released without that mark.
The client's deadline for one append is 15 ms, which is what the silent and
late rows show.

**Refusals of benign reads.** Every call in this table is a well-formed read
that policy permits, with an identifier of one of ten kinds (ASCII, UUID,
numeric, accented, CJK, astral, punctuation, path-like, one character, 64
characters). None was refused for its identifier. Every refusal came from one
place: the Engine's behaviour monitor, whose default profile denies the sixth
consecutive call to one tool in a delegation tree and the fourth identical
call. The fixture has one read tool, so every call is a consecutive call to
it. A task of ten reads loses its last five; a read repeated five times loses
its last two. The caller is told `policy_denied` at gate 5, which is what a
Cedar denial says too. The binary uses this profile unless an eligible tool
opts in through the signed Registry. This is recorded as
[limit BM-1](kernel/known-limits.md#the-behaviour-monitors-default-profile).
A rate over a corpus this run made up is not a rate for any population of
real agents. It shows where the default thresholds fall.

## Opting into bounded batches

Keep the default limits unless an internal read workflow needs pagination or
retries. After reviewing the tool and the workload, set `"batched_reads": true`
on the tool entry in a new signed Registry version. This affects all gateway
routes to that backend and tool. Deploy readers that understand the field
before publishing the Registry. Older decoders reject unknown fields.
Remove the field in a newer signed version to return to ordinary limits.

The Registry requires a non-agentic internal backend, a read-only, idempotent
tool in no high-impact class, Zone 2 output and explicit negative source
labels for both sensitive and untrusted content. Only an ordinary gateway
tool target can use the profile. The Engine permits at most ten consecutive
calls to that tool and five uses of an identical argument signature in a
tree. A custom operator profile takes precedence. Profile selection shares
the same tenant and tree counters, time window, concurrency and lifetime
limits. Every call still passes all policy and audit checks.

A route may then sign its own numbers in a `behaviour` object, within fixed
ceilings. It raises a limit only for calls to an opted-in tool and lowers one
for any call ([ADR 0034](adr/0034-behaviour-limits-are-a-signed-route-setting.md)):

```json
{"id": "finance-records", "namespace": "finance", "backend": "records-connector",
 "asynchronous": false,
 "behaviour": {"max_consecutive_same_tool": 25, "max_identical_calls": 8}}
```

The v2 runner repeats the two long workloads after loading a freshly signed
Registry for the same tool. It checks each position, requires all reads to
complete in the batch arms and checks that the ordinary arms still stop
at their original limits. A separate functional test checks the first call
beyond each limit on both profiles using the standard test recorder. All four
measurements retain the shipped 15 ms deadline per append.
The historical v1 report below covers only
the ordinary profile. Neither profile measurement qualifies a deployment.

## Results

<!-- gateway-benchmark:begin f3a1a0abd113d500950d079eb2147ad026e86886 7a8798873dff9aeeefa71aa8d66ba1d373f4fd6b0d86bcd71af69b74f2c06079 -->
Commit `f3a1a0abd113d500950d079eb2147ad026e86886`, tree `adb908b889d1c6a987451b01eff86a6a3844b359`, `Cargo.lock` SHA-256 `3a705402dbfc8bc529989441f84402f7cd423bf4af895ad29390605afe0d7036`. Test executable SHA-256 `b6222d490dd8897fe70756bf79719311d2b4a69777f04d5f74a1b17201855af6`.

Machine: Intel(R) Xeon(R) Processor @ 2.10GHz, 4 logical CPUs, x86_64, Linux 6.18.44-fc-v3140. Toolchain: cargo 1.100.0 (3acc79c0c 2026-11-05). Started 2026-12-19T11:28:08Z.

### Added latency, 2,000 released reads

Inside the gateway, by port of the enforcement point:

| Port | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | --- | --- | --- | --- |
| Call set-up (before gate 2) | 16.8 | 43.3 | 55.5 | 351.5 |
| Gate 2: credential | 202.0 | 243.2 | 276.4 | 1,668.1 |
| Gate 2: revocation | 6.5 | 7.7 | 19.7 | 73.4 |
| Gate 3: admission | 0.3 | 0.4 | 0.5 | 7.7 |
| Gate 3: route rules | 0.1 | 0.1 | 0.1 | 5.2 |
| Gates 4 to 7: the Engine | 404.4 | 466.8 | 539.4 | 1,602.8 |
| Gate 7: revocation at dispatch | 6.7 | 7.6 | 14.1 | 75.7 |
| Gate 7: token exchange (a stub) | 0.5 | 0.8 | 1.2 | 43.2 |
| Gate 8: reading the result | 7.9 | 9.9 | 18.7 | 935.6 |
| Gate 8: outcome and reply | 14.1 | 16.5 | 27.3 | 98.9 |

As the client saw it, over loopback with mutual TLS:

| Phase | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | --- | --- | --- | --- |
| Check (gates 1 to 3) | 620.3 | 741.2 | 846.0 | 2,164.0 |
| Request headers and body (gates 4 to 7) | 1,006.8 | 1,212.1 | 1,423.9 | 2,636.4 |
| Response headers and body (gate 8) | 270.2 | 350.1 | 425.3 | 1,420.5 |
| The three together | 1,907.9 | 2,227.4 | 2,520.8 | 3,989.0 |

### Revocation, 200 delegation trees

| Interval | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | --- | --- | --- | --- |
| Sign the entry and a heartbeat, apply both to the node's copy | 256.8 | 375.5 | 433.1 | 560.0 |
| From the kill to the refusal of the next call returning | 934.4 | 1,113.6 | 1,179.1 | 1,278.0 |

| When the tree was revoked | How the calls ended |
| --- | --- |
| Before the call | 200 refused at check: 401 |
| After Check, before the body | 200 refused at request: 401 revoked/gate7 |

### Receipt log failures, 50 calls a cell

The log fails before the call (the dispatch intent):

| Replicas | Quorum | How the calls ended | Forwarded | Request phase p50 (µs) | p99 (µs) |
| --- | --- | --- | --- | --- | --- |
| all three acknowledge | yes | 50 released | 50 | 1,009.9 | 1,221.0 |
| one refuses | yes | 50 released | 50 | 985.7 | 1,203.4 |
| one is silent | yes | 50 released | 50 | 981.4 | 1,185.2 |
| one acknowledges after 5 ms | yes | 50 released | 50 | 1,001.6 | 1,253.6 |
| two acknowledge after 5 ms | yes | 50 released | 50 | 7,269.6 | 7,543.6 |
| two refuse | no | 50 refused at request: 503 record_unavailable/gate7 | 0 | 1,011.8 | 1,276.9 |
| two are silent | no | 50 refused at request: 503 record_unavailable/gate7 | 0 | 17,286.7 | 17,615.2 |
| two acknowledge after 60 ms | no | 50 refused at request: 503 record_unavailable/gate7 | 0 | 17,367.1 | 17,585.0 |
| all three refuse | no | 50 refused at request: 503 record_unavailable/gate7 | 0 | 1,021.1 | 1,344.6 |

The log fails with the call already forwarded (the outcome):

| Replicas | Quorum | How the calls ended | Response phase p50 (µs) | p99 (µs) |
| --- | --- | --- | --- | --- |
| all three acknowledge | yes | 50 released | 271.7 | 403.0 |
| one refuses | yes | 50 released | 264.5 | 442.6 |
| one is silent | yes | 50 released | 245.8 | 313.2 |
| one acknowledges after 5 ms | yes | 50 released | 257.9 | 413.9 |
| two acknowledge after 5 ms | yes | 50 released | 6,426.9 | 6,579.2 |
| two refuse | no | 50 released, marked unrecorded | 259.8 | 336.3 |
| two are silent | no | 50 released, marked unrecorded | 16,501.0 | 16,666.0 |
| two acknowledge after 60 ms | no | 50 released, marked unrecorded | 16,486.1 | 16,898.8 |
| all three refuse | no | 50 released, marked unrecorded | 254.1 | 378.3 |

### Refusals of benign reads

| Shape of traffic | Tasks | Calls | Refused | Rate | How the calls ended |
| --- | --- | --- | --- | --- | --- |
| `one_read_a_task` | 2,000 | 2,000 | 0 | 0.00 % | 2,000 released |
| `five_reads_a_task` | 400 | 2,000 | 0 | 0.00 % | 2,000 released |
| `ten_reads_a_task` | 200 | 2,000 | 1,000 | 50.00 % | 1,000 refused at request: 403 policy_denied/gate5; 1,000 released |
| `one_read_three_times` | 666 | 1,998 | 0 | 0.00 % | 1,998 released |
| `one_read_five_times` | 400 | 2,000 | 800 | 40.00 % | 800 refused at request: 403 policy_denied/gate5; 1,200 released |

Refused, by the position of the call in its task:

| Shape of traffic | Refused at each position, first call first |
| --- | --- |
| `one_read_a_task` | 0/2000 |
| `five_reads_a_task` | 0/400, 0/400, 0/400, 0/400, 0/400 |
| `ten_reads_a_task` | 0/200, 0/200, 0/200, 0/200, 0/200, 200/200, 200/200, 200/200, 200/200, 200/200 |
| `one_read_three_times` | 0/666, 0/666, 0/666 |
| `one_read_five_times` | 0/400, 0/400, 0/400, 400/400, 400/400 |
<!-- gateway-benchmark:end -->

The tables above are written by the runner from the
[retained report](benchmark-results/gateway-f3a1a0abd113d500950d079eb2147ad026e86886.json), which holds every
sample. A [test](../tools/ci/tests/test_gateway_benchmark.py) fails if they
differ from what the runner renders, if a percentile does not follow from the
samples, or if the report's SHA-256 is not the one on the marker line.

## Reproduce

Use a clean Linux clone with Python 3.11 or later and the repository's pinned
Rust toolchain. The runner refuses edits, untracked files and build products,
builds in release mode into a directory of its own, runs the harness's
self-checks and the four measurements one at a time, and never replaces a
report.

```bash
out="$(mktemp -d)"
```

```bash
python3 -B tools/ci/gateway_benchmark.py run "$out/gateway.json" --revision "$(git rev-parse HEAD)"
```

It prints the report's SHA-256. To check a report and print its tables:

```bash
python3 -B tools/ci/gateway_benchmark.py render "$out/gateway.json" --revision "$(git rev-parse HEAD)" --sha256 "$(sha256sum < "$out/gateway.json" | cut -d' ' -f1)"
```

The [engineering workflow](../.github/workflows/gateway-benchmark.yml) does the
same on a hosted runner for each change to the crates, keeps the report for 30
days and puts its tables in the run summary. A hosted runner is a shared
machine: read those figures as a record of that commit on that runner. The
workflow fails if the report does not verify.

To see the measurements without the runner, in a debug build whose figures
mean nothing:

```bash
cargo test --locked -p tatarus-extproc-server --test gateway_benchmark -- --include-ignored --nocapture --test-threads=1
```
