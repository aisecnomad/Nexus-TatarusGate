# Measurements

Every number on this page was measured with a command on this page, on the machine named beside it. A target that has no section here has not been measured.

No number here comes from the reference rig, which does not exist yet. A shared cloud container is slower and noisier than that rig will be, so read these as the first evidence and not as a release decision.

## Policy evaluation

**Target:** at most 600 µs for one policy decision ([ADR 0028](../adr/0028-policy-evaluation-target.md)). The specification calls it a release gate for the component, and the roadmap lists it in the exit gate of Phase 2. Neither names a percentile or a bundle size. The measurement below gates the 99th percentile. The target was "under 100 µs" until 10 December 2026, and the two dated sections below that date judge their figures against that earlier target.

**Result: met on a shared container on 10 December 2026, by a thin margin on one line. Not measured on the reference rig, so the Phase 2 gate remains open.**

### What is timed

One call to `tatarus_policy::evaluate` with a request that is already built. That covers building the Cedar request and entities, checking them against the schema, evaluating the floor and each team's rules, and for an allow the digest that binds the permit to the request. Token verification, the taint record and the receipt are other components' time.

### How to run it

```bash
cargo test --release -p tatarus-policy --test latency -- --ignored --nocapture
```

- The test fails if the 99th percentile of a gated line is over the budget.
- `TATARUS_POLICY_BUDGET_US` sets the budget (default 600).
- `TATARUS_POLICY_ITERATIONS` sets the timed decisions per line (default 20000).
- `TATARUS_POLICY_GATE=all` also gates the large bundle.
- The test is ignored in an ordinary `cargo test`, because a debug build or a busy runner gives a meaningless time. Two other tests in the same file do run every time. They check that each timed request still gets the decision its name states, and that each timed denial comes from a rule and not from an early error.

### Against the 600 µs target, 10 December 2026

| | |
|---|---|
| Commit | `main@dca4db0`. The evaluator is unchanged since the 6 December section |
| Machine | cloud container, 4 virtual CPUs, Intel Xeon at 2.10 GHz, Linux 6.18 |
| Toolchain | rustc 1.100.0, release profile of the workspace (thin LTO, overflow checks on) |
| Cedar | `cedar-policy` 4.15.0 |
| Decisions per line | 20,000, after 2,000 untimed |

Three runs of the command above, one after another on the same container. The first two were taken with `TATARUS_POLICY_BUDGET_US=500`, the figure the maintainer first named, and each failed on one line. The third was taken with the default budget of 600 µs and passed. A budget changes the verdict and not the timing, so all three are readings against 600 µs. Times are microseconds per decision at the 99th percentile, with the median of the third run beside them.

| Bundle | Request | Run 1 p99 | Run 2 p99 | Run 3 p99 | Run 3 p50 |
|---|---|---:|---:|---:|---:|
| small | read, allowed | 107.3 | 160.1 | 113.4 | 60.2 |
| small | refund with a typed amount, allowed | 199.8 | 204.0 | 189.6 | 89.7 |
| small | refund held for approval | 377.1 | 295.0 | 352.4 | 158.5 |
| small | refund allowed after approval | 204.3 | 198.7 | 167.1 | 89.3 |
| small | refund over the team's limit, denied | 183.4 | 210.2 | 168.5 | 78.8 |
| small | no permit matches, denied | 120.8 | 90.9 | 141.1 | 48.6 |
| small | taint unknown, denied by the floor | 97.9 | 96.8 | 99.7 | 48.2 |
| small | read of another team's tool, allowed by both teams | 158.0 | 152.6 | 147.5 | 71.0 |
| typical | read, allowed | 274.8 | 308.5 | 231.4 | 127.8 |
| typical | refund with a typed amount, allowed | 249.3 | 276.5 | 284.4 | 162.4 |
| typical | refund held for approval | **584.1** | **534.2** | 484.1 | 292.7 |
| typical | refund allowed after approval | 297.9 | 300.4 | 310.9 | 156.7 |
| typical | refund over the team's limit, denied | 293.8 | 232.6 | 224.2 | 141.9 |
| typical | no permit matches, denied | 217.9 | 222.8 | 218.6 | 117.9 |
| typical | taint unknown, denied by the floor | 240.3 | 218.3 | 273.5 | 120.6 |
| typical | read of another team's tool, allowed by both teams | 345.7 | 364.4 | 370.0 | 191.1 |

- **All 16 gated lines are at or under 600 µs in all three runs.** The worst is the typical-bundle refund held for approval: 584.1, 534.2 and 484.1 µs. It is the one line over 500 µs, in two runs of three.
- **The margin on that line is under 3% in the first run.** A hold is two evaluations. A busier runner or a larger bundle takes it over the figure first.
- **The large bundle (96 and 384 rules) is far over and is not gated:** its 99th percentiles ran from 1.2 to 2.7 ms across the three runs.
- **The tail is noisy on this machine.** The 99.9th percentile of the gated lines ran from 0.2 to 1.5 ms and single decisions took up to 11 ms, which is the container and not the evaluator: the same lines differ by up to 100 µs at the 99th percentile between runs.

These readings are from a slower processor than the two sections below (2.10 GHz against 2.30 GHz and an AMD EPYC 9V74), so they are not a before-and-after comparison with them.

### Native Cedar request construction, 6 December 2026

The previous evaluator converted every verified field to JSON and cloned the whole context for each approval pass. The new evaluator borrows the decision input and constructs fixed fields with Cedar's typed API. Cedar still parses the two argument records without schema coercion and validates the complete request against the action schema on each pass.

Both release binaries used Rust 1.100.0, thin LTO and Cedar 4.15.0 on a shared AMD EPYC 9V74 runner with a four-CPU quota. The baseline used `d3f64af6268220779deb14d011fee5a853c03df9`. The benchmark and policy bundles were identical. Run the command above on each revision with the same CPU affinity. Each of the 24 lines used 2,000 untimed warmups and 20,000 timed decisions. The baseline ran first. Times are microseconds per decision.

| Bundle and decision | Previous p50 | New p50 | Previous p99 | New p99 |
| --- | ---: | ---: | ---: | ---: |
| Small, read allowed | 66.2 | 49.5 | 133.5 | 120.3 |
| Typical, read allowed | 127.6 | 107.5 | 339.3 | 214.9 |
| Typical, typed refund allowed | 151.8 | 129.8 | 362.5 | 269.0 |
| Typical, refund held for approval | 294.8 | 239.0 | 611.4 | 359.5 |
| Typical, cross-namespace read allowed | 175.1 | 157.1 | 344.8 | 360.0 |

Median latency fell on all 24 lines. Fifteen of the 16 gated p99 readings fell in this pair. The cross-namespace read rose, and the six shorter trials with interleaved revisions also gave mixed tail results. **Both full runs exceeded the 100 µs p99 budget on all 16 gated lines.** The eight large-bundle results are diagnostic. The Phase 2 gate remains open.

### Initial run

| | |
|---|---|
| Date | 2026-12-04 |
| Commit | `9d9ae6f` on `claude/sharp-carson-v78c1e`, which added the test and this page. The timing test has not changed since; only a guard test beside it was tightened. A squash merge gives the page a new hash |
| Machine | cloud container, 4 virtual CPUs, Intel Xeon at 2.30 GHz, Linux 6.18 |
| Toolchain | rustc 1.100.0, release profile of the workspace (thin LTO, overflow checks on) |
| Cedar | `cedar-policy` 4.15.0 |
| Decisions per line | 20,000, after 2,000 untimed |

Times are microseconds per decision. "Floor" and "team" are the number of rules in the platform floor and in each team's bundle.

| Bundle | Floor | Team | Request | p50 | p99 | p99.9 |
|---|---|---|---|---|---|---|
| small | 4 | 8 | read, allowed | 69.9 | 139.7 | 303.8 |
| small | 4 | 8 | refund with a typed amount, allowed | 95.5 | 126.0 | 210.4 |
| small | 4 | 8 | refund held for approval | 168.0 | 232.9 | 438.0 |
| small | 4 | 8 | refund allowed after approval | 95.2 | 128.5 | 174.4 |
| small | 4 | 8 | refund over the team's limit, denied | 77.8 | 107.4 | 132.1 |
| small | 4 | 8 | no permit matches, denied | 55.3 | 83.0 | 122.0 |
| small | 4 | 8 | taint unknown, denied by the floor | 57.7 | 85.1 | 142.6 |
| small | 4 | 8 | read of another team's tool, allowed by both teams | 79.0 | 128.8 | 172.4 |
| typical | 24 | 48 | read, allowed | 127.0 | 157.3 | 195.8 |
| typical | 24 | 48 | refund with a typed amount, allowed | 152.1 | 244.0 | 320.2 |
| typical | 24 | 48 | refund held for approval | 283.2 | 442.0 | 544.8 |
| typical | 24 | 48 | refund allowed after approval | 153.3 | 183.4 | 241.4 |
| typical | 24 | 48 | refund over the team's limit, denied | 138.6 | 232.2 | 404.0 |
| typical | 24 | 48 | no permit matches, denied | 113.1 | 146.9 | 263.6 |
| typical | 24 | 48 | taint unknown, denied by the floor | 117.2 | 293.0 | 568.0 |
| typical | 24 | 48 | read of another team's tool, allowed by both teams | 167.0 | 268.3 | 317.2 |
| large | 96 | 384 | read, allowed | 531.0 | 982.6 | 1442.5 |
| large | 96 | 384 | refund with a typed amount, allowed | 566.6 | 1014.2 | 1285.5 |
| large | 96 | 384 | refund held for approval | 1146.0 | 1940.4 | 2286.9 |
| large | 96 | 384 | refund allowed after approval | 580.9 | 884.8 | 1001.4 |
| large | 96 | 384 | refund over the team's limit, denied | 589.4 | 941.3 | 1286.2 |
| large | 96 | 384 | no permit matches, denied | 544.3 | 993.8 | 1764.0 |
| large | 96 | 384 | taint unknown, denied by the floor | 555.9 | 908.0 | 1192.5 |
| large | 96 | 384 | read of another team's tool, allowed by both teams | 1131.0 | 1331.8 | 1747.1 |

### What the numbers say

These are readings of the table, not profiles. Nothing inside `evaluate` was instrumented.

- **About 55 µs is spent before any rule counts.** The cheapest request against the smallest bundle has a median of 55 µs. A straight line through the three sizes of "read, allowed" gives about 56 µs at zero rules.
- **Each rule adds about 1 µs.** From 72 rules (typical) to 480 (large), the median of "read, allowed" grows by 404 µs. At that rate the fixed cost leaves room for about 45 rules under the target, on this machine.
- **A hold costs two evaluations.** A request held for approval is evaluated a second time with the approval assumed, so it takes about twice as long as the same request allowed.
- **A second team costs a second bundle.** A call to another team's tool is evaluated against both teams' rules.
- **An allow costs about 15 µs more than a deny,** for the digest that binds the permit to the request.

The bundle sizes are this page's choice. If a production floor and team bundle are smaller than "typical" here, the per-rule share shrinks; the fixed cost does not.

### What the code says about them

The owner of `tatarus-policy` read `evaluate.rs`, `input.rs` and the authorizer of Cedar 4.15.0 to explain the readings above ([ledger record](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7409807400)). This is a reading of the code. Nothing was profiled, so the split of the fixed cost is still unknown.

- **Built once per decision:** the two entities, checked against the schema.
- **Built once per pass:** the Cedar request and its context, checked against the schema. A hold has two passes.
- **Run once per stage of a pass:** Cedar's authorizer, for the floor and then for the forbids and the permits of each team that applies. That is 3 runs for a call inside one namespace and 5 across two.
- **The cost per rule is inside Cedar.** Its authorizer evaluates every policy of a stage, with no early exit, and records each result with the policy's ID and annotations. The crate uses that record to name the rule that erred, and has no loop over rules of its own.
- **The second pass of a hold is by design.** It is how the crate knows that an approval would be enough before anyone is asked for one. A cheaper form would run the second pass only over the stages that hold a satisfied approval rule. For the stages it skips, that form relies on the loader's rule that only an approval rule's own clause reads the approvals. Today's second pass does not rely on it. If the loader had a defect there, the cost would be an approval that cannot lift the hold, so a person is asked in vain. It would not allow a call without approval, because a call that carries the approval is evaluated again in full. The owner would not change it before the measurement is repeated on the reference rig.

### What the gate should say

The owner of `tatarus-policy` and the author of this page agree on a wording: the 99th percentile for the `typical` bundle, with its rule counts stated, and the `large` bundle kept as a growth figure. The specification names neither, and restating its figure is the maintainer's decision. No specification text is changed here.

## Enforcement hook

**These figures are not the reference deployment's unit cost for enforcement and policy** (CPU-seconds per call, requirement DEP-295), and they are not by themselves evidence that the roadmap row "Deterministic path unit costs: published" is met. They are one component's share of that cost: what `tatarus-pep` does for one call when every dependency answers from memory. The row needs the whole deterministic path, with the token mints and the receipts, measured on the reference deployment. That record belongs to the Phase 2 exit.

**Target:** none. Neither the specification nor the roadmap states a figure for the hook alone, so this section reports a cost and gates nothing.

### What is timed

One call, as an adapter drives it. For a call that is forwarded, that is `decide` (gates 1 to 7, with the second look at revocation after the Engine allows), then `Forward::dispatch`, `Dispatched::answered` and `Answered::record` (gate 8). For a refusal or a pause, it is the same up to the point where the debt of the refusal has been taken. Settling that debt with the limiter and the Engine is the adapter's work.

Every dependency is a stand-in that answers from memory and keeps no record. The stand-ins are in the time, because a token answer, an Engine reply and a response reply are built by value for every call, and building them clones strings. Two rows at the end of the table say what does not belong to the hook: the stand-ins alone for the first call, and two clock reads around nothing.

Not in the time: parsing the request, TLS and the network, the token verifier's signature check, a lookup in a real revocation copy, the limiter, the Engine itself (policy evaluation, taint, the inspections), the WAL and the receipt, and the token mints.

### How to run it

```bash
cargo test --release -p tatarus-pep --test cost -- --ignored --nocapture
```

- `TATARUS_PEP_ITERATIONS` sets the calls timed one by one per line (default 100000).
- `TATARUS_PEP_BATCH_MS` sets how long the batch for the mean runs, in milliseconds (default 2000). The process CPU clock ticks every 10 ms, so a batch must run for a second or more.
- The test is ignored in an ordinary `cargo test`, because a debug build or a busy runner gives a meaningless time. Two other tests in the same file do run every time. One checks that each timed call still ends as its line says and that no call is dropped with a debt. The other checks the reader of the CPU clock.

### The run

| | |
|---|---|
| Date | 2026-12-04 |
| Commit | `c7ed40c` on `claude/sharp-carson-v78c1e`, which added the test. This section was written after the runs and changes no code. A squash merge gives the test a new hash |
| Machine | cloud container, 4 virtual CPUs, Intel Xeon at 2.30 GHz under KVM, Linux 6.18 |
| Toolchain | rustc 1.100.0, release profile of the workspace (thin LTO, overflow checks on) |
| Per line | 100,000 calls timed one by one after 10,000 untimed, then a batch that ran for 2 s |
| Runs | five in a row. Each cell is the median of the five |

Times are microseconds per call. "p50", "p99" and "p99.9" are calls timed one by one, and each includes two clock reads (0.02, the last row). "Mean wall" is the batch's elapsed time divided by its calls. "Mean CPU" is the process's CPU time over the batch, from `/proc/self/stat`, divided by its calls.

| Call | p50 | p99 | p99.9 | Mean wall | Mean CPU |
|---|---|---|---|---|---|
| read, allowed | 0.27 | 0.35 | 1.33 | 0.25 | 0.25 |
| high-impact call, allowed | 0.26 | 0.30 | 1.29 | 0.25 | 0.25 |
| model route, allowed | 0.26 | 0.35 | 1.34 | 0.25 | 0.25 |
| no caller, refused at gate 1 | 0.05 | 0.08 | 0.28 | 0.02 | 0.02 |
| workload on the revocation list, refused at gate 2 | 0.15 | 0.22 | 1.04 | 0.14 | 0.14 |
| admission unavailable, refused at gate 3 | 0.17 | 0.25 | 1.10 | 0.16 | 0.16 |
| a route rule fails, refused at gate 3 with a reservation | 0.20 | 0.24 | 1.15 | 0.20 | 0.20 |
| Engine denies, refused at gate 5 | 0.22 | 0.31 | 1.22 | 0.21 | 0.21 |
| Engine holds the call for approval | 0.22 | 0.30 | 1.24 | 0.21 | 0.21 |
| revoked while the Engine worked, refused at dispatch | 0.26 | 0.36 | 1.32 | 0.26 | 0.26 |
| backend answers, Engine withholds the response | 0.28 | 0.36 | 1.34 | 0.27 | 0.27 |
| (the stand-in dependencies alone, for the first call) | 0.07 | 0.12 | 0.28 | 0.05 | 0.05 |
| (two clock reads around nothing) | 0.02 | 0.02 | 0.02 | 0.00 | 0.00 |

### What the numbers say

These are readings of the table, not profiles. Nothing inside the hook was instrumented.

- **An allowed call costs about 0.25 µs of CPU,** or 2.5e-7 CPU-seconds per call. A high-impact call and a model route cost the same as a read, to the two decimals shown.
- **About 0.05 µs of that is the stand-ins.** The hook's own part of an allowed call is therefore about 0.20 µs. That is the difference of two means, not a measurement of the hook alone.
- **A refusal costs less the earlier it comes.** No caller: 0.02 µs. On the revocation list at gate 2: 0.14. Refused at gate 3: 0.16, and 0.20 for the line that holds a reservation. An Engine denial or a pause: 0.21 each. A refusal at dispatch or at gate 8 costs about as much as an allowed call (0.26 and 0.27), because the call has been through every earlier step.
- **The mean CPU time equals the mean wall time on every line, to the two decimals shown.** The loop runs on one thread and waits for nothing, so the wall-clock percentiles are a fair reading of CPU time here.
- **At 10,000 calls per second** the whole path in the first row, stand-ins included, uses about 2.5 ms of CPU per second, which is 0.25% of one core. One policy decision costs about 55 µs before any rule counts (the first section of this page, from another run on the same kind of container). The hook's own part of a call, 0.20 µs, is under 1% of that.
- **The runs agree on the means** to within 0.02 µs on every line. The percentiles are single calls on a shared machine and move more: the largest spread of any p50 across the five runs is 0.15 µs, on "Engine holds the call for approval". The median of five rejects such a run.
- **The 99.9th percentile is 1.04 to 1.34 µs on every line that gets past gate 1,** against 0.28 for the refusal at gate 1 and 0.28 for the stand-ins alone. The shorter the call, the lower the tail. The cause was not looked for, so read this column as a property of this container until it is repeated on the reference rig.

### What would change these numbers

- Real dependencies. All seven stand-in answers together take about 0.05 µs here. A real revocation copy, limiter or token verifier adds its own time, and the adapter adds parsing, TLS and serialisation. The hook's share of a call then falls further.
- The reference rig. This is a shared cloud container, slower and noisier than that rig will be.
- A change to the crate. The two guard tests keep the calls of the table honest after a change, but they do not measure anything. Take the numbers again before the Phase 2 exit.

## Phase 1 high-assurance exchange proof

The specification counts one agent signature and one Token Service verification for a forwarded high-assurance exchange. On 6 December 2026 the public Rust APIs ran three times on the same logical CPU of a shared AMD EPYC 9V74 with a four-CPU quota. The build used Rust 1.100.0, the locked AWS-LC provider, release optimisation and thin LTO. Each run used 2,000 warmups and 20,000 measured exchanges. Times are wall-clock microseconds.

| Operation | Run 1 p50 / p95 / p99 | Run 2 p50 / p95 / p99 | Run 3 p50 / p95 / p99 |
| --- | ---: | ---: | ---: |
| Agent prepares and signs | 21.44 / 40.26 / 96.22 | 21.50 / 39.95 / 101.34 | 21.83 / 38.33 / 91.13 |
| Service verifies and consumes | 114.23 / 191.10 / 363.85 | 114.52 / 197.41 / 396.54 | 115.97 / 189.11 / 336.99 |

Each side hashed a 2,048-byte body and the same 798-byte signed ES256 access-token fixture. The agent created a fresh nonce and signed with its P-256 SVID key. The service validated the certificate chain against its own trust bundle, matched actor and pod, verified the signature and all bound fields, and consumed the nonce in an in-process store. Parent-token signature verification occurred before timing. The production mint path, database commit, network, HSM and three-zone failover costs require separate measurements.

```sh
cargo test --release --locked -p tatarus-exchange-proof --test exchange -- --ignored --exact high_assurance_cost --nocapture
```
