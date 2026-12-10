# Measurements

Every number on this page was measured with a command on this page, on the machine named beside it. A target that has no section here has not been measured.

No number here comes from the reference rig, which does not exist yet. A shared cloud container is slower and noisier than that rig will be, so read these as the first evidence and not as a release decision.

## Policy evaluation

**Target:** under 100 µs for one policy decision. The specification calls it a release gate for the component, and the roadmap lists it in the exit gate of Phase 2. Neither names a percentile or a bundle size. The measurement below gates the 99th percentile.

**Result: not met on this machine.** The median is over the target for every allowed request against a bundle of typical size.

### What is timed

One call to `tatarus_policy::evaluate` with a request that is already built. That covers building the Cedar request and entities, checking them against the schema, evaluating the floor and each team's rules, and for an allow the digest that binds the permit to the request. Token verification, the taint record and the receipt are other components' time.

### How to run it

```bash
cargo test --release -p tatarus-policy --test latency -- --ignored --nocapture
```

- The test fails if the 99th percentile of a gated line is over the budget.
- `TATARUS_POLICY_BUDGET_US` sets the budget (default 100).
- `TATARUS_POLICY_ITERATIONS` sets the timed decisions per line (default 20000).
- `TATARUS_POLICY_GATE=all` also gates the large bundle.
- The test is ignored in an ordinary `cargo test`, because a debug build or a busy runner gives a meaningless time. Two other tests in the same file do run every time. They check that each timed request still gets the decision its name states, and that each timed denial comes from a rule and not from an early error.

### One compiled set per team, 9 December 2026

CR-19 changed how `evaluate` runs Cedar, and nothing it decides. Each team's policy set is now compiled once, when the `PolicyStore` is built: the floor's forbids and approval rules with the team's rules, every rule written as a permit of the same scope and conditions, so that one Cedar run names every rule that was satisfied or failed. The schema's action entities are built once with the schema, and the authorizer once with the store. A request builds its two entities, its context (once per decision) and one Cedar request per pass, and checks each against the schema as before. Cedar now runs once per applicable team and pass, and the second pass runs only for a hold:

| Decision | Cedar runs before, one namespace / two | Cedar runs now, one namespace / two |
| --- | ---: | ---: |
| Allow, or any deny decided by policy | 3 / 5 | 1 / 2 |
| Hold, or a hold the approval would not lift | 6 / 10 | 2 / 4 |
| Denied before policy (foreign trust domain, request refused, no bundle) | 0 / 0 | 0 / 0 |

The equivalence test `the_compiled_sets_decide_every_request_as_the_stage_by_stage_evaluation_does` compares every decision and trace of a grid of 10,240 requests with the stage-by-stage evaluation, and `the_authorizer_runs_once_per_applicable_team_and_pass_and_the_second_pass_only_for_a_hold` pins the counts above.

| | |
|---|---|
| Date | 2026-12-09 |
| Before | the committed `tatarus-policy` of `4e0bf60`, built from `git archive` of that commit in its own target directory |
| After | the CR-19 working tree on top of it (uncommitted when measured) |
| Command | `cargo test --release -p tatarus-policy --test latency -- --ignored --nocapture`, run in each tree |
| Machine | shared cloud container, 4 virtual CPUs, Intel Xeon at 2.10 GHz, Linux 6.18, rustc 1.100.0, workspace release profile (thin LTO, overflow checks on), Cedar 4.15.0 |
| Order | before, after, before, after, each a full run of 24 lines with 2,000 untimed and 20,000 timed decisions per line |

**Caveat.** Other agents were building and testing on the same four CPUs throughout: the load average was between 1.9 and 4.3 at the start of each run. The two runs of one revision differ by up to 50% at the 99th percentile on some lines, which is more than most of the differences between revisions. Read the medians, and read the tails as noise. Times are microseconds per decision, the two runs separated by a slash.

| Bundle and request | Before p50 | After p50 | Before p99 | After p99 |
| --- | ---: | ---: | ---: | ---: |
| Small, read allowed | 71.0 / 69.7 | 66.6 / 87.4 | 154.9 / 148.0 | 152.5 / 216.1 |
| Small, refund held for approval | 189.0 / 189.0 | 143.2 / 142.8 | 480.8 / 356.2 | 249.0 / 273.3 |
| Small, no permit matches, denied | 54.3 / 54.7 | 51.3 / 57.2 | 84.7 / 112.0 | 101.6 / 137.5 |
| Typical, read allowed | 153.6 / 159.1 | 141.0 / 148.8 | 254.5 / 432.9 | 261.8 / 294.1 |
| Typical, typed refund allowed | 191.5 / 195.6 | 180.5 / 241.2 | 328.8 / 361.7 | 329.1 / 389.0 |
| Typical, refund held for approval | 352.4 / 375.1 | 298.1 / 323.9 | 455.9 / 697.2 | 509.7 / 602.6 |
| Typical, refund allowed after approval | 198.9 / 199.1 | 179.4 / 181.8 | 396.3 / 386.6 | 345.0 / 397.1 |
| Typical, refund over the limit, denied | 170.5 / 174.6 | 161.1 / 160.5 | 232.0 / 315.2 | 279.3 / 244.4 |
| Typical, no permit matches, denied | 138.4 / 142.4 | 130.6 / 128.4 | 237.3 / 280.6 | 251.4 / 182.2 |
| Typical, taint unknown, denied by the floor | 150.1 / 147.5 | 135.2 / 133.3 | 491.8 / 313.3 | 221.1 / 178.5 |
| Typical, cross-namespace read allowed | 223.7 / 230.3 | 205.7 / 212.4 | 475.7 / 536.9 | 377.1 / 374.5 |
| Large, read allowed | 734.8 / 733.8 | 687.1 / 682.4 | 1277.9 / 1339.4 | 1210.9 / 1212.0 |
| Large, refund held for approval | 1519.1 / 1520.0 | 1414.6 / 1399.2 | 2550.7 / 2730.2 | 3615.5 / 2381.9 |

Summed over both runs, the median fell on 22 of the 24 lines: by 4% to 10% for most, and by 15% (typical) to 24% (small) for a held refund, which ran Cedar six times before and twice now. The two exceptions, the small read and the typical typed refund, fell in the first pair of runs and rose in the second. **At the 99th percentile, 61 of the 64 gated readings (16 lines in each of four runs) are over the 100 µs budget; the three under it are small-bundle denials, two before and one after. The release gate is not met on this machine.**

What the numbers say about the cost that remains: the time grows by about 1.4 µs for each rule in the bundles a request is evaluated against (from small to typical, and from typical to large), and Cedar evaluates every rule of the applicable sets in each pass. Fewer authorizer runs did not change that count, because the compiled set holds the same rules the separate stages held. What is left is the per-rule work inside Cedar and a per-request cost of roughly 40 µs (extrapolated to a bundle with no rules) for the entities, the context and the request checked against the schema, and the digest of an allow. The next step that would move the typical bundle is evaluating fewer rules per request, for instance by indexing rules on their resource scope at load. That changes which rules a request sees and needs its own equivalence argument; it is not done here.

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
- **Run once per stage of a pass:** Cedar's authorizer, for the floor and then for the forbids and the permits of each team that applies. That is 3 runs for a call inside one namespace and 5 across two. (Since 9 December 2026 it runs once per applicable team and pass; see above.)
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

## tatarus-gateway

**Target:** none. Neither the specification nor the roadmap states a figure for the gateway's share of a call, so this section reports a cost and gates nothing. It is not the reference deployment's unit cost (DEP-295) either: Envoy, the Engine, the Token Service and the network to them are not in the first line.

### What is timed

Two lines, from one ignored test, `crates/tatarus-gateway/tests/latency.rs`.

- **Decision.** From the moment the client, playing Envoy, sends an `ext_authz` `Check` to the moment the `ext_proc` answer to the request body arrives: the `Check` (gates 1 to 3 and the handle), then one `ext_proc` stream with the request headers and the buffered body (gates 1 to 7, the dispatch intent, the exchange and the bound forward). One mutual-TLS HTTP/2 connection on loopback carries every call, with `TCP_NODELAY` on both ends, as Envoy sets it on its gRPC connections. The ports are the in-memory stand-ins of the test support, so this is the gateway's own cost (TLS, HTTP/2, gRPC framing, protobuf, the handle, `tatarus-envoy`, `tatarus-pep`, the blocking decision thread), not the Engine's, the Token Service's or the WAL's.
- **WAL intent append.** One signed `DispatchIntent` through `WalClient` to a local replica that writes and `fdatasync`s it before it acknowledges, as the binary's WAL port does, on a blocking thread. The disk is the container's.

### How to run it

```bash
cargo test --release -p tatarus-gateway --test latency -- --ignored --nocapture
```

`TATARUS_GATEWAY_ITERATIONS` sets the calls timed per line (default 2000, after a tenth as many untimed; the WAL line runs a quarter as many). The percentiles are the sorted sample at that rank, rounded down.

### The run

| | |
|---|---|
| Date | 2026-12-09 (the runs finished just after midnight UTC, 2026-12-10, by the container's clock) |
| Commit | the uncommitted `crates/tatarus-gateway` on `f88674a`, branch `claude/epic-allen-8qr8dl` |
| Machine | cloud container, 4 virtual CPUs, Intel Xeon at 2.10 GHz under KVM, Linux 6.18; the WAL directory on the container's ext4 disk (`/dev/vda`), shared with other builds that were running |
| Toolchain | rustc 1.100.0, release profile of the workspace |
| Per line | 2,000 decisions and 500 WAL appends |
| Runs | three in a row |

Times are wall-clock microseconds.

| Line | Run 1 p50 / p99 / p99.9 | Run 2 p50 / p99 / p99.9 | Run 3 p50 / p99 / p99.9 |
| --- | ---: | ---: | ---: |
| Decision (`ext_authz` + `ext_proc`) | 766 / 1,303 / 3,480 | 730 / 1,223 / 1,828 | 697 / 1,054 / 2,211 |
| WAL intent append (`fdatasync`) | 809 / 2,789 / 4,107 | 855 / 1,328 / 1,856 | 860 / 1,308 / 1,870 |

### What the numbers say

- **The gateway's own share of a call is about 0.7 ms at the median on this machine,** for two gRPC calls and three messages over TLS, with a hand-off to a blocking thread for each decision. Against the hook's 0.25 µs (the section above) nearly all of it is transport and scheduling, not the gates.
- **The WAL append costs about as much again, and is in the decision path:** the body is not released until the replica has synced the intent. A real decision is therefore at least the sum of the two lines plus the Engine and the exchange.
- **A first run without `TCP_NODELAY` on the client read 43.7 ms at the median,** the delayed-ACK interaction of Nagle's algorithm with a request split over two writes. The gateway sets `TCP_NODELAY` on what it accepts; a client that does not set it pays this on every call.
- **The tails moved between runs** (decision p99.9 from 1.8 to 3.5 ms; WAL p99 from 1.3 to 2.8 ms) while other builds shared the machine and its disk. Read them as properties of this container.

### What would change these numbers

- Real ports. The Engine (about 55 µs per policy decision, first section of this page), the Token Service's exchange and the revocation copy run on the blocking thread and add to the decision line.
- A networked WAL quorum instead of one local replica (known-limits GW-7), which adds a round trip to each append.
- The reference rig and a dedicated disk.
