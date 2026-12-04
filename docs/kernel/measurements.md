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

### The run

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
