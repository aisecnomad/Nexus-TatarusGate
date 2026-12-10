# 0028. The policy-evaluation release gate is at most 600 µs

Status: Accepted. On 2026-12-10 the maintainer directed that the policy-evaluation latency target
be raised, first to 500 µs and then, after the first two measurements against 500 µs, to 600 µs.
This record is that decision, and its merge is the maintainer's confirmation of the wording.
**Revises** one sentence of the specification's performance targets and the Phase 2 exit gate.

## Context

The specification made "policy evaluation under 100 µs" a release gate for the policy component
and listed it in the exit gate of Phase 2. It named no percentile, no bundle size and no machine
other than the reference rig, which does not exist yet.

[`docs/kernel/measurements.md`](../kernel/measurements.md) holds every measurement taken so far.
All were taken on shared cloud containers with
`crates/tatarus-policy/tests/latency.rs`, which gates the 99th percentile of one call to
`tatarus_policy::evaluate` for a small bundle (4 floor rules, 8 team rules) and a typical one
(24 and 48). They say three things.

- **A decision has a fixed cost of about 50 µs before any rule counts.** That is what the smallest
  bundle costs on these machines. A reading of the code puts it in building the two Cedar entities
  and the request and checking them against the schema, but nothing inside `evaluate` was
  profiled, so how that cost divides is not known. Half the old budget was spent before a rule
  was read.
- **Each rule adds about 1 µs, inside Cedar.** Its authorizer evaluates every policy of a stage
  with no early exit. The old figure left room for about 45 rules at the median.
- **Two kinds of request cost more by design.** A request held for approval is evaluated a
  second time with the approval assumed, which is how the Engine knows an approval would be
  enough before anyone is asked for one, so a hold costs about two evaluations. A call into
  another team's namespace is evaluated against both teams' rules. That is not a second
  evaluation: the request is built once and the floor is run once, and the second team adds two
  runs of Cedar's authorizer, five in place of three.

After the evaluator was rewritten to build Cedar requests natively (6 December), all 16 gated
lines were still over 100 µs at the 99th percentile. Reaching 100 µs for a bundle of typical size
would mean narrowing the second pass of a hold or replacing Cedar's evaluation loop. The first
makes the hold rely on a loader rule that today's full second pass does not need. The second
gives up the engine the proofs are written against ([0008](0008-policy-evaluation.md)).

Policy evaluation is one part of gate 5. The figure a user can feel is the one the specification
keeps: added latency for a governed tool call, gates 1 to 5, under 5 ms at the 99th percentile.

## Decision

1. **The figure is at most 600 µs.** "Policy evaluation at most 600 µs" replaces "policy
   evaluation under 100 µs" in the specification's performance targets and in the Phase 2 exit
   gate, and in requirements `DEP-275`, `DEP-277` and `RMP-062`. The bound is inclusive.

2. **Nothing else about the gate changes.**
   - It is still a release gate for a component and not a promise to users (`DEP-277`).
   - It is still decided on the reference rig. A reading from a shared container is evidence and
     not a release decision.
   - The specification still names no percentile and no bundle size. `RMP-Q17` and `DEP-Q28`
     stay open. The measurement keeps gating the 99th percentile of the small and typical
     bundles and reports the large bundle (96 and 384 rules) without gating it.

3. **No measurement is restated.** The dated sections of the measurements page keep their
   figures and their verdicts against the figure in force when they were taken.

## Consequences

- **The gate is met on a shared container and is still open.** Three runs on 10 December 2026
  put the worst gated line, a typical-bundle refund held for approval, at 584.1 µs, 534.2 µs and
  484.1 µs at the 99th percentile. The first two were taken with a 500 µs budget and failed it
  on that one line. The third was taken with the 600 µs budget and passed. `RMP-062` closes only
  when the reference rig gives the reading.
- **The margin is thin where it is thinnest.** The worst line is within 3% of the figure in one
  run of three. A hold is two evaluations, so a team whose bundle grows past the typical size
  will take a held request over 600 µs before anything else.
- **The limit on bundle size moves and does not go away.** At about 1 µs a rule, a bundle of 480
  rules reads 1.2 to 2.7 ms at the 99th percentile on the same machine. The loader refuses a
  bundle only above 4,096 policies (`tatarus_policy::MAX_POLICIES`), which is several
  milliseconds a decision at that rate. A deployment that needs the figure to hold has to
  publish smaller bundles than the loader accepts, and the publish-time checks in `tatarus-pap`
  are where a tighter bound would go.
- **Policy evaluation may now take 12% of the gate 1 to 5 budget** of 5 ms, where the old figure
  allowed 2%. That budget is not changed here and has not been measured on a deployed route
  (release contract, RC-10).
- **No security property depends on the figure.** A slow evaluation is not an allow: there is no
  deadline inside `evaluate` that could turn one into the other, and an error still denies
  ([0008](0008-policy-evaluation.md)). The figure bounds cost, and a request that costs two
  evaluations is something a caller can cause on purpose, so admission control at gate 3 remains
  the limit on how much evaluation a caller can buy.

## What this does not decide

- The percentile and the bundle size the specification should name (`RMP-Q17`, `DEP-Q28`). The
  owner of `tatarus-policy` and the author of the measurements page proposed the 99th percentile
  on the typical bundle with its rule counts stated. That wording is still the maintainer's to
  accept.
- Whether a bundle below the loader's limit of 4,096 policies is refused at publish time for
  its cost.
- Any other performance target. The proxy-overhead gate of 0.2 ms, the 1 ms and 5 ms added-latency
  targets and the Receipt WAL deadlines are as the specification states them.
