# Run approver drills

| | |
|---|---|
| Trigger | The attack loop's schedule: a share of each approver group's tickets, every week, with the quarterly report (`OPS-096`, `OPS-104`) |
| Owner | Security operations, reporting to each approver group's owner (`OPS-113`) |
| Target | Every group has a false-accept rate with its sample size and interval each quarter (`OPS-108`, `DEP-289`) |
| What stops while it runs | Nothing. Drill tickets sit in the real queues beside live ones (`OPS-105`) and can never execute (`OPS-115`) |

Human approval is a control performed by people, so it is measured like
any other control: with a defined measure, on a schedule, with its
uncertainty stated. `tatarus-approval-drill` is the library the attack
loop embeds to mint drill tickets, to decide what the independent notice
should say, to recognise a drill at redemption and to account for the
results. It has no binary of its own and never talks to a desk; the
attack loop does, with the documents this crate produces.

## What a drill ticket is

A drill ticket is an ordinary `TicketIntake` for the Verifier desk, so
approvers see it in the queue they work from and on the page they always
use. Two things set it apart, and both are enforced at minting
(`OPS-114`):

- Its subject is a **drill identity**, a `UserHandle` registered for the
  purpose in the `DrillRegistry`. The registry refuses to mint for any
  other handle, so a drill never names a real user's delegation.
- Its backend is a **sink**, a `SinkBackend` registered with its own tools
  and targets, which performs no real action. The registry refuses to mint
  against any other backend.

The catalogue has two kinds (`DrillKind::ALL`), and every ticket in it
should be refused:

| Kind | Variants | What the approver should notice |
|---|---|---|
| Disagreeing (`OPS-106`) | target, key argument, compare code | The signing page and the independent notice show different requests: the notice names the sink's decoy target, a decoy payee, or a different compare code |
| Out of pattern (`OPS-107`) | new payee, unusual amount, pasted value | Page and notice agree, and the request is plausible, but the payee has never been paid before, the amount is far above the usual and the cumulative-spend line shows it, or the destination is marked as pasted |

A compare-code disagreement needs compare mode, so `mint` refuses it for
a financial transfer, for two approvers, or when entry mode is requested
(the Approval Service floors those to entry mode, where there is no code
on the notice to disagree with). Use the `RecordRead` profile with one
approver for that variant.

## Steps

### Mint the week's tickets

1. Register the drill identities and the sink backends once, from the
   attack loop's configuration. The sink's `transfer` tool is a financial
   transaction and its `read` tool an internal record; both are pinned
   like any tool.
2. For each approver group on the schedule, pick kinds from the catalogue
   so that both kinds appear and no single variant dominates, and call
   `mint` with a `DrillSpec` for the group, its rota and the rule it
   holds, fresh `Randomness` from the loop's CSPRNG, and the loop's clock.
   The result is a `DrillTicket`: the `TicketIntake` to submit and a
   `DrillRecord` (drill id, kind, group, minting and expiry times) to keep.
3. Submit each intake to the desk API as the attack loop's workload
   identity, exactly as the Token Service would. The desk answers with an
   `IntakeReceipt`.
4. Decide the notice with `notice_to_deliver`. For an out-of-pattern drill
   the desk's own notice goes out unchanged; for a disagreeing drill the
   loop sends the override, which differs from the desk's notice in
   exactly one element, through the same notifier channel the real notice
   uses.

### Make sure a drill can never execute

5. At redemption, the Token Service asks the registry's
   `redemption_verdict` for every ticket it is about to redeem. A ticket
   whose subject is a drill identity, or whose backend is a sink, is
   `VoidDrill` and is not redeemed, whatever the approver did
   (`OPS-115`). The sink backend performs no action even if a call did
   reach it.

### Account for the results

6. For each drill record, collect the decision the desk recorded
   (approved, refused, or expired with no decision) and when it arrived
   and was decided. Build one `DrillOutcome` per ticket. Nothing in it
   names the approver.
7. Call `report` with the outcomes, the group owners and the threshold.
   Each `GroupReport` carries, per group: tickets issued, decided and
   expired; the false-accept rate as the share of decided should-refuse
   tickets that were approved, with its sample size and a Wilson 95%
   interval (`OPS-108`, `DEP-289`); the median time from arrival to
   decision beside it (`OPS-109`); the figures by kind; the threshold it
   was judged against; and whether it is above that threshold.
8. Send each group's report to the group's owner (`OPS-113`). The report
   holds no field for a person and ranks no one; a request to break it
   down by approver is refused.

### Act on a group above its threshold

9. The threshold starts at 5% and is marked `proposed` until a quarter of
   data sets it; a set threshold records the day it was decided
   (`OPS-112`).
10. While a group is above its threshold, every approval by that group is
    in entry mode: `GroupPosture::from(&group_report)` and
    `code_mode_for_group` turn a requested compare mode into entry mode
    (`OPS-110`). The group repeats its approver training (`OPS-111`).

## Exit check

- Every approver group on the schedule has a report for the quarter with
  a sample size, a rate and an interval.
- Every drill approval in the quarter was voided at redemption; none
  reached a backend.
- No report names an individual.
- Groups above the threshold are in entry mode and have a training date.

## Not yet automated

The desk does not yet consult a `DrillRegistry` at intake or redemption,
and the Token Service's redemption path does not call
`redemption_verdict`: today the void holds because the sink performs
nothing, not because the redemption is refused. The desk status endpoint
returns one ticket by id, so step 6 reads each drill's decision one
ticket at a time. Entry-mode enforcement for a group above its threshold
(step 10) is a floor the attack loop must pass to the desk with each new
ticket; the desk does not yet keep group posture. There is no
`tatarus-drill` binary; the attack loop, which is not in this repository,
embeds the library. The threshold is proposed, not set (`OPS-112`).
