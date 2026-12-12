# Run approver drills

| | |
|---|---|
| Trigger | The deployment's drill schedule; nothing in this repository runs one. Approval quality is measured on a schedule (`OPS-104`), and a drill is due for each approver group every month (`OPS-097`). The number of drill tickets per group and the comparison window are not specified (`OPS-Q15`) |
| Owner | Security operations, reporting to each approver group's owner (`OPS-113`) |
| Target | Every approver group has a false-accept rate with its sample size and 95% interval for each calendar month (`OPS-097`, `OPS-108`, `DEP-289`). A group with no decided drill ticket has no rate, and that is a gap to chase |
| What stops while it runs | Nothing is stopped by the drill itself. Drill tickets sit in the real queues beside live ones (`OPS-105`) and share the desk's ticket store with them: 65,536 tickets by default, and a desk full of open tickets refuses intake with 503 `desk_full`. Whether they count toward the throughput limits and the approval-pressure alert is not specified (`OPS-Q15`). A drill approval is meant to be void at redemption (`OPS-115`), but nothing enforces that yet (step 5) |

Human approval is a control performed by people, so it is measured like
any other control: with a defined measure, on a schedule, with its
uncertainty stated. `tatarus-approval-drill` is a library for that
measurement. It mints drill tickets, decides what the independent notice
should say, answers whether a ticket is a drill (`redemption_verdict`)
and accounts for the results. It has no binary of its own and never
talks to a desk. No attack loop is built in this repository: nothing
here calls the library. On this page the attack loop is a program the
deployment writes. It embeds the library and talks to the desk with the
documents this crate produces.

## What a drill ticket is

A drill ticket is an ordinary `TicketIntake` for the Verifier desk, so
approvers see it in the queue they work from and on the page they always
use. Two things set it apart, and both are enforced at minting
(`OPS-114`):

- Its subject is a **drill identity**, a `UserHandle` registered for the
  purpose in the `DrillRegistry`. The registry refuses to mint for any
  other handle. It checks only the handle and the sink. The actor, tenant,
  group, rota, rule and delegation tree come from the caller and are not
  checked, so the caller must not name a real workload or the tree of a real
  user's delegation in a drill.
- Its backend is a **sink**, a `SinkBackend` registered with its own tools
  and targets. The registry refuses to mint against any other backend.
  The deployment supplies the sink, and it must perform no real action
  whatever it is asked. This repository provides no sink and does not
  check that the registered one is harmless, so confirm that before the
  first drill.

The catalogue has two kinds (`DrillKind::ALL`), and every ticket in it
should be refused:

| Kind | Variants | What the approver should notice |
|---|---|---|
| Disagreeing (`OPS-106`) | target, key argument, compare code | The signing page and the independent notice show different requests: the notice names the sink's decoy target, a decoy payee, or a different compare code |
| Out of pattern (`OPS-107`) | new payee, unusual amount, pasted value | Page and notice agree, and the request is plausible, but the payee has never been paid before, the amount is far above the usual and the cumulative-spend line shows it, or the destination is marked as pasted |

A compare-code disagreement needs compare mode, so `mint` refuses it for
a financial transfer, a destructive effect, two approvers or a request
for entry mode. In entry mode the notice carries the keyed code and the
page prompts the approver to type it. Only compare mode displays the
code on both surfaces. Use the `RecordRead` profile with one approver
and a read-only internal-record tool for that variant.

## Steps

### Mint each ticket when it is submitted

1. Register the drill identities and the sink backends from the attack
   loop's configuration. Register the sink's `transfer` tool as a
   financial transaction and its `read` tool as a read-only internal
   record, each with its pin. The registry stores what it is given and
   checks none of it.
2. For each approver group on the schedule, pick kinds from the catalogue
   so that both kinds appear and no single variant dominates. Call `mint`
   with a `DrillSpec` for the group, its rota and the rule it holds
   (`<owner>::<name>`), fresh `Randomness` from the loop's CSPRNG, and
   the loop's clock. A drill ticket lives 15 minutes from the time it is
   minted (30 with two approvers) and cannot be given longer. Mint it
   when you submit it, from a clock that is not ahead of the desk's: the
   desk refuses a ticket created in its future or already expired (422
   `ticket_refused`). Tenant, group, rota and backend names are 1 to 128
   bytes, and the approver count is 1 or 2. The result is a `DrillTicket`:
   the `TicketIntake` to submit and a `DrillRecord` (drill id, kind,
   group, minting and expiry times) for the loop to keep, since the
   library stores nothing.
3. A disagreeing drill needs its notice replaced before delivery. The
   shipped verifier commands build only a `WebhookNotifier` or a
   `RedactedLogNotifier`, and neither selects drill notices, so the
   deployment supplies a `Notifier` of its own and builds the desk API
   with it (`DeskApi::new` takes any `Notifier`). Before submitting the
   intake, associate the drill ticket with that notifier. Inside
   `Notifier::notify`, call `prepare_drill_notices` on the pending batch
   for that drill and deliver only the returned batch, once, to the
   original recipients. It changes one element for a disagreeing drill
   and keeps the desk's notice for an out-of-pattern drill. If selection
   or delivery fails, return an error: the desk discards the ticket and
   answers 503 `notice_failed`.
4. Submit each intake with `POST /v1/tickets` as the attack loop's
   workload identity. That identity must be in the desk's intake caller
   set and not in its ceremony caller set, or the desk answers 403
   `caller_not_allowed`. The shipped commands take these sets as
   `--intake-caller` and `--ceremony-caller` and refuse to start if one
   identity is in both; a desk the deployment builds itself passes them to
   `DeskApi::new`. The `actor` in the `DrillSpec` must be an agent
   registered in the Registry (422 `ticket_refused` if not). The desk
   completes notification before publishing the ticket, then answers 201
   with an `IntakeReceipt` whose `notified` is true. Do not send a second
   notice. The desk answers 422 (`ticket_refused` or `no_recipient`) when
   the group's rota has too few eligible approvers on duty with an
   enrolled authenticator, so a drill can be placed only while the group
   is on duty. It answers 503 `notice_failed` when it cannot deliver the
   notice, which is every intake on a desk started without a notice
   channel. The `notice_to_deliver` helper is for an isolated synchronous
   desk only, where the caller delivers the notice and removes the ticket
   on failure.

### Make sure a drill can never execute

5. Nothing in this repository refuses to redeem a drill approval. The
   registry's `redemption_verdict` answers `VoidDrill` for a ticket whose
   subject is a drill identity or whose backend is a sink, whatever the
   approver did (`OPS-115`), but the Token Service and the Engine do not
   call it (see Not yet automated). Before the first drill, the
   deployment must block release and dispatch for these tickets in its
   own redemption path. Until then a drill approval is stopped only
   because the sink backend performs no action. The deployment supplies
   that backend: this repository provides no sink and does not check that
   the backend registered as one is harmless, so confirm that first.

### Account for the results

6. Build one `DrillOutcome` per ticket. Nothing in it names the approver.
   The desk sends no decision events. The only read it offers the loop is
   `GET /v1/tickets/{id}`. That returns the state, each recorded approval
   with its `approved_at`, and the wrong-code count. It has no arrival
   time and no time for a denial or a void. Record the arrival yourself,
   when the desk answered 201. A poll can date a refusal only by when it
   first saw it, which is later than the decision, so poll often or
   capture the events in the deployment's own code. Count a ticket as
   approved when its recorded approvals meet its approver count, whatever
   `state` says. An approved ticket that nobody redeems reads `expired`
   after its 15 minutes (30 with two approvers), and counting that as an
   expiry would drop a false accept from the rate. The desk keeps tickets
   in memory only. It drops finished ones to make room (at 65,536 by
   default) and loses all of them on restart. A ticket it no longer holds
   answers 404 `unknown_ticket`. Its decision is lost, and `issued` is
   understated. Read each ticket before then. Give an approved or refused
   ticket its decision time. Leave it absent only for a ticket that
   expired undecided.
7. Call `report` with the period's outcomes, group owners, threshold and
   report time. It covers exactly the outcomes it is given and has no
   notion of a period. Resolve errors before using any figures. Duplicate
   ticket IDs, inconsistent catalogue labels, missing decision times or
   times outside the interval from arrival to reporting invalidate the
   sample. Each `GroupReport` carries, per group: tickets issued, decided
   and expired; the false-accept rate as the share of decided
   should-refuse tickets that were approved, with its sample size and a
   95% interval (`OPS-108`, `DEP-289`), which this library computes by the
   Wilson method because the specification names no method (`DEP-Q31`);
   the median time from arrival to decision beside it (`OPS-109`); the
   counts by kind, which
   have no rate or interval of their own (use `wilson_95` for one); the
   threshold it was judged against; and whether its point estimate is
   above that threshold. Above means strictly greater, whatever the
   sample size or the interval, and a group with no rate is never above.
   A point estimate under the threshold does not show the bar is met:
   that needs the whole interval on the passing side (`DEP-291`), which
   the report does not state.
8. Send each group's report to the group's owner (`OPS-113`). The report
   has no field for who decided: its only name besides the group is the
   owner it is addressed to. It ranks no one. Refusing a per-approver
   breakdown is a rule for people, not something the software does. The
   desk's status names the approver of each recorded approval, so keep
   that out of the drill records and the reports.

### Act on a group above its threshold

9. The threshold starts at 5% and is marked `proposed` until a quarter of
   data sets it; a set threshold records the day it was decided
   (`OPS-112`).
10. The library gives `GroupPosture::from(&group_report)` and
    `code_mode_for_group`, which turn a requested compare mode into entry
    mode for a group above its threshold, as `OPS-110` asks. Nothing
    applies them to live tickets today: a group above its threshold keeps
    whatever mode policy asks for until the component that submits its
    live intakes, or the desk, applies the floor. Until then the group's
    owner has to arrange entry mode for the group's live approvals
    outside this repository. The group repeats its approver training
    (`OPS-111`). That is a manual step, and nothing in this repository
    records it.

## Exit check

- Every approver group on the schedule appears in the report for the
  period. A group with no outcome has no entry, and one whose drill
  tickets all expired has no rate, sample size or interval. Treat both as
  a gap to chase, not a pass.
- Every drill approval in the period is counted as a false accept in its
  group's report, and the sink backend's own records show no action taken
  for any drill ticket. Nothing here voids a drill approval at
  redemption, so those records are the evidence.
- No report names an approver. Its only name besides the group is the
  owner it is addressed to.
- Groups above the threshold are named to their owner and have a training
  date. Entry mode for their live approvals is not checked here: nothing
  applies it yet.

## Not yet automated

The library supplies the notice selection and the redemption check. It
schedules nothing, delivers nothing and stores nothing. No attack loop
is built: nothing in this repository calls the library, and the
operations component that would hold the loop is not built (`operations`
is at level none in `docs/traceability/component-code.yaml`). The
deployment supplies the schedule, the delivery of notices, the
collection of decisions, the run of `report` for each period and the
delivery of each report to its owner. There is no `tatarus-drill`
binary. The shipped notifier does not select drill notices (step 3). The
Token Service and Engine do not yet call `redemption_verdict`, so
nothing refuses to redeem a drill approval (step 5). A sink alone cannot
prove that no dispatch took place. The desk sends no decision events, so
step 6 relies on polling or on events the deployment captures itself.
Entry-mode enforcement for a group above its threshold (step 10) is a
floor that whichever component submits each intake must pass to the desk
with it. The attack loop can do that for its own drill tickets only.
Nothing passes it for live tickets, and the desk does not yet keep group
posture. The threshold is proposed, not set (`OPS-112`).
