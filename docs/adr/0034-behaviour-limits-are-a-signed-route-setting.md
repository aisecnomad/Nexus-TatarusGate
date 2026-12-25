# 0034. Behaviour thresholds are a signed route setting

Status: Proposed. Deviation: the thresholds are enforced on the request path
(D17).

## Context

The Engine's behaviour monitor bounds what one delegation tree does: calls in
10 seconds, consecutive calls to one tool, identical calls and calls in
flight. Its default profile refuses the sixth consecutive call to a tool and
the fourth identical one, which ordinary pagination and retries reach (limit
BM-1). The only signed adjustment was `batched_reads` on a tool, which raises
two thresholds to fixed values on every route to that backend. The standalone
server offered no other setting.

## Decision

1. **A route may sign its thresholds.** `RouteEntry` gains an optional member
   `behaviour` with `max_calls_per_window`, `max_consecutive_same_tool`,
   `max_identical_calls` and `max_concurrent_calls`. It is signed by two
   reviewers with the rest of the Registry. The Engine reads it from the
   Registry snapshot of the call, by route identifier. A caller cannot pass
   thresholds, and a route the snapshot does not hold is refused.
2. **Loosening needs the tool's own opt-in.** A route value replaces the
   profile's value, higher or lower, only for a call that already qualifies
   for `batched_reads`: a read-only, idempotent tool in no high-impact class
   on a non-agentic internal backend, with Zone 2 output and both source
   labels explicitly clear, reached as an ordinary gateway tool target. For
   every other call the lower of the two values applies. Writes, high-impact
   calls and reads of sensitive or untrusted content cannot be loosened by a
   route.
3. **Bounded.** A value is at least 1. The ceilings are 100 calls in the
   window, 100 consecutive calls, 10 identical calls and 32 in flight. An
   empty `behaviour` object is refused. The window stays 10 seconds and the
   200 call budget of a tree is not a setting.
4. **An operator's profile stays the ceiling.** An embedded Engine given
   `with_behaviour_profile` enforces both the operator's limits and the signed
   limits. If the operator uses a different frequency window, the signed count
   still applies over ten seconds. Each attempt enters the history once. When
   both windows are full, the longer window determines `Retry-After`.
5. **History is shared.** The thresholds are chosen per call and counted per
   tree, so changing route never resets a count. The monitor retains timestamps
   for the longest window and the highest count either profile can require,
   including attempts on routes without a signed frequency limit.

## Enforcement stays inline

The specification places behaviour detection off the request path: a detector
reads receipts, alerts and proposes a revocation, and cannot enforce. This
workspace enforces fixed thresholds in the Engine and has no such detector.
Moving the check off the path would remove the only bound on a loop or a burst
inside a tree on the standalone gateway, so it stays, restrict-only, and the
difference is recorded as D17. Accepting that, or wiring the library detector into a binary (with its thresholds and custody decided) and dropping the inline check, is a maintainer's decision.

## Consequences

- Every service that loads the Registry must be upgraded before a file with
  `behaviour` is signed. An older binary refuses the whole file, since unknown
  members are errors.
- A raised value on a route whose tools have not opted into `batched_reads`
  has no effect, and nothing warns of it.
- A route's values bind calls through that route only. To hold a backend to a
  lower value, sign it on every route to that backend.
- The ceilings are judgement, not measurement. BM-1's note that pilot traffic
  should be measured still applies.
- The counts stay in one process's memory and restart from zero with it.

## Alternatives

- **Server flags or environment variables.** Unsigned, and one operator could
  change them alone.
- **Let a route loosen any read.** Bulk reads of sensitive records are one of
  the things the counts are there to bound.
