# 0032. An unresolved outcome may be a day late, and a replay is the same digest

Status: Accepted

## Context

[ADR 0010](0010-write-ahead-log.md) stores each signed statement on its own,
keyed by operation, and acknowledges a digest the replica already holds
without writing it again. A replica also refuses a statement whose time is
far from its own clock, so a clock that is wrong and a statement replayed
under a key that has since been replaced are not stored.

That window was one minute either side of the replica's clock
(`MAX_STATEMENT_SKEW`) for every statement. An unresolved dispatch outcome
is not like the others. The enforcement point that dispatched the call
signs it once, at the time of the attempt, and retries the same signed
bytes from its outcome journal when a quorum was missed. The lateness is
the length of the outage, not a fresh signature. Refusing it after a minute
left the intent open for good and held the journal slot for good.

## Decision

- An outcome whose `resolved_by` is absent, signed by the enforcement point
  that dispatched the call, may be up to [`OUTCOME_RECOVERY_HORIZON`] (24
  hours) behind the replica's clock. Every other statement, including a
  resolved outcome and an outcome dated ahead of the clock, stays inside
  `MAX_STATEMENT_SKEW` (60 seconds). The longer past window does not
  lengthen the future one.
- The wider window adds no authority. The caller is authenticated now. Its
  node certificate must be in force now and at the statement's own time.
  The store still refuses an outcome that contradicts one it holds, and one
  that another instance of the workload dispatched.
- Replay of the same signed bytes is the digest the replica already holds.
  `WalStore::append` acknowledges that digest and does not write it again,
  so a retry during the 24 hours is idempotent. A different statement for
  the same operation is a conflict and is refused. The widened window is a
  longer life for one signed outcome, not a chance to append another.
- An outcome older than the horizon is not re-signed with a new time. The
  node's journal moves it to `undeliverable/` and a person resolves the
  open intent. That behaviour is [W3](../kernel/known-limits.md#tatarus-wal).

## Consequences

- A replica that was down, or unreachable, for less than a day can still
  store the outcome the enforcement point signed when it dispatched, and
  the intent can close.
- A node can date its own unresolved outcome up to 24 hours in the past,
  where it had 60 seconds. The key has to be valid at both the statement's
  time and the replica's clock, and a second, different outcome for that
  operation is still a conflict.
- Operators read the horizon in the known limits, not as a one-minute rule
  that the code no longer implements.
