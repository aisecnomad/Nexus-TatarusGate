# 0010. The write-ahead log stores signed statements keyed by operation

Status: Accepted. The rule on contradicting statements is refined by
[0021](0021-one-key-writes-an-operations-intent-and-outcome.md): the intent and
the first outcome of an operation must be signed by one node key.

## Context

"No record, no action": before a call with side effects is dispatched, a
signed dispatch intent must be durable on a quorum of WAL replicas, with a
p99 target of 5 ms and a deadline of 15 ms. After the call, the outcome is
recorded as committed, rejected, not sent or unknown. The WAL also takes
mint records and accepted revocations when PostgreSQL is unavailable.

A first design put WAL entries into each node's receipt hash chain. That
couples two things with different failure behaviour: a quorum write that
fails halfway leaves replicas disagreeing about the chain's next sequence
number.

## Decision

- A WAL entry is a standalone signed statement: `DispatchIntent`,
  `DispatchOutcome`, `MintRecord`, `ApprovalUse` or `RevocationAccepted`. It
  is identified by its operation ID or token ID and its kind, not by a
  position in a chain. It is signed with the writing node's audit key.
- A replica verifies the signature and the node's enrolment chain, appends
  the statement to a framed, checksummed file, and calls `fsync` before it
  acknowledges. A statement with a digest the replica already holds is
  acknowledged without a second write, so a retry is harmless. Two different
  statements of the same kind for one operation are a conflict, which the
  replica refuses and reports.
- The client writes to all replicas in parallel and proceeds when a quorum
  (two of three by default) has acknowledged within the deadline. If it has
  not, the call is refused before dispatch with a retryable reason. A
  standalone host may run with `Replication::Single`, which must be chosen
  explicitly and is recorded in every receipt.
- Reconciliation is a pure function over the statements of an operation:
  an intent with no outcome is `unknown` and holds further mints for that
  operation until an operator or the backend's idempotency answer resolves
  it.

## Consequences

- A failed or partial quorum write leaves nothing to repair in any chain.
- Ordering across operations is not provided by the WAL. Nothing needs it:
  the receipt chain orders a node's decisions, and the revocation list has
  its own sequence.
- Quorum here is a durability rule, not consensus. Two replicas can hold a
  statement the third lacks. Reads for reconciliation ask all replicas and
  take the union, which is safe because statements are signed and
  idempotent.

## Not verified

The 5 ms and 15 ms figures are implemented as a deadline and measured only
on a single development host with local disks. No claim is made about
production latency.
