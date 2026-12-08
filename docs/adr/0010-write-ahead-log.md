# 0010. The write-ahead log stores signed statements keyed by operation

Status: Accepted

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
- Which workload may write which kind of statement is one grant, applied
  twice. A replica refuses a caller that has no grant for the kind. A reader
  keeps a verified statement only if the workload its signing key is
  certified for has that grant, and reports the rest without joining them.
  A good signature under an enrolled node's key is therefore not enough to
  speak for another service: an enforcement point cannot supply the mint
  record or the approval use of its own call, through any replica.
- An operation's intent and its outcomes come from one instance of the
  workload: the pod the signing key is certified for, or the key itself
  where the certificate names no pod. That covers how the dispatch ended
  and what a re-send or a status call found, which the specification gives
  to the enforcement point that dispatched the call. A replica that holds
  one of these refuses another from another instance, in any order.
  Reconciliation reports an outcome whose writer differs from the intent's,
  and does not count it: it closes no intent and resolves no `unknown`.
- A person's decision on an `unknown` is the one outcome another workload
  writes, and it takes a grant of its own: a resolver may record a person's
  decision and nothing else, and the grant of outcomes to an enforcement
  point does not cover one. Otherwise any enforcement point could close any
  operation by saying that a person had decided. A deployment names the
  workload through which a person's decision is recorded; until it does,
  nobody may write one.
- Each way of resolving an `unknown` is a statement of its own. The ways are
  tried in order, so a re-send that itself ends `unknown` does not hold the
  place of the status call or of the person's decision that follows.
- The client writes to all replicas in parallel and proceeds when a quorum
  (two of three by default) has acknowledged within the deadline. If it has
  not, the call is refused before dispatch with a retryable reason. A
  standalone host may run with `Replication::Single`, which must be chosen
  explicitly and is recorded in every receipt.
- Reconciliation is a pure function over the statements of an operation:
  an intent with no outcome is `unknown` and holds further mints for that
  operation until an operator or the backend's idempotency answer resolves
  it. An outcome of `unknown` that nothing has resolved is reported five
  minutes after it was written (proposed, like the interval for an intent
  with no outcome), and stays reported until it is resolved. A resolution
  of a dispatch that did not end `unknown` is reported, and so are outcomes
  that contradict each other. A mint for an operation says which request
  its token was for: one that carries no request digest is reported as a
  disagreement with the intent, but for a mint for a status call, which is
  for the status tool alone.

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
