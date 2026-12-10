# 0011. A signed, numbered revocation list and a freshness ladder on the monotonic clock

Status: Accepted

## Context

A kill must reach every enforcement point in under a second, and a node that
cannot hear the Revocation service must not keep acting as if nothing had
been revoked. The specification defines the targets of a kill, who may order
one, a heartbeat "signed with a key the controller cannot use", and a ladder
of states by staleness.

## Decision

- **The list.** Every change is an entry with a sequence number from 1
  without gaps and the digest of the previous entry. An entry revokes a
  target (a delegation tree, a workload, a pod instance, a user, a tool, a
  backend or a tenant) or lifts an earlier entry. Entries are signed with the
  Revocation service's `revocation_entry` key.
- **A node's copy.** A node applies entry `n + 1` only on top of entry `n`
  with a matching digest. A gap makes the copy "not current" until a signed
  snapshot arrives. Two different entries with one sequence number mean the
  list has forked, and also make the copy not current.
- **Freshness.** Once a second the service signs a heartbeat that names the
  list's head, with a `freshness` key of a different class from the entry
  key. A node counts a heartbeat only if it vouches for exactly the head the
  node holds and the node's wall clock is within 500 ms of the signed time.
  Staleness is then measured on the node's **monotonic** clock from the last
  good heartbeat, so moving the wall clock cannot make a node look fresh. A
  node that has never had a good heartbeat is in the most restricted state.
- **The ladder.** Fresh and Warning permit everything. Restricted (5 s for a
  gateway on the stream) and Sustained partition (30 s) refuse high-impact
  calls and new delegations. Contained (15 minutes) permits only read-only
  tools on trees that are already live. Every refusal on the ladder is an
  outage to the caller (503 with `Retry-After`), never a denial.
- **Who may kill.** One kill operator or incident commander for a tree, a
  workload, an instance, a tool or a backend. Two kill operators or one
  incident commander for a user or a tenant. Lifting anything but a tree
  needs two distinct people. The gateways, the Token Service, the Revocation
  service, the WAL replicas and the identity system are protected: no entry
  can target them, because the kill switch depends on them.
- **Two checks.** A node checks its copy at gate 2 on every request, and the
  Token Service reads the authoritative list in the same database
  transaction as every mint. A node with a stale copy therefore still cannot
  obtain a new token for a revoked tree.

## Not built

Per-namespace delegation of kill authority, the multi-cluster tier with its
global sequence, and stream reset for long-lived responses in flight beyond
what the reference gateway does for its own connections.

## Consequences

- A compromised controller that can write list entries cannot keep a node
  believing a stale list is current: it does not hold the freshness key.
- A revoked workload's requests fail at the first gate that sees them, and
  its tree cannot mint.
- Availability is traded for safety on purpose: a partitioned node loses
  high-impact capability within five seconds.

## Amendment (2026-12-10): records only widen, a replica that refuses resyncs, and every snapshot fits its readers

- **Records for one selector only widen what is in force.** Replay on the
  authority and on every replica keeps the later bound, or the later session
  cutoff, of the statement it holds and of a later record, and a persistent
  kill absorbs either; it no longer refuses a record that does not extend
  the statement. The authority still answers a kill that a record in force
  covers with that record, and now refuses a bounded kill whose bound is
  not after its own clock (`KillAlreadyExpired`). Before, a kill submitted
  again after compaction had dropped its expired record was committed as
  new, and every replica that held the old record refused it at every
  reconnect.
- **A replica that refuses an entry asks for a snapshot.**
  `Replica::needs_snapshot` is true after a refused entry, and the watcher
  and the gateway install the authority's signed snapshot before their next
  pull, as they already did when the authority rejected their head. A
  replica refuses a snapshot dated more than 500 ms after its own wall
  clock, the bound a heartbeat must meet.
- **Compaction stops the writer if it stops part-way, and uses the
  authority's clock.** `Authority::compact` takes no time. It refuses with
  nothing moved when a name it needs is taken or a reader would refuse the
  snapshot, stages the anchor and the new segment under temporary names,
  and makes no rename that replaces a file. A failure from the first rename
  on refuses every later kill, heartbeat and snapshot until the authority
  is opened again. The layouts a stop can leave, including the one between
  archiving a previous anchor and installing the new one, and how to finish
  each are in `docs/kernel/known-limits.md` (RS4).
- **Every snapshot the authority signs, its readers read.**
  `MAX_SNAPSHOT_BYTES` (about 19.5 MiB) is derived from `MAX_ENTRIES`
  records of the largest size a record can have, with margin, and the
  parser limits match it. The authority refuses to sign a snapshot with
  more entries or more bytes, so it never serves one, or compacts into an
  anchor one, that a replica or its own restart would refuse.
- **A final record whose newline was lost is kept.** On open, an
  unterminated final line that is (or is, without its last byte) a
  complete record that verifies and continues the chain is kept and its
  newline restored; any other unterminated final line is removed as
  before. A retained checkpoint is looked for before anything is cut, and
  the repair is reported. Removing a line can still lose an acknowledged
  record that was damaged in more than its last byte; only a retained
  checkpoint shows that (RS11).
