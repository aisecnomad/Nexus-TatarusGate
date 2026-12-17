# 0017. Trust services keep their state in a local journal, one instance each

Status: Accepted. **Deviation** from the specification.

## Context

The specification runs the Token Service and the Revocation service as
replicated regional services on PostgreSQL. A mint is one database
transaction that also reads the revocation table, so a kill accepted by the
Revocation service is seen by the very next mint. When PostgreSQL is down,
kills are written to the WAL instead.

A PostgreSQL store brings a database driver, a connection pool and their
transitive dependencies (including a second set of cryptographic code for
database authentication) into the two most sensitive processes in the
system, and its tests need a database server. The first release targets a
single cluster or a standalone host (record 0002).

## Decision

- Each trust service keeps its state in memory and makes every change
  durable in an append-only, checksummed journal before it acknowledges the
  change. The journal is the framed log from `tatarus-wal`: `fsync` before
  acknowledgement, recovery of a torn tail on start, refusal of every later
  write after a failed `fsync`, and atomic compaction.
- State access goes through a `Store` trait whose operations are the atomic
  units the rules need (open a root, mint a hop, redeem a ticket, record an
  outcome). The rules themselves are pure functions over the loaded state,
  so a PostgreSQL implementation would run the same rule code inside a
  database transaction.
- There is **one instance** of each trust service. The journal is not
  replicated.
- The Token Service learns of kills the way every node does: it subscribes
  to the Revocation service's signed stream and holds a verified copy of the
  list. It checks that copy inside the critical section of every mint. It
  applies the freshness ladder to itself: when its copy is stale it refuses
  every mint that the ladder would refuse at a gateway.

## Consequences

- **No high availability for the trust services in this release.** If the
  Token Service is down, nothing can be minted and every call that needs a
  token fails closed with a retryable reason. If the Revocation service is
  down, every node walks down the freshness ladder. Both are the safe
  direction, and both are outages.
- **The mint-time revocation check is not transactional with the list's
  write.** A kill accepted at time T is seen by mints once the Token
  Service's stream has delivered it, normally within the same second. The
  bound is the freshness budget: a Token Service that has not received a
  heartbeat vouching for its copy within 5 seconds stops minting for
  high-impact calls and new delegations. The specification's transactional
  read has no such window.
- Losing the journal's disk loses the state: live trees, tickets and the
  revocation list. The revocation list is also held, signed, by every
  subscribed node, and the receipt chains record every mint, but neither is
  an automatic restore. Operators must put the journal on durable storage
  and back it up. A production deployment needs the PostgreSQL store.
- The journal is trusted as local disk. It is not signed. An attacker who
  can write to a trust service's disk can already replace its keys in an
  evaluation-custody deployment, which is why that custody refuses
  high-impact calls (record 0004).

## What is implemented

The Revocation service follows this record. The Token Service does not yet:
`tatarus-tokend` journals one part of its state, and the rest is in memory.

| State | Kept | On a restart |
| --- | --- | --- |
| Pod bindings (`PerTxnPod`, `SingleUser`) | `state_dir/pod-bindings`, a `FramedLog`, synchronised before the token is released | Restored before anything is served. A journal that cannot be read stops the start. |
| Accepted catalog version and revocation head | `state_dir`, the version guard | An older catalog or a shorter revocation feed is refused. |
| Mint records | Receipt WAL quorum | Unaffected. |
| Live trees, call and hop budgets, sessions, dispatch intents, held tickets | Memory | Forgotten. Exchanges and renewals on those trees are refused. |

The bindings are journalled first because they are the one loss that admits a
mint: forgetting a tree refuses its next call, and forgetting a binding lets a
pod that holds one person's state serve another. The rest is recorded as
[TD1](../kernel/known-limits.md#tatarus-tokend), and the journal's own limits as
TD18.

## Alternatives considered

- **PostgreSQL now.** Matches the specification. Deferred for the reasons
  in Context. The `Store` trait is the seam for it.
- **An embedded database.** Adds a dependency of similar weight without
  giving replication.
