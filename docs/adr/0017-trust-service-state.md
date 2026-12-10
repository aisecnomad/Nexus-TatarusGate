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

## Alternatives considered

- **PostgreSQL now.** Matches the specification. Deferred for the reasons
  in Context. The `Store` trait is the seam for it.
- **An embedded database.** Adds a dependency of similar weight without
  giving replication.

## Amendment (2026-12-09): what the Token Service makes durable now

Ledger items CR-15 and CR-22. The body above is kept as history; this
section says what is true of the Token Service (`crates/tatarus-token-service`)
on this branch. Until now the decision promised a journal the service did not
have: its trees, lineage records, intents and pod bindings lived in an
in-memory `TransactionalStore`, and a restart lost every one of them.

### Decision

1. **The store is a port.** `TreeStore` (`src/store.rs`) holds every tree,
   the lineage record of every token, every dispatch intent on record, every
   pod binding and every reservation, and takes every change as one
   `Transition` through `commit`, which answers only once the change is as
   durable as the store makes anything. Both implementations apply a
   transition through the same reducer, so the state a replay rebuilds is the
   state the live calls built. The trait is sealed.
2. **`EphemeralStore` is explicitly not durable.** It keeps the state in
   memory and nowhere else, for tests and evaluation. `TokenService::new` and
   `with_superseded_key_grace` build one, because they are given no directory;
   their documentation says so. A restart loses every tree and every token
   minted before it is refused (`TreeExpiredOrExhausted`).
3. **`JournaledStore` is the deployment store.** It appends each transition
   as one record of a `tatarus-wal` `FramedLog` (CRC-32 per frame, records
   acknowledged only after `fdatasync` has returned, torn tail repaired at
   open, poisoned after a failed write or sync) and applies it to the
   in-memory indexes only once the log has acknowledged it. A record is the
   canonical JSON of `{v, seq, prev, change}`: the format version (1), the
   log's sequence number, the SHA-256 of the previous record's bytes, and the
   transition. A deployment opens it with `JournaledStore::open(dir)` and
   builds the service with `TokenService::with_store`, or after a restart with
   `TokenService::resume`, which takes back the working key and certificate
   `export_working_key` handed out. The key is not in the journal: the journal
   is state, not a key store, and the host owns the key's custody.
4. **The record set.** `tree_opened` (the tree's record, what it was opened
   with, its root's lineage record, the pod it binds; every tree that had
   ended by then is dropped first, in the same record), `token_issued` (an
   exchange or a renewal: the lineage record and metadata, the token renewed,
   the call charged, the actor's proof, the isolation merged, the pod bound,
   the reservation made, and the intent consumed where the token was minted
   for an operation), `intent_held`, `intent_contradicted`, `trees_revoked`
   (`TokenService::apply_revocation`: the trees a `txn`, subject or session
   cutoff selector ends are marked revoked and mint nothing until they end),
   `compacted` (`drop_ended_trees`: every tree ended by then goes, with its
   lineage records, and the pod bindings no held tree uses are released),
   `intents_forgotten` (intents past their time, dropped by a registration
   that changed nothing else), and `snapshot` (the whole state, written by
   `checkpoint` in place of the log in one atomic replacement).
5. **One append per mint.** A root mint, an exchange and a renewal are each
   one record and one `fdatasync`, written after every refusal and after the
   token is signed, before the token is given out. A store that does not
   acknowledge the record refuses the mint with
   `Unavailable(Step::Commit)`, gives out no token, and refuses every later
   change until the service is restarted over its journal
   (`TokenService::store_health` reports `Poisoned`).
6. **Replay.** At open the records are applied in the order the log
   acknowledged them. Each must carry the sequence number the log gives it
   and the digest of the record before it; a snapshot must be the first
   record. A record that does not parse, names a format or a transition kind
   this build does not know, is out of order or leaves a gap, breaks the
   chain, or does not apply to the state (a token for a tree never opened)
   refuses the open with `JournalError::Record`, and damage before a good
   frame refuses it with the log's own `Corrupt`. Nothing is skipped or
   guessed; the only repair is the torn tail the log cuts, which is the one
   write a crash can leave unacknowledged.
7. **Renewal and exchange share the core.** A renewal is recorded as the
   same `token_issued` transition as an exchange. The tree's call counter
   (`TxnRecord::calls_minted`) and renewal-window anchor
   (`TxnRecord::last_actor_pop_at`) are each kept once, and the record the
   exchange rules read (`tatarus_token::TreeRecord`) is derived from them on
   every change, live and at replay, so the rules' `calls_made` and the
   service's `calls_minted` cannot drift. The renewal does not run
   `tatarus_token::exchange`, which nests the caller in `act`, rebinds `cnf`
   and may spend a hop; it runs the same service steps (caller and root
   counted, token verified, tree live, target and grant, revocation set, tree
   state, pod isolation, signing, mint record) through shared helpers.

### What changes against the body of this record

- The Token Service's `Store` trait is `TreeStore`; the Revocation service's
  journal is CR-16 (`tatarus-revocation-state`), unchanged here.
- Losing the journal's disk still loses the live trees; nothing here
  replicates it, signs it or backs it up, and "one instance" stands.
- A pod's binding is released when the last held tree whose tokens used it
  is dropped, rather than kept for the life of the process.
- A sync that fails after its frame reached the disk leaves that record on
  disk although the mint was refused; a restart replays it as a tree, or a
  call charged, that no caller holds a token for. It mints nothing and ends
  like any other tree.
- The revocation list itself is still the host's verified copy of the signed
  stream, passed to every mint; only the tree-ending effect of a `txn`,
  subject or session-cutoff selector, once the host applies it, is part of
  the journal.

## Amendment (2026-12-09): the journal names the working key, and a restart takes only that one

An adversarial review found that `TokenService::resume` brought back any
working key whose certificate still verified, including one the service had
rotated away from or retired because it leaked: the journal recorded no
rotation, so a host (or an attacker who could hand the host old key
material) could resume a service under a key the operator had withdrawn,
and every token it signed from then on verified for the rest of that key's
certificate. This section amends items 3, 4 and 6 of the amendment above.

### Decision

1. **Key activations and early retirements are journaled, by thumbprint.**
   Two record kinds join the set: `key_activated` (`{at, key}`: the service
   signs under the key with that RFC 7638 thumbprint from `at`, and the key
   it signed under before is superseded on record) and `keys_retired`
   (`{at, keys}`: superseded keys withdrawn before their grace ended). The
   journal still holds no key material, only thumbprints.
2. **Who writes them.** `TokenService::with_store` journals its fresh key's
   activation before handing the service back; `activate_prepared_working_key`
   (and so `rotate_working_key`) journals the activation before the key
   signs anything, and keeps the key prepared if the store does not make it
   durable; `retire_superseded_working_keys(now)` journals the retirement of
   the keys still in their grace before it stops publishing their
   certificates. Each is one append, refused as `Unavailable(Step::Commit)`
   like a mint when the store does not acknowledge it.
3. **A restart takes only the key last activated.** `TokenService::resume`
   refuses, as `KeyManagement`, material whose key the journal records as
   retired, as superseded, or does not know while it names another key. A
   journal that names no key yet (an empty one, or one written before this
   change) takes the key it is resumed with and journals its activation.
   A host therefore exports the material again after every activation; one
   that lost the last key's material starts over with `with_store`, under
   which no earlier token verifies, which is the safe direction.
4. **Replay is strict about keys too.** A key activated twice (the key in
   use, or one superseded on record), a retirement of a key that is not
   superseded on record or is retired already, and a retirement that names
   no key refuse the open (`Fault::KeyRecord`). A snapshot carries the key
   in use and the superseded keys, so a checkpoint keeps the record. A
   superseded key is kept on record for `WORKING_KEY_TTL` past its
   supersession, after which no certificate of it can be in force; a resume
   under it is then refused as a key the journal does not know.
5. **`EphemeralStore` is unchanged in kind.** It applies the same records in
   memory and forgets them with everything else; a service built over it is
   for tests and evaluation, as before.

### What this does not change

- The host still owns the key's custody: the exported material is a signing
  credential, and nothing here protects a copy of the current key that an
  attacker already holds. What the journal adds is that a withdrawn key
  stays withdrawn across a restart.
- The journal is still trusted as local disk and is not signed: an attacker
  who can rewrite it can rewrite the key record too.
