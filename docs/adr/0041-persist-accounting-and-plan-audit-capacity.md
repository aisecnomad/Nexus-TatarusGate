# 0041. Persist gateway accounting and make history capacity explicit

Status: Proposed.

## Context

The standalone gateway's in-memory counters granted fresh budget after restart,
and multiple replicas counted independently. The existing receipt receiver
keeps a hash-chained journal. Some deployments also require encrypted storage
and independently retained heads. Long campaigns require explicit planning
of memory for full-history scans and capacity for revocation records.
Coverage measurement could lag ordinary source PRs.

None of these gaps is resolved by declaring a deployment qualified or by
silently increasing a constant. Independent review and live measurements remain
requirements of the release contract.

## Decision

1. Armed standalone gateways require private durable accounting. Initialization
   is explicit and exclusive. Budgets, detector history, reservations, open
   operations and replay tombstones commit before authority is returned. An
   ambiguous write withholds the result and latches the engine unavailable.
   Recovery retains uncertain charges. One stable lock fences one local writer.
   Protected ancestry is checked at startup and around commits; journal file
   operations and directory synchronization use the same held directory handle.
2. The service image exposes a separate `audit-ledger` process mode using the
   existing encrypted audit journal and checkpoint key manager. Its Unix listener
   admits only the configured processor UID, confines entries to a deployment-owned
   historical roster, and acknowledges only durable state. Current enrolments
   verify at current time; offline recovery verifies original admissions at their
   recorded times. Original signed receipt export is private, authenticated and
   non-overwriting. Held directory chains are checked before work and durable
   acknowledgements; export publication uses its held parent handle.
3. The chart can deploy the OPA advisor and ledger under distinct UIDs beside
   the processor. Socket mounts are read-only in the processor; keys and ledger
   volumes are not mounted there. OPA's independently verified image digest and
   every init/container role must appear in the build's image inventory.
   Runtime private-subdirectory bind mounts keep writable `fsGroup` volume roots
   outside protected accounting, ledger and socket path ancestry.
4. Revocation history uses an explicit validated reservation when defaults are
   insufficient. Every authority, retained replica and consumer uses its selected
   budget during admission and replay. No kill is removed, generation reset,
   cursor bypass or implicit compaction is introduced.
5. Larger audits use an explicit memory, receipt-input, output and time plan.
   Verification still scans every copy, rechecks retained prefixes and performs
   every existing global operation, token and approval-ticket join. Encoded data
   and indexes are charged before retention. This is full-history verification,
   not incremental or out-of-core reconciliation.
6. Coverage is a required Verified CI lane. Unknown changes measure. A PR's
   coverage selection comes from its trusted base; first rollout and uncertain
   comparisons measure conservatively. The reviewed coverage baseline and
   tolerance stay unchanged.

## Consequences

Persistence improves restart safety and adds filesystem work to authorization.
A stalled filesystem can block admission. The accounting snapshot is bounded,
requires the same configured limits on recovery and has no automatic migration.
There is no automatic release of uncertain charges. A shared transactional
accounting backend is still needed before supporting multiple gateways.

Neither a local lock nor a checksum protects against a privileged administrator
rolling back the whole accounting volume. The audit journal has a separate
commit head and an external minimum, but acknowledgements do not automatically
advance an independent witness. Custody, storage fencing, backups and external
head retention remain deployment responsibilities.

The audit receiver has explicit disk, record, pending-work and memory capacity
plans. It cannot promise a resident-memory limit from disk size alone. Hardware
outages retain pending checkpoints; retries are bounded. Original receipt export
requires a stopped, fenced writer. A live OPA/hardware/storage rehearsal remains
necessary.

Larger audit plans permit finite, reviewed campaigns without arbitrary count
failures. Full scans remain O(history), and oversized histories still refuse.
Future out-of-core work must preserve global cross-operation joins and signed
prefix evidence; partitioning only by operation would miss ticket and token
conflicts. Revocation generation/retention requires a separately reviewed
protocol that never lifts an active kill.

An AI review session does not supply a second human approval, an outside audit,
an independent rebuild, or production qualification. The 10 release claims and
their required deployment evidence remain unchanged.

## Implementation and verification

- [Gateway persistence and recovery](../how-to/persist-gateway-accounting.md)
- [Receipt receiver, custody and export](../how-to/run-a-receipt-ledger.md)
- [Revocation history plans](../how-to/size-revocation-history.md)
- [Complete WAL reconciliation and capacity plans](../how-to/reconcile-replicas.md)
- `tatarus-engine` `shared_engine` tests cover restart, abrupt exit, writer
  fencing, storage failure, corruption, unsafe ancestors and concurrent admission.
- `tatarus-extproc-server` `audit_receiver` tests cover durable positions,
  lost replies, partial admission, malformed/cross-stream inputs, hardware
  recovery and historical export.
- WAL tests exercise histories beyond 10,000 copies and retain rollback and
  attribution checks. Revocation tests replay 43,200 signed entries with reserved
  emergency capacity. These are test fixtures, not operational qualification.
- Chart and collector tests pin container inventory, UID, private inputs,
  persistent state and socket boundaries. The process-cleanup test has an
  explicit readiness handshake and still detects missing group termination.
