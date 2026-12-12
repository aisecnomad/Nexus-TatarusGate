# Persist an audit ledger and reconcile its WAL after failover

Use `tatarus_audit_ledger::chain::journal::DurableAuditLedger` on Unix for
one fenced writer per enrolment partition. The default `AuditLedger` remains
in memory. The journal does not deploy a service, fence another host or
commit a backend transaction.

## Provision and ingest

1. Quiesce ingestion. Preserve any earlier signed evidence and verified
   receipt stream. A new journal starts empty. Switching the constructor
   alone would discard prior history.
2. Configure `JournalConfig` from trusted deployment state. Give the ledger
   two distinct, owner-only directories with working locks, atomic rename
   and file and directory sync. Protect the commit directory independently
   of the data volume. Pin the ledger SPIFFE ID, namespace, replica limits,
   trust roots and exact enrolled workload and pod pairs. Retain historical
   enrolments and roots for replay. Enforce current grants at admission.
   Authorize operator quarantine against the specific replica and sequences.
3. Obtain a dedicated 32-byte secret from trusted custody. The journal derives
   a separate AES-256-GCM key for each committed position with HKDF-SHA-256,
   using the digest of the framed journal kind, ledger ID and partition as
   salt. The derivation label and associated data bind the key to the purpose,
   offset and preceding digest. Preserve the secret for recovery. Changing
   it in place makes history unreadable.
4. Call `create` only at first boot. Register chains and ingest signed receipts
   and checkpoints through the durable handle. Supply trusted clock readings.
   Keep blocking storage calls off the async request loop. Events are limited
   to 8 MiB each, including a complete spool batch or scan delta. Bound input
   and WAL scan sizes upstream. Monitor capacity and replay time. This version
   replays the entire log and keeps verified state in memory.
5. After each change, retain `head()` in a separate durable, monotonic witness
   **before acknowledging upstream**. The log syncs before the local
   `audit-head` commit. File locks protect one filesystem only. Restoring both
   volumes together can hide progress newer than the external witness.
   When the Key Manager returns, call `countersign_pending_checkpoints`.
   It commits at most 64 checkpoints per batch on each replica. A refusal
   on one replica allows the others to continue. A newly verified receipt
   prefix can advance the head even if the signer is unavailable or the
   clock check refuses the retry. Check the head even after a refusal.
   Repeated attempts with no state change leave the head unchanged. Monitor
   retry failures separately and back off during a Key Manager outage.

## Pre-merge test journals

Experimental builds from `93e56ab` through `a057b6c2`, including `7044dc7`,
used a fixed HKDF salt. The partition-bound derivation starts at `97e0da6e`.
Preserve the original binary, journal, key and witness for readback. Verify and
archive its signed evidence before starting a new journal in fresh directories.
Opening the experimental log with this build fails authentication. Never
overwrite that log or its witness.

## Recover and verify

Fence the old writer, preserve the originals, then restore `audit.log` and
`audit-head` together. Call `open(config, minimum)` with the independent
witness. Recovery requires that exact prefix and verifies the committed
history without re-signing it. A lost acknowledgement can leave a newer
committed head. Compare the original receipt and chain link against the
verified ledger before retrying. A repeated sequence is refused. Never
repeat a backend effect to repair evidence.

If a countersignature retry stops partway through, reopen with the last
independent witness, retain the recovered head and retry outstanding work.
Recovery preserves the exact signatures from each committed batch. The
reader accepts earlier whole-ledger retries. After a batched retry, use
a reader that understands the recorded checkpoint ranges.

Stop serving on storage or authentication failure. Never fall back to
`create`. For `Tail`, preserve both files for investigation and independently
confirm the exact committed head. Only then authorize `repair_tail(config,
exact)` to discard the uncommitted suffix. Restore a verified backup and
reconcile upstream records if the committed prefix is damaged. To roll back
the deployment, drain writes and retain the journal, key and witness for a
compatible reader.

Read all configured WAL replicas over authenticated transport with
`UnionReader`, trusted roots and independent writer grants. Pass the union,
configured replica IDs and trusted time to `reconcile_union`. Check the
returned report's `is_clean()` and each health counter. Archive the report.
`last_scan()` preserves the compared receipt head, scan time, per-replica
heads and counts. Alert on missing observations, falling positions, changed
membership, unverified records, gaps, conflicts and dropped bytes. Investigate
before promoting a replacement. A full union detects disappearance of a
previously seen verified statement. It cannot establish per-replica order
or reveal a statement withheld by every replica before the first scan.

`UnionReader` checks every writer certificate at one trusted verification
time. An expired certificate or retired grant can remove a previously
verified statement from the verified union even when no bytes were lost.
This also raises `ReplicaRegression`. Plan an independently verified archive
and migration before the oldest writer certificate expires. Preserve the
last accepted witness and investigate the rejected records. Never backdate
a live scan or reset the journal to clear the alert.

Keep the first scan and each new scan delta within the 8 MiB frame limit.
An oversized delta cannot commit, and retrying with more observations will
not reduce its size. Preserve the last accepted witness and the complete WAL
while planning a verified migration. This implementation has no automatic
re-baseline. Test replay of the retained journal with the proposed reader
before upgrading any dependency that changes a serialized record.

Run `cargo test --locked -p tatarus-audit-ledger --lib --test journal --test reconciliation`
for local recovery and three loopback mTLS WAL servers. Exercise storage
failure domains, external fencing and custody separately before production.
