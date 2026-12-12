# Reconcile the Receipt WAL replicas

Use the same trusted replica membership, trust roots and writer grants as the deployment.
Give the audit workload a reader SVID. The synchronous writer still needs a durable
quorum. Reconciliation needs every replica because an interrupted write can leave its
only copy outside that quorum.

Build `tatarus_wal::UnionReader::new(replication, &roots, &grants, max_copies)`.
Use an authenticated `MtlsTransport`, a trusted certificate verification time and
one absolute Tokio deadline. Size `max_copies` for the sum of log lengths, including
duplicates. Bound memory using the auditor's available memory and the maximum record
size. A scan retains distinct statements in memory until reconciliation completes.

## Read and check continuity

1. For the first scan only, call `read(&transport, as_of, deadline).await`. Establish
   the initial baseline under independent supervision. No scan can detect records
   that a replica never disclosed.
2. For later scans, load the signed envelope with the bounded strict JSON parser and
   retrieve the latest payload digest independently from the deployment's trusted,
   monotonic checkpoint store. Call
   `ReplicaCheckpoint::verify(&envelope, pinned_digest, &roots, as_of)`, then
   `read_after(&transport, as_of, deadline, &checkpoint).await`. Never derive
   the expected pin from the retrieved envelope. During key rotation, re-sign the
   verified scan before the old LedgerCheckpoint root expires.
3. Treat `UnionError::History` as a rollback or changed record on the named replica.
   Investigate `UnionError::Checkpoint` for changes to membership, authority,
   signature or the retained digest. Keep the last accepted checkpoint and
   investigate before resuming. Do not fall back to first-scan mode.
4. Inspect `heads()` for dropped bytes and changes in refusal counters. Each scan
   rechecks the full history through each replica's own initial head, including
   the ordering, signatures and certificate chains of duplicate copies. Later
   appends enter the next scan.

Re-signing the checkpoint preserves the prefix commitment. The next scan
also verifies every writer certificate and grant at the new verification
time. An expired certificate or retired grant can make an old record
unverifiable even if its bytes are unchanged. Plan an independently
verified archive and migration before the earliest expiry or withdrawal.
Retain the last accepted checkpoint and investigate any regression. Never
backdate a scan or replace an established baseline to clear an alert.

## Reconcile and retain evidence

Call `tatarus_audit_ledger::reconcile_replica_union(&ledger, &union, now)`.
Keep findings and inspect `unverified()` separately. A rejected copy raises an
alert even when a valid copy exists. Only the dispatching pod, or the exact signing
key for an unbound workload, can supply an execution receipt. Its backend, tool
and pin must match the intent. A high-impact receipt must include its outcome.
Use `records().revocations` for the separate
revocation audit. Verify resource effects independently against the backend.

After reviewing the report, call `union.sign_checkpoint(&signer)` with a
`RootSigner` for `RootKeyClass::LedgerCheckpoint`. Scans with rejected evidence
cannot be signed. Preserve the envelope, report and heads together before
advancing the independent pin to `sha256(&envelope.payload)`. Compare and swap
against the prior pin so a slow or interrupted scan cannot overwrite a newer
one. On loss of the race or storage failure, reload the latest accepted pin and
retry the complete scan. Preserve both generations until the update is durable.

Reads never write to the replicas. A checkpoint commits to observed records,
including unresolved operations. Treat missing outcomes as unknown and follow
the resource's status or resolution procedure before retrying the action.

Run `cargo test --locked -p tatarus-wal replica_union` for the loopback mTLS
rehearsal and `cargo test --locked -p tatarus-audit-ledger --test reconciliation`
for the signed receipt checks. Deployment scheduling and independent checkpoint
storage remain operator responsibilities.
