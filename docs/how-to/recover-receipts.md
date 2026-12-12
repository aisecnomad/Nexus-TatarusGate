# Recover retained receipts in one region

Use `tatarus_audit_ledger::archive` only with a tenant-exclusive replica. An
operator must establish that mapping from enrolment. A receipt does not carry
enough information to partition a mixed replica. This is a selective reader
for decision receipts. Keep the live WAL and its recovery procedure separate.

## Authority and storage

Configure the tenant compliance directory with stable person IDs, key
validity intervals and historical verification keys. No console role grants
hold authority. One enrolled reviewer can place a hold. Two distinct enrolled
reviewers must sign the same lift. Multiple keys for one person count once,
including when the enrolled person IDs differ only in ASCII letter case.
An absent or inconsistent roster stops processing.

1. Keep the current journal head, clock high-water mark, expected object
   inventory, checkpoint, historic node key and ledger roots independently
   of the backup. An empty journal is valid only at confirmed genesis.
2. Give the writer separate sealing keys for hold receipts and archived
   leaves. Retain decryption capability for the full lifetime of every hold.
   Restrict plaintext access to the recovery service and authorized readers.
3. Use a trusted monotonically advancing time source across restarts.
   Persist the latest observed time before releasing data or committing a
   retention decision, even when no hold has changed. At first use initialize
   the clock high-water mark from trusted time. If it is unavailable on
   restart, stop recovery. Serialize hold changes, retention and release
   against the same authority.
   Keep each read transaction short. Refresh its view before publishing
   recovered data if the transaction was interrupted.

## Place or lift a hold

Sign a canonical `holds::Order` with the hold DSSE payload type. Include the
tenant, case, exact subjects and trees, action, current head and issue time.
Submit within five minutes. Lift with the original scope. A case ID is never
reused. Overlapping cases remain in force independently.

Use `Journal::apply` with a storage transaction that compares the previous
head, appends the sealed receipt and stores its digest as the new head
atomically. Acknowledge only after durable commit. If the acknowledgement
is lost, stop both reads and writes. Fetch the authoritative head and call
`Journal::replay` with that head, the independently stored clock high-water
mark and the complete ordered stream. Reconcile the case before retrying.
Never reset an unavailable head to genesis.

## Recover or expire a batch

1. Bind the expected countersigned checkpoint with `Archive::bind`. Export
   each verified leaf using `backup` and retain its sequence in the inventory.
2. Call `Journal::current` at the live head. Pass `recover` a batch of 1 to
   1,024 expected sequences and exactly their encrypted objects. One missing
   or inconsistent object rejects the batch. Only in-retention receipts can
   return to ordinary use. Preserve overdue held objects in custody.
3. Run `sweep` with a transaction that checks the same tenant, checkpoint,
   live hold head and every selected ciphertext digest before deleting the
   selected objects and updating inventory in one commit. On conflict or
   uncertain commit reload both inventory and journal from the writer.
   The next sweep can remove records after the last applicable hold lifts.

The clock starts at the original event. The default intervals are 400 days
for receipts and approvals and 30 days for request logs. The interval ends
when that duration has elapsed. The classifier can also inform approval and
request-log stores. Each store still needs its own authenticated record
mapping and transactional integration.

## Inspect a held receipt

A separate custody service may use `Archive::read_held` for a single overdue
receipt. Resolve the authenticated reader's current `ReaderGrant` from an
independent case directory. Hold placement and release grant no read access.
Keep this path disabled without that directory and a durable read journal.

Verify a reader-signed `custody::Request` over the exact tenant, case, grant,
person, checkpoint, sequence, current hold head, request ID and issue time.
The indicated case itself must protect that record. In the recording
transaction, recheck the live head and grant, reject duplicate operation IDs
and persist the read receipt before returning plaintext to that reader.
Reconcile any lost acknowledgement with the writer. Never publish held
content to the ordinary recovery destination.

## Rollout and recovery

Rehearse with a disposable replica and compare batch counts before granting
a storage adapter deletion privileges. Monitor rejected batches, unresolved
appends and sweep conflicts without logging identities or payloads. On a
mismatch stop deletion and release, preserve the journal and reconcile with
the authoritative inventory. Rolling back a reader must never roll back a
hold head or restore expired records.

Run the local recovery and hold tests with

```sh
cargo test --locked -p tatarus-audit-ledger --test retention
```
