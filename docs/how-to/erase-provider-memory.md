# Erase native and managed memory with independent key custody

Use this path when a data subject has records or backups under more than
one provider or content-key version. The native journal and managed
adapters operate on one reviewed plan. Native-only deletion using
`erasure::erase` offers no key retirement proof.

## Prepare the installation

1. Keep writes, promotions and restores paused for the subject while
   collecting the authoritative inventory. Include every write, derived copy,
   promoted destination, dedicated encryption key and backup-only key version.
   Use the retention deadline for each provider's processing domain. A shared
   team partition requires explicit write IDs. If a key protects a surviving
   write, first move the surviving data to independent custody under a
   separately approved procedure. Never destroy shared keys to clear a queue.
   Use distinct version IDs across the native database. Before committing
   tombstones and again before clearing native records, the coordinator
   rejects a version used by any row outside this operation, including a
   wiped row that may still exist in backups. A reused ID can therefore
   block erasure even when the underlying keys differ. On a scope refusal,
   reconcile the inventory and obtain approval for the corrected plan.
2. Start with the [native memory migrations](../../crates/tatarus-memory/README.md).
   Apply [erasure-custody.sql](../../crates/tatarus-memory/sql/erasure-custody.sql)
   once as the migration owner during a write maintenance window. The
   migration indexes all native key IDs, including those on wiped rows.
   Give the existing dedicated eraser role
   `SELECT` on `tatarus_memory.tombstone` and `tatarus_memory.derived` (derived copies are deleted and read back with their origins) and `SELECT, INSERT` on
   `tatarus_memory.retirement`. Keep hold administration separate. Deny the
   eraser permission to edit or remove retirement evidence.
3. Build `CustodyPlan` from the trusted subject index and key inventory.
   Configure `PostgresErasure::with_custody` with Registry routes keyed by
   tenant, processing domain and store, an independent key-manager adapter and
   its pinned verification key. Keep the native store name reserved. Pin the
   routing configuration until the plan completes. Preserve the original
   approval, plan, key inventory and verification key for audit and retries.
4. Require the operator's authority for the subject, write set and key
   destruction. Implement `AuthorizeCustody` against the authenticated
   operator and `CustodyCoordinator::digest`. The digest commits to all
   selected data, backup deadlines, sorted key versions, native store and
   signer thumbprint. Reject expired and revoked approvals. Expose only
   `CustodyCoordinator::erase` to this role.
5. Supply managed `Provider` adapters and a `KeyCustody` adapter. Bind each
   operation to the plan digest and target. The manager must verify exclusive
   ownership across all stores and backups, remove cached or recoverable
   copies, and independently attest irreversible destruction of the entire
   version set. Fence concurrent key assignment through destruction and
   prohibit reissuance after restore. The native inventory check only sees
   committed rows at query time. The coordinator verifies a fixed-width signature over
   `Retirement::statement()` with the configured public key. A scheduled
   deletion, disabled key, timeout or unsigned reply cannot prove destruction.

## Upgrade an existing custody installation

If the retirement table already exists and the key ID index is missing,
keep coordinated erasure paused. Run only the following statement as the
migration owner outside a transaction. Follow the PostgreSQL guidance on
[concurrent index builds](https://www.postgresql.org/docs/17/sql-createindex.html#SQL-CREATEINDEX-CONCURRENTLY).

```sql
CREATE INDEX CONCURRENTLY memory_by_key_id ON tatarus_memory.entry (key_id);
```

Verify the index before resuming. The query should return one valid, ready
index on `key_id` with no predicate. Investigate a missing or invalid index
with the database owner. A failed concurrent build can leave an invalid
index behind. Preserve all tombstones and retirement records during repair
or rollback.

```sql
SELECT indisvalid, indisready, pg_get_indexdef(indexrelid)
FROM pg_catalog.pg_index
WHERE indrelid = 'tatarus_memory.entry'::regclass
  AND indexrelid = to_regclass('tatarus_memory.memory_by_key_id');
```

## Enforce holds and recover interrupted operations

The journal commits every tombstone before deletion. Each target runs under
the subject lock shared with legal holds. The coordinator bounds each attempt
and the final verification sweep to 250 ms each. A remote commit can outlive
the local connection on cancellation or partition. Require the provider and
key manager to fence their commits against the authoritative hold and
operation state and to deduplicate retries. Leave erasure disabled for an
adapter that cannot provide those guarantees.

Keep the signed retirement proof retrievable by operation digest and target
after removing the live key records. If destruction commits but the journal
loses the receipt, a retry can recover the exact signed proof even when the
manager can no longer confirm live ownership. The coordinator rechecks
provider absence before saving the recovered receipt. It never issues a
new destruction request without affirmative exclusive ownership. A missing
key alone leaves the target pending.

Before releasing a managed read or search chunk, call `blocks` with the
verified record key and complete source lineage. Withhold the record on
errors, missing provenance or any match. Keep the journal, approvals,
tombstones and signed retirement records outside the content backup's
rollback boundary. On restore, refuse reads and writes until independent
evidence has been reconciled and all retired versions remain unavailable.

| Result | Operator action |
| --- | --- |
| `LegalHold` | Suspend the operation. Preserve existing tombstones and evidence. Retry after the separate hold authority permits it. |
| `Pending` | Reconcile the named stores, key-manager attestations and direct provider reads. Retry the same operation and plan. |
| Error or lost response | Treat all effects as uncertain. Verify journal health, authority, key isolation and routing before retrying. A new operation ID would lose retry binding. |
| `Complete` | Preserve the receipts and tombstones. Completion requires every provider's direct read to be empty and a verified receipt per partition. |

Monitor pending age, refusals, hold state, missing receipts and read-back
failures by tenant and operation. Keep contents and key material out of
telemetry. On rollback, stop new erasures, preserve the additive table and
keep affected stores closed until an upgraded reader can enforce the full
tombstone set. No code path automatically removes expired tombstones.

## Exercise the fixture

With PostgreSQL 17 or later on PATH, run

```sh
cargo test --locked -p tatarus-memory --test erasure --test guard
cargo test --locked -p tatarus-memory --test postgres -- --ignored
```

The second command exercises two independent mTLS journal sessions, encrypted
native storage, direct managed-provider checks and signed retirement records.
The test uses disposable software keys and a local managed-provider fixture.
Qualify each real provider, hardware key manager and restore procedure before
enabling deletion in that deployment.
