# Persistent memory guard

`Guard` mediates byte-preserving text stores. The enforcement point supplies the
authenticated subject and workload, current policy, group membership, processing
domain and live taint. It resolves the exact store partition from the Registry.
Every read checks scope and policy before accessing storage. Every scratchpad read
commits taint before returning the spotlighted text.

Implement `Enforcement::current_taint` against the live tenant and tree at
the write decision. Bind the lookup to the verified session and treat an
unresolved read lease, rollback or unavailable authority as unknown. An
adapter without this method refuses curated writes and promotions. A clean
snapshot taken before a scratchpad read cannot authorize a subsequent write.
The guard fixes the candidate bytes before this check. The authority and
the memory database are separate services, so a storage retry must repeat
the guard checks. Retain the same operation ID to preserve idempotency.

The initial write path inserts immutable entries and checks retries against the
same store, partition, owner, writer, delegation and payload digest. The curated
partition rejects tainted writes and direct team writes. Scratchpad entries expire
after seven days. When the shipped screening code detects sensitive data, this
path refuses the write until an authorized redaction step can supply safe text.

The personal promotion guard accepts a signed Approval Verifier ticket from the
owning user. The route must recompute the approval subject from live policy and
the exact source bytes, source revision and destination. Use
`PromotionBinding::for_record` for the arguments and the commit-time digest of
the owner's canonical JSON preview with its single `text` field. The caller needs
permission to read the scratchpad source and write the curated destination in
the same tenant, processing domain and store. Each promotion re-screens the
approved bytes. The curated copy is Zone 2 and records the source revision and
the signed approval commitment. Reading the original scratchpad still taints the
caller. Promotion leaves that source intact and never extends its retention.

`PostgresStore::connect` opens direct TLS to a pinned PostgreSQL 17+ SPIFFE
identity. Apply `sql/memory.sql`, `sql/erasure.sql`, `sql/promotion.sql` and
`sql/holds.sql` in that order through the migration owner. On an existing
database apply only outstanding migrations. Apply each file atomically and
budget for exclusive table locks. Grant the writer `USAGE` on the schema,
`SELECT` on `entry` and `tombstone`, and `EXECUTE` on `tatarus_memory.put`.
Grant `EXECUTE` on `tatarus_memory.promote` only to the identity serving the
signed promotion route. Release that route after all readers and erasers
understand promotion lineage. For rollback, disable the promotion route and
retain the upgraded reader and eraser while any promoted copies are present.
Supply a `MemoryKeys` adapter backed by the tenant's key manager. The encrypted
record authenticates its store key and key version.

The native erasure journal records the operator-authorized plan and partition
tombstones before it deletes bytes. A scratchpad tombstone immediately hides
its promoted copies. Erasure deletes and reads back both the original and its
copies within the native store.
The hold procedure shares a subject lock with the eraser. A hold that
commits first suspends deletion until the last matching case closes. The dedicated
mTLS erasure role needs `USAGE` on the schema, `SELECT` on `entry`, `erasure`
and `legal_hold`, `INSERT` on `erasure` and `tombstone`, and column-level
`UPDATE` on `entry.ciphertext` and `erasure.completed`. Grant `EXECUTE` on
`lock_subject` and `lock_partition` to that role. Completion reads storage
directly and retains the tombstones. Multi-provider deletion, key destruction
and restoration from an independent tombstone record still require qualification.

## Compliance holds for personal memory

Drain the legacy hold service and pause erasure before applying `holds.sql`
in a single transaction. It retires the three-argument setter and assigns
each existing row a case UUID, preserving active and closed states. Reconcile
the active inventory against the migration receipts before resuming. The
upgraded writer and eraser refuse the old schema and reject sessions that
can change holds, reviewer assignments or receipts.

Use individually authenticated database logins over TLS. Shared service
logins cannot represent different people. Grant reviewers schema `USAGE`
and `EXECUTE` on `tatarus_memory.set_legal_hold(text,text,uuid,boolean)`
only. A separate directory administrator inserts `hold_reviewer` rows with
the tenant, login OID, opaque person ID and exclusive expiry. All logins
for one human must map to the same person ID. Quorum counts person IDs
that differ only by ASCII case once. Receipts retain the exact directory
spelling, login OID and database-issued grant ID. The quorum check requires
all three to match the current enrolment. Revoke by deleting the row before
dropping or replacing a login. Re-enrolment always issues a fresh grant.

Keep the directory writer separate from reviewer logins and the migration
owner. Grant it schema `USAGE`, roster `SELECT` and `DELETE`, and column-level
`INSERT (tenant, login, person, valid_until)` only. Withhold `UPDATE`, role
administration and execution of the hold procedure. The database supplies
the grant ID and start time and rejects attempts to set them on insert.
Never grant reviewers direct writes to the tables.

Use a short read-committed transaction with synchronous commit. Submit
the tenant, opaque user handle, unique case UUID and desired state as
bound parameters. Confirm the transaction before reporting success.

- One tenant reviewer places a case with `true`. The result is `placed`.
- A call with `false` returns `pending` until a second distinct, currently
  enrolled person confirms the same case within five minutes. An expired
  or revoked vote cannot count. The procedure rechecks both enrolments
  and the five-minute window after waiting on the reviewer lock. A valid
  second vote returns `lifted`.
- After a lost response, repeat the same case, action and identity. A
  retry cannot count as another person. A closed case cannot be reopened.
  A subject with overlapping cases stays protected until all are closed.

Monitor pending and rejected requests and reconcile `hold_receipt` with
the case inventory. Keep subject IDs and case details out of metrics.
If reconciliation fails, stop deletion and keep the new tables and holds
intact. Recover forward without reinstating the legacy setter. The database
records local decisions. It does not synchronize the separate audit archive.

## Test the database boundary

The acceptance test uses a disposable PostgreSQL instance, a development CA,
and loopback TLS. Put the PostgreSQL 17+ `initdb`, `pg_ctl` and `psql` binaries on
`PATH` and run:

```sh
cargo test --locked -p tatarus-memory
cargo test --locked -p tatarus-memory --test postgres -- --ignored
```

Phase 4 qualification still requires gateway and framework integration,
authoritative taint through commit, team promotion, and provenance for managed
providers that rewrite stored records.
