# Persistent memory guard

`Guard` mediates byte-preserving text stores. The enforcement point supplies the
authenticated subject and workload, current policy, group membership, processing
domain and live taint. It resolves the exact store partition from the Registry.
Every read checks scope and policy before accessing storage. Every scratchpad read
commits taint before returning the spotlighted text.

The initial write path inserts immutable entries and checks retries against the
same store, partition, owner, writer, delegation and payload digest. The curated
partition rejects tainted writes and direct team writes. Scratchpad entries expire
after seven days. When the shipped screening code detects sensitive data, this
path refuses the write until an authorized redaction step can supply safe text.

`PostgresStore::connect` opens direct TLS to a pinned PostgreSQL 17+ SPIFFE
identity. Apply `sql/memory.sql` followed by `sql/erasure.sql` to the dedicated
database through a migration role. Grant the writer `USAGE` on the schema,
`SELECT` on `entry` and `tombstone`, and `EXECUTE` on `tatarus_memory.put`.
Supply a `MemoryKeys` adapter backed by the tenant's key manager. The encrypted
record authenticates its store key and key version.

The native erasure journal records the operator-authorized plan and partition
tombstones before it deletes bytes. Reads and writes consult those tombstones.
The legal-hold role uses `tatarus_memory.set_legal_hold`. It shares a subject lock
with the eraser, so a hold committed first suspends the deletion. The dedicated
mTLS erasure role needs `USAGE` on the schema, `SELECT` on `entry`, `erasure`
and `legal_hold`, `INSERT` on `erasure` and `tombstone`, and column-level
`UPDATE` on `entry.ciphertext` and `erasure.completed`. Grant `EXECUTE` on
`lock_subject` and `lock_partition` to that role. Completion reads storage
directly and retains the tombstones. Multi-provider deletion, key destruction
and restoration from an independent tombstone record still require qualification.

The acceptance test uses a disposable PostgreSQL instance, a development CA,
and loopback TLS. Put the PostgreSQL 17+ `initdb`, `pg_ctl` and `psql` binaries on
`PATH` and run:

```sh
cargo test --locked -p tatarus-memory
cargo test --locked -p tatarus-memory --test postgres -- --ignored
```

Phase 4 qualification still requires gateway and framework integration,
authoritative taint through commit, reviewed promotion, and provenance for
managed providers that rewrite stored records.
