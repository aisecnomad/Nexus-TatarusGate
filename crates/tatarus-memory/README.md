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
identity. Apply `sql/memory.sql` to the dedicated database through a migration
role. Grant the certificate-mapped service role `USAGE` on the schema and only
`SELECT` and `INSERT` on `tatarus_memory.entry`. Supply a `MemoryKeys` adapter
backed by the tenant's key manager. The encrypted record authenticates its
store key and key version. A separately authorized erasure process can set its
ciphertext to `NULL` and preserve the entry address as a tombstone.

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
