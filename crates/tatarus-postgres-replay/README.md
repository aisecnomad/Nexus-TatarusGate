# PostgreSQL replay admission

`PostgresReplay` implements the shared nonce store for `verify_and_consume_async`. The Token Service authenticates the agent's SVID and request before it submits a parameterized nonce insert. It releases proof success only after PostgreSQL acknowledges an explicit commit under `synchronous_commit=remote_apply` and the service rechecks time and trust. Keep the forwarding enforcement point's mTLS authentication, parent-token verification and mint authorization at the exchange endpoint. [Exchange binding](../../docs/adr/0006-delegation-tokens-at-a-gateway.md)

## Database and identity

Install the proof migration as a separate owner. Configure PostgreSQL 17 or later for direct TLS with ALPN `postgresql` and certificate authentication. Issue the database server its expected SPIFFE URI. Restrict the database's client CA and `pg_hba.conf` / `pg_ident.conf` role mapping to the Token Service writer. In particular, a common subject issued to every workload in a shared CA is insufficient to distinguish the writer. The caller provides its rotating workload identity, expected server SPIFFE ID, address, database and login role. [Migration](../tatarus-exchange-proof/sql/replay.sql)

Grant the writer `USAGE` on schema `tatarus_proof` and `EXECUTE` on `tatarus_proof.consume(text,uuid,bigint)`. Give collection to a separate role. The adapter checks TLS client-certificate presence, writer privileges, a writable primary and configured synchronous replication. PostgreSQL's negotiated TLS session is the only transport available to the wire driver.

Provision synchronous standbys, primary fencing and storage encryption in the deployment. The adapter checks the synchronous replication setting at admission and waits for the configured standby acknowledgments. The deployment controls quorum membership, replica placement, storage durability and promotion. The 50 ms database deadline covers queuing and the entire transaction. Discard an uncertain result, expired connection, or connection whose identity source has rotated. A new proof can use a newly authenticated session. Each connection serializes transactions and independent connections coordinate through the database nonce constraint. [Database requirements](../../docs/spec/architecture.md#when-a-dependency-is-down)

## Reproduce

The required test runs the native Rust client and PostgreSQL 17.12 in an unprivileged container with only loopback networking. The writer and server use separate issuing CAs. Two physical standbys stream over private Unix sockets. The test checks both replicas after admission, concurrent use of one signed proof, lock timeout, lost quorum, a stopped primary, restart and certificate expiry. The three processes share one host. The three-zone failover and old-primary fencing exit still requires its deployment rehearsal.

```sh
cargo test --locked -p tatarus-postgres-replay --test postgres -- --exact --ignored native_postgres_exchange
```

Use `--release` and append `--nocapture` to include 1,000 sequential measurements after 100 warmups. Each side hashes the 2,048-byte body and 798-byte parent fixture. The admission timing includes SVID verification, PostgreSQL mTLS traffic and the synchronous commit. The signing and verification sample boundaries exclude minting and verification of the parent token. The report counts deadline refusals separately.

### Local measurement, 6 December 2026

Rust 1.100.0, PostgreSQL 17.12, AMD EPYC 9V74, four-vCPU effective quota. All three database processes used PostgreSQL WAL and fsync on a disposable Docker data volume. The primary required both physical standbys to apply each transaction. All 3,000 timed proofs were accepted. Connection setup and standby restarts occurred outside the timed interval.

| Trial | Agent sign p50 / p95 / p99 (µs) | Service verify and replicated commit p50 / p95 / p99 (ms) |
| --- | --- | --- |
| 1 | 31.47 / 50.80 / 71.66 | 1.026 / 1.660 / 3.439 |
| 2 | 30.71 / 44.25 / 142.68 | 1.066 / 1.858 / 3.432 |
| 3 | 32.15 / 53.48 / 69.47 | 1.057 / 1.421 / 1.921 |
