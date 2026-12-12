# PostgreSQL replay admission

`PostgresReplay` implements the shared nonce store for `verify_and_consume_async`. The Token Service authenticates the agent's SVID and request before it submits a parameterized nonce insert. It releases proof success only after PostgreSQL acknowledges an explicit commit under `synchronous_commit=remote_apply`, the commit raised no server notice, it finished inside the deadline on a monotonic clock, and the service rechecks time and trust. Keep the forwarding enforcement point's mTLS authentication, parent-token verification and mint authorization at the exchange endpoint. [Exchange binding](../../docs/adr/0006-delegation-tokens-at-a-gateway.md)

For signed OIDC routes the [federation extension](../../docs/how-to/configure-federated-roots.md#retain-replay-decisions-across-restarts)
uses a separate function and key domain with the same database deadline, notice
handling, collection watermark and durability checks. The all-zero UUID is a
namespace marker. The complete SHA-256 replay identity is in the actor hash.
Only the verified OIDC path has the longer expiry bound. The provider token
and original token ID are never sent to PostgreSQL.

With a signed cumulative limit, `with_cumulative_limits` additionally
requires [the limited mint migration](../tatarus-exchange-proof/sql/cumulative.sql).
The restricted writer uses read committed isolation. Each limited mint
reserves both counters under the existing session and commit deadlines.
The nonce collector has no role in retaining or releasing mint rows.
See [rolling out cumulative limits](../../docs/how-to/run-the-token-service.md#cumulative-limits).

## Database and identity

Install the proof migration as a separate owner. Configure PostgreSQL 17 or later for direct TLS with ALPN `postgresql` and certificate authentication. Issue the database server its expected SPIFFE URI. Restrict the database's client CA and `pg_hba.conf` / `pg_ident.conf` role mapping to the Token Service writer. In particular, a common subject issued to every workload in a shared CA is insufficient to distinguish the writer. The caller provides its rotating workload identity, expected server SPIFFE ID, address, database and login role. [Migration](../tatarus-exchange-proof/sql/replay.sql)

Grant the writer `USAGE` on schema `tatarus_proof` and `EXECUTE` on `tatarus_proof.consume(text,uuid,bigint)`. Give collection to a separate role. The adapter checks TLS client-certificate presence, writer privileges, a writable primary and configured synchronous replication. PostgreSQL's negotiated TLS session is the only transport available to the wire driver.

Provision synchronous standbys, primary fencing and storage encryption in the deployment. The adapter checks the synchronous replication setting at admission and waits for the configured standby acknowledgments. The deployment controls quorum membership, replica placement, storage durability and promotion. The 50 ms database deadline covers queuing and the entire transaction. The session's `statement_timeout` is 500 ms, a backstop for a stuck statement above that deadline, so the client always abandons the connection first. The session also sets `client_min_messages=warning`, and the connection is refused unless the server confirms it, because a server, database or role setting of `error` would hide the warning described next. PostgreSQL ends a cancelled wait with a warning and a successful `COMMIT` that may exist only on the primary. The adapter therefore treats any server notice during a transaction as an uncertain result, and refuses a commit that returns after the deadline even when its result was already queued. A backend abandoned while it waits for standby acknowledgment at `COMMIT` is not bounded by `statement_timeout` (PostgreSQL disables it before the commit) and does not end when the client goes away: it waits until a standby acknowledges or the backend is cancelled or terminated. During a standby outage such backends accumulate, so size `max_connections` for the writer role with that in mind and alert on sessions whose `wait_event` is `SyncRep` in `pg_stat_activity`. End a stuck one with `pg_terminate_backend` rather than `pg_cancel_backend`: either way its transaction is already committed on the primary and not yet acknowledged by a standby, and terminating also frees the connection. Discard an uncertain result, expired connection, or connection whose identity source has rotated. A new proof can use a newly authenticated session. Each connection serializes transactions and independent connections coordinate through the database nonce constraint. [Database requirements](../../docs/spec/architecture.md#when-a-dependency-is-down)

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

### Fenced promotion rehearsal

The same test records the durable nonce set and collection watermark on the primary. It observes the candidate applying at least the primary's flushed WAL position, stops the old postmaster with immediate shutdown, checks that its listener is down, moves its data directory aside and verifies that its original start command fails. Only then does it promote the candidate. The new primary must have the entire recorded state, including individual expiry values.

The native service refuses a promoted writer without synchronous replication. With one of two required standbys present, the 50 ms deadline prevents a fresh proof from being accepted. The surviving standby follows the promoted timeline. A new base backup rebuilds a read-only standby at the former writer address. A synchronously applied barrier and independent reads from both replicas establish that both can acknowledge work again. The service authenticates the promoted writer, rejects two previously committed proofs and accepts a fresh one. Finally, all three copies must have identical nonce rows and collection watermarks.

The recorded interval starts before capturing the watermark and ends after the first fresh proof succeeds on the new writer. The test uses a monotonic clock for this measurement and a controlled credential clock to keep the original proofs eligible for the replay check throughout the drill. Each trial used a fresh, disk-backed PostgreSQL 17.12 deployment on the four-vCPU host described above.

| Build | Trials | Persisted nonce rows retained in each trial | Recovery time through fresh admission |
| --- | ---: | ---: | --- |
| Debug | 3 | 3 | 1.414 s, 1.446 s, 1.501 s |
| Release | 1 | 1,103 | 1.373 s |

These runs exercise the local process fence, PostgreSQL promotion and authenticated replay admission. Production acceptance still requires a fault-independent fencing controller, three availability zones, storage encryption and recovery under concurrent traffic on the reference deployment. [Regional database requirements](../../docs/spec/architecture.md#state-stores)
