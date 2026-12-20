# Share high-assurance proof nonces

For the [Token Service](run-the-token-service.md) use one durable nonce
authority for every process that can admit the same agent proof. The
PostgreSQL mode addresses [TD7](../kernel/known-limits.md#tatarus-tokend).
Tree state, per-tree call budgets and approval tickets remain outside the
replay store. Signed [cumulative tool limits](run-the-token-service.md#cumulative-limits)
share this writer through a separate migration.

## Roll out

1. Follow the [PostgreSQL replay adapter instructions](../../crates/tatarus-postgres-replay/README.md).
   Install the [migration](../../crates/tatarus-exchange-proof/sql/replay.sql)
   as the owner. Map the Token Service's certificate to a dedicated writer.
   Restrict the client CA and subject mapping so no other workload can become
   that writer. Provision synchronous replicas, primary fencing, encryption
   and a separate collector before enabling the service.
   When the catalog has federation routes, apply
   [federation.sql](../../crates/tatarus-exchange-proof/sql/federation.sql)
   as the same owner, then grant the dedicated writer
   `EXECUTE ON FUNCTION tatarus_proof.consume_federated(bytea,bigint)`.
   Keep table access and collection with separate roles. The original
   proof lifetime limit still applies to forwarded proofs.
2. Drain proof traffic if changing nonce authorities. Stop the old writer
   clients and wait beyond the last possible proof expiry, accounting for the
   60-second lifetime, permitted clock skew and observed clock uncertainty.
   Do not run mixed stores. Retain the nonce rows and collection watermark
   across upgrades and recovery. Drain federated roots too. Before moving
   from a local guard, changing writers or reverting to an earlier reader,
   let all accepted OIDC credentials expire (up to one hour plus clock
   uncertainty). Never truncate the shared table or lower the watermark to
   clear a refusal. All consumers must use the same history.
3. Set the following member in the operator-owned configuration. Supply the
   literal IP address and port of the primary and its pinned SPIFFE ID.
   Database and writer names accept 1 to 63 ASCII letters, digits, hyphens or
   underscores. The Token Service presents its workload identity over TLS 1.3.

```json
{
  "replay": {
    "postgres": {
      "address": "192.0.2.10:5432",
      "identity": "spiffe://prod.tatarus.internal/ns/trust/sa/proof-primary",
      "database": "tokens",
      "writer": "proof_writer"
    }
  }
}
```

4. Run `check-config` to validate the files and open the selected key manager.
   The `serve` command also
   authenticates the primary and checks its privileges and replication
   settings before binding. Send a signed canary exchange and repeat that
   proof. Expect one mint and a subsequent `proof_required` refusal.

## Handle a refusal

The gateway and parent are checked before database access. Proof admission
commits before the final mint checks. An operation's digest must cover the
bytes the agent signed. A later refusal leaves the nonce spent. Obtain a
new agent proof for a retry and reconcile any uncertain operation before
retrying it.

Monitor `dependency_unavailable` and `overloaded` refusals, writer sessions
waiting on synchronous replication and the collection watermark. The health
route does not probe PostgreSQL. Connection loss or an uncertain commit
refuses that exchange. The next proof may establish a new authenticated
session. The service never switches to memory on failure. For rollback,
keep affected routes drained while repairing the writer or reverting to
a compatible reader. Selecting `none` also removes shared federation replay
protection. Retain the additive SQL function and the database history.

## Reproduce

Run as an unprivileged user with PostgreSQL 17+ server and client binaries
on PATH. The last test exercises [writer recovery](run-the-token-service.md#recover-a-limited-writer)
with a disposable primary, a promoted physical standby and a replacement
on loopback.
Qualification still requires the deployment's fenced, multi-zone store.

```sh
cargo test --locked -p tatarus-tokend --test forwarded_proof --test config_verify
cargo test --locked -p tatarus-tokend --lib postgres_nonce -- --ignored
```
