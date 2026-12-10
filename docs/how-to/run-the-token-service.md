# How to run the Token Service

`tatarus-tokend` is the Token Service as a process (`RMP-031`, ADR 0015). It
serves the token endpoints over mutual TLS 1.3, admits a caller by its SPIFFE
ID, and returns a token only after the mint is recorded on the Receipt WAL.
This page takes you from the files it needs to a running process and says what
to look at when it refuses.

It is evaluation grade until the Phase 0 key ceremony and a durable store
exist: all of its state is in memory and its keys are in the software key
store. Read [the known limits](../kernel/known-limits.md#tatarus-tokend)
(`TD1` to `TD13`) before you give it a task that matters.

## Prerequisites

You need six things, each produced by a step this page does not repeat.

| File | What it is | Where it comes from |
| --- | --- | --- |
| Trust roots | The root public keys and the registry reviewers, canonical JSON, pinned by its SHA-256 digest | The key ceremony ([key-ceremony.md](../key-ceremony.md)) |
| Entry catalog | The signed list of agents, backends, scopes and limits, signed by at least two registry reviewers | `tatarus-token-service::sign_minimal_entry_catalog` |
| Key store | The directory of the software key store (evaluation custody) | `SoftwareKeyStore::create` |
| Node key and chain | An Ed25519 audit key (PKCS#8) for this service and the certificate chain from the enrolment key that vouches for it | `tatarus-trust::issue_node_certificate` |
| Revocation keys | The two raw 32-byte Ed25519 public keys of the Revocation service: one signs entries, the other signs heartbeats | The Revocation service's key ceremony |
| A workload identity | A SPIRE Workload API socket, or PEM files that a sidecar rotates | Your SPIRE deployment |

Every file the process reads must be a regular file owned by the account that
runs it and not writable by anyone else. The key store directory must be
private to that account too. A file that fails this is not read.

## Build

```bash
cargo build --release --locked -p tatarus-tokend
```

The binary is `target/release/tatarus-tokend`.

## Write the configuration

The configuration is one JSON file. A member the process does not know is an
error, so a misspelt setting cannot be ignored.

```json
{
  "bind": "0.0.0.0:8443",
  "identity": {
    "workload_api_socket": "/run/spire/agent.sock",
    "spiffe_id": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/token-service"
  },
  "trust_roots": "/etc/tatarus/trust-roots.json",
  "trust_roots_sha256": "<64 lowercase hex characters>",
  "issuer": "https://tokens.tatarus.internal",
  "entry_catalog": "/etc/tatarus/entry-catalog.json",
  "entry_catalog_reviewers": 2,
  "key_store": "/var/lib/tatarus/key-store",
  "state_dir": "/var/lib/tatarus/state",
  "receipt_wal": {
    "replicas": [
      { "host": "wal-0.tatarus.internal", "port": 7000,
        "identity": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-0" },
      { "host": "wal-1.tatarus.internal", "port": 7000,
        "identity": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-1" },
      { "host": "wal-2.tatarus.internal", "port": 7000,
        "identity": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/wal-2" }
    ],
    "quorum": 2,
    "node_key": "/etc/tatarus/node.key",
    "node_chain": "/etc/tatarus/node-chain.json"
  },
  "revocation": {
    "host": "revocation.tatarus.internal",
    "port": 7100,
    "authority": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/revocation",
    "cluster": "cluster-a",
    "entry_key": "/etc/tatarus/revocation-entry.pub",
    "freshness_key": "/etc/tatarus/revocation-freshness.pub"
  }
}
```

The members that carry a security decision:

| Member | What it decides |
| --- | --- |
| `trust_roots_sha256` | The roots are accepted only if they hash to this value, written as 64 lowercase hexadecimal characters without the `sha256:` prefix that `tatarusctl` takes. Pin it from the ceremony record, not from the file on disk. |
| `entry_catalog_reviewers` | How many distinct registry reviewers must have signed the catalog. The library's floor of two applies when this is lower. |
| `state_dir` | Where the highest catalog version the process has accepted is kept. A catalog older than that is refused even when it is validly signed, so an old file cannot be put back. Only this process may write there. |
| `identity` | Either the Workload API socket with the SPIFFE ID expected of this process (`spire_agent_uid` and `spire_agent_gid` name the user and group that the process on the other end of the socket must run as, checked on every connection), or PEM files named `certificate_chain`, `private_key` and `trust_bundle`. Naming members of both is an error. |
| `receipt_wal.quorum` | Required with more than one replica, and a strict majority. With one replica it is omitted or `1`, and the receipts say that the topology is standalone. |
| `receipt_wal.node_key`, `node_chain` | The chain must certify the key under the pinned roots, and its subject must be this process's own SPIFFE ID. Otherwise the process does not start. |
| `revocation.entry_key`, `freshness_key` | Two different keys. The replica refuses a heartbeat that the entry key signed. |
| `replay` | `"none"` (the default) refuses every gateway-forwarded exchange that carries an agent's proof, so high-assurance routes are not served. `"single_replica_memory"` serves them with a nonce store in memory, which is safe on one replica only ([TD7](../kernel/known-limits.md#tatarus-tokend)). |
| `intent_feed` | Optional. Names the Receipt WAL replica to read dispatch intents from and the workloads allowed to write which kinds of statement, as that replica holds them. Without it, no exchange that names an operation can be served. |
| `request_timeout_ms` | The process's own deadline for a request, 250 by default, 2000 at most. The caller's deadline cannot lengthen it. |

## Check the files without the network

```bash
tatarus-tokend check-config --config /etc/tatarus/tokend.json
```

Expected output on success:

```text
ok: entry catalog version 7, receipt WAL node spiffe://prod.tatarus.internal/ns/tatarus-system/sa/token-service
```

The command loads the configuration, the trust roots (against the pinned
digest), the catalog (signatures, reviewer floor, and the rollback check
against `state_dir`), the key store and the node key and chain. It opens no
socket. A failure prints one line that names the file or step and exits with a
non-zero status. Run it in the deployment's change process before every
restart, since the same checks run again when the process starts.

## Serve

```bash
tatarus-tokend serve --config /etc/tatarus/tokend.json
```

The process repeats the offline checks, takes its identity, binds `bind`, logs
`token service listening`, starts following the Revocation service and serves
until it receives `SIGTERM` or `SIGINT`. It then stops accepting, lets the
connections in flight finish for the transport's graceful-drain period and
closes what is left. It mints nothing until the first fresh heartbeat has
arrived.

Logs go to standard error, one line each, at `INFO` and above. `ts` is seconds
since the Unix epoch:

```text
ts=1796722200.123 level=INFO target="tatarus_tokend" message="token service listening" addr=Some(0.0.0.0:8443)
```

Every value on the line is escaped, so a name that a peer controls cannot end
the line or add a field of its own. Refusals are logged with the trace ID the
caller was given, so a caller's report can be matched to the log without the
caller ever seeing the detail.

## What the endpoints do

All requests are `POST` with a JSON body of at most 2 MiB, except the health
route. The types are in
[`crates/tatarus-tokend/src/wire.rs`](../../crates/tatarus-tokend/src/wire.rs).

| Route | Who may call it | What it does |
| --- | --- | --- |
| `/v1/token/root` | An edge initiator the catalog names | Opens a delegation tree and mints its first token |
| `/v1/token/root/federated` | An edge initiator | Opens a tree from a federated credential. It refuses every request until a provider is configured ([TD6](../kernel/known-limits.md#tatarus-tokend)). |
| `/v1/token/exchange` | A registered agent or a forwarding gateway | RFC 8693 token exchange for the next hop |
| `/v1/token/renew` | A registered agent or a forwarding gateway | Renews a token inside the renewal window |
| `/v1/token/health` (`GET`) | Any of the above | The catalog version and whether the revocation view can clear a mint now |

The caller is whoever the mutual TLS handshake proves. Nothing in a header or
body names the caller, and any header that claims an identity is dropped. A
caller the catalog does not list gets `route_forbidden` before its body is read.

## When it refuses

A refusal is a JSON object with a fixed set of members and no free text:
`reason`, `stage`, `trace_id`, `retry_after_secs` and `operation_id`. The
reason says where to look.

| Reason | Status | Look at |
| --- | --- | --- |
| `route_forbidden` | 403 | The caller's SPIFFE ID against the signed catalog, and the route against its role |
| `stale_freshness` | 503 | The Revocation service and the stream to it. Nothing is minted until a heartbeat for the verified head has arrived and it is under 5 seconds old. `GET /v1/token/health` says `revocation_current: false`. |
| `record_unavailable` | 503 | The Receipt WAL quorum and the node key. The token is withheld when its record cannot be made durable, and the tree has been charged ([TD8](../kernel/known-limits.md#tatarus-tokend)). |
| `evaluation_key_custody` | 403 | A mint that carries an approval cannot be recorded under software key custody ([TD4](../kernel/known-limits.md#tatarus-tokend)) |
| `proof_required` | 401 | The caller must send the agent's own proof and the certificate chain, or `replay` is `"none"` |
| `revoked` | 401 | A subject, tree, workload, pod, backend or tool is on the revocation list |
| `approval_required` | 403 | The intent names an approval and this process has no ticket route ([TD5](../kernel/known-limits.md#tatarus-tokend)) |
| `unsupported_operation` | 403 | A federated root with no provider configured, or an operation-bound token that is renewed |

## Security considerations

- The process holds the issuer key and the node's audit key. Run it as an
  account that owns nothing else, with the key store and node key readable by
  that account alone. The loaders refuse a file another account can write.
- The listener accepts only TLS 1.3 clients whose certificate carries a SPIFFE
  ID of the process's own trust domain and a pod UID. Restrict the port with a
  network policy as well: the allowlist decides who is served, and the policy
  decides who can open a connection.
- Treat every restart as a reset of the cumulative limits and of every live
  tree ([TD1](../kernel/known-limits.md#tatarus-tokend)). Alert on the
  `token service listening` line.
- Run one replica. The state is not shared, and `"single_replica_memory"`
  protects against replayed proofs on one replica only.
- Roll the Revocation service and this process out together: the process reads
  a kill that names a tool as `<backend>/<tool>`, and a kill it cannot read
  makes it refuse every mint until it is restarted ([TD10](../kernel/known-limits.md#tatarus-tokend)).
- The catalog version only moves forward. To roll back, sign the earlier
  content as a new, higher version.
