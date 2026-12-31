# How to run the Token Service

`tatarus-tokend` is the Token Service as a process (`RMP-031`, ADR 0015). It
serves the token endpoints over mutual TLS 1.3, admits a caller by its SPIFFE
ID, and returns a token only after the mint is recorded on the Receipt WAL.
This page takes you from the files it needs to a running process and says what
to look at when it refuses.

It is evaluation grade until the Phase 0 key ceremony and a durable store
exist: its live tree state is in memory. Keys come from exactly one of
`key_store` (the software store, always evaluation custody) or `pkcs11` (a
token). A software PKCS#11 slot such as SoftHSM still reports evaluation
custody, so high-impact mints stay refused. A slot that reports `CKF_HW_SLOT`
reports hardware custody. Read [the known limits](../kernel/known-limits.md#tatarus-tokend)
(`TD1` to `TD16`) before you give it a task that matters.

A PKCS#11 configuration names the module, token label, PIN file and access
policy. Use a regular PIN file with a single link, owned by the service or
root, with no group or other permissions. The UTF-8 PIN may contain up to 255 bytes
plus an optional LF or CRLF line ending. The keys must already
exist on the token, under the labels `tatarus.root.<class>` and
`tatarus.master.<name>`, and must have been generated there as private,
sensitive and non-extractable keys. Start-up refuses a key that the token does
not report as `CKA_LOCAL`, `CKA_NEVER_EXTRACTABLE`, `CKA_ALWAYS_SENSITIVE` and
`CKA_PRIVATE`. So a key imported from software, or one that was ever
extractable, cannot be used even if it is locked down now. `tatarus-tokend`
does not create them.

Provision all six P-256 root key pairs and four derivation masters as
persistent token objects. Each pair must share a label. Each master must
be a generic secret of at least 32 bytes. The private roots and masters
must support signing. On every open, the adapter checks the key attributes,
signs one fixed test message per root and verifies it with the corresponding
public key. It caches the verified public keys for that session. Reopen the
manager after rotating keys. Repeating `Pkcs11KeyManager::provision`
preserves valid existing keys and repeats the signing test for each existing
root pair. If only one half of a pair exists, provisioning stops for
operator review.

### Changing the key manager

The software store derives keys with HKDF-SHA-256. The PKCS#11 adapter uses
HMAC-SHA-256 with separate labels for each master. Switching backends changes
derived values, including the opaque user handles that link federated mints
to identity-provider revocations. Keep the Token Service and the identity
event resolver on the same backend and subject-map master. Before switching,
drain active trees and pending revocations. Verify the new root pins and
confirm that a test identity resolves to the same handle at mint and
revocation before resuming traffic.

## Periodic identity checks in an embedded service

For an embedded deployment with a trusted credential store, construct
`tatarus_tokend::SessionChecks` and call
`Config::start_with_session_checks(checks)`, then `Running::run`. This uses
the same catalog, workload identity, admission limits and receipt requirements.
Hosts that already construct `EndpointParts` can instead call
`TokenEndpoint::new_with_session_checks(parts, checks)` and `serve`. The
standalone CLI supplies no provider adapters and keeps its existing behaviour.

- Pin each issuer's `SessionPolicy` in the host. Include each signed OIDC
  binding by its catalog name. Hosted mode replaces the standalone defaults,
  so choose `Signals::Neither` explicitly for an expiry-only route. Require the
  authenticated edge to give every user root its verified session. A missing
  session or unknown issuer refuses the root before minting. Scheduled service
  roots stay separate.
- Supply an `Introspector` that resolves the exact opaque key and generation to
  the verified credential. Use unique keys across tenants, users and issuers.
  Keep tokens out of logs. Enforce the timeout inside the adapter and use the
  client authentication required by [ADR 0024](../adr/0024-session-check-and-expiry-rule.md).
- Supply a bounded `TreeRevocationSink` that acknowledges only after every
  transaction entry is durable. Repeating the same set must be idempotent.

The worker scans every second and runs at most eight concurrent jobs. Default
polling is every 60 seconds for live sessions. A failed or overdue check leaves
the edge token expiry in force. An inactive answer ends all current trees before
contacting the sink. If the session ends while a mint awaits acknowledgement,
the record remains in the audit log and the caller receives a refusal. Monitor
`session tree revocation pending` and repair the sink while the worker retries.
A failed worker stops the listener.

Drain user traffic and confirm the revocation backlog has cleared before a
restart or rollback. Sessions and pending writes are held in memory. After an
interruption, reconcile outstanding trees with the authority and require fresh
edge authentication before reopening user traffic. Do not revert a protected
route to a host that accepts sessionless user roots.

Run `cargo test --locked -p tatarus-tokend --test session_worker` for the
loopback endpoint and `cargo test --locked -p tatarus-token-service --test session_ceiling`
for the timeout and expiry rules. Live provider transport and durable restart
qualification require separate evidence.

## Prerequisites

You need six things, each produced by a step this page does not repeat.

| File | What it is | Where it comes from |
| --- | --- | --- |
| Trust roots | The root public keys and the registry reviewers, canonical JSON, pinned by its SHA-256 digest | The key ceremony ([key-ceremony.md](../key-ceremony.md)) |
| Entry catalog | The signed list of agents, backends, scopes and limits, signed by at least two registry reviewers | `tatarus-token-service::sign_minimal_entry_catalog` |
| Key manager | A software store directory or a provisioned PKCS#11 token with module, PIN file and access policy | `SoftwareKeyStore::create` or `Pkcs11KeyManager::provision` |
| Node key and chain | An Ed25519 audit key (PKCS#8 for evaluation or an enrolled hardware key) for this service and the certificate chain from the enrolment key that vouches for it | `tatarus-trust::issue_node_certificate` |
| Revocation keys | The two raw 32-byte Ed25519 public keys of the Revocation service: one signs entries, the other signs heartbeats | The Revocation service's key ceremony |
| A workload identity | A SPIRE Workload API socket, or PEM files that a sidecar rotates | Your SPIRE deployment |

The process checks who can change what it trusts before it reads it, and does
not start when a check fails. It names the file or the directory that failed.

| What | What the process requires |
| --- | --- |
| The configuration, trust roots, entry catalog and the two revocation public keys | A regular file owned by the account that runs the process and not writable by group or others |
| The node key | The same, and not readable by group or others either: mode `0600` or `0400` |
| The software store directory | Private to that account |
| The PKCS#11 module | Absolute path. Root or the service account must own the resolved file and each directory up to `/`. All must deny group and other writes. A root-owned sticky directory such as `/tmp` may allow these writes only above the immediate parent. |
| `state_dir`, the version state file and its lock file | Each owned by that account and not writable by group or others. This protects the unsigned records of the accepted catalog version and revocation head. Whoever can replace it can have an old catalog accepted again. |
| PEM identity files, when you use them | Owned by that account or by root and not writable by group or others, the private key readable by its owner alone. A link is followed and the file it leads to is checked, so a mounted secret volume works. |

A volume that a platform makes group-writable is refused for `state_dir`, even
when the group is the process's own: every member of the group could replace
the state. On Kubernetes, do not set `fsGroup` on that volume. Run an init
container that sets its owner to the account and its mode to `0700` instead.
Only the PKCS#11 module check walks every ancestor directory. Access control
lists and changes by root remain outside these checks
([TD13](../kernel/known-limits.md#tatarus-tokend)).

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
    "spiffe_id": "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/token-service",
    "spire_agent_uid": 4242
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
| `key_store` or `pkcs11` | Set exactly one. For a token, supply `module`, `token_label`, `pin_file` and `access`. Assign each root and derivation master to its authorised workload in `access`. The service needs `issuer` and, for federated user handles, `subject_map`. |
| `trust_roots_sha256` | The roots are accepted only if they hash to this value, written as 64 lowercase hexadecimal characters without the `sha256:` prefix that `tatarusctl` takes. Pin it from the ceremony record, not from the file on disk. |
| `entry_catalog_reviewers` | How many distinct registry reviewers must have signed the catalog. The library's floor of two applies when this is lower. |
| `state_dir` | Where the highest catalog version the process has accepted is kept, and the [pod binding journal](#pod-binding-journal). A catalog older than that is refused even when it is validly signed, so an old file cannot be put back. Only this process may write there, and the process checks that nobody else can ([Prerequisites](#prerequisites)). |
| `identity` | Either the Workload API socket with the SPIFFE ID expected of this process and `spire_agent_uid`, the user that the process on the other end of the socket must run as, or PEM files named `certificate_chain`, `private_key` and `trust_bundle`. Naming members of both is an error. The agent's account is checked on every connection, before anything is asked of it, and `spire_agent_uid` is required with the socket: a socket with no account named is refused, because any process that can bind the path could otherwise be taken for the agent. `spire_agent_gid` may be added to require the group as well, and does not stand alone. |
| `receipt_wal.quorum` | Required with more than one replica, and a strict majority. With one replica it is omitted or `1`, and the receipts say that the topology is standalone. |
| `receipt_wal.node_key` or `receipt_wal.node_pkcs11`, plus `node_chain` | Choose exactly one source. A file key always has evaluation custody. Hardware signing requires the [dedicated token settings](#hardware-audit-signing). The chain must certify this key under the pinned roots for the service's SPIFFE ID. |
| `revocation.entry_key`, `freshness_key` | Two different keys. The replica refuses a heartbeat that the entry key signed. |
| `replay` | `"none"` (the default) refuses every gateway-forwarded exchange that carries an agent's proof, so high-assurance routes are not served. `"single_replica_memory"` serves them with a nonce store in memory, which forgets every nonce at restart. Configure the [PostgreSQL writer](token-proof-replay.md) for durable replay protection of proofs and [signed federated roots](configure-federated-roots.md#retain-replay-decisions-across-restarts) ([TD7](../kernel/known-limits.md#tatarus-tokend)). |
| `intent_feed` | Required for gateway operation exchanges. Configure the Receipt WAL replica and authorised intent writers. The service waits within the request deadline for the exact operation and record digest. An absent or mismatched intent grants no authority. With `all_replicas` omitted or false, the service reads only `replica`. A hardware-custody deployment with more than one Receipt WAL replica refuses to start unless `intent_feed.all_replicas` is true. Evaluation custody, including the test-environment profile, may keep the single-reader selector. A single replica needs no such setting. To migrate, set `intent_feed.all_replicas` to true, match `replica` to a member of `receipt_wal.replicas` by host, port and SPIFFE ID, and authorise reads on every member. Each reader tracks its own cursor. In multi-reader mode, the service requires a matching verified digest from `receipt_wal.quorum` distinct members before it can mint against an intent or apply an outcome. The processor still needs its own write acknowledgements. Keep membership fixed while a service holds live operations ([TD20](../kernel/known-limits.md#tatarus-tokend)). |
| `approval_desk` | Optional. Hosts the mTLS Approval Desk (`DeskApi`) on a dedicated listener distinct from `bind` and transfers approved tickets strictly in-process into `TokenEndpoint::hold_approval_ticket` ([Hosted Approval Desk](#hosted-approval-desk-opt-in)). Requires explicit `replay` and `intent_feed`. |
| `request_timeout_ms` | The process's own deadline for a whole request, 250 by default, 2000 at most: reading the body, waiting for the service, minting and writing the mint record. The caller's deadline cannot lengthen it. A request that waited for the service past it is shed as `overloaded` and mints nothing, and a token whose record is not acknowledged by it is withheld. `receipt_wal.deadline_ms`, how long the process waits on the log, must be between 1 and this value. |

How fast a caller may ask for mints is set by `admission`, which may be left
out. Each kind of caller has a `burst`, the requests it may make at once, and a
rate, `per_minute`. The values below are the defaults:

```json
"admission": {
  "edge":    { "burst": 100,  "per_minute": 600 },
  "agent":   { "burst": 100,  "per_minute": 3000 },
  "gateway": { "burst": 2000, "per_minute": 60000 }
}
```

| Member | Who it limits |
| --- | --- |
| `admission.edge` | Each pod of an edge initiator, on the two routes that open a tree. A tree lives at most eight hours, so this is also what bounds the trees one edge pod can hold open: its burst and 480 times its rate. |
| `admission.agent` | Each pod of a registered agent, on exchange and renewal. |
| `admission.gateway` | Each pod of a forwarding gateway, on exchange and renewal, for all the agents behind it together. A workload the catalog lists as both a gateway and an agent is limited as a gateway. |

A burst is 1 to 100,000 and a rate 1 to 6,000,000 a minute. There is no way to
write "no limit", and a kind that is left out has its default. The defaults are
not measured against a deployment: set them from the mint rates your Receipt WAL
shows ([TD2](../kernel/known-limits.md#tatarus-tokend)).

## Hardware audit signing

The Token Service and processor each need their own enrolled Ed25519 node key
and chain for strict, approval-bound recording. The top-level `pkcs11` key
manager selects roots and derivation masters separately. For WAL signing,
replace `receipt_wal.node_key` with `receipt_wal.node_pkcs11` in the Token Service.
In the processor select `--node-pkcs11` in place of `--node-key`.
Each option takes the path to a trusted JSON file like the following one.

```json
{
  "module": "/usr/lib/pkcs11/vendor.so",
  "token_label": "gateway-audit",
  "key_label": "processor-node-01",
  "pin_file": "/run/tatarus/identity/wal.pin"
}
```

Use the device vendor's authenticated provisioning process. Install its reviewed
module in the immutable service image. Check its dependencies, ownership and
the device's attestation independently. The module must report a hardware slot
and hardware EdDSA signing. Both key objects must be persistent and uniquely
labelled within their class. The private key must be generated locally,
private, always sensitive and never extractable. Supply only an owner-private
PIN file. Keep the PIN out of arguments, values and ConfigMaps.

The process verifies hardware roots and the node certificate, checks the
public point, signs a fresh challenge and verifies the result before use.
Every signature is verified against the pinned public key. A missing or
incompatible device cannot trigger a file fallback. Processor reload opens
one verified signer for the WAL and receipt spool. The spool processes its
rotation asynchronously. Confirm that both writers use the new key before
retiring the old one. PKCS#11 signing is synchronous and can block before
the WAL append deadline begins. Configure finite vendor I/O timeouts and
test device loss under load. Use a separate
[hardware checkpoint signer](reconcile-replicas.md#run-the-packaged-auditor)
for the auditor.

Exercise both services on the intended device under load before enabling
writes. Check that loss of the device prevents an unrecorded dispatch, then
reconcile the recovered log with the resource journal. A SoftHSM test can
exercise signing and refusal of software custody. Production qualification
still needs the actual device, trusted approval intake and independent evidence.

## Check the configuration before startup

```bash
tatarus-tokend check-config --config /etc/tatarus/tokend.json
```

Expected output on success:

```text
ok: entry catalog version 7, receipt WAL node spiffe://prod.tatarus.internal/ns/tatarus-system/sa/token-service
```

The command loads the configuration, the trust roots (against the pinned
digest), the catalog (signatures, reviewer floor, and the rollback check
against `state_dir`), the key manager and the node key and chain. It leaves
the version state unchanged and takes no version lock. With `pkcs11` it loads
the vendor module, logs in to the token and performs the six root signing
self-tests described above. These operations can generate audit events even
in a read-only session. The module may contact a remote device, and a failed
login may count toward the token's PIN retry limit. Run it as
the account the process runs as, because the checks on who can change the
files apply to it too. A failure prints one line that names the file or step
and exits with a non-zero status. Run it in the deployment's change process
before every restart, since the same checks run again when the process starts.

## Pilot exchanges

For a read, list the tool in the signed backend entry's `read_only_tools`. For an approved
additive write, the gateway host installs a verified task grant with
`Deployment::install_task_grant` and stages the matching ticket, final body and agent proof
with `Deployment::stage_approved_write`. The Token Service host must have the Registry and
approval verifier configured. In trusted-host mode, supply the approved ticket via
`TokenEndpoint::hold_approval_ticket`. When configured with its own signing origin, the service instead
conducts the approval ceremony itself and refuses imports. No inbound proxy header can
supply these facts.
Approval use and mint must each reach WAL quorum before the endpoint returns a credential.
The [connector guide](../../crates/tatarus-connector/README.md) covers decision version pins,
durable storage and recovery after an unknown result.

## Hosted Approval Desk (opt-in)

To serve the WebAuthn approval ceremony directly from `tatarus-tokend` without
serializing approved tickets over the network (`APR-007`, `APR-009`, `APR-011`,
`APR-012`, `APR-015`), add an `approval_desk` object to `tokend.json`:

```json
"approval_desk": {
  "bind": "0.0.0.0:8444",
  "origin": "https://approve.tatarus.example",
  "registry": "/run/tatarus/config/registry.json",
  "code_master_secret": "/run/tatarus/approval/code-master.key",
  "intake_callers": [
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/processor"
  ],
  "ceremony_callers": [
    "spiffe://prod.tatarus.internal/ns/tatarus-system/sa/approval-verifier"
  ],
  "notifier": {
    "host": "approval-notifier.notifier.svc",
    "port": 8443,
    "identity": "spiffe://prod.tatarus.internal/ns/notifier/sa/approval-notifier",
    "path": "/v1/approval-notices",
    "timeout_ms": 5000
  },
  "authenticator_counter": {
    "postgres": {
      "address": "10.0.0.50:5432",
      "identity": "spiffe://prod.tatarus.internal/ns/postgres/sa/primary",
      "database": "tatarus_proof",
      "writer": "authenticator_counter_writer"
    }
  }
}
```

Run preflight against the same listener ports as the deployment.

```sh
tatarus-tokend check-config --config /etc/tatarus/tokend.json \
  --expected-token-port 8443 --expected-desk-port 8444
```

Pass the same flags to `serve`. With only `--expected-token-port 8443`, the
service refuses a configured Desk. The chart pins both roles when enabled.
Preflight reads the observed Registry version without advancing it. It does
not exercise the notifier, database or live network policy.

The following constraints apply at startup and during operation.

- The signed catalog must authorize a forwarding gateway. Use a separate
  notifier identity and a single absolute HTTP path without query or fragment.
- `approval_desk.bind` must use a different port from the token listener (for example
  port `8444` vs `8443`) so NetworkPolicies isolate `approval-verifier` and
  external intake callers from `/v1/token/exchange`.
- `replay` must be configured explicitly (`"single_replica_memory"` or
  `postgres`) and `intent_feed` must be configured with at least one
  `DispatchIntent` writer in the pinned trust domain.
- `intake_callers` and `ceremony_callers` must each be non-empty, mutually
  disjoint, inside the pinned trust domain, and distinct from both
  `notifier.identity` and the Token Service's own SPIFFE ID.
- Use the same intake SPIFFE ID to create a ticket, poll its status and
  void it while pending. Other intake identities receive 404 even during
  handoff. The creator also receives 404 until notice delivery completes.
- `code_master_secret` must be owner-only (`0600` or `0400`) containing 32 raw
  bytes or 64 hex characters. The `registry` must verify under the pinned
  `trust_roots`, obey monotonic version checks in `state_dir`, and contain at
  least one active approver.
- Whenever `replay.postgres` is configured, `authenticator_counter` must also
  use `postgres` (never `"single_replica_memory"`), with a dedicated writer role
  distinct from `replay.postgres.writer` granted `EXECUTE` solely on
  `tatarus_proof.advance_authenticator_counter`
  ([authenticator_counter.sql](../../crates/tatarus-exchange-proof/sql/authenticator_counter.sql)).
- When all required rules on a ticket are approved, the desk hands the opaque
  `Ticket` directly in-process into `TokenEndpoint::hold_approval_ticket` for
  single-use redemption at `/v1/token/exchange`. Approved tickets are never
  serialized over the wire. Keep each ceremony and exchange on the same
  instance. A restart loses held tickets even with a durable counter.
  Follow the [counter migration guidance](service-approval-ceremony.md#standalone-verifier-service-and-token-servicehosted-desk)
  before upgrading an existing pilot.
- Approval-bound minting and approval-use records require
  [hardware audit signing](#hardware-audit-signing) under the strict profile.
  The standalone service refuses the embedded pilot's evaluation exception.

The positive exchange test uses a software stand-in for hardware custody.
Run the loopback mTLS and exchange tests locally.

```sh
cargo test --locked -p tatarus-tokend --test deployed_write_ceremony
```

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
ts=1796722200.123 level=INFO target="tatarus_tokend" message="token service listening" addr="0.0.0.0:8443"
```

Every value on the line is escaped, so a name that a peer controls cannot end
the line or add a field of its own. Every refusal is logged, with the trace ID
the caller was given, the reason and stage, the route, the caller's SPIFFE ID
and, for a refused mint, a `detail` that says which check failed and what was
taken back. A caller's report can be matched to the line by its trace ID
without the caller ever seeing the detail.

So that a flood of refusals cannot choose how fast the log grows, callers are
spread over 64 buckets and each bucket writes at most 10 refusal lines in 10
seconds. The last line of a window that reached the limit says `limited=true`,
and the first line after it says how many refusals went unwritten
(`unlogged=N`). The process exports no counters: alert on the log.

The process replaces its working key every 6 hours, on a timer beside the
server, and publishes the certificates at `/v1/token/keys`. It cannot be asked
to rotate sooner. To replace a key you believe is compromised, restart it, and
read [TD14](../kernel/known-limits.md#tatarus-tokend) first.

When commissioning the [engineering chart](install-pre-release-1a.md#install-the-helm-chart),
stage the published `certificates` array as `working-certificates.json` for the
processor and connector. The processor requires a nonempty file even with
automatic refresh enabled. By default, after every rotation or restart the
gateway refuses tokens signed with the new key until you
[restage both files](../../deploy/helm/tatarusgate/README.md#refresh-working-certificates).

Set `refreshWorkingCertificates: true` in Helm values to let both programs
fetch certificates over mutual TLS before listening and every five seconds
afterward. This allows the entire connector Pod, including the backend and
init containers, to reach the Token Service and cluster DNS. If a later fetch
fails, the last verified certificates remain usable until they expire. Staged
workload identities and journal writers still need a coordinated handover.

## What the endpoints do

All requests are `POST` with a JSON body of at most 2 MiB, except the health
and keys routes, which are `GET`. The types are in
[`crates/tatarus-token-api/src/wire.rs`](../../crates/tatarus-token-api/src/wire.rs).

| Route | Who may call it | What it does |
| --- | --- | --- |
| `/v1/token/root` | An edge initiator the catalog names | Opens a delegation tree and mints its first token |
| `/v1/token/root/federated` | An edge initiator | Opens a tree from a federated credential. It refuses every request until a provider is configured ([TD6](../kernel/known-limits.md#tatarus-tokend)). |
| `/v1/token/exchange` | A registered agent or a forwarding gateway | RFC 8693 token exchange for the next hop |
| `/v1/token/renew` | A registered agent or a forwarding gateway | Renews a token inside the renewal window |
| `/v1/token/health` (`GET`) | Any of the above | The catalog version, `revocation_current` and `working_key_valid_secs`, how long the working key's certificate has left. It answers `503` instead when the revocation view cannot clear a mint now (`stale_freshness`) or the key has under an hour left (`dependency_unavailable`), so an orchestrator takes the replica out of rotation while it can still mint. |
| `/v1/token/keys` (`GET`) | Any of the above, and the backends the catalog lists | The certificates of the working keys that sign the tokens, the active one and the superseded ones still in their grace. A verifier checks each against its own pinned roots and pins the keys of those that verify: what the service says is not what a verifier trusts. |

The caller is whoever the mutual TLS handshake proves. Nothing in a header or
body names the caller, and any header that claims an identity is dropped. A
caller the catalog does not list gets `route_forbidden` before its body is read.

A caller the catalog does list has an allowance on the routes that mint
(`admission`). It is charged one request each time it asks, to the SPIFFE ID
and pod of its certificate, before its body is read. A request that is then
refused for another reason stays charged. A request over the allowance gets
`rate_limited` with the seconds to wait and mints nothing. The health and keys
routes mint nothing and are not charged, so a verifier is not cut off from the
keys because it asked for too many tokens.

A forwarding gateway may name the agent it exchanges for in the body (`actor`:
the SPIFFE ID, the pod and the agent's certificate chain, leaf first). The name
is a claim to be matched and never the identity: the service checks the chain
against its own trust bundle for exactly that identity and pod, and holds the
result as a forwarded actor, which is a different type from the connection's
peer. Only a registered forwarding gateway may send one. Any other caller that
names an actor is refused, with `route_forbidden` when the chain is good and
`unauthenticated` when it is not, and is never served as itself. The chain must
hold every certificate from the agent's leaf up to a root of the
bundle, so a deployment whose SPIRE server signs through an intermediate that
the bundle does not hold has to send the intermediate too
([TD17](../kernel/known-limits.md#tatarus-tokend)).

## When it refuses

A refusal is a JSON object with a fixed set of members and no free text:
`reason`, `stage`, `trace_id`, `retry_after_secs` and `operation_id`. The
reason says where to look.

| Reason | Status | Look at |
| --- | --- | --- |
| `route_forbidden` | 403 | The caller's SPIFFE ID against the signed catalog, and the route against its role |
| `stale_freshness` | 503 | The Revocation service and the stream to it. Nothing is minted until a heartbeat for the verified head has arrived and it is under 5 seconds old. `GET /v1/token/health` answers the same refusal. |
| `record_unavailable` | 503 | The Receipt WAL quorum, the node key, and the time the log was given. The token is withheld when its record is not acknowledged within the request's deadline. A root's tree and a renewal are withdrawn, so the caller may ask again at once. An exchange has charged its tree and stays charged, and its operation is marked as minted ([TD8](../kernel/known-limits.md#tatarus-tokend)). The `detail` on the log line says which. |
| `rate_limited` | 429 | The caller has spent its allowance for asking for mints (`admission`). `retry_after_secs`, and the `Retry-After` header, say when it holds a request again, 60 at most. The `detail` on the log line says which allowance. One caller that keeps seeing it is asking faster than the deployment planned for it, or is not the workload it should be. |
| `overloaded` | 429 | The request waited for the service past its deadline and was shed before anything was minted. The service is busy, typically replacing its working key ([TD14](../kernel/known-limits.md#tatarus-tokend)); the caller may ask again after `retry_after_secs`. The same answer is given when the table of callers is full and the caller is not in it, which the `detail` on the log line says ([TD2](../kernel/known-limits.md#tatarus-tokend)). |
| `evaluation_key_custody` | 403 | A mint record that carries an approval cannot be signed under software key custody ([TD4](../kernel/known-limits.md#tatarus-tokend)). |
| `proof_required` | 401 | Check for a missing, invalid or reused proof, its certificate chain and whether `replay` is `"none"`. |
| `dependency_unavailable` | 503 | For federated roots or forwarded proofs check the [nonce writer](token-proof-replay.md) and synchronous replication. |
| `unauthenticated` | 401 | A forwarded actor's chain does not verify for the identity and pod the gateway named: another certificate, an expired one, another trust domain, or a leaf sent without the intermediate that signed it ([TD17](../kernel/known-limits.md#tatarus-tokend)) |
| `revoked` | 401 | A subject, tree, workload, pod, backend or tool is on the revocation list |
| `policy_error` | 403 | The call has no durable dispatch intent, or the intent does not match the request. Approved writes require an independently held ticket (from an embedded host or the opt-in [`approval_desk`](#hosted-approval-desk-opt-in) listener; [TD5](../kernel/known-limits.md#tatarus-tokend)). |
| `unsupported_operation` | 403 | A federated root with no provider configured, or an operation-bound token that is renewed |

## Security considerations

- The process holds the issuer key and the node's audit key. Run it as an
  account that owns nothing else, with the key store and node key readable by
  that account alone. The loaders refuse a file another account can write, and
  a node key another account can read ([Prerequisites](#prerequisites)).
- The token listener and the hosted Approval Desk accept only TLS 1.3 clients
  whose certificate carries a SPIFFE ID of the process's own trust domain and a
  pod UID. Restrict each port with a network policy as well: the allowlist
  decides who is served, and the policy decides who can open a connection.
- A restart loses live trees and their local budgets. Signed cumulative
  limits require [shared reservations](#cumulative-limits). On
  `token service listening`, verify the original writer before resuming and
  follow [Start a new tree after a restart](#start-a-new-tree-after-a-restart).
- The allowances limit one workload, so that a compromised or faulty caller
  cannot take the service from the others or open trees without end. They are
  kept in memory, per pod and by this process alone, and a gateway's is shared
  by the agents behind it: limit each agent at the gateway as well, and alert
  on `rate_limited` ([TD2](../kernel/known-limits.md#tatarus-tokend)).
- Run one replica. The state is not shared, and `"single_replica_memory"`
  protects against replayed proofs on one replica only.
- Roll the Revocation service and this process out together: the process reads
  a kill that names a tool as `<backend>/<tool>`. The authority refuses a new
  kill that is not spelled as its kind. An entry this process cannot read,
  from a journal written before that rule, makes it refuse every mint until
  the journal is replaced ([TD10](../kernel/known-limits.md#tatarus-tokend)).
- The catalog version only moves forward. To roll back, sign the earlier
  content as a new, higher version.

## Cumulative limits

A signed backend with any `cumulative_limits` requires `replay.postgres`.
Both configuration checks reject other modes. The listener opens only
after the writer verifies the additional function and its privileges.
An embedded endpoint without a writer also refuses limited exchanges.

1. Stop limited routes and drain outstanding calls. Preserve the history
   when migrating. For a legacy memory-only installation, wait out the
   longest applicable spending window after the last possible spend.
   Carry forward outstanding operation identities or let their intents
   expire before enabling a new writer.
2. Use one fenced home database per tenant across all callers and clusters.
   Use the [proof writer setup](token-proof-replay.md) and install
   [cumulative.sql](../../crates/tatarus-exchange-proof/sql/cumulative.sql)
   after `replay.sql` as the migration owner. Keep the signed policy uniform.
   Give the restricted writer just this additional grant.

   ```sql
   GRANT EXECUTE ON FUNCTION tatarus_proof.reserve_mint(
       bytea,bytea,bytea,bytea,numeric,numeric,bigint,bigint
   ) TO proof_writer;
   ```

3. Verify a limited call and an over-limit refusal using distinct recorded
   intents. Monitor policy denials, dependency and receipt failures, replica
   lag, clock health, table growth and writer deadlines. Keep a single
   service instance while trees, sessions and call budgets remain local.

For both direct and proven forwarded exchanges, the service validates the
intent and canonical bytes and prepares a signed token locally. It commits
the operation and token digests with the amount and both counter keys in
one PostgreSQL row. Each key includes the namespace, backend, tool and
holder type. The database timestamps the charge after acquiring both
transaction locks. It checks the user and agent windows separately.
A charge at the exact ceiling fits. Exceeding either total returns 429
(`budget_exhausted`). A duplicate operation within budget returns 403
(`policy_denied`). A definite database refusal releases only this mint's
provisional local totals. Its one-use operation and tree debit stay spent.
The service waits for synchronous commit and then a separate Receipt WAL
acknowledgement before releasing the token. If an intent conflict arrives
during either wait, the service withholds the token and keeps any committed
charge.

An uncertain commit or failed receipt returns 503. A committed charge
continues to count through its window, including after a restart. The
database retains operation identities and currently gives no early credit
for a rejected downstream call. The local tree charge can also survive a
database denial. Reconcile the operation with the WAL before any retry.
Never retry an uncertain business action under a new operation ID without
first resolving its outcome. For rollback, close limited routes and retain
the table and WAL. An old binary cannot enforce the shared totals.

With `intent_feed.all_replicas` enabled, each signed outcome needs its own
quorum. The initial dispatch, resend and status lookup are separate records.
An inconclusive resend keeps the local reservation charged. A status lookup
can settle it once both the original unknown outcome and the lookup result
have enough matching copies, in either delivery order. Conflicting reports
before settlement keep the charge in place. The hosted feed grants writer
access only, so it cannot accept a person's decision as a resolution.
Releasing a local reservation leaves the shared database charge intact.

### Recover a limited writer

Drain affected routes. Establish that the candidate has replayed the last
acknowledged commit and fence the old primary before promotion. Preserve
the proof nonces, federation keys, collection watermark and every
`limited_mint` row together. If any of those histories is uncertain, keep
the routes closed and reconcile the database and Receipt WAL. Restoring a
prior snapshot alone could reopen a spent operation.

Restore synchronous replication from the promoted timeline. Check the
pinned writer address and workload identity. A stale endpoint pointing at
a physical standby must refuse writer connections. Validate a prior refusal
and a new authorized canary before resuming traffic. Monitor replication lag,
dependency refusals, duplicate operations and receipt failures. Rebuild
former primaries from the verified timeline before rejoining them.

Run this disposable loopback test as a non-root user with PostgreSQL 17.12
server and client binaries on PATH.

```sh
cargo test --locked -p tatarus-tokend --lib -- --ignored --exact replay::replicated::postgres_nonce_survives_writer_restart_and_refuses_lost_session
```

Run the drill separately from compiler and other CPU-intensive workloads.
The production deadline remains 50 ms, including synchronous replication.
A throttled worker can miss it even on loopback. Record any unavailable
response under load as an availability failure and inspect scheduling and
standby lag before making a capacity claim. The fixture allows up to four
attempts at read-only connection setup on deadline expiry. It never retries
a potentially successful transaction to get a passing result.

Expect one passing case. It stops and fences the original primary, promotes
its physical standby and starts a replacement standby at the former writer
address. A signed federated credential ID cannot open another root after
promotion. The mTLS exchange route still counts 80 of 100 units, including
two withheld responses. A 21-unit exchange fails and a fresh 20-unit exchange
succeeds. The fixture then pauses standby replay for a separate reservation.
The client gets an unavailable result. After replay resumes, both servers
show one debit, a retry is refused and both spending limits reflect it.
The fixture compares the full reservation and nonce state on both servers.
It uses local signing keys and a test mint log. It does not exercise
a live provider, replicated Receipt WAL or the three-zone deployment gate.

## Pod binding journal

An agent registered with `per_txn_pod` or `single_user` state isolation has each
of its pods held for one delegation tree or one person, because the pod may
still hold that tree's or that person's state. The process writes each binding
to `state_dir/pod-bindings` and waits for the disk before it releases the token
that rests on it. When it starts, it reads the journal before it serves, so a
pod that was held before a restart is still held after it.

- **Keep it.** Back the directory up with the rest of `state_dir` and restore it
  before starting on a new disk. Do not delete it to get a process to start: an
  empty journal is every pod unbound, and the next root mint can put a second
  person on a pod that still holds the first one's state.
- **A start that fails on it.** `open the pod binding journal under state_dir`
  means the directory is open in another process, is readable or writable by
  someone else, is damaged before its last record, or holds a record this
  version does not read. Fix the cause or restore the backup.
- **A write that fails, or takes more than 5 seconds.** The request is refused
  `503 record_unavailable`, what it minted is withdrawn, and the process refuses every later mint and reports
  `503 record_unavailable` on `/v1/token/health` until it is restarted on a disk
  it can write. Its memory may hold a binding the disk does not, and no token
  may rest on that.
- **A pod refused as bound that holds nothing.** A binding is released only
  when the root that made it is withdrawn. A request that failed after its
  pod was bound, or a process that died between the write and the reply,
  leaves the pod bound, and a restart no longer clears it. Replace the pod.
  There is no command that releases one binding (known limit TD18).

The limits are [TD18](../kernel/known-limits.md#tatarus-tokend).

## Start a new tree after a restart

1. Start one Token Service with its retained state directory and original
   [reservation writer](#cumulative-limits). Wait for successful token health and
   [refresh the processor and connector's working certificates](../../deploy/helm/tatarusgate/README.md#refresh-working-certificates)
   before sending work. The service issues a new signing key at startup.
2. If an earlier dispatch has an unknown outcome, reconcile its operation ID with
   the receipt log and the resource before authorizing another attempt.
3. Replace a pod bound to the earlier tree with a new pod UID. A pod bound
   to a single subject may serve that same subject again under compatible
   isolation rules. Both restrictions survive a catalog change to
   `per_request` or `shared_mutable`. Keep the binding journal.
4. Obtain fresh authorization for the work. An authorized edge on the
   direct-root route verifies the workload or user session and submits a new
   root request. Rust edges can call `TokenServiceClient::mint_root` with the
   expected audience URI and a deadline. A deployment with signed federation
   routes requires a freshly verified credential on the
   [federated root route](configure-federated-roots.md).
5. Use the new tree ID for later exchanges and obtain the grants and approvals
   the new call requires. The replacement tree has a fresh local budget.
   Shared cumulative reservations continue to count through their spending window.

The loopback test `fresh_authorization_restores_exchange_on_a_replacement_pod`
keeps the issuer roots, key manager and catalog across restart. It checks the
old token's refusal and a successful exchange under the newly authorized tree.

## Revocation recovery

Both `tatarus-tokend` and `tatarus-extproc-server` retain the authority cluster
digest and highest verified revocation sequence and hash in their existing
version guards. The Token Service uses its catalog file and the processing
server uses its Registry file. Give each instance its own protected, durable
state directory on encrypted storage. Keep the original state across restarts.
The checkpoint stores no subject names or credentials. It does not reconstruct
the kill set by itself.

1. Drain one instance at a time. Preserve its version files, verify the current
   authority journal against an independent trusted copy, and check the stream
   name and pinned keys. On first upgrade the prior binary has no retained
   head. Establish the initial head only from a trusted, current authority.
2. Start the instance. It replays signed entries from zero. A shorter history or
   a different entry at the retained sequence cannot restore freshness. A matching
   replay still needs a new signed heartbeat. Check the loaded sequence against
   the authority, verify that the killed subject stays denied, then restore traffic.
3. Monitor refused mints, stream reconnects, unverified freshness, checkpoint write
   errors and storage sync latency. New kills require a synced version file before
   advancing the visible cursor. A disk failure stops acceptance until restart.
   Repair storage, reconcile the retained file and authority journal, then restart.
   Never delete the version state to clear a refusal.

If an upgrade fails, drain the node and recover forward with a checkpoint-aware
binary. An older binary cannot enforce or advance this record. Deleting the entire
volume, restoring it together with a stale authority, or a writer able to replace
trusted files is outside this local guard. Quarantine those instances until an
independent current head can be verified. Live trees and their call budgets
remain in memory. [Cumulative limits](#cumulative-limits) use separate
PostgreSQL reservations. This checkpoint does not establish database failover
or a deployment gate.
