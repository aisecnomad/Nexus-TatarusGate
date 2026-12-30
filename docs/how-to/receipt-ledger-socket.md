# Connect the receipt spool to a local Audit Ledger receiver

The standalone processor uses an authenticated Unix socket when
`--security-adapters` enables receipt recording. The deployment supplies the
receiver. It can be the ledger itself or a local relay that waits for the
ledger's durable acknowledgement. The repository includes the client and a
protocol test peer. The test peer cannot store or verify a ledger.

The [Helm chart](../../deploy/helm/tatarusgate/README.md#local-opa-and-receipt-ledger-peers)
can mount an operator-supplied receiver in the processor Pod. For that chart,
use `/run/tatarus-ledger/ledger/receiver.sock` and UID `10019` in the adapter
configuration. Its separate state and witness PVC mounts are placement only:
the receiver must verify enrolled stream keys and signed roots, hold its
checkpoint signing key under separate custody, and compare each restart
against a monotonic head retained outside both PVC rollback domains. The
repository does not supply that receiver or evidence of its durability.

## Provision the receiver

1. Enrol the processor's Ed25519 audit key and bind its SPIFFE ID and pod UID
   to the correct ledger stream. Restrict access to the socket directory and
   dedicate one OS account to the receiver. Configure the receiver to check
   the processor's kernel peer credentials and authorize that stream.
2. Add `ledger_socket` and `ledger_uid` to the existing `receipt_spool` object
   alongside `directory`, `capacity` and `sealing_key`. For example, use
   `"/run/tatarus/ledger/receiver.sock"` and `10020` if that is the receiver's
   absolute path and numeric effective UID in the processor's user namespace.
   Never grant an unrelated process access to that UID. A process running
   under it can acknowledge records and cause the spool to reclaim storage.
3. Mount the socket where the processor can connect to it. Keep the signing
   key and spool encryption key private to the processor. Use authenticated,
   encrypted transport for any further hop. Do not log request bodies.
4. Verify a complete receipt, checkpoint and flush through the receiver and
   compare the durable chain after a ledger restart. Repeat with a lost
   acknowledgement and confirm the same chain is recovered. The processor
   can start during a receiver outage. Check the ledger's recorded position
   before considering the deployment operational.

## Wire contract, version 1

The processor opens a separate HTTP/1.1 connection for each
`POST /v1/receipt-ledger`. It verifies the server UID with `SO_PEERCRED`
before sending application data. Both bodies are RFC 8785 canonical JSON
with `Content-Type: application/json` and no content encoding. Requests
are at most 3 MiB. Replies are at most 8 KiB. Each logical call has a
two-second deadline, including queueing, all chunks and reading the replies.

A request contains integer `version` equal to 1, a fresh 64-character
lowercase hexadecimal `nonce`, `operation`, `stream` and `entries`. The stream
is the serialized [NodeInstanceId](../../crates/tatarus-audit-ledger/src/chain.rs)
with `node_id` and, if bound, `pod_uid`. Each position has exactly two
unsigned counters, `receipts` and `checkpoints`, initially zero.

| Operation | Request | Receiver action before success |
| --- | --- | --- |
| `position` | Empty `entries`, omit `previous` | Read the verified, durably committed position for this stream. Report zero only for a known empty stream. |
| `deliver` | `previous` is the last confirmed position. `entries` contains 1 to 16 signed records in spool order. | Require the matching prior position, validate each entry and commit the entire returned prefix durably. |
| `close_flushed` | `previous` is the last confirmed position. Empty `entries`. | Check that the durable chain ends at that position and durably record a flushed close. Repeating the same close must be safe. |

Each entry is a single-member object, either `{"receipt":{"envelope":…}}`
or `{"checkpoint":{"envelope":…}}`. The envelope is the corresponding DSSE
object from the audit ledger crate. Verify enrolment, signature, stream,
sequence, receipt hash chain and checkpoint coverage before advancing any
counter. Each entry advances exactly its own counter by one. Protect the
receiver's ledger writes and position updates against concurrent writers
and process restarts.

Return HTTP 200 only when the operation succeeded. The JSON response must
contain exactly `version`, `operation`, `stream`, `request_sha256`, `durable`
and `position`. Echo the version, operation and stream. Compute
`request_sha256` over the exact request body bytes and use 64 lowercase
hexadecimal characters. Set `durable` to boolean `true`. Supply the exact
resulting position. A relay must wait for the ledger's commitment before
responding, even if the relay writes to its own disk.

On any unavailable or ambiguous outcome, return a server error. The
[spool](run-the-receipt-spool.md) asks for the durable position again after
an uncertain delivery. Never acknowledge an unavailable ledger as empty,
or acknowledge a mere enqueue as delivery. If the sender cannot obtain a
valid acknowledgement, it retains unconfirmed records. Prolonged outages
eventually trigger the spool's high-water admission controls.
