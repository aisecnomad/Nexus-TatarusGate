# Connect the receipt spool to a local Audit Ledger receiver

The standalone processor uses an authenticated Unix socket when
`--security-adapters` enables receipt recording. The repository ships two
durable, `SO_PEERCRED`-authenticated receivers: `tatarusctl receipt-ledger`
(`serve`, `export`, and `verify`), wired automatically into the processor Pod
when the composite Helm chart sets `securityAdaptersConfig`, and the
[durable `audit-ledger` receiver](run-a-receipt-ledger.md) in
`tatarus-extproc-server` (selected via `securitySidecars.enabled=true`). A
deployment may also supply its own receiver or relay implementing the v1 wire
contract below; the protocol test peer remains a test fixture and cannot store
or verify a ledger.

## Run the shipped receiver (`tatarusctl receipt-ledger`)

1. When `securityAdaptersConfig` is set in the composite Helm chart, the
   processor Pod runs `receipt-ledger` under UID `10019` (shared GID `12001`),
   listening on `/run/receipt-ledger/private/ledger.sock` and writing its
   hash-chained durable journal (`ledger.v1.jsonl`, mode `0600`) to a dedicated
   `receipt-ledger-state` PVC that the processor container never mounts.
2. Point `receipt_spool.ledger_socket` to `/run/receipt-ledger/private/ledger.sock`
   and `receipt_spool.ledger_uid` to `10019` alongside `directory`, `capacity`
   and `sealing_key` in your `securityAdaptersConfig` file. Never grant an
   unrelated process access to UID `10019`: any process running under it can
   acknowledge records and cause the spool to reclaim storage.
3. For standalone operation outside Helm, start the receiver with pinned trust
   roots and enrolled node chain(s) (`SIGHUP` reloads chains live):

   ```sh
   tatarusctl receipt-ledger serve \
     --socket /run/receipt-ledger/private/ledger.sock \
     --processor-uid 10011 \
     --socket-group 12001 \
     --state-dir /var/lib/tatarus/receipt-ledger/private \
     --trust-roots /run/tatarus/config/trust-roots.json \
     --trust-roots-sha256 "<64-hex-sha256>" \
     --node-chain /run/tatarus/config/node-chain.json \
     --ledger-identity "spiffe://tatarus.example/ns/audit/sa/receipt-ledger"
   ```

4. To verify the durable journal and export a `ReceiptEvent` JSON array
   accepted directly by `tatarusctl reconcile-wal` for RC-9:

   ```sh
   tatarusctl receipt-ledger verify \
     --state-dir /var/lib/tatarus/receipt-ledger/private \
     --trust-roots /run/tatarus/config/trust-roots.json \
     --trust-roots-sha256 "<64-hex-sha256>" \
     --ledger-identity "spiffe://tatarus.example/ns/audit/sa/receipt-ledger"

   tatarusctl receipt-ledger export \
     --state-dir /var/lib/tatarus/receipt-ledger/private \
     --trust-roots /run/tatarus/config/trust-roots.json \
     --trust-roots-sha256 "<64-hex-sha256>" \
     --ledger-identity "spiffe://tatarus.example/ns/audit/sa/receipt-ledger" \
     --output /var/lib/audit/receipt-stream.json
   ```

   Keep the signing key and spool encryption key private to the processor. The
   receiver holds no `LedgerCheckpoint` private key (checkpoints are verified
   and stored as `PendingCountersignature` for external auditor countersigning).
   Verify a complete receipt, checkpoint and flush across a receiver restart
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
