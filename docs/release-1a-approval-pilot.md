# Rehearse one approved annotation on an isolated host

This [opt-in engineering pilot](../crates/tatarus-extproc-server/src/pilot.rs)
runs the processor and Token Service in one process so they can share
an approved ticket in memory. Rehearse one preview-bound, reversible
`annotate_record` call on a synthetic record. Keep the caller, Envoy,
connector and backend outside the approval process.

Only the enrolled user who owns the root can confirm this operation.
The pilot uses the supplemental `pilot::confirm-annotation` rule.
It cannot satisfy a Cedar policy hold, a group rule or a second-person
approval. Use a registered agent, one user subject and a non-platform
tenant with a current team policy.

**Keep this pilot out of the cluster chart.** The process can use both
the processor and Token Service identities. Anyone controlling its
account can influence both roles. Use a dedicated, isolated engineering
host with disposable identities. This exercise cannot establish
independent custody, production readiness or [Release 1a qualification](release-contract.md).
The ordinary processor, standalone Token Service and chart expose no
network route for importing a ticket.

## Prepare the host

Use a reviewed Linux checkout with the [pinned toolchain](getting-started.md).
Run a single instance under a dedicated unprivileged account. Keep the
supervisor under the same UID and exclude other processes from that
account. The supervisor must integrate a trusted signing application
and an authenticated caller. The repository does not supply a browser
UI, identity provider or notification service.

Before starting the pilot, prepare the following.

- Provision distinct processor listener, Token Service and Envoy client
  identities. Envoy must use the same client certificate at the connector
  that the processor uses for exchange. Keep the listener and Token
  Service private keys out of Envoy.
- Verify both services' signed inputs, the processor policy floor, the
  entry catalog, the enrolled approver and the
  [annotation and retraction commitments](how-to/qualify-the-read-pilot.md#enroll-the-optional-annotation-task).
  Bring up the Receipt WAL quorum, revocation authority and protected
  backend. Verify clock synchronization and fresh revocation state before
  admitting requests.
- Provision the processor's [security adapters](../crates/tatarus-extproc-server/src/deployment/security.rs)
  for OPA, live relationships, the receipt spool and Vault. Use a separate
  configuration for the signing session and delivery peers below.
- Keep the processor journal, Token Service state and backend state in
  separate private locations. Retain replay state, authenticator
  counters, spent approvals and receipt history across attempts.

**Check key custody before expecting a successful write.** An approval
on a mint makes its receipt subject to the high-impact signing rule,
even for an additive annotation. Evaluation custody produces
`evaluation_key_custody`. Stop there unless the required signing keys
and certified writer identities have been independently provisioned, or
the run is under the [test-environment profile](how-to/qualify-test-environment-1a.md)
with its custody setting on the processor, in `tokend.json`, on every WAL
replica and in the configuration of every reader. A replica without the
setting refuses these records. When that leaves no write quorum, the call
fails with `record_unavailable` after the approver has confirmed it. When a
quorum remains, the call succeeds and that replica lacks the records without
a warning. A reader without the setting lists them as unverified.
The [mint-log tests](../crates/tatarus-tokend/tests/mint_log.rs) exercise
this refusal.

## Configure the private pilot directory

Use an absolute path for the dedicated directory `DIR`, owned by the process
UID with mode `0700`. Use mode `0600` regular input files and a private local
filesystem with working exclusive locks and durable sync. Leave `DIR/approval.sock`
absent. Never overwrite a socket or probe it with a test connection.

| Path | What to provision |
| --- | --- |
| `DIR/tokend.json` | A complete [Token Service configuration](how-to/run-the-token-service.md#write-the-configuration) with the additional constraints below. |
| `DIR/adapters.json` | [ApprovalAdaptersConfig](../crates/tatarus-extproc-server/src/approval_host/adapters.rs) with separate authenticated signing-session and notice-delivery peers. |
| `DIR/counters/` | The existing [authenticator counter store](../crates/tatarus-extproc-server/src/approval_host/counters.rs). Enroll each reviewed WebAuthn credential before startup. |

For first enrollment, trusted provisioning code calls
`DurableCounters::create` in an existing private directory, then
`enroll` for each credential. Preserve the authenticator counter
advance from any owner grant ceremony before the separate annotation
approval. The pilot calls `open`. Investigate a
missing, unsafe, busy or damaged journal. Creating a replacement or
restoring an old counter value would lose replay protection.

### Token Service settings

1. Set `bind` to the exact numeric loopback address and nonzero port
   passed in `--token-service-address`. Give the processor a different
   loopback port. Both connections still require mutual TLS.
2. Use the same trust domain as the processor. The Token Service must
   trust the Registry's signing reviewers. The Registry must contain an
   active approver. Match the processor's issuer and exact trust-root
   SHA-256 digest. Verify the Token Service SPIFFE ID independently.
3. Choose an explicit `replay` store. For `"single_replica_memory"`,
   stop admissions and drain outstanding proofs before restarting.
   A restart forgets these nonces. Signed cumulative limits require
   [PostgreSQL replay storage](how-to/token-proof-replay.md).
4. Match `intent_feed.replica` to one entry in `receipt_wal.replicas`
   by host, port and SPIFFE identity. For multiple readers set
   `intent_feed.all_replicas` to true and match the feed's grants to the
   signed access document of every member. Match the write quorum when
   checking the observed copies of each intent and outcome. The processor node identity writes
   `dispatch_intent`. Enroll the separate Envoy client identity as a
   forwarding gateway in the signed entry catalog.

Use [check-config](how-to/run-the-token-service.md#check-the-configuration-before-startup)
for the ordinary service checks. The embedded startup path performs
additional pilot checks. Leave the loopback port free for that instance.
The standalone preflight refuses the [test-environment custody
setting](how-to/qualify-test-environment-1a.md). Only embedded pilot startup
can verify that configuration against the processor's Registry.

### Signing and notification settings

The following `adapters.json` illustrates the field names only. Replace
the example values with the independently reviewed tenant, isolated
HTTPS origin, exact relying-party host, peer endpoints and SPIFFE IDs.

```json
{
  "session": {
    "tenant": "finance",
    "origin": "https://approve.example.org",
    "rp_id": "approve.example.org",
    "max_session_ttl_ms": 300000,
    "peer": {
      "host": "session.example.org",
      "port": 8443,
      "identity": "spiffe://drill.example/ns/identity/sa/session",
      "timeout_ms": 500
    }
  },
  "notifier": {
    "host": "delivery.example.org",
    "port": 8443,
    "identity": "spiffe://drill.example/ns/delivery/sa/notifier",
    "timeout_ms": 500
  }
}
```

Use different peer identities. Verify the
[session and delivery protocols](how-to/service-approval-ceremony.md#connect-independent-session-and-notification-services)
before staging a task. The bridge must confirm the current authenticated
session for each action. The notifier must confirm delivery to the exact
recipient. Queuing a message is insufficient.

## Start one attempt

Build the processor and inspect its current options from the repository root.

```sh
cargo build --locked -p tatarus-extproc-server --bin tatarus-extproc-server
cargo run --locked -p tatarus-extproc-server --bin tatarus-extproc-server -- serve --help
```

Use the usual reviewed `serve` arguments for identities, signed inputs,
state, revocation, WAL and Envoy. Set the following options once in
that argument list. The processor still requires a staged, nonempty
array of working-certificate envelopes at startup. It then fetches
the current certificates over authenticated mutual TLS. This is a
fragment with example loopback ports.

Provision `$ACCOUNTING_DIR` as an owner-private persistent directory for this
processor. Follow the [accounting initialization and recovery procedure](how-to/persist-gateway-accounting.md):
the first launch adds `--initialize-accounting` to the complete serving argument
list below. Remove that flag after initialization; subsequent attempts resume the
same directory. Missing or corrupt established state requires recovery.

```sh
--engineering-approval-pilot "$DIR" \
--listen 127.0.0.1:9443 \
--token-service-address 127.0.0.1:8443 \
--working-certificates "$WORKING_CERTIFICATES" \
--refresh-working-certificates \
--security-adapters "$SECURITY_CONFIG" \
--accounting-dir "$ACCOUNTING_DIR" \
--envoy-client-certificate-chain "$SENDER_CHAIN" \
--envoy-client-private-key "$SENDER_KEY" \
--annotation-task "$TASK_DIR" \
--annotation-authority "$AUTHORITY_DIR" \
--approval-origin https://approve.example.org \
--approval-rp-id approve.example.org
```

Keep evaluation adapters disabled. Wait for the socket path without
connecting. The trusted supervisor can then request a root from the
embedded Token Service through an authorized edge. Keep the token in
memory. Use that exact root and sender identity for this attempt.

1. Obtain the current backend record through an authorized read.
   Write its canonical [Record](../crates/tatarus-connector/src/record.rs)
   bytes to `$AUTHORITY_DIR/preview.json`. Include exactly `id`, `body`
   and `notes`, with all visible notes in order. The digest is SHA-256
   of those canonical bytes, without extra whitespace or a trailing newline.
   Supply the record itself. The host computes the digest internally.
   Keep the complete preview and each display field within the
   [512-character limit](../crates/tatarus-approval/src/display.rs).
   Any truncation or sanitization stops the ceremony.
2. Stage `request.json` and `grant.json` in the same private directory.
   Use canonical JSON without a trailing newline. The exact buffered
   MCP request includes the RPC ID, record ID, note and idempotency key.
   The previously issued [signed grant](how-to/qualify-the-read-pilot.md#load-an-exact-grant-on-the-processor)
   must constrain every argument to its exact value for this tool and
   backend.
3. Stage `workflow.der`, `entitlement.der`, `sender.der` and `task.dsse`
   under `$TASK_DIR`. Provision the three independent public keys through
   trusted channels. All three authorities must sign the same canonical
   [annotation task](../crates/tatarus-token-service/src/annotation.rs).
   Bind the exact parent token hash, gateway certificate digest, request
   hash, caller, Pod UID and transaction. Provision the connector with its
   own verified copy using `--annotation-task`.

Publish all task and authority files atomically before sending the first
message. The task lasts at most 60 seconds. The 120-second ceremony
budget begins when the embedded service starts and includes input
preparation. The earliest applicable expiry wins. Prepare the supervisor,
issuer integrations and approver before starting.

## Complete the ceremony and check the outcome

The same-UID supervisor opens `DIR/approval.sock` once. Each
[message](../crates/tatarus-extproc-server/src/approval_host/supervisor/control.rs) is one
UTF-8 JSON object of at most 65,536 bytes followed by a single LF.
Keep these values out of shell history, command arguments, logs and
transcripts.

1. Send `origin`, `session` and `proof`. Forward the one actual browser
   Origin, the authenticated application's opaque session and the compact
   [agent exchange proof](../crates/tatarus-exchange-proof/src/lib.rs).
   The agent signs the exact connector resource URI, `POST`, body and
   presented token hashes, issue time and a fresh nonce. Never manufacture
   the Origin from configuration.
2. Read the signing page. At the pinned origin, show the exact `tool`,
   `backend`, `target`, `scopes` and all `arguments` including their
   provenance. Check `ticket_id`, `h` and `compare_code` against the
   independent notice. Compare `preview.summary` and `preview.digest`
   against the trusted record and require `preview.enforced_at_commit`
   to be true. Use the returned `challenge` and allowed `credentials`
   for WebAuthn. Disconnect to cancel on a mismatch or refusal.
3. Only after an affirmative decision, return `origin`, `session`,
   `credential_id`, `authenticator_data`, `client_data_json` and
   `signature`. Encode the final three as canonical, unpadded base64url
   of the original WebAuthn response bytes. Preserve the exact client
   data bytes.
4. Require `{"approved":true}`. This confirms ticket staging. The
   processor binds its listener **after** this message. Wait for
   `serving on`, verify readiness, then forward the original buffered
   call once through Envoy while the task and proof remain valid.

Join the grant, dispatch intent, approval use, mint, backend operation
and signed outcome by operation ID and matching request digest where
present. Verify one committed note and retain the authorized retraction
evidence. If a reply is lost or the outcome is uncertain, stop and
[recover the original outcome](how-to/recover-dispatch-outcomes.md)
against the backend journal before considering a new attempt. Never
change the idempotency key to retry an unresolved effect.

The pilot stops accepting connections when the earlier of the task and
grant expiry arrives. A `SIGHUP` also ends the pilot so the two services
cannot reload different Registry snapshots. For an earlier stop, drain
traffic and send `SIGTERM` or `SIGINT`. Both cancel a pending ceremony.
Wait for the processor and embedded service to stop. Inspect any
cut-off connections or undelivered receipts and reconcile them before
another run. The listener stays up after the call until shutdown.

After a refusal, disconnect or timeout, do not reconnect to the old
socket. Use a fresh `0700` pilot directory for another attempt, and move
(do not symlink or duplicate) the original verified counter store into
`counters/` inside it. Obtain fresh task authorization and a new human
decision.

## Check the implementation

```sh
cargo test --locked -p tatarus-tokend --test config_verify approval_pilot
cargo test --locked -p tatarus-tokend --test mint_log
cargo test --locked -p tatarus-extproc-server --lib supervisor::
cargo test --locked -p tatarus-extproc-server --test token_exchange approved::supervisor::
cargo test --locked -p tatarus-extproc-server --bin tatarus-extproc-server pilot::
cargo test --locked -p tatarus-extproc-server \
  --test approval_adapters --test approval_counters --test token_exchange
```

Run the separate [stock Envoy cases](how-to/qualify-the-read-pilot.md)
with the verified pinned binary. Record exactly which cases ran, the
source revision and sanitized results. Fixtures cannot establish live
provider authentication, independent delivery or release approval.
