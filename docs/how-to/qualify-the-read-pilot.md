# Rehearse the first-party read and approved write

This is a loopback integration check. The client, processing server, token
endpoint and connector use ephemeral test identities. Stock Envoy terminates
the workload connection and presents the processing server's identity to the
connector. Treat those two processes as one trust boundary. Keep the key
unavailable to workloads. No live tenant, production key or external store
is needed.

The connector talks to a file-backed store through a peer-checked Unix
socket. After the write the harness shuts down the listener and reopens
the store. It checks the committed operation, retracts the note, then
reopens the store again to verify the retraction and original evidence.
The same user runs both sides on the test machine. For a disposable
environment, use the [isolated Docker pilot](../getting-started.md#isolated-docker-pilot).
See [read timings](measure-read-pilot.md) for the serial workload.

Use the executable and SHA-256 in `examples/envoy-baseline/main.go` on
Linux, as in the Envoy wire workflow. The test checks the bytes before
running the private copy. From the repository root, download into a new
private directory and check the repository's pinned digest before execution:

```sh
set -eu
umask 077
ENVOY_DIR="$(mktemp -d "$HOME/tatarus-envoy.XXXXXXXX")"
curl --fail --silent --show-error --location --proto '=https' \
  --proto-redir '=https' --max-time 120 \
  --output "$ENVOY_DIR/envoy-linux-amd64" \
  https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64
envoy_digest="$(sed -n 's/^[[:space:]]*envoySHA[[:space:]]*=[[:space:]]*"\([0-9a-f]\{64\}\)"$/\1/p' examples/envoy-baseline/main.go)"
test "${#envoy_digest}" -eq 64
printf '%s  %s\n' "$envoy_digest" "$ENVOY_DIR/envoy-linux-amd64" | sha256sum --check --strict
chmod 0500 "$ENVOY_DIR/envoy-linux-amd64"
export TATARUS_ENVOY_BIN="$ENVOY_DIR/envoy-linux-amd64"
```

Run the selected integration cases with that verified executable:

```sh
cargo test --locked -p tatarus-extproc-server --test deployment_path --test token_exchange --test inputs
cargo test --locked -p tatarus-extproc --test wal_intent -p tatarus-tokend --test extproc_exchange
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --ignored --exact live::concurrent_envoys_report_their_own_governed_listener
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --ignored --exact live::one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --ignored --exact approved::an_approved_write_through_stock_envoy_commits_once
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --ignored --exact approved::an_unrecorded_approved_write_through_stock_envoy_recovers_its_original_outcome
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --ignored --exact live::devcontainer_relay_through_stock_envoy_with_mint_quorum_outage
```

Require a pass from each stock Envoy case. Check each observation separately.

| Request | Required observation |
| --- | --- |
| Two Envoy instances run concurrently | Each reports its own governed listener. |
| Authorised read | HTTP 200 with the requested record. One backend read. The signed intent matches the canonical request digest, transaction and audience. Its operation has one committed outcome. |
| Same read, changed description, missing tool or duplicate name | HTTP 403. No new intent, mint or record lookup. |
| Partial list, wrong response ID or inventory outage | HTTP 503. No new intent, mint or record lookup. |
| Changed note using the original task | HTTP 403 before mint. No backend mutation. |
| Approved annotation without grant quorum | HTTP 503 before an intent, mint or mutation. |
| Approved annotation with a durable grant but no intent quorum | HTTP 503. Only the grant is durable. No approval use, mint or backend mutation. |
| WAL outage after the approved note commits | HTTP 200 with `x-tatarus-outcome-record` set to `unrecorded` and the matching operation ID in `x-tatarus-operation`. Reopening the writer's journal delivers the original signed outcome to a restored quorum. A repeat request cannot add a second note. |
| Connector provisioned with a different signed task | The connector refuses the exchanged operation. The gateway withholds the reply. No resource mutation. |
| Operator retraction | The journal retains a retraction. The record has no active note. |
| Devcontainer relay reads an unassigned record | HTTP 403 before another WAL append, mint or backend read. |
| Relay read with intent quorum available and mint quorum unavailable | HTTP 503, no further backend read, one new intent closed as `NotSent`. Verify the five signed relay events for the three calls. |
| Signed annotation with missing, expired or wrong-release reversal evidence in the gRPC suite | HTTP 403, no mint and a `NotSent` outcome even with current backend commitments. An approved call under a newly reviewed Registry succeeds. |
| Same read without intent quorum | HTTP 503. No further mint or backend invocation. |
| Quorum restored, exchange unavailable | HTTP 503. A new intent closes as `NotSent`. The backend read count stays at one. |
| Team-permitted write with no task grant or staged approval | Refusal before the intent or mint. |
| Same team-permitted write with the signed backend commitment removed | HTTP 403. No further log append or mint. An ordinary read still succeeds. |
| Approved additive write | One signed grant, matching intent, approval use and mint. The resource commits one note. An identical second call receives a client error and cannot add another note. |
| Unreadable reply after a write in the gRPC suite | The gateway records `Unknown`. The resource retains its original commit. |
| Quarantined backend | HTTP 403. No intent or exchange. |
| `initialize` or `tools/list` from an admitted agent | HTTP 200 from the gateway itself. No intent or exchange. The list is empty unless policy permits `tools/list`. |
| Legacy call with a session the gateway did not issue | HTTP 404. No intent or exchange. |

The processor checks the authenticated route and exact tool against the
signed Registry before policy and again before intent. A missing profile
means `highest`. A `standard` route cannot carry irreversible effects.
Investigate `tool_unavailable` at gate 4 against the signed route, review
deadline and per-tool version enforcement. The signed annotation test also requires a verified
owner grant, a separate ticket, an agent proof, a record relationship and a
preview enforced at commit. See the [Token Service setup](run-the-token-service.md#pilot-exchanges)
and [resource recovery guide](../../crates/tatarus-connector/README.md).

The processor derives policy arguments from the prepared message and
compares them to the authenticated call. Only a quorum acknowledgement
makes the matching exchange available. A second consumer, a changed
subject or digest, or an attempt before that acknowledgement must leave
the mint count unchanged.

## Measure the loopback read pilot

Set `TATARUS_ENVOY_BIN` as above and run this opt-in measurement on Linux.

```sh
cargo test --locked -p tatarus-extproc-server --test token_exchange -- \
  --ignored --exact --nocapture live::measure_buffered_read_response_times
```

Each of 20 independent trials starts a fresh Envoy and pilot. The caller
issues one warm-up and one timed read per condition, one at a time.
First it checks the returned record on each HTTP 200. Then the inventory
fixture returns HTTP 503 to the gateway, and the caller checks for HTTP 503 and
zero additional backend reads. Each trial emits a JSON line with its HTTP
statuses and elapsed nanoseconds from sending each prepared request through
receiving its complete body. Retain the complete test log, executable digests,
build profile, source revision and hardware details with each run.

The test uses ephemeral identities, in-process replica transport and a
file-backed store over a Unix socket. Timings cover the entire governed
loopback round trip. Keep these 20 trials separate from the
[100-pair serial workload](measure-read-pilot.md).
Measuring added latency on a deployment requires the [matched baseline and
outage runs](measure-route-latency.md).

## Connector inventory

The processor makes one additional mutual TLS POST to `/mcp` per admitted
tool call, and one for each client `tools/list`. Permit this from the gateway identity to the signed backend
address only. The backend must present the signed SPIFFE ID and serve
a sessionless `2026-07-28` `tools/list` request without a delegated token.
The pilot accepts one complete JSON result containing `tools`. It may also
include `resultType` set to `complete`, `ttlMs`, `cacheScope` and `_meta`.
A cursor or an unknown result member invalidates the inventory.
It never forwards caller credentials, a session or tool arguments on this
probe. A client's `tools/list` is answered by the gateway from this list and
the signed pins ([ADR 0033](../adr/0033-the-gateway-answers-discovery.md)).
Keep the connector and Envoy
upstream on the same reviewed release and identity. An inventory probe
cannot establish which process will serve the later call or constrain a
backend that misrepresents its implementation.

Reserve time for the new hop. With defaults, `--message-timeout-ms` must
exceed 1,600 ms (250 inventory, 1,000 intent, 250 exchange and 100 grace).
Keep the proxy and processor timeouts aligned. Before upgrading, check
the list endpoint with the gateway identity. Review latency, refusal rates
and the `MCP inventory unavailable` warning. For a missing, changed or
quarantined tool, compare the signed pin with the served release.
Restore the reviewed connector or obtain a new approval. Never fall back
to a stale list. A retry obtains a new list and checks current trust.

## Enroll the optional annotation task

For this disposable pilot, limit the caller and connector to a single
tenant and a single reviewed first-party backend. Keep the connector
behind its authenticated forwarding gateway. Use a dedicated
`records:write` scope containing only the idempotent `annotate_record`
operation, classified as additive and internal record. Require an
`idempotency_key` argument. Never map an irreversible action to this tool.

Record a distinct same-backend retraction as `undo_tool` in the signed
Registry. Reserve its scope for the operator. Keep it out of the agent's
grants and the connector's public MCP tools. Exercise both operations and
confirm the original record is restored. Bind the report digest, both
tool pins, the backend image digest and the review deadline in
`undo_evidence`. Pin the image repository too. Renew the evidence at every
release and review. The gateway requires a current match before exchange
even on a `highest` route with current backend commitments.

The processor and connector accept `--annotation-task DIR` at startup.
The processor can also load an exact owner or registered workflow grant.
The grant alone never releases a write. Staging the human ticket and agent
proof requires the trusted approval host. For an isolated engineering
process with both identities, follow the [single-process approval
pilot](../release-1a-approval-pilot.md). This opt-in mode requires a fresh
WebAuthn ceremony and stops at task or grant expiry. Keep the Helm
installation read-only.

The rehearsal embeds the processor, uses
`TokenServiceExchange::with_annotation` and configures an independent
connector with `Connector::with_annotation_task`. The three signatures
bind the exact request to this task. Its
[trusted approval host](service-approval-ceremony.md#embed-the-trusted-processor-approval-host)
drives the separate WebAuthn ceremony with a durable local authenticator
counter store. Its authenticated network adapters contact disposable
session and delivery server fixtures; they do not provide real provider
authentication or a standalone approval endpoint. Protect each directory from changes by workloads, service accounts
and task submitters. Commission three independent public SPKI DER keys
as `workflow.der`, `entitlement.der` and `sender.der`. Require a canonical
DSSE envelope `task.dsse` signed by all three over the canonical
`tatarus_token_service::annotation::AnnotationTask` with payload type
`application/vnd.tatarus.annotation-task.v1+json`. Never store private keys
or bearer values alongside the inputs.

The issuers must independently verify the business request, entitlement
and sender consent. The task pins tenant, audience, tool definition,
subject, transaction, actor, pod, parent token hash, gateway certificate
digest and canonical request hash including the RPC ID. Its maximum
lifetime is 60 seconds. The gateway checks these fields after the normal
gates. The connector independently checks the transaction, subject, actor,
audience, peer certificate and bytes against its own task before mutation.
Expiry, rotation or changing a single argument requires a fresh review.
A mismatched connector can consume a minted credential without writing.
The gateway records an unknown outcome until the resource confirms the result.
The connector verifies a signed operation and checks the approved preview
before committing. Use the [connector guide](../../crates/tatarus-connector/README.md)
to provision the trusted decision versions and persistent resource journal.

### Load an exact grant on the processor

On a single-host engineering deployment with `--security-adapters` and
`--annotation-task`, add the following options to the processor's
`serve` command. Provision the origin and RP ID from operator policy.

```sh
--annotation-authority /run/private/authority \
--approval-origin https://approve.example.org \
--approval-rp-id approve.example.org
```

The authority directory must be inaccessible to agents and other writers.
Provide these two direct regular files, owned by the processor account,
with mode 0600. Each must contain canonical JSON without a trailing newline
and fit in 65,536 bytes.

- `grant.json` contains a previously issued `SignedTaskGrant`. The issuer
  must have completed the owner ceremony with counter checks or the
  registered workflow and record provenance checks. Never import
  authenticator state or an approved ticket into this directory.
- `request.json` contains the exact buffered `tools/call` for
  `annotate_record`. Every argument must have one equality clause for
  this backend and tool. The loader refuses open, cumulative, duplicate,
  class-wide and unrelated clauses.

The processor matches the grant against the signed Registry, the three
independent authorizations, the exchange certificate and the exact request.
It derives the record check from the independently attested record and
rechecks expiry during evaluation. Keep the live relationship gate enabled.
There is no cumulative allowance in this profile. Multi-host accounting
and general task grants are outside its scope. A stale or mismatched input
stops startup. A restart requires current files. A change of Registry
invalidates the installed grant.

For the integration exercise run `cargo test --locked -p tatarus-extproc-server
--test token_exchange approved::`. The test uses private input files and
a separate human assertion with a test authenticator. The stock Envoy
exercise above also uses this admission path.

## Upgrade and recovery

1. Drain pilot traffic. Pin the new tool definitions from the connector.
   Their input schemas use the gateway's supported subset. The connector
   still parses typed identifiers before calling the backend. Re-sign the
   Registry and bundles at higher versions with the exact shipped floor.
   For a read canary, grant only the read scope and sign the tool into `read_only_tools`.
2. Preserve the per-instance Registry version file and follow the [revocation recovery procedure](run-the-token-service.md#revocation-recovery). Start the signed inputs, revocation and WAL services, then the Token
   Service, connector, processor and proxy. Require fresh revocation state,
   a healthy exchange and WAL quorum before admitting a canary read.
3. Join the intent, mint and outcome by operation ID. Confirm the final
   request digest and audience. For an approved write, also check the grant,
   approval use and the resource commitment. Resolve an unknown outcome
   against the original operation before retrying. Remove the task
   configuration and withdraw write scope to turn off annotations.
4. On mismatch, stop traffic, drain the services and restore a compatible
   build with newly signed, higher-version inputs. Preserve replay data,
   guards and journals. Recheck the canary before reopening.

The stock Envoy test signs mint, intent and outcome records and requires
disk append before acknowledgement. It waits for outstanding replicas to
finish before closing and reopening the local WAL stores, then checks every
acknowledged digest against a quorum. Replica transport and failure
injection are in process. After a committed or ambiguous write, the fixture
reopens its disk-backed store without a fresh seed and checks the original
commitment and journal entry. The stock Envoy pilot also verifies the
single visible note and its retraction. Keep traffic stopped if the backend journal is lost.

If an otherwise successful response reports an unrecorded outcome, keep
the operation ID. Do not repeat the action. Follow the
[signed outcome recovery procedure](recover-dispatch-outcomes.md).
The [rehearsal](../../crates/tatarus-extproc-server/tests/token_exchange/approved/recovery.rs)
evaluates reconciliation after the grace period, reopens the gateway's
journal under the same writer identity and retries the signed record.
Check its digest on each reopened replica. A second recovery pass must
send nothing. The locally verified receipt must then reconcile with the
recovered records. Removing any one of the six pieces of evidence must
identify the same operation. The test uses an in-memory ledger and
does not independently witness its checkpoints. Budget recovery, durable
deployed storage and a multi-zone quorum require separate observations.

The Token Service signs the operation ID, final request digest and
verified intent digest for each read and write. Compare the mint and
outcome to the same operation. On the write path, also join the grant,
approval-use record and exact resource commitment.

The replica transport and backend are local fixtures. They do not test
zone failure or independently operated backend durability. The relay case enters
at the host handler. See the [workbench checks](../../deploy/devcontainer/README.md)
for separate socket and Docker tests. The file loader’s floor check runs
separately. The relay accepts reads only. The separate annotation exercise above
covers one reversible operation. Live task issuance, recovery of the deployed
gateway and independent receipt reconciliation still need deployment runs.
