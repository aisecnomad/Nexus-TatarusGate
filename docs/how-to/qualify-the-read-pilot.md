# Rehearse a first-party read and one reversible annotation

This draft integrates the real Token Service exchange. References to the
older `NoExchange` adapter in the base release and evidence documents
describe the parent revision. No acceptance state changes here.

This is a loopback integration check. The client, processing server, token
endpoint and connector use ephemeral test identities. Stock Envoy terminates
the workload connection and presents the processing server's identity to the
connector. Treat those two processes as one trust boundary. Keep the key
unavailable to workloads. No live tenant, production key or external store
is needed.

Use the executable and SHA-256 in `examples/envoy-baseline/main.go` on
Linux, as in the Envoy wire workflow. The test checks the bytes before
running the private copy. From the repository root run

```sh
export TATARUS_ENVOY_BIN=/absolute/path/to/envoy-linux-amd64
cargo test --locked -p tatarus-extproc-server --test deployment_path --test token_exchange --test inputs
cargo test --locked -p tatarus-extproc --test wal_intent -p tatarus-tokend --test extproc_exchange
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --ignored --exact live::one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --ignored --exact live::devcontainer_relay_through_stock_envoy_with_mint_quorum_outage
```

Require a pass from each stock Envoy case. Check each observation separately.

| Request | Required observation |
| --- | --- |
| Authorised read | HTTP 200 with the requested record. One backend read. The signed intent matches the canonical request digest, transaction and audience. Its operation has one committed outcome. |
| Same read, changed description, missing tool or duplicate name | HTTP 403. No new intent, mint or record lookup. |
| Partial list, wrong response ID or inventory outage | HTTP 503. No new intent, mint or record lookup. |
| Changed note using the original task | HTTP 403 before mint. No backend mutation. |
| Authorized annotation without intent quorum | HTTP 503. No additional mint or mutation. |
| Connector provisioned with a different signed task | HTTP 403 after exchange. No mutation. |
| Authorized annotation followed by an identical retry | Two HTTP 200 responses. Only the second reports replay. The independent backend journal has one note for the exact record and key. |
| Operator retraction | The journal retains a retraction. The record has no active note. |
| Devcontainer relay reads an unassigned record | HTTP 403 before another WAL append, mint or backend read. |
| Relay read with intent quorum available and mint quorum unavailable | HTTP 503, no further backend read, one new intent closed as `NotSent`. Verify the five signed relay events for the three calls. |
| Signed annotation with missing, expired or wrong-release reversal evidence in the gRPC suite | HTTP 403, no mint and a `NotSent` outcome even with current backend commitments. Restoring the reviewed evidence permits the same call. |
| Same read without intent quorum | HTTP 503. No further mint or backend invocation. |
| Quorum restored, exchange unavailable | HTTP 503. A new intent closes as `NotSent`. The backend read count stays at one. |
| Team-permitted write with current signed commitments in the gRPC suite | No mint. Exactly one matching intent and `NotSent` outcome. |
| Same write after removing the signed commitment | HTTP 403. No further WAL append or mint. An ordinary read still succeeds. |
| Quarantined backend or `tools/list` | HTTP 403. No intent or exchange. |

The processor checks the authenticated route and exact tool against the
signed Registry before policy and again before intent. A missing profile
means `highest`. A `standard` route cannot carry irreversible effects.
Investigate `tool_unavailable` at gate 4 against the signed route, review
deadline and per-tool version enforcement. The only write exception is
the signed task described below. A signed commitment alone never enables
a write.

The processor derives policy arguments from the prepared message and
compares them to the authenticated call. Only a quorum acknowledgement
makes the matching exchange available. A second consumer, a changed
subject or digest, or an attempt before that acknowledgement must leave
the mint count unchanged.

## Connector inventory

The processor makes one additional mutual TLS POST to `/mcp` per admitted
tool call. Permit this from the gateway identity to the signed backend
address only. The backend must present the signed SPIFFE ID and serve
a sessionless `2026-07-28` `tools/list` request without a delegated token.
The pilot accepts a single complete JSON result containing only `tools`.
It never forwards caller credentials, a session or tool arguments on this
probe. Client discovery remains disabled. Keep the connector and Envoy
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

Provide `--annotation-task DIR` separately to the processor and connector
at startup. The CLI defaults to a read-only pilot. Applications embedding
the connector must explicitly select `with_annotation_task` to use this
policy. Protect each directory from changes by workloads, service accounts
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
A mismatched connector may consume a minted credential without writing.
The exchange uses ordinary delegated tokens, so never expose this scope
to an endpoint without the task check.

## Upgrade and recovery

1. Drain pilot traffic. Pin the new tool definitions from the connector.
   Their input schemas use the gateway's supported subset. The connector
   still parses typed identifiers before calling the backend. Re-sign the
   Registry and bundles at higher versions with the exact shipped floor.
   Start with read scope alone. Enable the task only after checking both verifiers.
2. Preserve the per-instance Registry version file and follow the [revocation recovery procedure](run-the-token-service.md#revocation-recovery). Start the signed inputs, revocation and WAL services, then the Token
   Service, connector, processor and proxy. Require fresh revocation state,
   a healthy exchange and WAL quorum before admitting a canary read.
3. Compare the intent and outcome by operation ID. Correlate a plain
   read mint by transaction and audience. Alert on missing outcomes,
   increased `NotSent`, refusal rates or unexpected service restarts.
   After an ambiguous result, reconcile before retry. A retry is a new
   request and may spend another call. Retry an annotation only with its
   identical key and body, against the original backend with intact state.
   Remove both task options and withdraw write scope to disable annotations.
4. On mismatch, stop traffic, drain the services and restore a compatible
   build with newly signed, higher-version inputs. Preserve replay data,
   guards and journals. Recheck the canary before reopening.

The stock Envoy test signs mint, intent and outcome records and requires
disk append before acknowledgement. It waits for outstanding replicas to
finish before closing and reopening the local WAL stores, then checks every
acknowledged digest against a quorum. Replica
transport and failure injection are in process. The backend journal is in
memory. Keep traffic stopped if its state is lost. The rehearsal does not
establish cross-restart business idempotency, live task issuance, budget
recovery, a multi-zone quorum or independent deployment qualification.

The pilot uses the Token Service’s `WalMintLog`. Three local replica stores
verify the signed records and sync them before acknowledgement. The
exchange test closes and reopens the stores and checks the three record
digests on each. The connector independently verifies the token. Match
its token ID and scope to the signed mint and the caller, subject, tree
and audience to the intent. A default read has no operation binding
under [ADR 0006](../adr/0006-delegation-tokens-at-a-gateway.md). Do not infer one from those
shared fields or treat them as fresh proof of possession.

The replica transport and backend are local fixtures. They do not test
zone failure or independent backend durability. The relay case enters
at the host handler. See the [workbench checks](../../deploy/devcontainer/README.md)
for separate socket and Docker tests. The file loader’s floor check runs
separately. The relay accepts reads only. The separate annotation exercise above
covers one reversible operation. Independent receipt reconciliation and
deployment gates remain open.
