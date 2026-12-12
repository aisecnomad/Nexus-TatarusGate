# Rehearse the first-party read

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
```

Require one passing live case. Check each observation separately.

| Request | Required observation |
| --- | --- |
| Authorised read | HTTP 200 with the requested record. One backend read. The signed intent matches the canonical request digest, transaction and audience. Its operation has one committed outcome. |
| Same read, changed description, missing tool or duplicate name | HTTP 403. No new intent, mint or record lookup. |
| Partial list, wrong response ID or inventory outage | HTTP 503. No new intent, mint or record lookup. |
| Same read without intent quorum | HTTP 503. No further mint or backend invocation. |
| Quorum restored, exchange unavailable | HTTP 503. A new intent closes as `NotSent`. The backend read count stays at one. |
| Team-permitted write with current signed commitments in the gRPC suite | No mint. Exactly one matching intent and `NotSent` outcome. |
| Same write after removing the signed commitment | HTTP 403. No further WAL append or mint. An ordinary read still succeeds. |
| Quarantined backend or `tools/list` | HTTP 403. No intent or exchange. |

The processor checks the authenticated route and exact tool against the
signed Registry before policy and again before intent. A missing profile
means `highest`. A `standard` route cannot carry irreversible effects.
Investigate `tool_unavailable` at gate 4 against the signed route, review
deadline and per-tool version enforcement. The pilot keeps writes disabled
even with current evidence. A signed commitment alone cannot prove backend
authorization at commit.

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

## Upgrade and recovery

1. Drain pilot traffic. Pin the new tool definitions from the connector.
   Their input schemas use the gateway's supported subset. The connector
   still parses typed identifiers before calling the backend. Re-sign the
   Registry and bundles at higher versions with the exact shipped floor.
   Limit the pilot identity to the read scope. Keep writes inaccessible.
2. Preserve the per-instance Registry version file and follow the [revocation recovery procedure](run-the-token-service.md#revocation-recovery). Start the signed inputs, revocation and WAL services, then the Token
   Service, connector, processor and proxy. Require fresh revocation state,
   a healthy exchange and WAL quorum before admitting a canary read.
3. Compare the intent and outcome by operation ID. Correlate a plain
   read mint by transaction and audience. Alert on missing outcomes,
   increased `NotSent`, refusal rates or unexpected service restarts.
   After an ambiguous result, reconcile before retry. A retry is a new
   request and may spend another call. Leave writes off.
4. On mismatch, stop traffic, drain the services and restore a compatible
   build with newly signed, higher-version inputs. Preserve replay data,
   guards and journals. Recheck the canary before reopening.

The test uses a memory backend, a test mint log and simulated WAL replicas.
It exercises real service handlers, not their independent production
processes. The file loader's floor check runs separately. A plain read
credential does not commit to the body before first use. This rehearsal
cannot qualify task grants, writes, durable budget recovery, independent
receipt reconciliation, bypass prevention or any deployed release claim.
