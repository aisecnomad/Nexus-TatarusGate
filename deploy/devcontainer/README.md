# Development workspace proxy

The Linux pilot exposes one buffered MCP `tools/call` through the stock Envoy
[read route](../../docs/how-to/qualify-the-read-pilot.md). The operator
pins one record per workspace. Every read still goes through the Engine,
including retries. Model traffic, arbitrary tools, writes and direct Internet
access are unavailable. Leave MODE-121 open until the model route and the
supported development environments have separate coverage.

## Run the disposable probe

Use a dedicated non-root account with local Docker Engine on Linux and a
reviewed Python 3 image already present by digest. The image must have
`python3` on its path and declare no volumes. The UID visible to the host
must match the relay account. Set `TATARUS_DEVCONTAINER_IMAGE` to the
image reference including its `@sha256:` digest. Only use the trusted
launcher from this checkout. Keep Docker access outside the container.

```sh
cargo test --locked -p tatarus-extproc-server --test devproxy
cargo test --locked -p tatarus-extproc-server --test devproxy \
  -- --ignored --exact isolated_workbench_read_reaches_the_engine
```

The second test runs a call from an ephemeral container. It checks the
network interfaces, read-only root and writable workspace. The integration
fixture uses a real mutual TLS listener and Engine with a gRPC client playing
Envoy and a fixture exchange and backend. Expect one committed WAL outcome,
no exchange for an out-of-scope request or unavailable WAL, and a verified
local receipt chain.

Run the host handler through the pinned stock Envoy binary separately.
Set `TATARUS_ENVOY_BIN` as in the read pilot guide.

```sh
cargo test --locked -p tatarus-extproc-server --test token_exchange \
  -- --ignored --exact live::devcontainer_relay_through_stock_envoy_with_mint_quorum_outage
```

This run checks one backend read, a refused read of another record and
loss of mint quorum. Retain both sets of results. Neither run qualifies the
complete Docker-to-stock-Envoy deployment.

## Connect an approved workspace

1. Allocate a private host account, socket directory, inputs directory and
   journal per workspace. No agent may edit the launcher, image, parent
   directories, key material or journal. Processes running under the same
   host UID with access to the socket can request the same read.
2. Provision the following files in the inputs directory, all owner-only.
   Use the workload SVID and token enrolled for this run. Keep credentials
   out of the image, environment, command line and workspace.

   | File | Expected value |
   | --- | --- |
   | `agent.pem`, `agent.key`, `ca.pem` | Pod-bound workload certificate chain, private key and trust bundle |
   | `token` | Certificate-bound bearer token, without a trailing newline |
   | `record` | One authorised record ID of 1–64 ASCII letters, digits, dots, underscores or hyphens, without a trailing newline |
   | `audit.key`, `arguments.key` | Independent raw 32-byte local signing seed and argument HMAC key |

3. Run the host relay with the actual loopback listener and pinned Envoy
   SPIFFE identity. The route is fixed to `https://records.internal/mcp`.
   The relay opens its own MCP session with the gateway before the first
   read, so no session ID is provisioned.

   ```sh
   cargo build --locked -p tatarus-extproc-server --bin tatarus-devproxy
   target/debug/tatarus-devproxy --socket "$SOCKET" --inputs "$INPUTS" \
     --receipts "$JOURNAL" --envoy "$ENVOY_ADDRESS" --envoy-id "$ENVOY_ID"
   ```

4. Run `deploy/devcontainer/run.sh "$IMAGE" "$SOCKET"` from the host, using
   an administrator-approved image by digest. To run a probe instead, pass
   `--probe` before the image and pipe one JSON-RPC request on stdin. The
   launcher mounts the socket read-only. It gives the workload a temporary
   workspace and uses [network isolation](https://docs.docker.com/engine/network/drivers/none/).
   Keep files needing persistence outside this disposable environment.

Inside the container, send an HTTP/1.1 POST to `/mcp` over
`/run/tatarus.sock`. Supply only `Host: localhost`, `Content-Type: application/json`
and the exact `Content-Length`. The body is at most 4 KiB. Use a nonnegative
integer RPC ID and the authorised record.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_record","arguments":{"record_id":"inv-2026-001"}}}
```

## Diagnose and recover

The read pilot returns empty errors. It discards upstream error bodies
and headers except for a single `Retry-After` delay in unsigned 32-bit
decimal seconds on a gateway 429 or 503. It never retries a read itself.

| Status | Observation and action |
| --- | --- |
| 403 | Check `request_refused` for a local refusal or `gateway_refused` for a gateway 4xx other than 429. Correct the request or permissions before retrying. |
| 429 | `gateway_throttled` means the read was refused at a limit. Respect the delay and check capacity or budget. |
| 503 | Check transport and dependencies for `gateway_unavailable`. Receipt failure also withholds the answer and can leave no terminal event. A gateway that no longer holds the relay's session, as after a restart, is reported the same way. The next read opens a new session. |
| 504 | `gateway_outcome_unknown` means the gateway reported an unknown result. Reconcile the call before another attempt. |

A `gateway_pending` receipt without a terminal entry for the same local
trace requires reconciliation against gateway records before a retry.
The relay never automatically replays a pending read after restart.
A local trace is independent of the Token Service transaction.

Stop the workspace, terminate the relay, and preserve the signed journal
before replacing the image, credentials or keys. Restart the workspace
after rebinding the socket. Reuse the same signing key for an existing
journal. A corrupt chain prevents startup. An independent copy of its head
is required to detect tail loss. This pilot verifies the present chain
only. Retain the journal and its independent checkpoint under operator
control and rotate before the 100,000-record limit. Reverting the launcher
requires stopping the workspace first. Never grant direct backend access
during recovery.
