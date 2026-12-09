# Agentgateway hook gaps — historical note

**Status:** Historical. The thin fork of `agentgateway` this document planned patches for was retired by [ADR 0027](adr/0027-retire-the-agentgateway-fork.md) (ledger item CR-12) on 2026-12-09.
**Replacement:** unmodified Envoy 1.40+ with `ext_authz` + `ext_proc` over `tatarus-pep` (ledger item CR-11; `crates/tatarus-envoy`, `crates/tatarus-dataplane-diff`, `.github/workflows/envoy-wire-baseline.yml`).

This document used to describe how to rehearse the fork (`tools/ci/agentgateway/rehearse.sh`, `tools/ci/agentgateway.lock`, `tools/ci/agentgateway/compatibility.patch`) and the binary-distribution licence gate on its dependency graph. Those paths and the `fork` job in Verified CI are deleted; [ADR 0026](adr/0026-phase2-fork-retention.md) carries the history and an amendment pointing to ADR 0027. The compatibility patch that was carried spent 19 of 20 budgeted paths on licence shims and MCP-stream fixes and closed none of the five gaps below.

## The five hook gaps, kept as CR-11 acceptance requirements

These were the enforcement gaps the fork never closed. They are unchanged in substance and are the requirements the Envoy `ext_proc` path must meet before the gateway row of the conformance matrix passes.

### Gap 1: Mutation re-serialization (byte-exact)

A mutation returned by the Engine must reach the upstream as the exact bytes the Engine authorized. The processing server computes a digest of the mutated body it returns, and the forwarded body is checked against that digest before it leaves; a mismatch is a deny with a receipt. On Envoy this is the `ext_proc` body response plus a buffered or full-duplex body mode, so the proxy forwards what the server set and nothing else.

### Gap 2: Consistent denial mapping

The proxy must preserve the Engine's refusal reason and distinguish an unavailable dependency from a completed refusal. Each failure stops forwarding.

| Condition | HTTP response |
| --- | --- |
| Missing, invalid or revoked access token | 401 with a Bearer challenge that points to the protected resource metadata |
| Policy or inspection refusal | 403 with a fixed reason and trace ID |
| Dependency unavailable or late, or required freshness expired | 503 with `Retry-After` |
| State-changing request sent and outcome unknown | 504 with `outcome_unknown` and the operation ID. Omit `Retry-After` and do not automatically resubmit. |

Map the typed outcome once at the HTTP and JSON-RPC boundary. The application error-code assignment is open under C-3. Preserve the distinct reasons when the protocol wraps them. On Envoy both filters fail closed, so a filter failure is the 503 row, never a forward. [Status and error codes](spec/architecture.md) · [Open question C-3](spec/open-questions.md)

### Gap 3: Non-terminal MCP messages

The response hook must see the full message stream, not only terminal responses: error payloads, notifications, and server-to-client sampling and elicitation requests. Server-to-client requests are new authorization events, or must be pre-authorized. On Envoy the processing server sees every response body chunk in buffered or full-duplex mode and must mediate each JSON-RPC message in an SSE or streamable-HTTP response.

### Gap 4: Route-level ext_proc ordering

The Engine must authorize the bytes that are ultimately sent, after any LLM provider translation, never bytes that a later stage rewrites. On Envoy no translation happens in the proxy; the processing server is the last writer of the body, and the ordering invariant is that no filter after `ext_proc` on a governed route modifies the body or the Authorization header.

### Gap 5: Peer credential on the Unix socket

Where the proxy reaches the Engine over a Unix socket, the connection is verified with `SO_PEERCRED` (or equivalent) against the expected Engine UID/GID and rejected otherwise. On Envoy this applies to the `ext_authz` and `ext_proc` gRPC servers' connection to the Engine; the servers are this repository's code (`tatarus-envoy` over `tatarus-net`), so the check is implemented here, not patched into a proxy.

## Review

The gap descriptions were reviewed on the ledger under the fork plan. Their mapping onto the Envoy path is CR-11's to confirm; comments go to the ledger against CR-11.
