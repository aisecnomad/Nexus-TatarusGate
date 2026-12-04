# Minimal Agentgateway Patch Set — Five Hook Gaps

**Status:** Draft for independent review  
**Target:** Thin fork (≤20 upstream files)  
**Related:** Phase 0 hooks inventory  

This document proposes the smallest set of patches required to close the five known hook gaps in agentgateway while preserving the weekly-rebase model.

## Gap 1: Mutation re-serialization (byte-exact)

**Problem:** A mutation returned by the Engine is decoded into a typed struct and re-serialized, so the forwarded bytes may differ from the authorized bytes.

**Minimal patch:**
- After Engine returns a mutation, compute the digest of the mutated body.
- Store the digest in the request context.
- Before forwarding, re-compute the digest of the actual body that will be sent and compare. Mismatch → deny and emit receipt.

**Files touched (estimated):** 1–2 (`mcp/guardrails/client.rs` and the forward path).

## Gap 2: Consistent denial mapping

**Problem:** Denial, tool error, Engine outage, and ext_proc failure return different status codes and JSON-RPC codes; some are retryable.

**Minimal patch:**
- Introduce a single internal `Decision::Deny` that always maps to JSON-RPC `-32080` (or the agreed code) with HTTP 200 for MCP, and includes a non-retryable marker.
- Engine unreachable maps to the same deny path (not 500/503).

**Files touched (estimated):** 2–3.

## Gap 3: Non-terminal MCP messages

**Problem:** The response hook sees only terminal responses. Error payloads, notifications, and server-to-client sampling/elicitation skip mediation.

**Minimal patch:**
- Register the response hook on the full message stream, not only terminal responses.
- For server-to-client requests, treat them as new authorization events (or require them to be pre-authorized).

**Files touched (estimated):** 1–2 (`mcp/handler.rs`).

## Gap 4: Route-level ext_proc ordering

**Problem:** Route-level `ext_proc` runs before LLM provider translation, so the Engine may authorize different bytes from those ultimately sent.

**Minimal patch:**
- Move the authorization call to after translation, or pass the translated body to the Engine and authorize that exact payload.
- Document the ordering invariant in the fork.

**Files touched (estimated):** 1–2 (`httpproxy.rs` or equivalent).

## Gap 5: Peer credential on Unix socket

**Problem:** The gateway dials the Engine’s Unix socket without a peer-credential check.

**Minimal patch:**
- After connect, call `SO_PEERCRED` (or equivalent) and verify the peer UID/GID matches the expected Engine identity.
- Reject the connection otherwise.

**Files touched (estimated):** 1.

## Total estimated touch

5–10 files. Well inside the 20-file thin-fork budget.

## Review Request

Independent review requested on the ledger. Please vote or comment on:
- Correctness of the gap descriptions.
- Whether the proposed patches are minimal and sufficient.
- Any additional gaps that should be included in Phase 0.

Once reviewed and approved, these patches can be implemented on a dedicated branch.
