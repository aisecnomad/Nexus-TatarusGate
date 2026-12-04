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

The proxy must preserve the Engine's refusal reason and distinguish an unavailable dependency from a completed refusal. Each failure stops forwarding.

| Condition | HTTP response |
| --- | --- |
| Missing, invalid or revoked access token | 401 with a Bearer challenge that points to the protected resource metadata |
| Policy or inspection refusal | 403 with a fixed reason and trace ID |
| Dependency unavailable or late, or required freshness expired | 503 with `Retry-After` |
| State-changing request sent and outcome unknown | 504 with `outcome_unknown` and the operation ID. Omit `Retry-After` and do not automatically resubmit. |

Map the typed outcome once at the HTTP and JSON-RPC boundary. The application error-code assignment is open under C-3. Preserve the distinct reasons when the protocol wraps them. [Status and error codes](spec/architecture.md) · [Open question C-3](spec/open-questions.md)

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
