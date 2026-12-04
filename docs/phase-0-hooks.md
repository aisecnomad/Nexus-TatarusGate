# Phase 0: Agentgateway Thin-Fork Hook Inventory

**Status:** Draft for review  
**Owner:** Grok session (2026-12-04)  
**Target:** Top 0.1% security quality — fail-closed, byte-exact, measured  

This document inventories the hooks required for a thin fork of agentgateway to enforce TatarusGate gates 1–3 on the data plane. All hooks must preserve the weekly-rebase model (≤20 upstream files touched).

## Required Hooks (Gates 1–3)

| Hook Point | Purpose | Fail-Closed Behavior | Byte-Exact Requirement | Upstream Status (as of v1.8.x) |
|------------|---------|----------------------|------------------------|--------------------------------|
| Pre-route identity | Verify SPIFFE SVID, DPoP, typ=at+jwt, single-audience, cnf binding | Deny on any missing or mismatched proof | N/A (headers/metadata only) | Partial; missing several checks |
| Pre-forward authorization | Call Engine for decision; apply mutations only if authorized | 403 on a policy refusal. Unavailable Engine returns 503 with `Retry-After`. Both stop forwarding. | Forwarded body must be the exact authorized bytes after mutation | Route-level ext_proc runs before LLM translation (gap) |
| Response mediation | Inspect MCP/A2A responses, errors, server-to-client messages | Hold or deny if taint or policy requires | Response bytes verified against authorized intent | Terminal responses only (gap for notifications) |
| Stream reset / cancel | Ensure cancellation propagates with evidence | Log and revoke if mid-flight high-impact | N/A | Present but needs evidence binding |
| Peer credential | Unix socket or mTLS peer check for Engine | Refuse connection without verified peer | N/A | Missing SO_PEERCRED in some paths |

## Security Invariants for Hooks

1. **No ambient authority**: Every request must carry a valid, narrowed delegation token or SVID. Absence = deny.
2. **Byte-exact authorization**: The bytes that leave the proxy must be identical to (or a verified projection of) the bytes authorized by the Engine.
3. **Fail-closed on dependency failure**: Stop forwarding and return 503 with `Retry-After` when a required dependency or freshness check is unavailable. Re-evaluate identity, revocation and authorization on the next attempt.
4. **Measured latency**: P99 added latency of hooks ≤ 5 ms on the hot path (excluding deep-path inspection).
5. **Evidence on every decision**: Decision receipt emitted before response is released.

## Next Steps

- Map exact upstream functions that must be patched.
- Produce conformance vectors for each hook.
- Propose minimal patch set for upstream contribution.
