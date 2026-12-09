# Phase 0: Agentgateway Thin-Fork Hook Inventory

**Status:** Historical. The thin fork these hooks were inventoried for was retired by [ADR 0027](adr/0027-retire-the-agentgateway-fork.md); the hook gaps remain the acceptance requirements for the Envoy path (aligned with [ADR 0018](adr/0018-the-decision-path-is-a-library.md); [ADR 0026](adr/0026-phase2-fork-retention.md) carries the history)
**Upstream pin:** `agentgateway` `v1.8.1` release at the time of writing (`tools/ci/agentgateway.lock` was deleted with the fork)
**Target:** Fail-closed, byte-exact canonical mediation within the `<= 20` upstream file budget

This document inventories the hooks required for a thin fork of `agentgateway` to invoke TatarusGate's shared decision-path library (`tatarus-pep` / `tatarus-engine`, per [ADR 0018](adr/0018-the-decision-path-is-a-library.md)) across Gates 1–8 while preserving the weekly-rebase model (`<= 20` upstream files touched, formerly rehearsed in CI via `tools/ci/agentgateway/rehearse.sh`, deleted with the fork).

## Required Hooks (Gates 1–8 Data-Plane Boundary)

| Hook Point | Purpose | Fail-Closed Behavior | Byte-Exact Requirement | Upstream Status (`v1.8.1` pin) |
|------------|---------|----------------------|------------------------|--------------------------------|
| Pre-route identity (Gates 1–2) | Authenticate workload over mTLS 1.3 or user at OIDC edge (`tatarus-edge-auth`). Check `at+jwt` type, exact resource `aud`, `cnf` PoP (`x5t#S256` or DPoP), and local revocation freshness (`<= 5 s` restricted / `<= 15 min` contained). | `401` on missing/invalid/expired/revoked proof; `503` + `Retry-After` if freshness or Token Service unavailable | Canonical header/claim extraction; no fallback to ambient workload identity | Partial; thin fork delegates verification to `tatarus-pep` |
| Request parse & authorization (Gates 3–6) | Parse strict RFC 8785 canonical JSON (`tatarus-canon`, V9 Range), validate schema (`tatarus-schema`), enforce Cedar floor + team policy (`tatarus-engine`), and apply optional inspection/taint checks. | `400` on malformed/ambiguous JSON or header mismatch; `403` on policy/pin/scope refusal; `503` + `Retry-After` on unavailable dependency | Forwarded bytes MUST be the exact RFC 8785 canonical bytes evaluated and authorized by the Engine | Fork embeds `tatarus-pep`; Envoy uses `ext_authz` + buffered `ext_proc` |
| Dispatch & token exchange (Gate 7) | Write durable `DispatchIntent` to Receipt WAL BEFORE dispatch for high-impact/approved calls, mint single-audience leaf token (`tatarus-token`), inject pinned-origin credentials (`tatarus-vault`/`tatarus-egress`). | `503` + `Retry-After` if WAL, Token Service, or Vault is unavailable; never dispatch before WAL quorum ack | Dispatched body byte-identical to stored approval digest `H` (if approved) and canonical authorized body | Implemented in `tatarus-pep`/`tatarus-dispatch-record`/`tatarus-egress` |
| Response mediation & outcome (Gate 8) | Inspect MCP/A2A responses, drop non-response/unsolicited server requests, scrub sensitive output, settle budgets, record signed receipt and WAL `DispatchOutcome`. | `403` on output/pin refusal; `504` (`outcome_unknown`) when an in-flight call's outcome cannot be confirmed; hold response until receipt commits | Response bytes verified against pinned schema/descriptor and authorized intent | Terminal responses and SSE streams mediated via `tatarus-mcp` |
| Stream reset / cancel | Propagate cancellation with signed evidence and re-authorize long-lived streams every `60 s` (max `1 h`). | Terminate stream on revocation, policy change, or timeout; log and record outcome | N/A | Present in fork; wired to `tatarus-pep` stream re-check |
| Peer credential / transport | Enforce SPIFFE mTLS 1.3 or `SO_PEERCRED` (`PeerCredPolicy::current_process()`) on local Unix domain sockets (`tatarus-net`). | Refuse connection without verified peer identity (`PeerCredentialPolicy` in `compatibility.patch`) | N/A | Was patched in `tools/ci/agentgateway/compatibility.patch` (`transport/peer_cred.rs`), deleted with the fork |

## Security Invariants for Hooks

1. **No ambient authority**: On protected MCP operations, verify the access token for this exact resource (`aud`) and its required presenter binding (`cnf`). Workload identity authenticates the peer; it does not grant the tool's OAuth scope.
2. **Byte-exact authorization**: The bytes that leave the proxy MUST be byte-for-byte identical to the RFC 8785 canonical JSON bytes authorized by the Engine — never a re-serialized or unverified projection.
3. **Fail-closed on dependency failure**: Stop forwarding and return `503` with `Retry-After` when a required dependency, WAL, or revocation freshness check (`> 5 s` for high-impact/new delegations, `> 15 min` for writes) is unavailable. Return `504` (`outcome_unknown`) when dispatch outcome cannot be confirmed. Re-evaluate identity, revocation, and authorization on the next attempt.
4. **Durable intent before dispatch**: High-impact and approved calls MUST commit a durable `DispatchIntent` to the Receipt WAL before any bytes are dispatched upstream, and record a signed receipt before releasing the response.
5. **Measured latency**: Warm, in-process Gates 1–3 target under `1 ms` p99; governed Gates 1–5 target under `5 ms` p99 without relationship lookup or inspection. See [CI measurement conditions](ci-gates.md).

## Next Steps

- Fork retired per [ADR 0027](adr/0027-retire-the-agentgateway-fork.md); upstream hook PRs against `agentgateway` are no longer tracked.
- Run live paired wire replay (`RMP-064`) comparing the thin fork and stock Envoy 1.40+ containers against `tatarus-dataplane-diff` vectors.
- Capture paired 8-vCPU reference-rig latency measurements (`tools/ci/reference_rig.py`) before Phase 2 / Release 1a sign-off.
