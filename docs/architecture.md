# Nexus-TatarusGate Architecture Specification

This document summarizes the implemented architecture of **TatarusGate**, aligned line-by-line with the master architecture specification (`Architecture.docx`).

## Ten Architectural Principles

1. **One engine, four enforcement modes**: Gateway (agentgateway thin fork or unmodified Envoy 1.40+), Boundary Sidecar, Framework Middleware, and Coding-Agent Tool Hooks all call the same local Engine over a Unix domain socket with `SO_PEERCRED` verification. High-impact remote actions MUST cross a boundary mode.
2. **Rules decide; models only advise**: Only deterministic Cedar-compatible policy can grant a `permit`. Classifiers, the Deep-Path alignment auditor, and external OPA advisors can ONLY restrict (`deny`, `require_approval`, or raise taint).
3. **Authority only narrows**: Every hop exchanges its `at+jwt` (`RFC 9068`) via `RFC 8693` for a single-audience (`RFC 8707`), key-bound (`cnf.x5t#S256` / `cnf.jkt`) child token living at most `60 s`, preserving opaque `sub` and nesting `act`.
4. **Inspection in three layers of rising cost**: Cache-stable Spotlighting -> Fast-Path open classifiers/detectors (`< 100 ms`, 15m content cache) -> Deep-Path alignment auditor (`1,000 ms` inline / `2,000 ms` hold -> `audit_pending`).
5. **Every input carries a Data Zone**: `Zone 1` (pinned system prompts, verified internal docs, pinned tool/skill definitions), `Zone 2` (authenticated user prompts & approved internal tools), `Zone 3` (everything else). Only Zones 1 and 2 may instruct.
6. **Data is controlled by where it may go**: Four-attribute Processing Domains (`provider_type`, `region`, `geo_at_rest`, `barrier_side`), intersection across all read data classes/compartments, information barriers, and `txn`/`stateIsolation`-scoped taint.
7. **Nothing runs unapproved**: Dual admission tracks (`workload` signed AgentBOM + pinned SLSA builder/repo + SPIRE image-digest selector vs `remote_saas_mcp` two-person signed snapshot), `rfc8785-jcs-v2` pinning, and isolated Kata/gVisor sandboxes.
8. **Everything can be stopped and proved**: `< 1 s` p99 in-cluster kill, `5 s` cross-cluster, `60 s` mint bound; synchronous Receipt WAL intent before high-impact dispatch ("No record, no action") + signed RFC 8785 hash-chained receipts + RFC 6962 Merkle checkpoints.
9. **State fails safe**: Restrictive state is believed from any enrolled node; permissive state ONLY from the authority (Token Service). Missing taint = tainted; counters only rise; stale freshness timestamp stops high-impact work.
10. **Failure is declared, bounded, and never disguised**: Policy refusal = `403` (JSON-RPC `-32080`). Dependency outage = `503` + `Retry-After`. Unknown dispatch outcome = `504` (`outcome_unknown` + `operation_id`, never auto-retried). Any evaluation error = `deny` (`policy_error`).
    - *Protocol alignment note*: MCP revision `2026-07-28` reserves JSON-RPC codes `-32020..-32099` for MCP specification use (`-32020` matches method mismatch; `-32080` is kept behind a single constant `engine.JSONRPCPolicyRefusalCode` pending upstream alignment).

## Key Custody & Zero Fleet-Wide Secrets

```mermaid
flowchart LR
    HSM["HSM Key Manager\n(FIPS 140-3 L3)"] -->|"12h ES256 Cert"| TS["Token Service"]
    HSM -->|"12h Ed25519 Cert"| REV["Revocation & Freshness"]
    HSM -->|"HKDF(node, 24h epoch)"| NODE["Enforcement Node\n(Arg Hash + Session Seal)"]
    HSM -->|"3-Way DEK\n(tenant, zone, domain)"| STORE["Encrypted Stores & Vault"]
    SVID["SPIRE X.509-SVID\n(1h, bound to image+pod_uid)"] -->|"Enrols Ed25519 Audit Key (<=30d)"| NODE
```

- Long-lived root keys never leave the Key Manager; it is never on the request path.
- No tenant-wide symmetric secret is ever deployed to an enforcement node.
- Security state written by nodes is signed with the node's ephemeral Ed25519 audit key.
- Cryptographic erasure destroys the `(tenant, data_zone, processing_domain)` DEK permanently.

## Availability Model

Every fail-closed dependency has a strict deadline and availability budget:

| Route Class | Fail-Closed Dependencies | Derived Availability | Target |
| --- | --- | --- | --- |
| Model & read-only routes | PEP+Engine (99.99%), Token Service (99.99%), PG writes (99.99%), Fast Path (99.98%) | 99.95% | 99.95% |
| Governed tool calls | + Vault (99.99%), Relationship store (99.99%) | 99.93% | 99.90% |
| High-impact calls | + Revocation freshness (99.99%), Receipt WAL (99.99%), Deep Path (99.95%) | 99.86% | 99.85% |

## Phased Roadmap

- **Phase 0 (Foundations)**: Thin proxy / Envoy baseline, hardened dual-builder release pipeline, Revocation + 1s heartbeat + kill drill, `Nexus-Symbiote` & `Nexus-ShadowScan` fixture replay, `at+jwt` conformance suite.
- **Phase 1 (Identity, Delegation & Durable Evidence)**: SPIFFE mTLS 1.3, OAuth 2.1 resource server, Token Service (all 11 rules + HA proofs + `stateIsolation`), IdP revocation, Receipt WAL + Audit Ledger + Merkle checkpoints.
- **Phase 2 (Policy, Registry & Second Data Plane)**: Unified Engine (Floor + Team + OPA advisor + publish-time proofs), Registry (`rfc8785-jcs-v2` pins + two-reviewer grants + `remote_saas_mcp`), Envoy `ext_authz`/`ext_proc` differential conformance, global revocation tier & partition mode.
- **Phase 3a (Release 1a — Deterministic Boundary)**: Three-component Human Approval (Verifier origin, entry-mode MAC, previews, Broker lanes/rotas/drills), Sandbox pods + Call Handles + Operation Templates, hourly control canary, runbooks.
- **Phase 3b (Release 1b — Inspection & Live Taint)**: Data Zones, Argument Provenance, Spotlighting, Fast-Path + cache, Risk Router & Deep-Path auditor (hold mode + quality bar), live taint watermark, 512B streaming hold-back, hosted-tool guard.
- **Phase 4 (Modes, Memory & Native Vault)**: Boundary sidecar, Middleware SDKs (LangGraph, OpenAI Agents), Tool Hooks (Claude Code, Codex CLI + `offline_local`), Memory Guard + provenance index, Native Token Vault, OCR images, regional failover.
- **Phase 5 (Release 2 — Governance, MNPI & Full Matrix)**: Enforcing AgentBOM admission, ShadowScan loop under automation budget, MNPI barriers & silent watch-list store, Processing Domain matrix, audio/video conversion, erasure orchestrator, FIPS Linux build.
