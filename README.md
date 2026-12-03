# Nexus-TatarusGate

**Deterministic AI Agent Security Gateway — Built for Production Autonomy, Engineered for Hostile Inputs.**

[![CI](https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/ci.yml/badge.svg)](https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/ci.yml)

**TatarusGate** sits between autonomous AI agents and everything they reach: **LLMs (`/v1`)**, **MCP tool servers (`/mcp/<name>`)**, **A2A agents (`/a2a/<name>`)**, and **persistent memory stores**.

It rests on a single architectural premise:

> **No model reliably separates data from instructions against an adaptive attacker, so the security boundary cannot live inside the model.**

---

## Core Security Guarantees

| Guarantee | Mechanism | Bound |
| --- | --- | --- |
| **A hijacked agent cannot exceed policy** | Deterministic Cedar-compatible policy evaluated outside the model, with an unweakenable Platform Floor | Any evaluation error is a `deny` (`policy_error`) |
| **Authority only narrows** | Single-audience (`RFC 8707`), key-bound (`RFC 8705`/`RFC 9449`) `at+jwt` (`RFC 9068`) minted via `RFC 8693` at every hop | Token TTL `<= 60 s`; hop budget ceiling `3` |
| **Untrusted content cannot instruct** | Source-based Data Zones (`Zone 1`/`2`/`3`), cache-stable Spotlighting, taint rules, and restrict-only Fast/Deep inspection | Fast path `< 100 ms`; Deep path inline `1,000 ms` / hold `2,000 ms` |
| **A human approves what policy holds** | Three-component separation (Token Service, separate-origin Approval Verifier, Approval Broker) + WebAuthn signature over canonical `H` + 8-char keyed entry MAC | Single use; 5-minute challenge freshness |
| **Anything can be stopped** | Signed, numbered Revocation list pushed over ordered streams + checked atomically inside every token mint | `< 1 s` p99 in-cluster, `5 s` cross-cluster, `60 s` worst case |
| **Everything can be proved** | Synchronous Receipt WAL intent before high-impact dispatch + signed RFC 8785 hash-chained receipts (`nexus-symbiote/runtime-receipt/v1`) + RFC 6962 Merkle checkpoints | **No record, no action** |

---

## Architecture at a Glance

```mermaid
flowchart TB
    Callers["Agents (SPIFFE mTLS 1.3) & Users (OIDC + PKCE / DPoP)"] --> PEP

    subgraph Node["Enforcement Node (Zero Fleet-Wide Secrets)"]
        PEP["Policy Enforcement Point (Gates 1-3)\nGateway / Envoy ext_authz+ext_proc / Sidecar / Middleware / Tool Hook"]
        Engine["Unified Decision Engine (Gates 4-8)\nLocal Unix Socket + SO_PEERCRED"]
        PEP <-->|"Unix Socket + SO_PEERCRED"| Engine
    end

    Rev["Revocation Service\n1s Signed Heartbeat & Push Stream"] -.->|"Staleness Ladder"| Node
    Admin["Administration (Off Request Path)\nPAP (2-Signer Bundles) · Registry · Audit Ledger"] -.->|"Signed Bundles & Grants"| Engine
    Engine -.->|"Hash-Chained Receipts"| Admin

    subgraph Trust["Trust & Inspection Services (Strict Deadlines)"]
        TS["Token Service\nRFC 8693/9068 · Taint Watermark · Cumulative Limits"]
        AV["Approval Verifier\nSeparate WebAuthn Origin"]
        AB["Approval Broker\nQueues · Lanes · Rotas"]
        Vault["Vault Broker / Native Token Vault\n5-Tuple Grants · Operation Templates"]
        FP["Fast-Path Service\nNormalizer · Secret/PII/MNPI · Cache"]
        DP["Deep-Path Auditor\nStructured View · Hold Mode"]
        WAL["Receipt WAL\nSync Intent & Outcome"]
    end

    Engine --> Trust
    KM["Hardware Key Manager (FIPS 140-3 L3)\nNon-Exportable Roots · Never Called Per Request"] -.->|"12h Certified Working Keys"| Trust
    PEP -->|"Byte-for-Byte Canonical Forward"| Targets["Models (/v1) · Sandboxed MCP (/mcp) · A2A (/a2a) · Memory"]
```

### The Eight-Gate Request Lifecycle

```mermaid
flowchart LR
    G1["1 Authenticate\nmTLS / OIDC\nStrip Headers"] --> G2["2 Verify Tokens\nat+jwt · cnf\nIn-Memory Revocation"]
    G2 --> G3["3 Admit\nBulkheads · Budgets\nCEL Rules"]
    G3 --> G4["4 Validate\nSize/Depth · No Dup Keys\nRFC 8785 · Tool Pins"]
    G4 --> G5["5 Authorize\nFloor -> Team -> OPA\nErrors Always Deny"]
    G5 --> G6["6 Inspect\nZones · Spotlighting\nFast & Deep Paths"]
    G6 --> G7["7 Approve & Dispatch\nPreview · H · WAL Intent\nMint Token Last"]
    G7 --> G8["8 Inspect & Record\n512B Hold-Back · Strip Secrets\nClose Intent · Signed Receipt"]
```

---

## Quickstart (Zero External Dependencies)

TatarusGate's core Go implementation compiles cleanly with **Go 1.24+ stdlib alone** — zero external network fetches, reproducible static binaries, and full `-race` test coverage.

```bash
# 1. Verify all 13 Go packages, Nexus-Symbiote rfc8785-jcs-v2 golden vectors, and race safety
go vet ./...
go test -race ./...

# 2. Verify <100us policy evaluation release gate (~100 ns/op on Xeon)
go test -bench=BenchmarkPolicyEvaluationUnder100us -benchmem ./pkg/policy

# 3. Build all four production binaries
go build -o bin/tatarusgate  ./cmd/tatarusgate
go build -o bin/tatarusctl   ./cmd/tatarusctl
go build -o bin/tatarus-shim ./cmd/tatarus-shim
go build -o bin/tatarus-hook ./cmd/tatarus-hook

# 4. Run live operational drills & publish-time policy proofs
./bin/tatarusctl drill kill
./bin/tatarusctl drill canary
./bin/tatarusctl policy prove deploy/standalone/policy-bundle.json

# 5. Run Python Middleware SDK tests (LangGraph / OpenAI Agents SDK)
python3 -m unittest discover -s sdk/python/tests -v

# 6. Start TatarusGate standalone (PEP on :8443, separate-origin Approval Verifier on :8444)
./bin/tatarusgate --listen 127.0.0.1:8443 --verifier-listen 127.0.0.1:8444 --engine-sock /tmp/tatarus-engine.sock
```

---

## Repository Layout

| Path | Responsibility |
| --- | --- |
| [`pkg/jcs`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/jcs/jcs.go) | RFC 8785 JCS canonicalization (UTF-16 key sort, ES2015 floats), duplicate-key-rejecting bounded parser, `rfc8785-jcs-v2` tool pinning (verified against [`Nexus-Symbiote`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/fixtures/symbiote/tool-definition-rfc8785-jcs-v2.json) golden vectors), 4-place Cedar decimals & ISO 4217 currency validation, JSON Schema Draft 2020-12 validator |
| [`pkg/crypto`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/crypto/crypto.go) | Hardware KeyManager custody, 12h certified ES256/Ed25519 working keys, per-node/24h HKDF-SHA256 epoch derivation, 3-way separated AES-256-GCM envelope encryption + cryptographic erasure, RFC 6962 Merkle trees, DSSE v1 Ed25519 |
| [`pkg/revocation`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/revocation/revocation.go) | Signed monotonic revocation list, 1s signed freshness heartbeats, >500ms clock-skew enforcement, mode-specific degradation ladder, two-admin lifting & partition mode (kill-wins merge) |
| [`pkg/identity`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/identity/identity.go) | RFC 9068 `at+jwt` Token Service, all 11 RFC 8693 exchange rules, `stateIsolation` & linked-root inheritance, High-Assurance RFC 9421/DPoP proofs, authoritative taint watermark, atomic cumulative limits, open-mint holds, Call Handles, RFC 8935 IdP revocation |
| [`pkg/policy`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/policy/policy.go) | Cedar-compatible Platform Floor + Team Policy, JSON rule compiler with guarded optional attributes, publish-time formal proof checker, two-signer bundle rollback guard, external restrict-only OPA advisor |
| [`pkg/inspection`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/inspection/inspection.go) | Data Zones (`1`/`2`/`3`), pasted-content demotion, Argument Provenance (`context.arg_zones`), cache-stable Spotlighting, Fast-Path secret/PII/MNPI & content cache, Risk Router & Deep-Path auditor, Processing Domain intersection & barriers, silent Watch-List isolation, 512B Streaming Hold-Back, Provider-Hosted Tool guard |
| [`pkg/approval`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/approval/approval.go) | Three-component Human Approval: TicketStore (digest `H`, independent notice, 8-char keyed entry MAC, WebAuthn/assertion check, exclusions), separate-origin Approval Verifier, Approval Broker (lanes, rate limits, duplicate suppression, rota coverage, phishing drills) |
| [`pkg/audit`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/audit/audit.go) | Synchronous Receipt WAL (signed Dispatch Intents & Outcomes), `nexus-symbiote/runtime-receipt/v1` hash-chained receipts, RFC 6962 Merkle checkpoints, Reconciliation Engine, OCSF AI-profile export, signed Evidence Packs |
| [`pkg/registry`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/registry/registry.go) | Dual admission tracks (`workload` AgentBOM vs `remote_saas_mcp`), two-person signed grants, tool pin drift & quarantine, gradual review expiry, `Nexus-ShadowScan` Capability Cards (`schema_version: 2`), DSSE Findings API + automation budget, SSRF-hardened fetch client |
| [`pkg/memory`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/memory/memory.go) | Persistent Memory Guard (`personal`/`team` x `curated`/`scratchpad`), rewriting-store partition provenance index, erasure tombstones + legal holds, procedural `SKILL.md`/`AGENTS.md` bidi-poisoning & directory pin verification |
| [`pkg/vault`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/vault/vault.go) | Third-party Vault Broker interface, Native per-tenant AES-256-GCM Token Vault (no admin read path), 5-tuple grant keying, Sandbox Operation Template reservation enforcement |
| [`pkg/engine`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/engine/engine.go) | Unified Gates 4–8 Engine + Linux `SO_PEERCRED` Unix domain socket RPC server |
| [`pkg/pep`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/pkg/pep/pep.go) | Policy Enforcement Point (Gates 1–3), MCP 2025/2026 sealed sessions & reverse-direction blocking, A2A 1.0/0.3 mapping & task ownership, RFC 9728 metadata, Envoy `ext_authz`/`ext_proc` + drift conformance check |
| [`cmd/`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/cmd) | `tatarusgate` server, `tatarusctl` CLI, `tatarus-shim` (`maxConcurrency: 1` sandbox shim), `tatarus-hook` (Claude Code / Codex CLI hook) |
| [`sdk/python`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/sdk/python/tatarusgate/__init__.py) | Cooperative Python Middleware SDK for LangGraph & OpenAI Agents SDK |
| [`deploy/`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/deploy) | Hardened Kata/gVisor K8s sandbox manifests, fail-closed Envoy 1.40+ config, standalone policy bundle |
| [`docs/`](file:///home/antigravity/aisecnomad/Nexus-TatarusGate/docs) | [Architecture](docs/architecture.md), [Threat Model](docs/threat-model.md), [Control Matrix](docs/control-matrix.md), [Runbooks](docs/runbooks.md) |

---

## Nexus Ecosystem Integration

TatarusGate is built to interoperate cleanly with the open-source Nexus AI security suite through signed, open-standard contracts:
- **[`aisecnomad/Nexus-Symbiote`](https://github.com/aisecnomad/Nexus-Symbiote)** — AgentBOM (CycloneDX 1.7 + Ed25519 DSSE in-toto statements), byte-identical `rfc8785-jcs-v2` tool pins, and `nexus-symbiote/runtime-receipt/v1` hash-chained receipts.
- **[`aisecnomad/Nexus-ShadowScan`](https://github.com/aisecnomad/Nexus-ShadowScan)** — Agent Capability Card (`schema_version: 2`) inventory export (`GET /v1/inventory/shadowscan`), CI attestation passthrough (`GET /v1/inventory/attestations`), DSSE-verified findings ingestion (`POST /v1/findings`), and `caller_identity_assurance: "provider-authenticated-field"` OCSF log export.

---

## Documentation & Governance

- [Architecture Specification](docs/architecture.md)
- [Threat Model & OWASP ASI01–ASI10 Analysis](docs/threat-model.md)
- [Control Matrix & Acceptance Criteria](docs/control-matrix.md)
- [Operational Runbooks & Drills](docs/runbooks.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

Core repository license: see [`LICENSE`](LICENSE) (Note: `Architecture.docx` references MIT for Core capability table and Apache-2.0 in Build & Release Integrity; see the Coordination Merge Ledger for maintainer license alignment).
