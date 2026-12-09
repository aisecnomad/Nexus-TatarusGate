# Deviations from the architecture specification

This is the reference list of places where the Rust workspace does something
other than what the architecture specification prescribes, and of what the
specification asks for that this release does not build. Each deviation
links to the decision record that argues for it. If something here is wrong,
the code is what runs. Read the code and fix this page.

**What exists on `main@202b2b2`.** The Rust workspace under `crates/` contains
**38 crates** covering the foundation kernel plus all Phase 0–2 libraries
(Engine, Policy, PAP, Registry, Token Service, Exchange Proof, Edge Auth,
Federation, IdP Events/Session, Revocation + Global tier, Receipt WAL, Dispatch
Record, Audit Ledger, State Store, Node State, Envoy `ext_authz`/`ext_proc`,
Egress, External Vault port, Relationship Store, Data-plane Diff, and
`tatarusctl`) alongside early Phase 3a/3b libraries (`tatarus-approval` and
deterministic `tatarus-inspection`) and the Go stdlib off-path controller under
`controller/`. Networked production service binaries, Kubernetes Helm/CRD
packaging, GPU/auditor inference services, and Phases 3a–5 unbuilt components
remain open (see [Phase 0](../phase-0.md), [Phase 1](../phase-1.md), and
[Phase 2](../phase-2.md)).

In the table below, historical ADR deviations are retained with their original
decision records (`D1`–`D15`); see [traceability coverage](../traceability/coverage.md)
and [evidence](../traceability/evidence.md) for current requirement-level scope.

## Where the implementation differs

| # | Specification says | This release does | Why | Record |
| --- | --- | --- | --- | --- |
| D1 | The gateway is a thin fork of agentgateway, or unmodified Envoy with its external-authorization and external-processing filters. | `tatarus-pep` holds the shared decision path and `tatarus-envoy` adapts it for Envoy 1.40+; the thin `agentgateway` fork is retired per [0027](../adr/0027-retire-the-agentgateway-fork.md), so unmodified Envoy is the only gateway data plane (live paired container deployment remains open). | Ledger vote V7: one decision path whichever proxy carries it, testable without duplicating logic across proxies. | [0018](../adr/0018-the-decision-path-is-a-library.md), superseding [0003](../adr/0003-native-reference-enforcement-point.md) in part; [0027](../adr/0027-retire-the-agentgateway-fork.md) |
| D2 | The Engine is a separate process in the same pod, reached over a local socket. | The Engine (`tatarus-engine`) is a library with a request-in, decision-out interface; live process-isolated deployment over a local socket remains deployment integration. | One consumer; the interface is ready for a socket. Where it is linked in, the process boundary is absent, which is a security cost. | [0003](../adr/0003-native-reference-enforcement-point.md), [0018](../adr/0018-the-decision-path-is-a-library.md) |
| D3 | The Token Service and the Revocation service are replicated services on PostgreSQL, and a mint reads the revocation table in its own transaction. | Local reference tools use checksummed journals (`tatarus-revocation-state`); Phase 1 PostgreSQL replay (`tatarus-postgres-replay`), fenced primary state (`tatarus-state-store`), and transactional Token Service (`tatarus-token`, `tatarus-token-service`) libraries are merged on `main`, while live 3-AZ service binaries remain deployment work. | Incremental hardening from single-node reference journals to replicated PostgreSQL trust services. | [0017](../adr/0017-trust-service-state.md) |
| D4 | The token exchange is RFC 8693 (form-encoded). | RFC 8693 parameter names in a JSON body, on an internal endpoint. | The request carries structured values that have no natural form encoding. | [0015](../adr/0015-internal-apis.md) |
| D5 | Tool input schemas are checked as JSON Schema Draft 2020-12. | A documented subset. A schema that uses anything outside it, `pattern` included, does not compile and the tool cannot be registered. | A silently ignored keyword is an unenforced constraint, and a general library adds about fifty crates and a backtracking regex engine to the decision path. | [0014](../adr/0014-argument-schema-validation.md) |
| D6 | The receipt envelope is compatible with `nexus-symbiote/runtime-receipt/v1` and carries the specification's fields. | A receipt is the Audit Ledger's DSSE v1 envelope of type `application/vnd.tatarusgate.receipt.v1+json` over the canonical JSON of `{body, prev_receipt_hash?, receipt_hash}`, with `body.schema` `tatarusgate/receipt/v1` carrying the specification's fields directly; there is no v1 record and no detail record. The Nexus-Symbiote verifier does not accept a TatarusGate chain. A third party verifies the `tatarusgate/chain-export/v1` export with Go `VerifyExport` (`controller/internal/receipts/ledger.go`) or Rust `verify_chain_export`, against a shared fixture corpus; the flat v1 verifier in `verify.go` is kept for chains Nexus-Symbiote itself produces and verifies nothing of TatarusGate's. | Three things disagreed about the wire format (CR-17); DSSE types the signature so a receipt cannot be taken for a checkpoint or a certificate, and the ledger is the producer. | [0009](../adr/0009-receipts.md), amendment of 2026-12-09 |
| D7 | Receipts and kill entries are verified by the Audit Ledger service. | Library verification, RFC 6962 checkpoints, and 3-way WAL reconciliation exist in `tatarus-audit-ledger` alongside offline `tatarusctl receipt-verify`; the networked Audit Ledger service binary is not built yet. | Service deployment follows library qualification. | [0002](../adr/0002-scope-of-the-first-release.md) |
| D8 | Node audit keys are enrolled through the SPIRE-attested path. | `tatarus-audit-ledger` and `tatarus-node-state` implement SVID-attested node audit key enrolment; live SPIRE cluster integration remains deployment work. | Phased integration with live SPIRE infrastructure. | [0004](../adr/0004-cryptography-and-key-custody.md) |
| D9 | Keys live in an HSM or a managed key service. | Only a software key store is built, which always reports `Evaluation` custody so high-impact calls fail closed until a production HSM/KMS adapter is wired. | No HSM or KMS in CI. A deployment adds a `KeyManager` adapter. | [0004](../adr/0004-cryptography-and-key-custody.md) |
| D10 | The identity provider's keys are fetched and refreshed. | A static, pinned JWK set from configuration. | Fetching is a network trust decision that is not built. | [0006](../adr/0006-delegation-tokens-at-a-gateway.md) |
| D11 | The Approval Verifier signs users in through the identity provider. | `tatarus-approval` implements WebAuthn verification over the exact digest, lanes, and rotas as a library; the own-origin Approval Verifier HTTP/IdP frontend is not built yet. | Phased Phase 3a delivery. | [0012](../adr/0012-human-approval.md) |
| D12 | Delegation of kill authority per namespace. | Kill authority is global, by role (with per-tenant automated capacity caps in `tatarus-revocation-state` PR `#149`). | Scoped operator delegation remains future work. | [0011](../adr/0011-revocation-and-freshness.md) |
| D13 | Publish-time proofs by a solver. | `tatarus-pap` (merged in PR `#105`) implements publish-time Proofs 1–3 built directly on `tatarus-policy::evaluate`, plus floor forbid-only enforcement on load; full SMT solver verification remains future work. | Deterministic engine-backed proofs run in CI without an external solver dependency. | [0008](../adr/0008-policy-evaluation.md) |
| D14 | JSON-RPC error `-32080` for refusals. | `-31080` is emitted for a policy or inspection refusal, a pending group approval and an unknown outcome by every path that answers inside JSON-RPC, because every path reads one table, `Reason::jsonrpc_code` (`tatarus_core::JSONRPC_REFUSAL`): the MCP adapter (`tatarus_mcp::gateway_code` returns it unchanged and `tatarus_mcp::GATEWAY_REFUSAL_CODE` is the same constant, CR-25), the Envoy immediate response and the approval ticket's `GroupPending` reply. Protocol errors keep JSON-RPC 2.0's codes on both paths, `-32600` for a request that is not valid JSON-RPC and `-32602` for invalid arguments, and `-32020` and `-32042` keep MCP's. The specification's `-32080` is emitted by nothing. | MCP 2026-07-28 reserves `-32099..=-32020` for the protocol and forbids an implementation to define a code there; the application block `-31099..=-31000` is outside everything JSON-RPC 2.0 reserves (`-32768..=-32000`) and keeps the specification's `80`. A client reads `error.data.reason`, not the code. The specification text is the owner's to amend (C-3, S4). | [0013](../adr/0013-mcp-mediation.md), amendment of 2026-12-09 |
| D15 | The Core licence is MIT (capability table) and Apache-2.0 (licences section). | MIT. | The repository's `LICENSE` file (MIT; ADR 0016 pending maintainer confirmation). | [0016](../adr/0016-licence.md) |

## What the specification asks for that is not built

Each item below has requirements in the register under
`docs/traceability/requirements/` whose component coverage reflects its status
([coverage report](../traceability/coverage.md)):

- **Networked production service binaries & Kubernetes packaging:** standalone
  HTTP/mTLS servers for Token Service, Engine, Audit Ledger, Approval Verifier
  own-origin web UI, Approval Broker delivery integrations (chat/pager), live
  Kubernetes admission webhooks/CRD controller wiring, and Helm/container
  release packaging.
- **ML inference & live taint (Phase 3b remaining):** GPU/ONNX fast-path
  classifier inference, deep-path auditor model inference service (reserved
  capacity, hold/inline latency & quality calibration), live taint authoritative
  watermark & read leases, reversible DLP tokenisation, and hosted-tool result
  handling. *(Deterministic zones, spotlighting, local PII/secrets/injection/MNPI
  scanners, risk router, and streaming hold-back exist as libraries in
  `tatarus-inspection`.)*
- **Sandboxed execution & behaviour detection (Phase 3a remaining):** sandbox
  pods, proxy shim, call handles, operation templates, behaviour detector,
  hourly control canary, operational runbooks, regional restore, and legal holds.
- **Additional enforcement modes, memory & native vault (Phase 4):** boundary
  sidecar & devcontainer proxy, LangGraph / OpenAI Agents SDK middleware
  adapters, Claude Code / Codex CLI tool hooks & offline workstation profile,
  persistent Memory Guard & dedicated memory database, skill scanning/pinning,
  native Token Vault storage *(external vault port exists in `tatarus-vault`)*,
  OCR image inspection & opt-in VLM judge, and cross-region failover.
- **Closed-loop governance, MNPI & Release 2 (Phase 5):** AgentBOM compiler &
  admission enforcement, ShadowScan discovery findings loop under automation
  budget, MNPI information barriers & processing-domain matrix, audio/video
  conversion, erasure orchestrator, OCSF export & `tatarusctl evidence export`
  CLI wiring, Admin Console, and qualified FIPS build.
- **Live external client drivers & hardware custody:** KMS/HSM `KeyManager`
  backends, live Valkey / OpenFGA / external vault / OPA sidecar network
  clients, and full A2A v1.0 / OpenAPI translation.

## What is not measured

The specification sets performance targets (for example 5 ms p99 for the WAL
write, a one-second kill, a `< 100 µs` policy decision budget). The code
implements the deadlines. Measured numbers, where this repository has them, are
in [`docs/kernel/measurements.md`](measurements.md) with the machine they came
from. A number that is not there has not been measured on the 8-vCPU / 3-AZ
reference rig.
