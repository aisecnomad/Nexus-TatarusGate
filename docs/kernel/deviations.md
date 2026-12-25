# Deviations from the architecture specification

Where the Rust workspace differs from what the specification prescribes, and what the specification asks for that is not built. Each deviation links to its decision record. If this page and the code disagree, the code is right — fix the page.

The original inventory covered 38 Rust crates and the Go controller at
`main@202b2b2` (7 December 2026). D16 records a later decision in [ADR 0027](../adr/0027-release-1a-is-one-qualified-path.md)
of 10 December. The [release contract](../release-contract.md) tracks what
the deployed path must demonstrate.

## Where the implementation differs

| # | Specification says | This release does | Why | Record |
| --- | --- | --- | --- | --- |
| D1 | The gateway is a thin fork of agentgateway, or unmodified Envoy with its external-authorization and external-processing filters. | `tatarus-pep` holds the shared decision path (`tatarus-envoy` adapts it for Envoy 1.40+ and `tools/ci/agentgateway/` rehearses the thin `agentgateway` fork; live paired container deployment remains open). | Ledger vote V7: one decision path whichever proxy carries it, testable without duplicating logic across proxies. | [0018](../adr/0018-the-decision-path-is-a-library.md), superseding [0003](../adr/0003-native-reference-enforcement-point.md) in part |
| D2 | The Engine is a separate process in the same pod, reached over a local socket. | The Engine (`tatarus-engine`) is a library with a request-in, decision-out interface; live process-isolated deployment over a local socket remains deployment integration. | One consumer; the interface is ready for a socket. Where it is linked in, the process boundary is absent, which is a security cost. | [0003](../adr/0003-native-reference-enforcement-point.md), [0018](../adr/0018-the-decision-path-is-a-library.md) |
| D3 | The Token Service and the Revocation service are replicated services on PostgreSQL, and a mint reads the revocation table in its own transaction. | Local reference tools use checksummed journals (`tatarus-revocation-state`); Phase 1 PostgreSQL replay (`tatarus-postgres-replay`), fenced primary state (`tatarus-state-store`), and transactional Token Service (`tatarus-token`, `tatarus-token-service`) libraries are merged on `main`, while live 3-AZ service binaries remain deployment work. | Incremental hardening from single-node reference journals to replicated PostgreSQL trust services. | [0017](../adr/0017-trust-service-state.md) |
| D4 | The token exchange is RFC 8693 (form-encoded). | RFC 8693 parameter names in a JSON body, on an internal endpoint. | The request carries structured values that have no natural form encoding. | [0015](../adr/0015-internal-apis.md) |
| D5 | Tool input schemas are checked as JSON Schema Draft 2020-12. | A documented subset. A schema that uses anything outside it, `pattern` included, does not compile and the tool cannot be registered. | A silently ignored keyword is an unenforced constraint, and a general library adds about fifty crates and a backtracking regex engine to the decision path. | [0014](../adr/0014-argument-schema-validation.md) |
| D6 | The receipt envelope is compatible with `nexus-symbiote/runtime-receipt/v1` and carries the specification's fields. | A receipt is a v1 record whose `request_digest` commits to a TatarusGate detail record that holds the other fields. | The Nexus-Symbiote verifier accepts exactly the 28 v1 members. | [0009](../adr/0009-receipts.md) |
| D7 | Receipts and kill entries are verified by the Audit Ledger service. | Library verification, RFC 6962 checkpoints, and 3-way WAL reconciliation exist in `tatarus-audit-ledger` alongside offline `tatarusctl receipt-verify`; the networked Audit Ledger service binary is not built yet. | Service deployment follows library qualification. | [0002](../adr/0002-scope-of-the-first-release.md) |
| D8 | Node audit keys are enrolled through the SPIRE-attested path. | `tatarus-audit-ledger` and `tatarus-node-state` implement SVID-attested node audit key enrolment; live SPIRE cluster integration remains deployment work. | Phased integration with live SPIRE infrastructure. | [0004](../adr/0004-cryptography-and-key-custody.md) |
| D9 | Keys live in an HSM or a managed key service. | The Token Service loads keys from a software store or a PKCS#11 token. SoftHSM and other slots that do not report `CKF_HW_SLOT` stay `Evaluation`, so high-impact calls fail closed. A cloud KMS adapter is not built. | CI installs SoftHSM and checks the PKCS#11 path. Hardware custody still needs a slot that reports `CKF_HW_SLOT` and keys the token says were generated there and never extractable. | [0004](../adr/0004-cryptography-and-key-custody.md) |
| D10 | The identity provider's keys are fetched and refreshed. | A static, pinned JWK set from configuration. | Fetching is a network trust decision that is not built. | [0006](../adr/0006-delegation-tokens-at-a-gateway.md) |
| D11 | The Approval Verifier signs users in through the identity provider. | `tatarus-approval` implements WebAuthn verification over the exact digest, lanes, and rotas as a library; the own-origin Approval Verifier HTTP/IdP frontend is not built yet. | Phased Phase 3a delivery. | [0012](../adr/0012-human-approval.md) |
| D12 | Delegation of kill authority per namespace. | Kill authority is global, by role (with per-tenant automated capacity caps in `tatarus-revocation-state` PR `#149`). | Scoped operator delegation remains future work. | [0011](../adr/0011-revocation-and-freshness.md) |
| D13 | Publish-time proofs by a solver. | `tatarus-pap` (merged in PR `#105`) implements publish-time Proofs 1–3 built directly on `tatarus-policy::evaluate`, plus floor forbid-only enforcement on load; full SMT solver verification remains future work. | Deterministic engine-backed proofs run in CI without an external solver dependency. | [0008](../adr/0008-policy-evaluation.md) |
| D14 | JSON-RPC error `-32080` for refusals. | Emitted, from one constant. MCP 2026-07-28 reserves that range. | The product specification is the contract. | [0013](../adr/0013-mcp-mediation.md) |
| D15 | The Core licence is MIT (capability table) and Apache-2.0 (licences section). | MIT. | The repository's `LICENSE` file (MIT; confirmed by the maintainer, ADR 0016). | [0016](../adr/0016-licence.md) |
| D16 | At 5 s a Restricted gateway still serves additive internal writes on live trees, until it is Contained at 15 minutes (`REV-065`). | `tatarus-pep` forwards no write of any kind once the heartbeat is stale: a Restricted, sustained-partition or Contained node serves only internal reads on live trees (`Freshness::permits_without_stale_writes`, applied at both revocation reads). `Freshness::permits` is still the specification's ladder, and `tatarus-revocation-state` and the global tier still use it. | A node that cannot see a kill must not make an effect the kill was meant to stop. The Release 1a path has no partition mode and no override. | [0027](../adr/0027-release-1a-is-one-qualified-path.md) |
| D17 | Behaviour detection reads receipts and spans off the request path. It can raise an alert and propose a revocation and cannot enforce one. | The Engine enforces fixed per-tree thresholds on the request path and refuses the call that breaks one. A signed route may move them within bounds. An off-path detector exists as a library (`tatarus-audit-ledger` `detect_behaviour`, receipts and spans, alerts and a proposed revocation) but no binary runs it, so on the standalone gateway nothing reads receipts off the path. | It is the only bound on a loop or a burst inside a delegation tree on the standalone gateway. Restrict-only: it never permits a call policy refused. Awaiting a maintainer's decision. | [0034](../adr/0034-behaviour-limits-are-a-signed-route-setting.md) |

## What the specification asks for that is not built

These gaps describe the original inventory. Later work includes the
[Token Service process](../../crates/tatarus-tokend/) and additional
libraries. See [kernel status](status.md), [coverage](../traceability/coverage.md)
and [test evidence](../traceability/evidence.md) for the scope of later work.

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
- **Live external client drivers & hardware custody:** cloud KMS `KeyManager`
  backends, live Valkey / OpenFGA / external vault / OPA sidecar network
  clients, and full A2A v1.0 / OpenAPI translation.

## What is not measured

The specification sets performance targets (for example 5 ms p99 for the WAL
write, a one-second kill, a `<= 600 µs` policy decision budget). The code
implements the deadlines. Measured numbers, where this repository has them, are
in [`docs/kernel/measurements.md`](measurements.md) with the machine they came
from. A number that is not there has not been measured on the 8-vCPU / 3-AZ
reference rig.
