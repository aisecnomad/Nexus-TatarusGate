# Work packages and open questions

This file defines the `WP-…`, `Q-…` and `D-…` identifiers used in [`traceability.md`](traceability.md), [`threat-model.md`](threat-model.md) and [`decisions.md`](decisions.md). **Ownership and sequencing live in the [Coordination Merge Ledger, issue #1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1), not here.** Claim a package there in its format before starting. Its per-crate split (item B) decides which branch carries each crate. Phases are the specification's roadmap phases.

## Work packages

| Id | Phase | Scope | Builds on |
|---|---|---|---|
| WP-EP1 | 0–2 | Enforcement point. Gates 1–3 in the agentgateway fork and an Envoy `ext_authz` / `ext_proc` server that embeds the Engine. Adds stream re-authorization every 60 s and a peer-credential check on the Engine socket. | `tatarus-engine` |
| WP-EP2 | 2 | MCP mediation on the wire: `Origin` allowlist, protocol-version header, sealed legacy sessions and continuations, transports, virtual servers. | WP-EP1 |
| WP-EN1 | 1 | Engine inputs from verified tokens. Agent autonomy, the revocation list sequence and the task-scope result go into `ToolCall`. Closes the threat-model findings on autonomy and `revocation_list_seq`. | `tatarus-engine`, `tatarus-token` |
| WP-EN2 | 2 | JSON Schema 2020-12 argument validation at gate 4, failing closed. A pinned schema must never make the Engine fetch a `$ref` over the network or from disk: the `jsonschema` crate enables both by default, so use it only with default features off, or use a validator with no resolver. | `tatarus-canon` |
| WP-ID1 | 1 | SPIFFE/SPIRE workload identity and mTLS 1.3 at gate 1. | — |
| WP-ID2 | 1 | IdP adapters (Keycloak, Entra, Okta, cloud STS), the revocation endpoint and session checks. | WP-TS1 |
| WP-TS1 | 1 | Token Service: minting and exchange, the durable txn record, the authoritative taint watermark, tickets, HA. Cumulative limits follow these rules, from a finding on PR #3 (#1, comment 7393104293). The cap comes from policy or the Registry, never from the request. The Engine reads the amount from the canonical bytes it will forward. Before writing the dispatch intent, it refuses with `policy_error` an amount that does not parse, and on a high-impact call an amount of zero or less. The Token Service reserves with checked arithmetic. Each rule needs a test. The library implements each, with tests: the High finding on cumulative limits in `threat-model.md`. It refuses zero or less on every call that spends, not only high-impact ones. Still to build here: the process that loads each tenant's limits from policy into `MintLedger::set_limit`. | `tatarus-token`, `tatarus-approval`, `tatarus-engine` |
| WP-AD1 | 1–2 | Gate 3 admission: bulkheads, rate limits, identity-keyed budgets, CEL rules. | WP-EP1 |
| WP-PO1 | 2 | Policy JSON rule form compiled to Cedar; generated schema. | `tatarus-policy` |
| WP-PO2 | 2 | Publish-time floor proofs (SMT) on the Engine's own evaluation code. | `tatarus-policy` |
| WP-PO3 | 2 | PAP: signed bundles, the two-signer rule for platform bundles, shadow and canary; advisor deadlines. | `tatarus-policy` |
| WP-PO4 | 2 | Relationship and task-scope checks (OpenFGA adapter, 50 ms deadline). Must land with or after WP-EN1. | `tatarus-engine` |
| WP-AP1 | 3a | Approval Verifier on its own origin: WebAuthn ceremony, compare and entry modes, SPC for payments. Language and library are open (ADR-2): `webauthn-rs` uses RustCrypto; `go-webauthn` would put the ceremony in Go's FIPS module but adds another implementation of `H`. Either way the Token Service verifies every assertion itself (spec lines 845, 873), so it needs an assertion verifier on `aws-lc-rs` with conformance vectors. | `tatarus-approval` |
| WP-AP2 | 3a | Durable ticket and governor state. | `tatarus-approval` |
| WP-AP3 | 3a | Approval Broker: routing, rota, independent notices, drill tickets. | WP-AP1 |
| WP-RV1 | 0–2 | Revocation service: durable store, push stream, snapshots, global tier, partition-mode declaration. | `tatarus-revocation` |
| WP-RV2 | 2 | Break-glass for protected identities. | WP-RV1 |
| WP-RV3 | 1 | Authenticated time (NTS) for freshness. | `tatarus-revocation` |
| WP-RV4 | 0–3a | Kill fan-out (vault grants, `CancelTask`, call handles, sandboxes, SPIRE) and the continuous kill drill. | WP-RV1 |
| WP-AU1 | 1 | Durable regional Receipt WAL (intent before, outcome after) replacing the in-process `ChainWal`. | `tatarus-receipt` |
| WP-AU2 | 1 | Audit Ledger: key enrolment, a 10 s checkpoint scheduler, countersignatures, reconciliation against the mint log. | `tatarus-receipt` |
| WP-OB1 | 1 | OpenTelemetry spans with `tatarus.*` attributes; OCSF export. | — |
| WP-VA1 | 2–4 | Vault adapters and credential release at egress against a call handle. | WP-TS1 |
| WP-IN1 | 3b | Fast-path classifiers, detectors and the verdict cache, behind the Engine's `FastPath` port. | `tatarus-engine` |
| WP-IN2 | 3b | Deep-path auditor, inline and hold modes. | WP-IN1 |
| WP-LLM1 | 3b | `/v1` model routes: spotlighting applied, streaming hold-back, link and image stripping, budgets. | `tatarus-dataflow` |
| WP-A2A1 | 2 | A2A mediation: Agent Card JWS pinning, task ownership, push notifications, partner signatures. | WP-EP1 |
| WP-KM2 | 5 | FIPS build pinned to the newest `aws-lc-rs` whose module holds a certificate (see ADR-2), a CI job that builds it, a start-up check that the module is in approved mode, and the regression pack on it. | `tatarus-crypto` |

Not yet split into packages, each owned by a phase lane in #1:
- memory guard;
- sandboxed execution and operation templates;
- Registry and AgentBOM verification;
- DLP and MNPI;
- multimodal inspection;
- middleware and hooks;
- deployment and the conformance matrix;
- admin console;
- compliance mappings.

## Open questions (for the maintainer, tracked in #1)

| Id | Question | Where it bites |
|---|---|---|
| Q-2 | The specification's Configuration reference tab (full claim set, txn record fields, JSON rule forms) is missing from the DOCX. ADR-5 records the interim choices. | `tatarus-token` |
| Q-3 | Who approves a taint hold (exfiltration, mutation)? The Engine defaults to the subject, who may be the person being socially engineered. | `tatarus-engine` |
| Q-4 | JSON-RPC code for an outage (503). The specification fixes only the HTTP status; `-32603` is provisional. Related: MCP 2026-07-28 reportedly reserves `-32020…-32099`, which would cover the spec's `-32080` (spec issue S4 in #1; not verified here). | `tatarus-engine/src/error.rs` |
| Q-5 | Should a response withheld at gate 8 be 403 or 502? | `tatarus-engine/src/error.rs` |

## Decided

| Id | Decision | Record |
|---|---|---|
| D-1 | The licence is MIT. The specification's Apache-2.0 line is superseded. | Recorded as the maintainer's decision in #1 |
