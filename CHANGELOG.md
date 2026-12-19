# Changelog

All notable changes to Nexus TatarusGate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses calendar-based pre-release identifiers (e.g. `1a`, `1b`)
until the first stable release.

## [Unreleased]

### Added
- JSON Schema definitions for TaskGrant, Refusal, KillSwitchSignal,
  AgentManifest and GatewayRequest wire types (`schemas/`).
- Community health files: CODE_OF_CONDUCT.md, GOVERNANCE.md, SUPPORT.md,
  pull request template, issue templates.

## [Pre-Release 1a] - 2026-12-19

Initial public checkpoint. The gateway enforces all eight decision gates in
process and the Cedar policy engine evaluates the platform floor, team
permits and approval holds for `tools/call` requests.

### Added
- 67-crate Rust workspace with layered architecture:
  core, canon, crypto, policy, token, pep, trust, engine, extproc, envoy,
  sidecar.
- Single crypto gateway (`tatarus-crypto`) backed by `aws-lc-rs`.
  `ring`, `openssl` and `native-tls` banned via `deny.toml`.
- Cedar policy engine with forbid-only platform floor and team permit
  bundles (`tatarus-policy`).
- Proof-carrying types: `Permit` records canonical digest; `VerifiedPayload`
  prevents unverified data from reaching dispatch.
- RFC 8785 canonical JSON parser with strict limits (`tatarus-canon`).
- Hash-chained decision receipts (`tatarus-audit-ledger`).
- Delegation-tree taint tracking with exfiltration-risk detection
  (`tatarus-core`).
- Kill-switch with signed arm/trip/disarm and replay protection
  (`tatarus-core`).
- MCP protocol adapter (`tatarus-mcp`).
- Envoy external processor (`tatarus-extproc`, `tatarus-extproc-server`).
- OPA advisor integration (`tatarus-advisor-opa`).
- SPIRE workload identity integration (`tatarus-trust`).
- Token service with RFC 9068 delegation tokens (`tatarus-token`).
- Revocation service with cluster-wide propagation
  (`tatarus-revocation`, `tatarus-revocation-global`).
- Approval workflow with semantic blast-radius estimation
  (`tatarus-approval`).
- Inspection engine for model output validation
  (`tatarus-inspection`, `tatarus-inspectd`).
- Discovery service with signed webhook and mTLS scanner auth
  (`tatarus-discovery`, `tatarus-governance`).
- 4,600+ tests across all languages.
- CI pipeline: 15 jobs covering fmt, clippy, test, deny, CodeQL, gitleaks,
  zizmor, osv-scanner, SLSA provenance.
- JSON Schema definitions for DelegationToken, Receipt and PolicyRule.
- Getting-started guide, architecture docs, security model, policy guide,
  ADR log, contributing guide, security policy.

### Security
- `unsafe_code = "forbid"` at workspace level.
- Exact dependency version pins in `[workspace.dependencies]`.
- Hash-pinned Python requirements.
- SHA-pinned GitHub Actions with 7-day Dependabot quarantine.
- OpenSSF Scorecard, SLSA Level 3 provenance.

[Unreleased]: https://github.com/aisecnomad/Nexus-TatarusGate/compare/main...HEAD
[Pre-Release 1a]: https://github.com/aisecnomad/Nexus-TatarusGate/commits/main
