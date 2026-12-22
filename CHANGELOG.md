# Changelog

All notable changes to Nexus TatarusGate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses milestone pre-release identifiers (e.g. `1a`, `1b`)
until the first stable release.

## [Unreleased]

### Changed
- **Breaking:** a legacy-era `tools/call` through `tatarus-extproc-server`
  needs an `Mcp-Session-Id` that the gateway issued at `initialize`. A request
  with any other identifier is answered HTTP 404, and the client initializes
  again (ADR 0033).
- A team policy must permit `tools/list` for a tool to be listed.
- `tatarus-devproxy` performs the handshake itself and no longer reads a
  `session` input file.
- The README describes what the binaries do today and lists the rest as
  planned. The problem statement, control plane design, platform comparison,
  design diagrams and proposed editions moved to `docs/background.md`.

### Added
- `tatarus-extproc-server` answers `initialize`, `ping`, the legacy
  notifications, `server/discover` and `tools/list`, after identity, token and
  rate admission and the revocation check. The list shows only tools whose
  served definition matches its signed pin, that the agent is granted and that
  policy lets it list. They are answered only for an agent with a grant on that
  server. They do not count against the route's rate for calls and have an
  allowance of their own: as many again and never fewer than six, with one
  caller held to half the rate, at least three and at most 120 a minute
  (ADR 0033).
- A Registry route may sign `behaviour` thresholds. It raises one only for a
  call to a tool that opted into `batched_reads` and lowers one for any call,
  within fixed ceilings. Upgrade every service that loads the Registry before
  signing the member; an older one refuses the file (ADR 0034).
- `examples/mcp-client`, the official MCP Python client with hash-pinned
  dependencies, and a stock Envoy workflow step that runs it in both protocol
  eras.
- JSON Schema definitions for TaskGrant, Refusal, KillSwitchSignal,
  AgentManifest and GatewayRequest wire types (`schemas/`).
- Community health files: CODE_OF_CONDUCT.md, GOVERNANCE.md, SUPPORT.md,
  pull request template, issue templates.

### Fixed
- A tool server's list is read when it carries the members the 2026-07-28
  revision puts beside it (`resultType`, `ttlMs`, `cacheScope`, `_meta`). The
  gateway refused those, so no tool behind a server built on the official MCP
  Python SDK could be called.
- A 2026-07-28 `tools/call` result from a tool server that leaves out
  `resultType` now reaches the caller as `complete`. Clients of that revision
  require the member and rejected the result without it.

## [Engineering checkpoint] - 2026-12-19

Engineering checkpoint on `main`. Release 1a is not qualified: README and
SECURITY.md record that none of its claims are shown on a deployment, and the
`v0.1.0` tags are not that release.

### Added
- 70-crate Rust workspace with layered architecture:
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
- Verified CI: 17 jobs covering fmt, clippy, test, deny, gitleaks and zizmor.
  CodeQL runs as its own workflow. There is no osv-scanner workflow.
- JSON Schema definitions for DelegationToken, Receipt and PolicyRule.
- Getting-started guide, architecture docs, security model, policy guide,
  ADR log, contributing guide, security policy.

### Security
- `unsafe_code = "forbid"` at workspace level.
- Exact dependency version pins in `[workspace.dependencies]`.
- Hash-pinned Python requirements.
- SHA-pinned GitHub Actions with 7-day Dependabot quarantine.
- OpenSSF Scorecard. SLSA provenance covers the source archive on a final
  version tag. No binary or image is published.

[Unreleased]: https://github.com/aisecnomad/Nexus-TatarusGate/compare/main...HEAD
[Engineering checkpoint]: https://github.com/aisecnomad/Nexus-TatarusGate/commits/main
