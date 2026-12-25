<div align="center">

# Nexus TatarusGate

<img src="docs/images/hero-gate.jpg" alt="Nexus TatarusGate — Open-Source Security Gateway for AI Agents" width="100%"/>

**A deterministic security gateway for AI agent tool calls, outside the model loop.**

[![Verified CI][verified-ci-badge]][verified-ci-url]
[![SBOM][sbom-badge]][sbom-url]
[![SLSA Provenance][slsa-badge]][slsa-url]
[![OpenSSF Scorecard][scorecard-badge]][scorecard-url]
[![Dependency Review][dep-review-badge]][dep-review-url]
[![License: MIT][license-badge]][license-url]

[Why](#the-why) · [What it does](#what-it-does-today) · [Quick start](#quick-start) · [Planned](#planned) · [Security Model](docs/security-model.md) · [Policy Guide](docs/policy-guide.md) · [Contributing](CONTRIBUTING.md)

**Pre-Release 1a (in engineering).** Distributed artifacts are unsigned; **0 of 10** [release claims](docs/release-contract.md) are qualified on a deployment. [Recorded engineering results](docs/how-to/pre-release-1a-claims.md) · [Local 10-claim checker](docs/how-to/check-engineering-claims.md).

</div>

---

## The Why

An agent with tools acts on real systems with delegated credentials, and untrusted text in its context can steer it. A model cannot reliably separate instructions from data, so the decision about what a call may do has to sit outside the model. It also has to leave a record of who asked, under which policy, and what happened.

The longer argument, the published guardrail evidence and the control plane this project aims to become are in [background and design target](docs/background.md).

## What it does today

`tatarus-extproc-server` runs beside stock Envoy and decides each MCP `tools/call` before the tool server sees it.

```mermaid
flowchart LR
  agent[Agent] -->|"mTLS and delegation token"| envoy[Stock Envoy]
  envoy <-->|"ext_authz, ext_proc"| gateway[tatarus-extproc-server]
  gateway -->|signed intent and outcome| wal[(Write-ahead log)]
  gateway -->|token exchange| tokens[Token Service]
  tokens -->|one-operation credential| gateway
  gateway -->|tools/list| server[MCP tool server]
  envoy -->|allowed call| server
```

| Step | What the gateway does |
|------|-----------------------|
| **Authenticate** | Checks the workload's SPIFFE ID and a delegation token bound to its certificate and pod |
| **Revoke** | The standalone gateway checks signed revocations. Without a verified heartbeat, or when that heartbeat is at least five seconds old, it refuses further calls, including reads |
| **Admit** | Applies the route's rate limit and caps concurrent requests globally, per caller namespace and per delegation tree within a namespace |
| **Validate** | Matches the tool to its signed, pinned definition and checks the arguments against its schema (a [documented subset](docs/adr/0014-argument-schema-validation.md) of JSON Schema) |
| **Authorize** | Evaluates Cedar, default deny, over a signed platform floor and team bundle |
| **Bound** | Limits rate, repetition, identical calls and concurrency per delegation tree. [Signed route limits](docs/adr/0034-behaviour-limits-are-a-signed-route-setting.md) can tighten any call's limits and raise them only for eligible reads with `batched_reads` enabled |
| **Record** | Writes a signed intent to the write-ahead log before forwarding `tools/call`. The gateway has already fetched the tool definitions with `tools/list` |
| **Dispatch** | Obtains a credential for one operation and passes it to Envoy. In the [Release 1a path](docs/release-contract.md#the-path), Envoy presents that token to the connector, which alone holds the backend credential |
| **Release** | Parses the answer, rebuilds it from what it parsed and records a signed outcome. A JSON-RPC error or an unreadable answer is withheld; a tool's own `isError` result reaches the caller |

The [Release 1a gateway](docs/release-contract.md#the-path) skips content inspection at gate 6. Before dispatch, an evaluation error denies the call. At gate 8, the gateway validates the MCP response and records the outcome. If the receipt write fails, the gateway can [release a valid response marked unrecorded](crates/tatarus-extproc-server/src/deployment/response.rs). Withholding a response cannot undo a committed backend action.

The gateway answers `initialize` for MCP revisions `2025-06-18` and `2025-11-25`, `server/discover` for `2026-07-28`, and `tools/list` for all three. The agent needs a grant on that server. The list shows only tools whose served definition matches its signed pin, that the agent is granted and that policy lets it list. A listed tool can still be refused when called.

Discovery briefly reserves a call slot while the gateway reads the request body. A route at its call limit can therefore refuse a handshake. Once classified, discovery uses a separate allowance of at most 120 requests a minute per agent pod on each route, fewer on routes with a low rate ([SRV-5](docs/kernel/known-limits.md)).

To be listed or called, a tool server has to answer a `tools/list` of the `2026-07-28` revision, sent with no session, with its whole list in one JSON page ([SRV-1](docs/kernel/known-limits.md)).

With `--security-adapters` it adds an OPA advisor that can only restrict, an OpenFGA relationship check, a receipt spool and a Vault broker. It does not start without that file unless `--evaluation-adapters` declares an evaluation run.

### What it does not do

- **Read content.** Arguments and results are not scanned for personal data, secrets or prompt injection.
- **Forward a write on policy alone.** A write also needs a person's approval of that exact request, and the standalone server can take one only in its isolated engineering pilot.
- **Mediate more than MCP tool calls and discovery.** No streaming, resources, prompts, A2A or model APIs.
- **Control the network.** It governs only what is sent through it. [Isolate the tool server](docs/deployment.md#network-security) and keep its credentials out of agent workloads.
- **Share state between replicas.** The session key, budgets and behaviour counts stay in one process's memory.

[Known limits](docs/kernel/known-limits.md) lists the rest.

<a id="what-runs-today"></a>
## Quick start

### 1. Read through the gateway with an unmodified MCP client

The official MCP Python client lists and calls tools through stock Envoy, `tatarus-extproc-server`, the Token Service and the pilot tool server, all on loopback with disposable keys. It runs once per protocol era.

Requires Linux x86-64, Git, a C compiler, the Rust toolchain in [`rust-toolchain.toml`](rust-toolchain.toml), Python 3.12+ with `venv`, `curl`, and network access for the pinned Envoy release (about 107 MB) and the [hash-pinned client packages](examples/mcp-client/requirements.txt). The first Rust build takes several minutes.

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate

# Stock Envoy 1.40.2, checked against the digest the repository pins
envoy="$PWD/target/envoy-1.40.2"
mkdir -p target
curl --fail --location --proto '=https' --proto-redir '=https' --output "$envoy" \
  https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64
pin=$(sed -n 's/^[[:space:]]*envoySHA[[:space:]]*=[[:space:]]*"\([0-9a-f]\{64\}\)"$/\1/p' examples/envoy-baseline/main.go)
printf '%s  %s\n' "$pin" "$envoy" | sha256sum --check --strict && chmod 0700 "$envoy"

# The official MCP client
python3 -m venv target/mcp-client
target/mcp-client/bin/python -m pip install --require-hashes --only-binary=:all: \
  -r examples/mcp-client/requirements.txt

TATARUS_ENVOY_BIN="$envoy" TATARUS_MCP_PYTHON="$PWD/target/mcp-client/bin/python" \
  cargo test --locked -p tatarus-extproc-server --test token_exchange -- \
  --exact --ignored --nocapture live::an_unmodified_mcp_client_reads_through_stock_envoy
```

For each era the client prints what it was allowed to do. The write is listed but refused, because no signed task covers it:

```text
protocol: 2025-11-25
tools: annotate_record, get_record
get_record inv-2026-001: Invoice 2026-001
get_record inv-2026-999: tool error
annotate_record: refused: The call could not be authorized.
```

[`client.py`](examples/mcp-client/client.py) connects to the gateway address with a workload certificate, a delegation token bound to it and the expected SPIFFE ID. The HTTP authority is `records.internal`, the pilot's registered tool server. The keys, policy and registry here are test fixtures. This exercise does not qualify a deployment.

### 2. Revocation and audit demo (Python reference, < 2 min)

Requires Unix, Git, Python 3.12 with `venv` and SQLite, OpenSSL, and network access to the [pinned wheels](reference/requirements.txt).

```bash
python3.12 -I reference/demo.py
```

The disposable loopback [reference gateway](reference/README.md) is a separate Python implementation, not the Rust binaries. It creates temporary keys and a virtual environment, runs an allow + revoke + audit-verification flow, and cleans up on exit:

```text
PASS  catalog_lookup returned Model Context Protocol (HTTP 200).
PASS  The same transaction was refused after revocation (HTTP 401).
PASS  Verified seven signed records and removed the demo environment.
```

### 3. Build and test the Rust workspace, CLI, and Go verifiers

Requires Unix with Rust `1.100.0` (pinned in [`rust-toolchain.toml`](rust-toolchain.toml); MSRV `1.97.0`), Python 3.12+, and Go `1.26.12+` with `cgo` and a C compiler for the race detector.

```bash
# Build and test the locked Rust workspace (71 crates, 11 binaries)
cargo test --workspace --locked
cargo build --locked -p tatarusctl
python3 -B examples/local_drill.py "${CARGO_TARGET_DIR:-target}/debug/tatarusctl"

# Run Go verification & JCS contract oracle tests
go -C controller test -race -count=1 ./...
go -C contracts/jcs/go test -count=1 ./...
```

`tatarusctl` commands available today include key/journal init & repair, revocation `serve`/`kill`/`watch`/`revocation-checkpoint`, [`reconcile-wal`](docs/how-to/reconcile-replicas.md), `receipt-append`/`receipt-verify`, and `policy verify` / `rollback-propose` / `rollback-cosign` / `rollback` ([Getting Started](docs/getting-started.md#local-cli-commands)).

---

## Planned

None of these is on the gateway's request path today.

| Design element | Where it stands |
|----------------|-----------------|
| Content inspection of arguments and results | Experimental `tatarus-inspectd` offers deterministic scanners, an optional upstream classifier and a queue for an operator-supplied auditor model. No model ships. Review the [local scanner results](docs/benchmark-results-local-scanners.md) separately |
| Taint tracking across a delegation tree | The standalone gateway lacks a live source and treats unknown taint as fully tainted. Embedders can provide a [live taint source](crates/tatarus-extproc-server/src/deployment/mod.rs) |
| Human approval in normal operation | The standalone gateway refuses high-impact calls. A trusted embedded [approval host](docs/how-to/service-approval-ceremony.md) can stage the engineering pilot's annotation operation |
| A2A call mediation | Not built |
| Model API mediation and egress control | The boundary sidecar and `tatarus-engined` are experimental; the `tatarus-egress` crate is in no binary |
| Streaming answers to the caller | Not built. Each answer is buffered, checked and rebuilt |
| AgentBOM admission, memory guard, legal holds, multi-cluster revocation | Libraries in no binary |
| Agent framework integration | [Cooperative middleware](docs/how-to/framework-middleware.md) and `tatarus-hook`. The agent's host has to call them, so they are not a boundary |

The [proposed editions](docs/background.md#proposed-editions) describe an open-weight auditor for Core and a customer-supplied auditor model for Enterprise. Neither edition has shipped.

## Architecture

The workspace has **71 Rust crates** and builds **11 binaries**. The 53 crates linked into binaries form the trusted computing base and are the workspace's `default-members`. Each of the 18 library-only crates declares its tier in its own manifest: 17 experimental crates and one test support crate. CI rejects any binary that links one until a maintainer explicitly promotes it. See [crate status](docs/kernel/crate-status.md), its machine-readable [`trusted-computing-base.json`](docs/kernel/trusted-computing-base.json), [kernel status](docs/kernel/status.md) and the [component map](docs/traceability/coverage.md).

| Binary | What it is |
|--------|------------|
| `tatarus-extproc-server` | The gateway described above |
| `tatarus-tokend` | Token Service: issues and exchanges delegation tokens |
| `tatarus-wald` | One write-ahead log replica |
| `tatarus-connector` | The pilot tool server and its record store |
| `tatarus-approval-verifier` | The signing page for a person's approval |
| `tatarus-devproxy` | Devcontainer proxy for the read pilot |
| `tatarusctl` | Operator commands: revocation and kill, receipts, journals, policy rollback |
| `tatarus-sidecar`, `tatarus-engined`, `tatarus-inspectd`, `tatarus-hook` | Experimental: boundary sidecar, its egress authority, inspection service and command-hook translator. No release claim covers them |

### Delegation

The Token Service exchanges a token at each hop, using [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) parameter names in a JSON body. Authority narrows and never widens:

- **60-second maximum lifetime**, which bounds a missed revocation.
- **Single audience**, valid at exactly one destination.
- **Key-bound (`cnf`)**, so a stolen token cannot be replayed from another workload.
- **Hop budget** defaults to 2 with a ceiling of 3. Agents and tool servers marked `agentic: true` in the Registry spend a hop. Plain tool servers and models do not.

---

## Build and supply-chain controls

[Verified CI](.github/workflows/verified-ci.yml) enforces these workspace, dependency, and pipeline controls on every PR and push to `main` ([`Cargo.toml`](Cargo.toml), [`deny.toml`](deny.toml)). Source provenance, the SBOM and the Scorecard have workflows of their own.

| Control | Enforced rule |
|---------|--------------|
| **Exact pins & locked builds** | All third-party Rust dependencies use `=` version pins (`--locked`); Rust pinned to `1.100.0` (MSRV `1.97.0`); Go pinned to `1.26.12` |
| **Memory & panic safety** | `forbid(unsafe_code)` plus `deny` on `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, and truncation casts |
| **Single crypto & TLS 1.3** | `aws-lc-rs` only via `tatarus-crypto`; `ring`, `openssl`, `openssl-sys`, `native-tls` banned; TLS 1.2 not compiled in |
| **No ambient network trust** | `reqwest`, `rustls-native-certs`, and `webpki-roots` banned; all TLS uses `tatarus-net` with explicit trust bundles |
| **Dependency & licence audit** | `cargo-deny` checks RustSec advisories, the licence allowlist and crates.io-only sources. The separate [Scorecard](.github/workflows/scorecard.yml) workflow reports findings on `main` and weekly. Its OSV checks are advisory. |
| **Cross-language verification & CI attestation** | Rust/Go/Python JCS differential fuzzing (`canon-difffuzz`), SHA-pinned GitHub Actions, read-only default token, [SLSA source provenance](.github/workflows/slsa-provenance.yml), [CycloneDX SBOM](.github/workflows/sbom.yml), OpenSSF Scorecard |

---

## Documentation map

| Goal | Start here | Also see |
|------|-----------|----------|
| **Run locally today** | [Getting Started](docs/getting-started.md) | [Reference Gateway](reference/README.md) · [Phase 0 Local Drill](docs/phase-0.md) |
| **Understand the architecture** | [Architecture](docs/architecture.md) | [Background and design target](docs/background.md) · [Target Specification](docs/spec/architecture.md) · [Crate Status](docs/kernel/crate-status.md) · [ADRs](docs/adr/README.md) |
| **Review threat posture** | [Security Model](docs/security-model.md) | [Security Invariants](docs/security-invariants.md) · [Security Policy](SECURITY.md) |
| **Author Cedar policies** | [Policy Guide](docs/policy-guide.md) | [Executable Policy Tests](crates/tatarus-policy/tests/docs_examples.rs) |
| **Plan operations & DR** | [Deployment Guide](docs/deployment.md) | [Runbooks Index](docs/how-to/runbooks.md) · [Compliance](docs/compliance.md) |
| **Audit build & progress** | [Acceptance Dashboard](docs/traceability/acceptance.md) | [Kernel Status](docs/kernel/status.md) · [Deviations](docs/kernel/deviations.md) · [Evidence Register](docs/traceability/evidence.md) · [Roadmap](docs/roadmap.md) |

### Companion projects and background essays

- **[Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote):** AgentBOM toolkit — creates a signed CycloneDX 1.7 inventory of an agent's components.
- **[Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan):** Agent discovery — compares agents discovered in repositories, identity grants, logs, and clouds against approved inventory.
- **Architecture & governance series:** [Prompt-Injection Guardrails Fail in Production](https://medium.com/@EmmanuelDahunsi/your-prompt-injection-guardrails-are-just-theatre-fail-in-production-and-you-dont-even-know-12a5c1ce77f8) · [Treat AI Agents as High-Privilege Insiders](https://medium.com/@EmmanuelDahunsi/treat-ai-agents-as-high-privilege-insiders-not-chatbots-669064cceb5e) · [Agentic AI Controls That Matter (Parts 1–3)](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-controls-that-actually-matter-part-1-8785838fad69) · [Agent Control Plane (Parts 1–2)](https://medium.com/@EmmanuelDahunsi/agent-control-plane-acp-part-1-70c98c78dd3f) · [The Agentic AI Governance Gap](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-governance-gap-0d7484b14aca)

---

## Contributing, security, and licence

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [code provenance](docs/governance/code-provenance.md).
- **Security reports:** Follow [SECURITY.md](SECURITY.md). Do not open a public issue.
- **Licence:** [MIT licence](LICENSE) © 2026 Emmanuel Dahunsi (AISecNomad). Only permissive third-party licences ship (enforced by [`deny.toml`](deny.toml)).

---

## Release 1a

- [Release 1a contract](docs/release-contract.md) · [Acceptance dashboard](docs/traceability/acceptance.md) · [Recorded engineering results](docs/how-to/pre-release-1a-claims.md) · [Local 10-claim checker](docs/how-to/check-engineering-claims.md) · [Qualification guide](docs/how-to/qualify-release-1a.md) · [Candidate review](docs/how-to/review-release-candidate.md)
- [Single-image build](docs/how-to/build-pre-release-1a.md) ([chart](deploy/helm/tatarusgate/README.md), [Debian 13 `fb040fe`](docs/engineering-results/fb040fe.md)) · [Per-service build](docs/how-to/install-pre-release-1a.md) ([chart](deploy/helm/tatarusgate/README.md); its [cluster rehearsal](examples/release-1a/README.md) is [not runnable at this revision](docs/kernel/known-limits.md#library-claims-that-are-not-a-live-control-tg-aud-077)) · [Commissioned build](deploy/distribution/README.md) ([chart](deploy/helm/tatarusgate/README.md), [`kind` exercise](deploy/rehearsal/commission/README.md)) · [Evaluation bundle](docs/how-to/install-evaluation-bundle.md)
- [Stock Envoy pilot](docs/how-to/qualify-the-read-pilot.md) · [Isolated Docker pilot](docs/getting-started.md#isolated-docker-pilot) · [Embedded approval host](docs/how-to/service-approval-ceremony.md#embed-the-trusted-processor-approval-host) · [Backend replacement rehearsal](deploy/rehearsal/README.md) · [Isolated Envoy timings](docs/traceability/envoy-isolated/README.md) · [Route latency guide](docs/how-to/measure-route-latency.md) · [Revocation collector](docs/how-to/collect-revocation-evidence.md)

---

<div align="center">

**[Why](#the-why)** · **[What it does](#what-it-does-today)** · **[Quick start](#quick-start)** · **[Architecture](docs/architecture.md)** · **[Security Model](docs/security-model.md)** · **[Contributing](CONTRIBUTING.md)** · **[Release 1a](docs/release-contract.md)**

</div>

<!-- Badge references -->
[verified-ci-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/verified-ci.yml/badge.svg
[verified-ci-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/verified-ci.yml
[sbom-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/sbom.yml/badge.svg
[sbom-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/sbom.yml
[slsa-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/slsa-provenance.yml/badge.svg
[slsa-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/slsa-provenance.yml
[scorecard-badge]: https://api.securityscorecards.dev/projects/github.com/aisecnomad/Nexus-TatarusGate/badge
[scorecard-url]: https://securityscorecards.dev/viewer/?uri=github.com/aisecnomad/Nexus-TatarusGate
[dep-review-badge]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/dependency-review.yml/badge.svg
[dep-review-url]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/workflows/dependency-review.yml
[license-badge]: https://img.shields.io/badge/License-MIT-blue.svg
[license-url]: LICENSE
