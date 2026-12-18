<div align="center">

# Nexus TatarusGate

<img src="docs/images/hero-gate.jpg" alt="Nexus TatarusGate — Open-Source Security Gateway for AI Agents" width="420"/>

**A security gateway that checks AI agents’ tool calls against policy outside the model.**

[![Verified CI][verified-ci-badge]][verified-ci-url]
[![SBOM][sbom-badge]][sbom-url]
[![SLSA Provenance][slsa-badge]][slsa-url]
[![OpenSSF Scorecard][scorecard-badge]][scorecard-url]
[![Dependency Review][dep-review-badge]][dep-review-url]
[![License: MIT][license-badge]][license-url]
[![Release evidence][tests-badge]](docs/traceability/acceptance.md)

[Quick start](#quick-start) · [Release evidence](#release-evidence) · [Architecture](docs/architecture.md) · [Security model](docs/security-model.md) · [Policy guide](docs/policy-guide.md) · [Contributing](CONTRIBUTING.md)

</div>

> **Pre-Release 1a (in engineering).** The Linux amd64 binaries, Debian packages, OCI images and Helm charts are unsigned. Compare the [three engineering builds](docs/deployment.md) and their [recorded results](docs/how-to/pre-release-1a-claims.md). The [ten contract checks](docs/how-to/check-engineering-claims.md) run locally. **0 of 10** [release claims](docs/release-contract.md) are qualified on a deployment.

## Quick start

Run one read-only Model Context Protocol (MCP) call, revoke the transaction and verify the signed records. The [Python reference gateway](reference/README.md) runs on loopback with one tenant and one tool. It needs Unix, Git, Python 3.12 with `venv` and SQLite, OpenSSL and network access to the [pinned wheels](reference/requirements.txt).

```bash
git clone https://github.com/aisecnomad/Nexus-TatarusGate.git
cd Nexus-TatarusGate
python3.12 -I reference/demo.py
```

The demo creates temporary keys and a virtual environment. On success it ends with these lines.

```text
PASS  catalog_lookup returned Model Context Protocol (HTTP 200).
PASS  The same transaction was refused after revocation (HTTP 401).
PASS  Verified seven signed records and removed the demo environment.
```

For the Rust gateway, [run the isolated Docker pilot](docs/getting-started.md#isolated-docker-pilot) or [run a read and an approved write through stock Envoy](docs/getting-started.md#stock-envoy-pilot). To try the command-line tools, [run the revocation drill](docs/getting-started.md#rust-cli-and-local-drill) or [build and install an unsigned evaluation bundle](docs/how-to/install-evaluation-bundle.md) locally on Linux x86-64.

## Release evidence

[Release 1a](docs/release-contract.md#the-path) targets one cluster, one trust domain and stock Envoy handling buffered MCP `tools/call` requests. A first-party connector holds the backend credential and offers one internal read and one reversible write.

| Scope | What you can verify |
| --- | --- |
| [Python demo](reference/README.md) | A catalogue lookup, refusal after revocation and seven signed records. This is a separate reference implementation. |
| [Rust and stock Envoy pilot](docs/how-to/qualify-the-read-pilot.md) | A record read and one approved annotation. The backend retains a single committed note across a repeat request and a restart. The pilot uses test identities, local log replicas and a file-backed record store over a Unix socket. |
| [Rust workspace and Go packages](CONTRIBUTING.md#running-tests) | Library and integration tests cover policy, delegation and audit records. Go tests exercise verification and reconciliation off the request path. |
| [Single-image reference build](docs/how-to/build-pre-release-1a.md) | One OCI image containing five binaries, a Debian package and a [three-stage Helm chart](deploy/helm/tatarusgate/README.md) for reads. The [Debian 13 comparison](docs/engineering-results/fb040fe.md) covers revision `fb040fe` only. |
| [Per-service build](docs/how-to/install-pre-release-1a.md) | Separate images for each service and a [read-only chart](charts/tatarusgate/README.md). The [cluster rehearsal](examples/release-1a/README.md) exercises connector replacement on a retained volume. |
| [Commissioned build](deploy/distribution/README.md) | The [chart](deploy/helm/commissioned-tatarusgate/README.md) separates the processor server key from Envoy's connector-facing client key. The [three-node kind exercise](deploy/rehearsal/commission/README.md) uses temporary test identities for an authenticated read. |
| [Isolated Envoy measurements](docs/traceability/envoy-isolated/README.md) | The run at `f910b7d` used three network namespaces on one Linux host and an in-memory record handler. Its timings cannot establish deployed route latency. |
| [Embedded approval host](docs/how-to/service-approval-ceremony.md#embed-the-trusted-processor-approval-host) | The trusted host verifies a WebAuthn ceremony and stages one exact request. The standalone charts cannot stage an approved write. |
| [Deployment qualification](docs/traceability/acceptance.md) | The [acceptance matrix](docs/traceability/acceptance.json) has no candidate or results. Open checks include backend isolation, recovery, revocation timing and end-to-end p99 latency. |

The CLI also supports [bounded WAL reconciliation](docs/how-to/reconcile-replicas.md). The [backend replacement rehearsal](deploy/rehearsal/README.md) checks the retained note and commit after the record service restarts. The full route still needs an independent recovery check.

The [evidence register](docs/traceability/evidence.md) links individual requirements to named tests and records their limitations. Only the [release contract](docs/release-contract.md) defines the criteria for Release 1a. Streaming, third-party tools, content inspection, sidecars, middleware and hooks are outside that scope.

<a name="the-why"></a>
<a name="the-what"></a>

## Why check the tool call?

An assistant reading a customer record may see instructions embedded in a note. A model might then request a write. The gateway can check who delegated that task, which record the caller may change and whether a person approved the exact request. A classifier’s assessment of the note cannot grant permission.

[AgentDojo](https://arxiv.org/abs/2406.13352) and [AgentDyn](https://arxiv.org/abs/2602.03117) study how prompt-injection defences affect task success and refusal rates. For TatarusGate, see the [in-process measurements](docs/benchmark-results-deterministic.md), [local Envoy timing guide](docs/how-to/measure-read-pilot.md) and [planned model evaluations](docs/benchmarks.md). Deployed route latency remains unmeasured.

## Architecture at a glance

The [target architecture](docs/architecture.md) separates policy decisions, credential exchange, dispatch and audit. The [component map](docs/traceability/coverage.md) and [known limits](docs/kernel/known-limits.md) describe what exists today.

![Target architecture and trust boundaries](docs/images/architecture-overview.svg)

| Design rule | Where to inspect the implementation |
| --- | --- |
| A team policy cannot relax the platform’s mandatory rules. Policy evaluation errors deny the call. | [Cedar policy tests](crates/tatarus-policy/tests/shipped_floor.rs) |
| Delegated authority can only narrow. Each token binds one audience and a caller key, and expires within 60 seconds or when its parent expires, whichever comes first. | [Token Service tests](crates/tatarus-token-service/tests/phase1_attack_matrix.rs) |
| An approval covers the exact request. The connector applies the approved annotation only once. | [Approved write integration tests](crates/tatarus-extproc-server/tests/token_exchange/approved.rs) |
| A gateway with a revocation heartbeat at least five seconds old refuses writes. Revocation cannot undo committed work. | [Revocation tests](crates/tatarus-pep/tests/fail_closed.rs) |
| A high-impact dispatch needs a durable intent record. | [Dispatch recorder tests](crates/tatarus-dispatch-record/tests/dispatch_record.rs) |

Track crate-level coverage in the [component map](docs/traceability/coverage.md) and [kernel status](docs/kernel/status.md). [Crate status](docs/kernel/crate-status.md) lists which crates a binary links and which are library-only.

The [delegation model](docs/architecture.md#identity-and-delegation) allows two hops by default, with a ceiling of three. Agents and tool servers marked `agentic: true` spend a hop. Plain tool servers and models do not.

![Delegation and token exchange](docs/images/delegation-model.svg)

The gateway can govern only traffic that passes through it. Operators must [isolate the backend](docs/deployment.md#network-security), enforce default-deny egress and keep backend credentials out of agent workloads. [RC-1](docs/release-contract.md#rc-1-there-is-no-way-round) requires deployment evidence that neither workloads nor the proxy can reach the backend directly. The thin `agentgateway` fork and the boundary sidecar remain experimental. In-process middleware and local hooks offer advisory checks.

## Build and dependency checks

[Verified CI](.github/workflows/verified-ci.yml) checks the locked [Rust workspace](Cargo.toml), [dependency policy](deny.toml), formatting, Clippy, tests and documentation. It also runs Go race tests, TypeScript conformance checks, the Python reference drill and named tests from the evidence register. See the [SBOM workflow](.github/workflows/sbom.yml) and [source provenance workflow](.github/workflows/slsa-provenance.yml) for the build records.

## Proposed editions

This table describes the longer-term design. Neither edition has shipped.

| Feature | Core (MIT) | Enterprise |
|---------|:----------:|:----------:|
| Engine, Cedar policy, eight-gate lifecycle | &#x2713; | &#x2713; |
| Signed receipts, receipt chain, reconciliation | &#x2713; | &#x2713; |
| Kill switch (single cluster) | &#x2713; | &#x2713; |
| Token Service, delegation, SPIFFE identity | &#x2713; | &#x2713; |
| Fast-path inspection, human approval | &#x2713; | &#x2713; |
| Multi-cluster revocation (global tier) | — | &#x2713; |
| Deep-path auditor | Open-weight auditor | Customer-supplied auditor model |
| MNPI barriers and processing domains | — | &#x2713; |
| Native Token Vault, admin console | — | &#x2713; |

---

## Documentation map

| Goal | Start here | Also see |
|------|-----------|----------|
| **Run locally today** | [Getting Started](docs/getting-started.md) | [Reference Gateway](reference/README.md) · [Phase 0 Local Drill](docs/phase-0.md) |
| **Understand the architecture** | [Architecture](docs/architecture.md) | [Target Specification](docs/spec/architecture.md) · [ADRs](docs/adr/README.md) |
| **Review threat posture** | [Security Model](docs/security-model.md) | [Security Invariants](docs/security-invariants.md) · [Security Policy](SECURITY.md) |
| **Author Cedar policies** | [Policy Guide](docs/policy-guide.md) | [Executable Policy Tests](crates/tatarus-policy/tests/docs_examples.rs) |
| **Plan operations & DR** | [Deployment Guide](docs/deployment.md) | [Runbooks Index](docs/how-to/runbooks.md) · [Compliance](docs/compliance.md) |
| **Audit build & release progress** | [Release 1a Contract](docs/release-contract.md) | [Kernel Status](docs/kernel/status.md) · [Deviations](docs/kernel/deviations.md) · [Traceability](docs/traceability/README.md) · [Roadmap](docs/roadmap.md) |

### Companion projects and background essays

- [Nexus-Symbiote](https://github.com/aisecnomad/Nexus-Symbiote) creates a signed CycloneDX 1.7 inventory of an agent’s components.
- [Nexus-ShadowScan](https://github.com/aisecnomad/Nexus-ShadowScan) compares agents discovered in repositories, identity grants, logs and clouds with the approved inventory.

[Prompt-Injection Guardrails Fail in Production](https://medium.com/@EmmanuelDahunsi/your-prompt-injection-guardrails-are-just-theatre-fail-in-production-and-you-dont-even-know-12a5c1ce77f8) · [Treat AI Agents as High-Privilege Insiders](https://medium.com/@EmmanuelDahunsi/treat-ai-agents-as-high-privilege-insiders-not-chatbots-669064cceb5e) · [Agentic AI Controls That Matter (Parts 1–3)](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-controls-that-actually-matter-part-1-8785838fad69) · [Agent Control Plane (Parts 1–2)](https://medium.com/@EmmanuelDahunsi/agent-control-plane-acp-part-1-70c98c78dd3f) · [The Agentic AI Governance Gap](https://medium.com/@EmmanuelDahunsi/the-agentic-ai-governance-gap-0d7484b14aca)

---

## Contributing, security, and licence

- Read the [contributor guide](CONTRIBUTING.md) and [code provenance policy](docs/governance/code-provenance.md).
- Report security issues privately using [SECURITY.md](SECURITY.md).
- [MIT licence](LICENSE) © 2026 Emmanuel Dahunsi (AISecNomad).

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
[tests-badge]: https://img.shields.io/badge/release-evidence-blue
