# Security Policy

> **Pre-Release 1a.** No release artefact has been published: there is no container image, package, Helm chart, or prebuilt binary. The Git tags `v0.1.0-rc.1` and `v0.1.0` mark engineering prereleases of the source tree only (SemVer 0.x, no stability promise) and exercise the provenance workflow; they are not Release 1a and carry no deployment qualification. Build the CLI from source with `cargo run --locked -p tatarusctl`. A documented control is not a shipped control until its acceptance evidence is linked in the [Release 1a contract](docs/release-contract.md).

---

## Reporting a vulnerability

Do not open a public issue or pull request for a security finding.

| Field | Detail |
|-------|--------|
| **Channel** | GitHub Private Vulnerability Reporting only — open the **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/aisecnomad/Nexus-TatarusGate/security/advisories/new)) |
| **Email** | None published |
| **Target response** | Acknowledgement within **48 hours**; initial triage within **5 business days** |

Include these four items in your report:

1. **Impact:** What is broken and what an attacker gains.
2. **Reproduction:** Minimal steps, test case, or proof of concept.
3. **Location:** Exact crate, file path, workflow, or specification section affected.
4. **Severity estimate:** Optional, with your reasoning.

---

## Scope

### In scope

All source code, policies, workflows, and design specifications published from this repository:

| Surface | Covered paths / artifacts |
|---------|--------------------------|
| **Source built locally** | Rust workspace (`crates/`, including `tatarusctl`), Go controller (`controller/`), reference gateway (`reference/`), conformance suite (`conformance/`), canonical-JSON contract and oracles (`contracts/`), JSON schemas (`schemas/`), fuzz targets (`fuzz/`), examples and drills (`examples/`), and build/verification scripts (`tools/`) |
| **Deployment guidance** | Policy examples and configuration snippets a reader would copy into a deployment |
| **CI & release pipelines** | GitHub Actions workflows under `.github/workflows/` |
| **Security design** | Engine, Token Service, delegation, revocation, receipt chain, human approval, and Registry — including defects in the specification text under `docs/spec/` |

### Out of scope

| Excluded item | Why it sits outside TatarusGate's trust boundary |
|---------------|--------------------------------------------------|
| **Prompt injection inside allowed actions** | TatarusGate bounds what an agent can execute, not what a model outputs within an explicit `permit` |
| **Key manager hardware** | Physical security and side-channel posture of the HSM/KMS belong to the module vendor and operator (**Assumed**) |
| **Enterprise IdP internals** | Vulnerabilities inside Okta, Entra ID, Keycloak, or another upstream IdP |
| **Third-party model provider APIs** | Defects in external model providers' own infrastructure |
| **Unmodified upstream `agentgateway`** | Report upstream defects directly to [agentgateway security](https://github.com/agentgateway/agentgateway/security) |

---

## Safe harbor

Good-faith security research is welcome when it meets every condition below:

- Targets your own deployment, your own local build of any code in this repository, or this repository's tests.
- Does not access, modify, or destroy another party's data.
- Does not disrupt any service you do not own.
- Is reported privately here before any public disclosure.
- Complies with applicable law.

---

## What a release has to meet

Before the first release publishes, every requirement below must be closed and verified:

| Requirement | Status today | Evidence / open gap |
|-------------|-------------|---------------------|
| **SLSA source-archive provenance** | **Implemented in CI** (non-publishing) | [`.github/workflows/slsa-provenance.yml`](.github/workflows/slsa-provenance.yml) emits signed source-archive attestations on `v*` tag pushes and manual runs; ancestry guard requires the commit on `main`; SHA-256-pinned `slsa-verifier` checks Sigstore signature, Rekor log entry, repo, tag, builder, and `tools/ci/release.lock` policy. Verified in [hosted rehearsal run `47598281061`](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47598281061) (accepted genuine branch archive; rejected wrong tag, wrong repo, altered archive, off-main commit, and substituted ref). |
| **Binary rebuild & review preflight** | **Implemented offline** (non-publishing) | [`docs/how-to/review-release-candidate.md`](docs/how-to/review-release-candidate.md) compares five Release 1a services and verifies two detached reviews of the tag object, artifact hashes, and deployed claim records. |
| **Binary distribution verifier** | **Implemented offline** (non-publishing) | [`docs/how-to/verify-release-distribution.md`](docs/how-to/verify-release-distribution.md) checks per-service provenance, keyless signatures on each binary and its CycloneDX inventory, the builder signature, and two distribution endorsements (private review requires the candidate preflight). The source workflow does not yet produce these binary proofs; a complete signed distribution and customer verification rehearsal remain open. |
| **Keyless Sigstore image & binary signing** | **Open** | No release binary or container image is published yet. |
| **Independent second builder** | **Open** | Rebuild under a second administrative domain and publish only on digest match. |
| **Two-maintainer release publication** | **Open** | Short-lived publishing credentials with two-maintainer approval and separate publishing identity. |
| **Signed CycloneDX SBOM** | **Partial** | [`.github/workflows/sbom.yml`](.github/workflows/sbom.yml) generates a reference-gateway CycloneDX SBOM, and the [builder procedure](docs/how-to/verify-release-distribution.md#prepare-unsigned-inventories-in-the-builder) prepares unsigned Cargo service inventories for review and completion; signed release SBOMs remain open. |
| **Protected-tag ruleset & customer verification** | **Open** | Requires repository ruleset blocking tag updates/deletions and a completed customer verification rehearsal against a signed distribution. |

> **Warning: Known trust boundary in current provenance workflow.** The commit under release currently supplies `tools/ci/release.lock`, gate code, and the verifier pin. The reusable SLSA generator requests `contents: write` for an optional upload job; TatarusGate sets `upload-assets: false` and relies on repository rulesets to constrain that permission until a separate publishing identity and protected-tag ruleset are enforced.

---

## Dependencies and workflow permissions

Controls enforced in repository configuration today ([`.github/workflows/verified-ci.yml`](.github/workflows/verified-ci.yml), [`deny.toml`](deny.toml)):

| Control | Enforcement |
|---------|-------------|
| **GitHub Actions pinning** | Every third-party action is pinned to a full commit SHA (verified by `tools/ci/check_action_pins.py` and `zizmor`) |
| **Least-privilege tokens** | **Verified CI** grants `contents: read` at the workflow level; jobs requiring extra scopes (Scorecard, provenance) grant them on that job only |
| **Reference Python hashes** | Reference gateway wheels are hash-pinned in `reference/requirements.txt` (`--require-hashes --only-binary=:all:`) |
| **Rust dependency locks** | Exact `=` pins in `Cargo.toml`, locked builds (`--locked`), `cargo-deny` advisory/licence/source checks |
| **CodeQL** | Runs through GitHub's default setup; no duplicate advanced workflow is added because default setup blocks parallel SARIF uploads |
| **Dependabot cooldown** | Configured with a 72-hour (three-day) cooldown before adopting new third-party versions; waiving it for an urgent security fix is a two-maintainer owner action |

---

## Repository settings outside Git

Branch protection, tag rulesets, secret scanning, and push protection are GitHub repository settings not modified by files in this repository. The active `main` ruleset and recommended governance controls — including enabling secret scanning and push protection as owner actions — are documented in [docs/governance/branch-protection.md](docs/governance/branch-protection.md).
