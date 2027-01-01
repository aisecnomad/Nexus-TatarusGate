# Security Policy

> **Pre-Release 1a.** GitHub prereleases [`v0.1.0-pre.1a.1`](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.1) and [`v0.1.0-pre.1a.2`](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.2) publish a Linux amd64 binary archive, a Debian package, and a single-host evaluation bundle (recorded run: **10 of 10** single-host evaluation checks). Those files are prereleases. They are not a production release, they carry no deployment qualification, and their signatures use a disposable evaluation key. There is still no production-signed container image, package, Helm chart, or prebuilt binary. The Git tags `v0.1.0-rc.1` and `v0.1.0` mark engineering source tags only (SemVer 0.x, no stability promise) and exercise the provenance workflow; they are not Release 1a. A documented control is not a shipped control until its acceptance evidence is linked in the [Release 1a contract](docs/release-contract.md). Production qualification is **0 of 10** claims shown on the path, and test-environment qualification is **0 of 10**. A test-environment result, if later recorded, is not production evidence ([ADR 0035](docs/adr/0035-pre-release-1a-test-environment-qualification.md)).

To build and inspect the CLI from a reviewed checkout, run `cargo run --locked -p tatarusctl -- --help`.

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

Every requirement below must be closed and verified before the first production release. The GitHub prereleases above do not close these requirements:

| Requirement | Status today | Evidence / open gap |
|-------------|-------------|---------------------|
| **SLSA source-archive provenance** | **Implemented in CI** (non-publishing) | [`.github/workflows/slsa-provenance.yml`](.github/workflows/slsa-provenance.yml) emits signed source-archive attestations on final `vMAJOR.MINOR.PATCH` tag pushes and manual runs. A prerelease or build tag such as `v0.1.0-rc.1` does not start that push run, and a manual run on one records the skip instead of failing the release gate. The gate still accepts only `vMAJOR.MINOR.PATCH`. The ancestry guard requires the commit on `main`. SHA-256-pinned `slsa-verifier` checks the Sigstore signature, Rekor log entry, repo, tag, builder, and `tools/ci/release.lock`. Verified in [hosted rehearsal run `47598281061`](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47598281061) (accepted a genuine branch archive; rejected the wrong tag, the wrong repo, an altered archive, an off-main commit, and a substituted ref). |
| **Binary rebuild & review preflight** | **Implemented offline** (non-publishing) | [Candidate verification](docs/how-to/review-release-candidate.md) compares five Release 1a services and verifies two detached reviews of the tag object, artifact hashes, deployed claim records and checked main ruleset digest. Reviewers must independently confirm the GitHub export is authentic and current. |
| **Binary distribution verifier** | **Implemented offline** (non-publishing) | [`docs/how-to/verify-release-distribution.md`](docs/how-to/verify-release-distribution.md) checks per-service provenance, keyless signatures on each binary and its CycloneDX inventory, the builder signature, and two distribution endorsements (private review requires the candidate preflight). The [opt-in producer](docs/how-to/verify-release-distribution.md#authorize-the-protected-service-jobs) requires a protected final-tag push, an independently signed rebuild and two signatures on the exact signing request. It has offline tests only. A live signed distribution and customer verification rehearsal remain open. |
| **Keyless Sigstore image & binary signing** | **Open** | The disabled-by-default service jobs prepare keyless binary signatures for review. Live signing, container signatures and publication remain open. A [separate workflow](.github/workflows/pre-release-1a-signatures.yml) signs engineering builds of `main` as [proof of origin](docs/how-to/verify-pre-release-1a.md) only. |
| **Independent second builder** | **Open** | Rebuild under a second administrative domain and publish only on digest match. |
| **Two-maintainer release publication** | **Open** | Short-lived publishing credentials with two-maintainer approval and separate publishing identity. |
| **Signed CycloneDX SBOM** | **Partial** | [`.github/workflows/sbom.yml`](.github/workflows/sbom.yml) generates a reference-gateway CycloneDX SBOM, and the [builder procedure](docs/how-to/verify-release-distribution.md#prepare-unsigned-inventories-in-the-builder) prepares unsigned Cargo service inventories for review and completion. The service jobs bind the final inventories to the same signing request as the five binaries. Live signed SBOM verification remains open. |
| **Protected release tags** | **Active** | Ruleset `release tags` (`28939859`) is enforced. It targets `refs/tags/v*`, allows creating a tag, and blocks deletion, update, and non-fast-forward moves. There are no bypass actors. Confirmed from the live ruleset on 17 December 2026. |
| **Customer verification of a signed distribution** | **Open** | The tag ruleset does not by itself complete a customer rehearsal against a signed binary distribution. |

> **Warning: Known trust boundary in current provenance workflow.** The commit under release currently supplies `tools/ci/release.lock`, the gate code, and the verifier pin. The reusable SLSA generator requests `contents: write` for an optional upload job; TatarusGate sets `upload-assets: false`. Ruleset `28939859` now blocks moving or deleting a `v*` tag. A separate publishing identity is still not in place, so that `contents: write` grant is not a publisher.

## Release tags and signing

Live repository rulesets, read from GitHub on 17 December 2026. Files in this repository do not change them.

| Ruleset | ID | What it enforces now |
|---------|----|----------------------|
| `main` | `28669761` | Active. Deletion and force-push are blocked. A pull request is required, with **zero** approving reviews and without approval of the latest push. CodeQL, code quality, and Copilot code review are on. `Verified CI` is a strict required check. The maintainer decision of 17 December 2026 keeps `required_approving_review_count` and `require_last_push_approval` at those pre-activation values until a second trusted maintainer with write access is confirmed. |
| `release tags` | `28939859` | Active since 2026-12-07. Targets `refs/tags/v*`. A new tag may be created. An existing tag cannot be deleted, updated, or moved. No bypass actors. |

Tag signing, as of the tags cut on 17 December 2026:

- `v0.1.0` and `v0.1.0-rc.1` are annotated tags. `git verify-tag` reports no signature on either. They are not signed releases.
- Maintainer signing keys are not published. An unsigned tag is not a signature control. Immutability comes from ruleset `28939859`, not from a signature.
- When signing keys are published, a release tag has to be an annotated tag signed by a published maintainer key. Until then, do not describe a tag as signed, and do not treat creating a tag as publishing a release.

## What publication still requires

These gates remain open for production publication.

- An independent second builder, and publication only when the digests match.
- Two-maintainer approval with short-lived publishing credentials and a publishing identity separate from the tag creator.
- Keyless Sigstore signatures on production binaries and container images.
- A signed CycloneDX SBOM for the release. The reference-gateway workflow and the unsigned Cargo inventory procedure are not that SBOM.
- A completed customer verification rehearsal against a signed distribution.
- The two `main` review settings named above, which the maintainer has deferred.

---

## Dependencies and workflow permissions

Controls enforced in repository configuration today ([`.github/workflows/verified-ci.yml`](.github/workflows/verified-ci.yml), [`deny.toml`](deny.toml)):

| Control | Enforcement |
|---------|-------------|
| **GitHub Actions pinning** | Every third-party action is pinned to a full commit SHA (verified by `tools/ci/check_action_pins.py` and `zizmor`), except the SLSA reusable builder. Generator v2.1.0 must be called as `@v2.1.0`. A 40-character SHA, including `f7dd8c54c2067bafc12ca7a55595d5ee9b75204a` (the commit of tag v2.1.0), fails the generator with `Expected ref of the form refs/tags/vX.Y.Z`. Scorecard's Pinned-Dependencies alert on those `uses:` lines is this constraint, documented in the workflow and in [tools/ci/README.md](tools/ci/README.md). The two alert instances are dismissed as `won't fix` with this rationale; a new location or a removable constraint is triaged afresh. |
| **Least-privilege tokens** | **Verified CI** grants `contents: read` at the workflow level; jobs requiring extra scopes (Scorecard, provenance) grant them on that job only |
| **Reference Python hashes** | Reference gateway wheels are hash-pinned in `reference/requirements.txt` (`--require-hashes --only-binary=:all:`) |
| **Rust dependency locks** | Exact `=` pins in `Cargo.toml`, locked builds (`--locked`), `cargo-deny` advisory/licence/source checks |
| **CodeQL** | Runs through GitHub's default setup; no duplicate advanced workflow is added because default setup blocks parallel SARIF uploads |
| **Dependabot cooldown** | [Dependabot](.github/dependabot.yml) applies a 7-day cooldown to routine version update proposals. Security updates are exempt from the automated delay. Project policy requires two maintainers to authorize early adoption for an urgent fix. |
| **Dependency update coverage** | Every `requirements.txt`, `go.mod`, Cargo workspace and npm lock directory is covered by [.github/dependabot.yml](.github/dependabot.yml). `DependencyUpdateCoverage` in [tools/ci/tests/test_governance.py](tools/ci/tests/test_governance.py) fails CI when a manifest has no update path or a configured directory does not exist. |
| **Unfixed advisory isolation** | Pillow `GHSA-rr9w-vmjp-9cg9` has no fixed wheel at the reviewed revision. The isolated CrewAI compatibility environment blocks `PIL.ImageMath` and `PIL._imagingmath` before framework import; a runtime test and an offline governance test pin that control, while [dependency-review.json](sdk/python/crewai_tests/dependency-review.json) records the hash, advisory and disposition. |

---

## Repository settings outside Git

Branch protection, tag rulesets, secret scanning, and push protection are GitHub repository settings. Files in this repository do not change them. The live `main` and `release tags` rulesets are summarized above. Secret scanning is on: it opened alert #1. Push protection and the other settings outside rulesets are recorded in [docs/governance/branch-protection.md](docs/governance/branch-protection.md).
