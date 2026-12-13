# Security Policy

> **Pre-Release 1a.** No release has been published. There is no container image, package, Helm chart, or prebuilt binary. Build the CLI from source with `cargo run --locked -p tatarusctl`. A documented control is not a shipped control until its acceptance evidence is linked.

## Reporting a vulnerability

Do not open a public issue for a security finding.

Report it through GitHub's private vulnerability reporting: open the **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/aisecnomad/Nexus-TatarusGate/security/advisories/new)).

The project does not publish a security email address.

Include:

- What is wrong, and what an attacker can do with it
- How to reproduce it, or a proof of concept
- Which part of the repository is affected
- Your view of the severity, if you have one

Target: acknowledge within **48 hours**, initial triage within **5 business days**.

## Scope

In scope:

- All code in this repository, built from source: the Rust crates under `crates/`, including `tatarusctl`, the Go controller under `controller/`, the reference gateway under `reference/`, the conformance suite under `conformance/`, the canonical-JSON contract and its oracles under `contracts/`, the JSON schemas under `schemas/`, the fuzz targets under `fuzz/`, the examples and drills under `examples/`, and the tools under `tools/`
- Policy examples and other documentation that a reader would copy into a deployment
- The workflows in `.github/workflows/`
- The design of the Engine, the Token Service, delegation, revocation, the receipt chain, approval, and the Registry, including defects in the specification text published from this repository

Out of scope:

- Prompt injection that stays inside the actions policy already allows. The design limits what an agent can do, not what a model will say
- The key manager's hardware and its physical security
- An enterprise identity provider's own vulnerabilities
- A third-party model provider's API
- Unmodified upstream agentgateway. Report those to [agentgateway](https://github.com/agentgateway/agentgateway/security)

## Safe harbor

Security research conducted in good faith is welcome when it:

- Targets your own deployment, your own local build of any code in this repository, or this repository's tests
- Does not access, modify, or destroy someone else's data
- Does not disrupt a service you do not own
- Is reported here before any public disclosure
- Follows applicable law

## What a release has to meet

The first release requires the following controls.

- Sign images and binaries with Sigstore keyless signing
- Publish SLSA provenance that names this repository, a protected tag, and the builder
- Rebuild on a second builder under a different administrative domain, and publish only when the digests match
- Publish a signed CycloneDX SBOM
- Use short-lived credentials for publication. Two maintainers approve a release

The SLSA workflow produces signed source-archive attestations as CI artifacts on manual dispatches and `v*` tag pushes. On a tag push, the ancestry guard requires the release commit to be on `main`. The SHA-256-pinned `slsa-verifier` verifies the Sigstore signature, Rekor entry, source repository, tag and builder. The pinned-values check reads the authenticated bundle's statement and requires the source commit to match the workflow's selected commit. It checks the subject digest, repository and owner identities, tag, push event, entry point, builder and build type against the release policy in `tools/ci/release.lock`. [Provenance workflow](.github/workflows/slsa-provenance.yml)

The hosted rehearsal authenticated the genuine branch archive and required both checks to report the expected refusal for a release tag, a wrong repository and an altered archive. Separate checks refused the off-main commit and the substituted branch ref. The generator skipped its publication job. [Hosted rehearsal](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47598281061)

The commit under release supplies the lock, gate code and verifier pin. The trust root requires a ruleset that prevents updates and deletion of release tags and a separate publishing identity. The generator call grants `contents: write` because its reusable workflow declares it for an optional job. TatarusGate sets `upload-assets: false` and relies on repository rulesets to constrain that grant. Protected-tag release verification, the independent second builder, two-maintainer publication, signed binaries and customer-side release verification remain open.

The [binary rebuild and review preflight](docs/how-to/review-release-candidate.md)
compares five Release 1a services and checks two detached reviews of the
tag object, artifact hashes and deployed claim records. It runs separately
from the source checks and cannot publish. All outstanding release
conditions above still apply.

The [binary distribution verifier](docs/how-to/verify-release-distribution.md)
checks per-service provenance, keyless signatures on each binary and its
CycloneDX inventory, the builder signature and two distribution endorsements.
Its private review step requires the candidate preflight. The
[builder procedure](docs/how-to/verify-release-distribution.md#prepare-unsigned-inventories-in-the-builder)
prepares unsigned Cargo inventories for review and completion. The source workflow
does not yet produce these binary proofs. A complete signed distribution
and a customer verification rehearsal remain outstanding.

## Dependencies and workflow permissions

- Python dependencies of the reference gateway are pinned by hash in `reference/requirements.txt`
- Third-party GitHub Actions are pinned by commit SHA
- The always-on **Verified CI** workflow grants `contents: read` only. Jobs that need a token for Scorecard or provenance set that permission on that job alone
- CodeQL runs through GitHub's default setup, which is already enabled. A second, advanced CodeQL workflow cannot upload results while that setup is on, so this repository does not add one
- Dependabot is configured with a three-day cooldown, which is the 72-hour wait before a new third-party version is adopted. Two maintainers can waive it for a security fix; that waiver is an owner action, not something this file performs

## Repository settings this policy does not change

Branch protection, rulesets, secret scanning, and push protection are repository settings. This change does not modify them. The active `main` branch ruleset and recommended governance settings are recorded in [docs/governance/branch-protection.md](docs/governance/branch-protection.md). Enabling GitHub secret scanning and push protection is an owner action recorded in that document.
