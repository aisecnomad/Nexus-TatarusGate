# Security Policy

TatarusGate is in active pre-Release 1a development. No release has been published: there is no container image, package, Helm chart, or published `tatarusctl` release binary (although `crates/tatarusctl` builds from source in this workspace). A control described in the documentation is not a control that exists until its acceptance evidence is linked. This policy says how to report a vulnerability in what is in this repository, and what a release will have to meet before one is published.

## Reporting a vulnerability

Do not open a public issue for a security finding.

Report it through GitHub's private vulnerability reporting: open the **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/aisecnomad/Nexus-TatarusGate/security/advisories/new)).

The project does not publish a security email address.

Include:

- What is wrong, and what an attacker can do with it
- How to reproduce it, or a proof of concept
- Which part of the repository is affected
- Your view of the severity, if you have one

We aim to acknowledge a report within **48 hours** and to give an initial triage within **5 business days**. Remediation timelines for confirmed Critical and High issues will be tracked once the first packaged release ships; prior to Release 1a, fixes land directly on `main`.

## Scope

In scope:

- The 38-crate Rust kernel workspace under `crates/` (Engine, PEP, Policy, PAP, Token Service, Revocation, WAL, Audit Ledger, Registry, MCP, Envoy, Egress, Vault, Approval, Inspection, and `tatarusctl`)
- The Go off-path controller and differential verifiers under `controller/` and `contracts/jcs/go`
- The TypeScript decision conformance oracle under `conformance/` and JSON schemas under `schemas/`
- The Python reference gateway under `reference/` and canonical-JSON oracle under `contracts/jcs/python`
- The libFuzzer harness under `fuzz/` and CI/release workflows under `.github/workflows/` and `tools/ci/`
- Policy examples and other documentation that a reader would copy into a deployment
- The design of the Engine, the Token Service, delegation, revocation, the receipt chain, approval, and the Registry, including defects in the specification text published from this repository

Out of scope:

- Prompt injection that stays inside the actions policy already allows. The design limits what an agent can do, not what a model will say
- The key manager's hardware and its physical security
- An enterprise identity provider's own vulnerabilities
- A third-party model provider's API
- Unmodified upstream agentgateway. Report those to [agentgateway](https://github.com/agentgateway/agentgateway/security)

## Safe harbor

Security research conducted in good faith is welcome when it:

- Targets your own deployment, local builds of any code in this repository, or this repository's tests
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

The SLSA workflow produces signed source-archive attestations as CI artifacts on manual dispatches and `v*` tag pushes. On a tag push, the ancestry guard checks whether the tagged commit is an ancestor of `main` and fails the `gate` job if it is not; because the `provenance` job runs before `gate` and the tagged commit supplies the workflow file, the ancestry guard reddens the CI run rather than preventing attestation signing until a tag-creation ruleset with a separate release identity is enabled. The SHA-256-pinned `slsa-verifier` verifies the Sigstore signature, Rekor entry, source repository, tag and builder. The pinned-values check reads the authenticated bundle's statement and requires the source commit to match the workflow's selected commit. It checks the subject digest, repository and owner identities, tag, push event, entry point, builder and build type against the release policy in `tools/ci/release.lock`. [Provenance workflow](.github/workflows/slsa-provenance.yml)

The hosted rehearsal authenticated the genuine branch archive and required both checks to report the expected refusal for a release tag, a wrong repository and an altered archive. Separate checks refused the off-main commit and the substituted branch ref. The generator skipped its publication job. [Hosted rehearsal](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47598281061)

The commit under release supplies the lock, gate code and verifier pin. The trust root requires a ruleset that prevents updates and deletion of release tags and a separate publishing identity. The generator call grants `contents: write` because its reusable workflow declares it for an optional job. TatarusGate sets `upload-assets: false` and relies on repository rulesets to constrain that grant. Protected-tag release verification, the independent second builder, two-maintainer publication, signed binaries and customer-side release verification remain open.

## Dependencies and workflow permissions

- Python dependencies of the reference gateway are pinned by hash in `reference/requirements.txt`
- Third-party GitHub Actions are pinned by commit SHA
- The always-on **Verified CI** workflow grants `contents: read` only. Jobs that need a token for Scorecard or provenance set that permission on that job alone
- CodeQL runs through GitHub's default setup, which is already enabled. A second, advanced CodeQL workflow cannot upload results while that setup is on, so this repository does not add one
- Dependabot is configured with a three-day cooldown, which is the 72-hour wait before a new third-party version is adopted. Two maintainers can waive it for a security fix; that waiver is an owner action, not something this file performs

## Repository settings this policy does not change

Branch protection, rulesets, secret scanning, and push protection are repository settings. This change does not modify them. The active `main` branch ruleset and recommended governance settings are recorded in [docs/governance/branch-protection.md](docs/governance/branch-protection.md). Enabling GitHub secret scanning and push protection is an owner action recorded in that document.
