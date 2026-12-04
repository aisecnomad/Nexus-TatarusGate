# Security Policy

TatarusGate is at the design stage. No release has been published: there is no container image, package, Helm chart, or `tatarusctl` binary. A control described in the documentation is not a control that exists until its acceptance evidence is linked. This policy says how to report a vulnerability in what is in this repository, and what a release will have to meet before one is published.

## Reporting a vulnerability

Do not open a public issue for a security finding.

Report it through GitHub's private vulnerability reporting: open the **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/aisecnomad/Nexus-TatarusGate/security/advisories/new)).

The project does not publish a security email address.

Include:

- What is wrong, and what an attacker can do with it
- How to reproduce it, or a proof of concept
- Which part of the repository is affected
- Your view of the severity, if you have one

We aim to acknowledge a report within **48 hours** and to give an initial triage within **5 business days**. Those are targets for a project that does not yet have a release to patch.

## Scope

In scope:

- The reference gateway under `reference/`
- The canonical-JSON contract and its oracles, when present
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

- Targets your own deployment or this repository's tests
- Does not access, modify, or destroy someone else's data
- Does not disrupt a service you do not own
- Is reported here before any public disclosure
- Follows applicable law

## What a release has to meet

Nothing in this repository is signed, and nothing carries SLSA provenance, because nothing has been released. Before the first release the pipeline has to do all of the following. Until it does, there is no release artifact to verify and no `tatarusctl verify release` command.

- Sign images and binaries with Sigstore keyless signing
- Publish SLSA provenance that names this repository, a protected tag, and the builder
- Rebuild on a second builder under a different administrative domain, and publish only when the digests match
- Publish a signed CycloneDX SBOM
- Use short-lived credentials for publication. Two maintainers approve a release

`.github/workflows/slsa-provenance.yml` can produce a provenance attestation for a source archive when it is dispatched or when a `v*` tag is pushed. That attestation is not a release, and dispatching it does not publish one.

The same workflow runs the release gate on what it produced. Two independent checks must both pass: the pinned `slsa-verifier` release (its SHA-256 is in `tools/ci/slsa-verifier.lock`) verifies the Sigstore signature, the Rekor entry, the source repository, the tag and the builder; then `tools/ci/release_gate.py` compares the attestation's source repository and immutable repository id, tag (`vMAJOR.MINOR.PATCH` on a tag push, never a branch or a dispatch), entry point, builder, build type and subject digest against `tools/ci/release.lock`, so what a release may be built from is one reviewed file. A release is also a commit that `main` already contains: the gate job refuses a tag on any other commit. The wrong-source drill runs on every run of the workflow, not twice a year: the attestation is checked against the wrong repository, a tampered archive, a branch ref and a commit `main` does not contain, and the job fails unless every one is refused. The gate is the CI side of the roadmap's "refuses a build made from the wrong source" row.

What it is not. The workflow has not yet run end to end: its first run, dispatched by the maintainer, is the evidence that the generator call, the verifier's pinned hash and the drills work, and will be linked from the ledger. The lock, the gate and the verifier pin are read from the commit under release, so the gate checks the release path and is not the trust root: that needs a ruleset on `refs/tags/v*` that blocks update and deletion, and a publication step held by an identity other than the agents' shared one. The generator's job holds `contents: write`. GitHub's documentation says a called workflow cannot raise its caller's permissions, and the generator's `upload-assets` job declares `contents: write`; we expect the check to cover a job that `if:` skips, and the first run settles it. With `upload-assets: false` that job is skipped, but what the token can do while the generator runs is decided by the generator's code at its `v2.1.0` tag, which this repository does not control, and what it can change here is limited only by the rulesets on `main` and on `refs/tags/v*`. The second builder, the two-maintainer rule, signed binaries and the customer-side `tatarusctl verify release` do not exist yet.

## Dependencies and workflow permissions

- Python dependencies of the reference gateway are pinned by hash in `reference/requirements.txt`
- Third-party GitHub Actions are pinned by commit SHA
- The always-on **Verified CI** workflow grants `contents: read` only. Jobs that need a token for Scorecard or provenance set that permission on that job alone
- CodeQL runs through GitHub's default setup, which is already enabled. A second, advanced CodeQL workflow cannot upload results while that setup is on, so this repository does not add one
- Dependabot is configured with a three-day cooldown, which is the 72-hour wait before a new third-party version is adopted. Two maintainers can waive it for a security fix; that waiver is an owner action, not something this file performs

## Repository settings this policy does not change

Branch protection, rulesets, secret scanning, and push protection are repository settings. This change does not modify them. The recommended ruleset, including the empty target list on the existing ruleset named `main`, is written down in [docs/governance/branch-protection.md](docs/governance/branch-protection.md). Enabling GitHub secret scanning and push protection is an owner action recorded in that document.
