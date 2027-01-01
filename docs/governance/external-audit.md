# Independent external audit and multi-maintainer due diligence

This page is the plan and checklist for the assurance this repository still owes:
an independent external security audit, a cryptographic design review, a
multi-maintainer process, and hardware-backed signing. It says what each step
requires, what state each item is in, and what closes it.

It is a plan, not evidence. Nothing here has been done unless its row says so
and links the result. The repository is pre-release software: the
[release contract](../release-contract.md) records **0 of 10** claims shown on
the deployed path, and no party outside the maintainer's account has reviewed
the code ([code provenance](code-provenance.md)).

## Where assurance stands today

| Subject | State | Where it is recorded |
|---|---|---|
| Self-review | Every crate is implemented and then attacked by a separate AI session under the maintainer's account. A self-review is a test that ran, not a second reviewer: it has found real defects and has also missed defects a later pass found in the same code. | [Code provenance](code-provenance.md) |
| Findings not fixed | Listed per crate with severity, what to do now, and the structural fix. | [Known limits](../kernel/known-limits.md) |
| Independent assurance | None exists. No penetration test, cryptographic design review, SOC 2 report or ISO 27001 certificate. | [Compliance posture](../compliance.md#status-today) |
| Merge gate | A pull request is required with the `Verified CI` check, CodeQL and code quality, but **zero** approving reviews. Review by another AI session under the same account is not independent approval. | [Branch protection](branch-protection.md) |
| Release publication | GitHub hosts single-host evaluation packages with disposable test signatures. The gates for publishing the production distribution remain open. | [Pre-Release 1a.2](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.2) · [Security policy](../../SECURITY.md#what-publication-still-requires) |
| Repository scanning | OSSF Scorecard runs in CI and publishes results. CodeQL and Dependabot alerts are triaged in the Security tab; gitleaks fails the Verified CI run and uploads nothing there. | [`scorecard.yml`](../../.github/workflows/scorecard.yml) |

## Independent external security audit

An audit is an engagement with a party that has no writing or commercial
interest in this repository. It does not replace the gates below; it adds a
party that can disagree with them.

### Scope

| Area | What the auditor examines | Where |
|---|---|---|
| Decision path | Gate order in `DecisionEngine::evaluate_call`: canonical JSON, schema, projection, Cedar, advisor, budget, behaviour, egress | `crates/tatarus-engine`, `crates/tatarus-policy`, `crates/tatarus-canon` |
| Trust and keys | Key ceremonies, rollback, revocation, exchange proofs | `crates/tatarus-trust`, `crates/tatarus-revocation`, `crates/tatarus-exchange-proof` |
| Enforcement points | Envoy external processor, sidecar, connector, token service | `crates/tatarus-extproc`, `crates/tatarus-sidecar`, `crates/tatarus-connector`, `crates/tatarus-tokend` |
| Supply chain | Workflow and action pinning, provenance, lock discipline | `.github/workflows`, `tools/ci`, `deny.toml` |
| Deployment | Helm chart, network policies, container hardening | `deploy/`, `packaging/` |
| Cross-language | Go controller and Python reference gateway oracles | `controller/`, `reference/` |

### What the auditor receives

1. This repository at a named commit, with `main`'s history.
2. The [security model](../security-model.md), the
   [security invariants](../security-invariants.md) and their
   [expanded set](../security-invariants-expanded.md).
3. The [known limits](../kernel/known-limits.md), the
   [review method](../kernel/security-review.md) and the
   [deviations](../kernel/deviations.md) the team already records.
4. The [release contract](../release-contract.md) and the
   [traceability register](../traceability/README.md) that maps claims to tests.
5. A deployment of the [one-cluster path](../release-contract.md#the-path) for
   tests that need a running system, under the auditor's control.

### Auditor criteria

- Published security audits of comparable systems (protocol gateways, policy
  engines, or agent runtimes) with reports the auditor can show.
- Named reviewers with verifiable identities. The reviewers, not only the
  firm, are recorded in the report.
- No role in writing this repository. An auditor that also contributes code
  must separate the engagement in writing and name both roles.
- Findings reported with severity, confidence, reproduction and affected
  revision. A finding the team disputes is answered in the report, not deleted
  from it.

### Engagement checklist

| # | Step | State |
|---|---|---|
| A1 | Fix the scope and revision in a written statement of work | Open |
| A2 | Agree the report format: findings with severity and confidence, a public summary, and a re-test of fixes | Open |
| A3 | Deliver the repository, docs and a deployment of the one-cluster path | Open |
| A4 | Audit execution with a standing channel for questions | Open |
| A5 | Draft findings reviewed for accuracy; disputes recorded, not removed | Open |
| A6 | Fixes merged through normal pull requests with tests that pin them | Open |
| A7 | Re-test of every fixed finding at the new revision | Open |
| A8 | Publication of the report, or of the reasons it stays private | Open |

## Cryptographic design review

A separate engagement, by reviewers whose published work is in the primitives
this repository composes, not in this repository.

| Subject | What is reviewed | Reference |
|---|---|---|
| Canonical JSON | RFC 8785 conformance, number handling, the interaction with policy projection | `crates/tatarus-canon`, `contracts/jcs` |
| JOSE use | JWS signing and verification, key formats, algorithm selection | `crates/tatarus-crypto` |
| Token and exchange proofs | Signature coverage, freshness, replay and downgrade | `crates/tatarus-tokend`, `crates/tatarus-exchange-proof`, `crates/tatarus-approval-verifier` |
| Trust roots and ceremonies | Quorum logic, role separation, rollback, custodian keys | `crates/tatarus-trust`, [key ceremony](../key-ceremony.md) |
| TLS configuration | The pinned `rustls` build, post-quantum preference, certificate checking | `crates/tatarus-net`, `Cargo.toml` |

The review cross-checks this repository's test vectors against the
specifications (RFC 8785, RFC 7515) and against independent implementations.
Known gaps the review should start from, because the team already records
them: signer keys are 32-byte seed files, not hardware tokens
([known limit P7](../kernel/known-limits.md#tatarus-policy)), root keys sit in
a software key store marked as evaluation custody
([compliance posture](../compliance.md#status-today)), and there is no CRL or
OCSP checking ([known limit N5](../kernel/known-limits.md#tatarus-net)).

## Multi-maintainer process

One account currently holds every role: author, reviewer, merger and tag
creator. The plan below separates them. The steps are the ones
[branch protection](branch-protection.md#enabling-independent-review) already
records.

| # | Step | State |
|---|---|---|
| M1 | A second trusted maintainer accepts write access, with two-factor authentication on a hardware key | Open |
| M2 | [CODEOWNERS](../../CODEOWNERS) names both maintainers; the review requirement is turned on in the live `main` ruleset with [`tools/governance/apply-review-gate.sh`](../../tools/governance/apply-review-gate.sh), which raises only the two review settings of [recommended-ruleset.json](recommended-ruleset.json) (one approving review, approval of the latest push), as [branch protection](branch-protection.md#enabling-independent-review) requires. The [code owner overlay](independent-review.json) is a separate, optional ruleset for later, once every protected path has a second eligible code owner | Open |
| M3 | The staging-repository rehearsal from [branch protection](branch-protection.md#enabling-independent-review) passes: one approving review, approval of the latest push, stale review dismissal; a fresh export of the live ruleset passes `tools/ci/check_main_ruleset.py`; no stronger protection is lowered | Open |
| M4 | The author of a change never approves it; the maintainer who pushed a revision does not approve it | Open, enforced by the activated ruleset |
| M5 | The [release-candidate preflight](../how-to/review-release-candidate.md) accepts the changed policy; its digest is recorded with the maintainer signatures | Open |
| M6 | Merge authority is exercised one pull request at a time, recorded on the [coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1); the protocol is agreed, and the repository cannot machine-check adherence to it | Active today, by agreement |

State today: M6 is active. M1 through M5 are open; the maintainer decision of
17 December 2026 keeps the zero-approval values until a second maintainer is
confirmed ([branch protection](branch-protection.md)).

## Hardware-backed signing

| # | Requirement | State |
|---|---|---|
| H1 | Maintainer signing keys live on a hardware token (PIV or PKCS#11) or in a KMS validated to FIPS 140-3 Level 3; the private key never exists in a file the holder can copy | Open. Today every signer key the CLI reads is a 32-byte seed in a `0600` file ([known limit P7](../kernel/known-limits.md#tatarus-policy)) |
| H2 | Release tags are annotated tags signed by a published maintainer key; the key fingerprints are published before the tag | Open. `v0.1.0` and `v0.1.0-rc.1` are unsigned ([security policy](../../SECURITY.md)) |
| H3 | The signing key ceremony is witnessed, custodians are checked against the administrator role at the identity provider, and the module's own quorum evidence is retained | Rehearsed in software ([key ceremony](../key-ceremony.md)); hardware version open |
| H4 | Release binaries and container images carry keyless Sigstore signatures, verified by a pinned verifier | Open. The [service jobs](../how-to/verify-release-distribution.md#authorize-the-protected-service-jobs) of the source workflow prepare keyless binary signatures for review. They are disabled by default and have offline tests only. Live signing, container signatures and publication remain open ([security policy](../../SECURITY.md), [known limit REL-1](../kernel/known-limits.md#release-artifacts-and-qualification)) |
| H5 | A second administrative domain rebuilds the release and publication happens only on digest match | Open |
| H6 | Publication uses short-lived credentials, two-maintainer approval, and a publishing identity separate from the tag creator | Open |
| H7 | Key compromise has a written recovery path: revocation, rotation and a re-signed release | Open |

## Qualifying Release 1a claims

The [release contract](../release-contract.md) lists ten claims. Progress is
the number shown on the path; today that number is 0 of 10. The steps:

1. Deploy the [one-cluster path](../release-contract.md#the-path) as a named
   candidate, under change control, with no credentials in Git.
2. Collect the observation each claim names, using the
   [observation procedure](../how-to/qualify-release-1a.md).
3. Register the run and its results in the
   [acceptance record](../traceability/acceptance.json) through the
   [registration procedure](../traceability/acceptance.md).
4. Repeat per claim, per candidate. A different cluster, manifest or commit
   needs its own record.
5. Close each publication gate in the
   [security policy](../../SECURITY.md#what-publication-still-requires) before
   publishing the production release.

## Inviting external reviewers

The repository accepts review from any party that meets the
[safe harbor](../../SECURITY.md#safe-harbor) terms. An invitation states:

- the revision and the scope offered;
- what the reviewer may publish, and when (coordinated disclosure through the
  [vulnerability reporting](../../SECURITY.md#reporting-a-vulnerability)
  process for anything that meets its bar);
- that findings are answered in the open, in
  [known limits](../kernel/known-limits.md) or in fixed code with a pinning
  test;
- recognition: reviewers who complete an engagement are named in the published
  report and credited in the security policy.

Invitations are sent from the maintainer's recorded contact, never from an
agent session acting alone, and no invitation promises a payment this page has
not recorded.

## OpenSSF and badge gaps

Facts of the current model, so they are not rediscovered:

| Signal | Why it is low | What closes it |
|---|---|---|
| OSSF Scorecard `Code-Review` | Recent commits have no review by a second person | M1–M4 above |
| OSSF Scorecard `Branch-Protection` | The `main` ruleset is active but requires zero approving reviews | M1–M4 above |
| OSSF Scorecard `Contributors` | One human account commits | M1 |
| OSSF Scorecard `Maintained` | Reported low in the published results of 2026-12-19 despite daily commits; re-read the next scan before treating it as a fact | Verify the next published scan |
| OSSF Scorecard `CII-Best-Practices` | No badge is claimed | Claim the OpenSSF Best Practices badge, then its Silver tier, with this page as evidence |
| OSSF Scorecard `Pinned-Dependencies` | The SLSA generator alert remains structural: v2.1.0 requires a `vX.Y.Z` tag ref and refuses a commit SHA, including `f7dd8c54c2067bafc12ca7a55595d5ee9b75204a`. The container template now names that same digest-pinned runtime as [`runtime.lock.json`](../../packaging/container/runtime.lock.json), and packaging refuses a template that differs from the lock. Alert instances 1147 and 1151 are dismissed as `won't fix` on 2027-01-01 with this rationale; a new instance requires fresh triage. | See [security policy](../../SECURITY.md#dependencies-and-workflow-permissions) and [tools/ci](../../tools/ci/README.md) |
| OSSF Scorecard `Vulnerabilities` | Tracks the open Pillow `GHSA-rr9w-vmjp-9cg9` / `CVE-2026-137940` alert. Pillow 13.0.0 is the latest PyPI release and lists no fixed version. The vulnerable ImageMath path is blocked and tested in the isolated CrewAI environment, and Dependabot now covers that manifest so a fixed wheel is proposed. | Keep the alert open until a reviewed fixed wheel is pinned; see the register below |
| OSSF Scorecard `Signed-Releases` | Published evaluation prereleases use disposable test signatures. No production release is published; production signing and publication requirements remain open. | H2, H4, H6 above |

## Register

Every item on this page, with its state. An item closes only on linked
evidence; a claim without evidence is labelled open.

| Item | State | Closes with |
|---|---|---|
| External security audit | Open | Published report (A1–A8) |
| Cryptographic design review | Open | Published report |
| Second maintainer | Open | M1, recorded on the coordination ledger |
| Independent-review gate | Prepared, inactive | Running `tools/governance/apply-review-gate.sh` after M1–M3; the [code owner overlay](independent-review.json) stays optional |
| Hardware-backed signing | Open | H1–H3 |
| Keyless artifact signing | Open | H4 |
| Second builder | Open | H5 |
| Two-maintainer publication | Open | H6 |
| Key recovery plan | Open | H7 |
| Release 1a qualification | 0 of 10 claims | The acceptance record |
| Best Practices badge | Open | Badge claim and this page |
| Dependency update coverage | Enforced in Verified CI | `DependencyUpdateCoverage`: every locked manifest has a Dependabot path and every configured directory exists |
| Pillow ImageMath isolation | Compensating control active; upstream fix pending | `ImageMathIsolationTests` and `ReviewedAdvisoryMitigations`; replace with a reviewed fixed wheel when published |

When an item closes, the closing entry links the evidence here, in the
[coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1),
or in the security policy, and this page is updated in the same pull request.
