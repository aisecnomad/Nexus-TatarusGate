# Sign a test-environment prerelease

The production release path in
[`.github/workflows/slsa-provenance.yml`](../../.github/workflows/slsa-provenance.yml)
signs the five service binaries and their CycloneDX inventories after a
production candidate review. It does not sign the OCI image archives, the
Helm chart, or the engineering `SHA256SUMS` file. A test-environment review
fails that path because
[`verify_production`](../../tools/traceability/release_candidate.py) accepts
only the production profile.

The engineering workflow
[`.github/workflows/pre-release-1a-signatures.yml`](../../.github/workflows/pre-release-1a-signatures.yml)
signs one checksum list for a build of `main`. That signature is proof of
origin only. Release verification refuses it.

A test-environment qualified candidate uses
[`.github/workflows/test-environment-prerelease-signatures.yml`](../../.github/workflows/test-environment-prerelease-signatures.yml).
The signed statement names `profile: test-environment` and
`production_release: false`. The verifier pins this workflow identity.
A production release check refuses the statement.

Live signing stays off until the owner dispatches that workflow with
`authorize_signing` set to true. Do not dispatch it from an engineering
branch rehearsal. The production count stays separate from any
test-environment signature.
