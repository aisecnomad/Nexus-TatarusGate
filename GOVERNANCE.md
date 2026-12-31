# Governance

## Decision-making

Nexus TatarusGate is maintained by [@aisecnomad](https://github.com/aisecnomad), who holds final authority over all technical and project decisions. Design decisions are recorded as [Architecture Decision Records](docs/adr/) (ADRs) in the repository.

## Contributions

All contributions are welcome through pull requests. See [CONTRIBUTING.md](CONTRIBUTING.md) for the process and requirements. Every PR must pass [Verified CI](docs/ci-gates.md) before merge.

## Security decisions

Security-sensitive changes follow the process in [SECURITY.md](SECURITY.md). The security model and its invariants are documented in [docs/security-model.md](docs/security-model.md) and [docs/security-invariants.md](docs/security-invariants.md).

## Branch protection

The `main` branch is protected by a GitHub ruleset that requires:

- Pull request before merge
- Verified CI status check (the required aggregate of the Verified CI jobs)
- CodeQL code scanning
- Code quality checks
- Review thread resolution

See [docs/governance/branch-protection.md](docs/governance/branch-protection.md) for the full configuration.

## Code provenance

Every dependency addition is a supply-chain decision reviewed against [docs/how-to/add-a-dependency.md](docs/how-to/add-a-dependency.md). The `deny.toml` policy enforces permissive-only licenses and denies yanked or unmaintained crates. The provenance workflow generates SLSA attestations for the source archive on a final version tag.

## Release process

Production releases require linked acceptance evidence for every claim and must satisfy the publication gates. GitHub hosts single-host evaluation packages with disposable test signatures. [Release contract](docs/release-contract.md) · [Security policy](SECURITY.md) · [Evaluation packages](https://github.com/aisecnomad/Nexus-TatarusGate/releases/tag/v0.1.0-pre.1a.2)
