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

Every dependency addition is a supply-chain decision reviewed against [docs/how-to/add-a-dependency.md](docs/how-to/add-a-dependency.md). The `deny.toml` policy enforces permissive-only licenses and denies yanked or unmaintained crates. SLSA provenance is generated for the source archive on a final version tag. No binary or image is published.

## Release process

Releases follow the [release contract](docs/release-contract.md). No artifact is published without linked acceptance evidence for every claim. See [SECURITY.md](SECURITY.md) for the release gate checklist.
