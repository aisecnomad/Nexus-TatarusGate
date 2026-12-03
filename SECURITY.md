# Security Policy

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected security vulnerabilities in Nexus-TatarusGate.
Report findings privately via GitHub Security Advisories on `aisecnomad/Nexus-TatarusGate` with:

1. Affected component (`pkg/*`, `cmd/*`, `sdk/*`, or `deploy/*`) and commit SHA.
2. Minimal reproduction steps or failing adversarial test case.
3. Blast-radius assessment against the [Threat Model](docs/threat-model.md).

## Non-Negotiable Security Invariants

Any pull request that weakens any of the following invariants will be rejected automatically:
- Any policy evaluation error MUST return `deny` with reason `policy_error`.
- No fleet-wide symmetric keys or long-lived credentials on enforcement nodes.
- High-impact actions MUST write a signed Dispatch Intent to the Receipt WAL before mint/dispatch.
- Platform Floor `forbid` rules cannot be weakened by team policy or external advisors.
- All release builds MUST pass dual independent reproducibility checks and canonical repository provenance pinning.
