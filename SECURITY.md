# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in TatarusGate, please report it responsibly. **Do not open a public issue.**

**Report privately through GitHub:** open this repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/aisecnomad/Nexus-TatarusGate/security/advisories/new)).

The project does not publish a security e-mail address.

Include:
- A description of the vulnerability and its impact
- Steps to reproduce, or a proof of concept
- The component affected (Engine, Token Service, enforcement point, etc.)
- Your assessment of severity, if you have one

We will acknowledge your report within **48 hours** and provide an initial triage within **5 business days**.

## Scope

The following are in scope for security reports:

- TatarusGate Engine and Cedar policy evaluation
- Enforcement points (gateway, sidecar, middleware, tool hook modes)
- Token Service, delegation token profile, and token exchange
- Revocation Service and the kill switch
- Receipt chain integrity and the Audit Ledger
- Registry, AgentBOM admission, and tool pin verification
- Human approval flow (Approval Verifier, Approval Broker, Token Service tickets)
- Inspection pipeline (fast-path and deep-path services)
- The release pipeline, Sigstore signatures, and SLSA provenance
- Supply-chain governance (admission, drift detection, findings API)
- Configuration and policy bundle handling

## Out of Scope

- Manipulation of the model itself (prompt injection that stays within the agent's allowed actions is by design — the controls limit what it can do, not what it thinks)
- The key manager hardware or its physical security
- The enterprise identity provider's own vulnerabilities
- Third-party model provider APIs
- Vulnerabilities in unmodified upstream agentgateway (report those to [agentgateway](https://github.com/agentgateway/agentgateway/security))

## Response Timeline

| Stage | Target |
|-------|--------|
| Acknowledgement | 48 hours |
| Initial triage | 5 business days |
| Fix for critical/high severity | 30 days |
| Fix for medium/low severity | 90 days |
| Public disclosure | Coordinated with the reporter after the fix ships |

Fixes ship as a patch release with a signed advisory, Sigstore signature, and SLSA provenance.

## Safe Harbor

We consider security research conducted in good faith to be authorized if it:

- Is performed against your own deployment or the project's designated test environment
- Does not access, modify, or destroy another user's data
- Does not disrupt production services
- Is reported to us before any public disclosure
- Complies with applicable law

We will not pursue legal action against researchers who follow these guidelines.

## Build and Release Integrity

Every TatarusGate release is:

- **Signed** with [Sigstore](https://www.sigstore.dev/) on every image and binary
- **Accompanied by SLSA provenance** naming the canonical source repository and pinned builder
- **Reproduced** by a second builder under a different administrative domain — publication waits until digests match
- **Verifiable** by the customer:

```bash
tatarusctl verify release --version <version>
```

This checks the signature, the source named in the provenance, and the bill of materials. If you believe a release artifact has been tampered with, report it immediately using the process above.

## Dependencies

- Dependencies are pinned by hash and constrained to a permissive license allowlist
- Third-party CI actions are pinned by digest
- New dependency versions observe a 72-hour quarantine before adoption (waivable by two maintainers for security fixes)
- Build jobs run with default-deny egress

---

For general security architecture details, see the [Security Model](docs/security-model.md).
