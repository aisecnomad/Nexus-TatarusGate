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

Reports are handled on a best-effort basis while the project is at the design stage. Response targets will be published before the first release.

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
- The release pipeline, once one exists
- Supply-chain governance (admission, drift detection, findings API)
- Configuration and policy bundle handling

## Out of Scope

- Manipulation of the model itself (prompt injection that stays within the agent's allowed actions is by design — the controls limit what it can do, not what it thinks)
- The key manager hardware or its physical security
- The enterprise identity provider's own vulnerabilities
- Third-party model provider APIs
- Vulnerabilities in unmodified upstream agentgateway (report those to [agentgateway](https://github.com/agentgateway/agentgateway/security))

## Response and Disclosure

The project has not yet committed to response or fix times. Disclosure is coordinated with the reporter. No release has been published, so there is no supported version to patch; once releases exist, fixes will ship as patch releases with a signed advisory.

## Good-Faith Research

We welcome security research conducted in good faith that:

- Is performed against your own deployment. The project runs no test environment, and no hosted system is authorised for testing
- Does not access, modify, or destroy another user's data
- Does not disrupt production services
- Is reported to us before any public disclosure
- Complies with applicable law

This section states the project's intent. It is not a legal undertaking.

## Build and Release Integrity

No release has been published and no release pipeline exists yet. The specification requires every release to be:

- **Signed** with [Sigstore](https://www.sigstore.dev/) on every image and binary
- **Accompanied by SLSA provenance** naming the canonical source repository and pinned builder (the target is Build L3)
- **Reproduced** by a second builder under a different administrative domain, with publication waiting until digests match
- **Verifiable** by the customer: a `tatarusctl verify release` command is specified to check the signature, the source named in the provenance and the bill of materials. It is not implemented

Until then, anything offered as a TatarusGate image, chart, package or binary did not come from this project.

## Dependencies

Planned controls, from the specification. None is in force on `main` yet:

- Dependencies will be pinned by hash and constrained to a permissive license allowlist
- Third-party CI actions will be pinned by digest
- New dependency versions will observe a 72-hour quarantine before adoption, which two maintainers can waive for a security fix
- Build jobs will run with default-deny egress

---

For general security architecture details, see the [Security Model](docs/security-model.md).
