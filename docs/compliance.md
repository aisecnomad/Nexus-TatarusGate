# Compliance Posture

Agents can delegate work and change state before a human reviews their output. To assess whether a written policy governs those actions, trace a request to the decision, the enforcement point and the recorded result.

TatarusGate can supply controls and evidence for that assessment. It holds no compliance certification. This document states what is claimed, who is responsible for what, which frameworks the evidence serves, and what an auditor can ask for.

## Status Today

This page describes the product as designed. The table below says what the code
in this repository does now. Where the two differ, this table is the claim, and
the rest of the page is the target.

| Subject | Today | Where it is recorded |
|---------|-------|----------------------|
| **FIPS build** | A candidate, not a qualified build. The default build links `aws-lc-rs` without its FIPS module. The **Linux FIPS candidate** CI lane builds `tatarusctl` against the AWS-LC FIPS module (CMVP certificate 5596), checks module mode, version and self-test at start, and runs the Rust workspace tests with that provider. Release 2 qualification still needs the deployment's operating environment and approved-mode evidence recorded against the module's security policy. | [CI gates](ci-gates.md#linux-fips-candidate) |
| **Root key custody** | Keys are in a software key store, which the trust roots mark as evaluation custody. No key manager validated to FIPS 140-3 Level 3 is integrated. The node signer refuses approval-bearing mint records under evaluation custody. | [Known limits, TD4](kernel/known-limits.md#tatarus-tokend) |
| **Independent assurance** | No penetration test, cryptographic design review, SOC 2 report or ISO 27001 certificate exists. All review so far is self-review by AI sessions under the maintainer's account. | [Code provenance](governance/code-provenance.md) |
| **Deployment qualification** | No deployment has been qualified. The CI suites test the code and do not qualify a deployment. | [Release contract](release-contract.md), [status](kernel/status.md) |
| **Controls a mapping names** | Many are libraries that no shipped process calls yet. A mapping row is evidence of a control only when the traceability register marks it `full`. | [Known limits](kernel/known-limits.md#library-claims-that-are-not-a-live-control-tg-aud-077), [evidence](traceability/evidence.md) |

## What Is Claimed and What Is Not

| Subject | Claimed | Not Claimed |
|---------|---------|-------------|
| **Build integrity** | Provenance at the SLSA Build level each release proves (target: L3), a signed bill of materials, and a reproducible second build — all verifiable by the customer | Freedom from vulnerabilities |
| **Cryptography** | Target ([status](#status-today)): a FIPS build that links a validated module, and root keys in a key manager validated to FIPS 140-3 Level 3. Today: a FIPS candidate build that is tested in CI and not qualified for a deployment, and a software key store | A validated product. Cryptography done outside the module is not covered |
| **OWASP agentic risks** | A control, a piece of evidence, and at least one acceptance test for each of ASI01 through ASI10 | That any risk is eliminated. Residual risks are stated per risk |
| **NIST SP 800-53** | A mapping of controls to mechanisms | An assessment, or a FedRAMP authorization. The mapping helps an assessor and does not replace one |
| **SOC 2 / ISO 27001** | A mapping, a shared-responsibility table, and an evidence pack | A report or a certificate for the product |
| **EU AI Act** | Evidence for record-keeping (Art. 12), human oversight (Art. 14), accuracy/robustness/cybersecurity (Art. 15), and logging (Arts. 19, 26) | A conformity assessment, or a view on whether a system is high-risk |

## Shared Responsibility

TatarusGate is software the organization runs. Its auditors see three parties.

| Area | The Product Provides | The Operator Must | Inherited from Provider |
|------|---------------------|-------------------|------------------------|
| **Access control** | Default deny, platform floor, signed grants, publish-time proofs | Write and review policy, assign trust tiers, review grants | User authentication and lifecycle at the IdP |
| **Workload identity** | Binding of tokens to attested workloads | Run SPIRE, enrol nodes, keep one agent per identity | Node attestation by the platform |
| **Keys** | Key classes, rotation, derived keys, degraded modes | Choose the key manager, hold ceremonies, staff custodians | The key manager's validation and physical security |
| **Audit evidence** | Signed, chained receipts and checkpoints, retention settings | Choose and lock the storage, verify checkpoints, review alerts | Object-lock durability |
| **Human oversight** | Approval of the exact request, the kill switch, throughput limits | Staff the rotas, train approvers, run the drills | The authenticators |
| **Data protection** | Detection, redaction, data zones, erasure by key destruction | Classify data, record the legal basis, answer data-subject requests | Cloud inspection services, where used |
| **Supply chain** | Admission checks, pins, drift detection | Approve components, run scanners, act on findings | Publishers' signatures and provenance |
| **Availability** | Fail-closed behaviour per dependency, the availability model, runbooks | Size capacity, execute failover, rehearse | Region and managed-database availability |
| **Change management** | Signed bundles, two signers, staged rollout | Review, sign, and keep duties separate | — |

## Framework Mappings

### SOC 2 Trust Services Criteria

| Criteria | TatarusGate Controls | Evidence |
|----------|---------------------|----------|
| **CC6** Logical access | Policy engine, delegation tokens, SPIFFE identity, action classes | Receipts, policy bundle history |
| **CC7** System operations | Kill switch, revocation, behaviour detection, runbooks | Kill-drill series, freshness alerts |
| **CC8** Change management | Signed bundles, two-signer rule, staged rollout, shadow evaluation | Policy history with signers, canary results |
| **CC9.2** Vendor risk | AgentBOM admission, tool pins, drift detection, trust tiers | Registry inventory, scanner findings |
| **A1** Availability | Dependency deadlines, degradation ladder, bulkheads, DR runbooks | Availability measurements, failover drill results |
| **C1** Confidentiality | Data zones, taint tracking, encryption per tenant/zone, Token Vault | Processing-domain decisions in receipts |

### ISO/IEC 27001:2022 Annex A

| Controls | Mapping |
|----------|---------|
| **5.15–5.18, 8.2–8.5** Access and identity | SPIFFE identity, Cedar policy, delegation, action classes |
| **5.19–5.23** Suppliers and ICT supply chain | AgentBOM admission, Sigstore signatures, SLSA provenance, drift detection |
| **5.24–5.30** Incidents and continuity | Kill switch, runbooks, drills, partition mode, DR failover |
| **5.33–5.34** Records and personal data | Signed receipts, opaque sub, retention, erasure by key destruction |
| **8.10–8.12** Deletion, masking, leakage prevention | Reversible tokens, PII redaction, egress enforcement, taint tracking |
| **8.15–8.17** Logging, monitoring, clocks | Receipt chain, OpenTelemetry, authenticated time (NTS) |
| **8.24** Cryptography | Key ceremony, rotation, derived per-node keys; FIPS module as a CI-tested candidate, qualified in Release 2 ([status](#status-today)) |
| **8.25–8.32** Secure development and change | Signed bundles, security regression pack, thin fork rule, CI gates |

### EU AI Act (Regulation 2024/1689)

| Article | How TatarusGate Helps | Evidence |
|---------|----------------------|----------|
| **Art. 12** Record-keeping | Receipts record each decision automatically | Receipts and checkpoints |
| **Art. 14** Human oversight | Approval of the exact action, autonomy levels, kill switch | Approval records, kill-drill series |
| **Art. 15** Accuracy, robustness, cybersecurity | Policy outside the model, inspection, supply-chain admission, published auditor quality bar | Auditor measured results |
| **Arts. 19, 26** Logs | Logs kept at least 400 days (default), against a minimum of six months | Retention configuration, evidence pack |

### Additional Frameworks

| Framework | Where TatarusGate Helps | Evidence |
|-----------|------------------------|----------|
| **NIST SP 800-53 Rev. 5** | Control matrix maps mechanisms to control families | Control matrix (specified; not yet published) |
| **ISO/IEC 42001:2023** | Operation/monitoring (A.6.2.6), event logs (A.6.2.8), responsible use (A.9), suppliers (A.10.3) | Registry inventory, receipts, policy history |
| **NIST AI RMF 1.0** | Govern: roles, two-person rules. Map: Registry as inventory. Measure: acceptance tests, attack loop, drills. Manage: policy, approval, kill | Acceptance test results published per release |
| **GDPR** | Protection by design (Art. 25), security of processing (Art. 32), erasure (Art. 17). Opaque sub in telemetry, arguments as keyed hashes, payload capture off by default | Processing-domain decisions, erasure records |
| **Financial-sector rules** | Information barriers, MNPI controls, non-rewritable records, operational-resilience testing | Barrier decisions, object-lock config, DR drill results |

## Evidence Pack

`tatarusctl evidence export` builds a signed bundle for a given period (planned CLI subcommand; the core signed evidence pack builder is implemented as a library in `tatarus-audit-ledger`). It is in the Core edition.

| # | Contents |
|---|----------|
| 1 | Receipts for the period, with checkpoint verification results and any gaps |
| 2 | Policy bundle history: signers, publish-time proofs, every floor change with its named exception |
| 3 | Registry snapshot with admission evidence and review dates |
| 4 | Approval records with assertion checks, plus approval drill results |
| 5 | Kill-drill series and every freshness alert |
| 6 | Key inventory: classes, rotation dates, ceremony records, exceptions with expiry |
| 7 | Provenance and bill of materials for every version that ran |
| 8 | Role assignments, access reviews, every two-person action |
| 9 | Failover, partition, and recovery drill results with measured availability against the model |

The pack holds hashes and metadata, never payloads. Watch-list events are never included.

## Independent Assurance

| When | What |
|------|------|
| **Before Release 1a GA** (planned; not done) | Independent penetration test and cryptographic design review of the token profile, approval binding, and receipt chain. Findings tracked to closure; summary published |
| **Every release** | Acceptance test results and a control status sheet — for each OWASP risk and NIST control, whether the control is implemented, operated by deployer, inherited, partial, or not supported |
| **Started after Release 1a** (proposed; the owner's decision; none held) | ISO/IEC 27001 certification and SOC 2 Type II report covering development and release |
| **Release 2** | FIPS build |

## Before a Regulated Deployment Goes Live

- [ ] Name the compliance owner and the accountable AI owner
- [ ] Decide which agent uses fall under the AI Act, and at what risk class (a legal determination — TatarusGate does not make it)
- [ ] Confirm retention periods against local law: 400 days for receipts/approvals, watch-list period set by compliance
- [ ] Record the legal basis for watch-list monitoring; consult employee representatives where required
- [ ] Review the exception list, including any key manager still validated under FIPS 140-2

---

Next: [Security Model](security-model.md) | [Deployment Guide](deployment.md) | [Roadmap](roadmap.md)
