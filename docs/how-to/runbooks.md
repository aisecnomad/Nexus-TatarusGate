# Runbooks

Use these procedures with the named deployment controls. Check the
automation limits before taking action. Record the trigger, owner,
commands or manual steps, exit checks and affected operations
(`OPS-045`, `OPS-082`). Review each drill receipt and record any missed
target and corrective action (`OPS-046`, `OPS-047`, `OPS-084`). The Drill
column gives the cadence the specification sets, or the test the runbook
names. A Drill section that names no test or workflow says nothing about what
exists to run the drill, so do not assume that anything does.

| Runbook | Trigger | Owner | Target | What stops while it runs | Drill |
|---|---|---|---|---|---|
| [Suspected compromise of an enforcement point](recover-node-state.md) | Integrity alert, reconciliation mismatch, or an abnormal pattern of exchanges from one node | Platform security on-call, with the Token Service operator for the inventory, write fence and publication | Contained in 5 minutes; state re-signed in 15 minutes per tenant | New mints, state updates and dispatch on the affected trees, until every re-signed tree is installed. Recovered trees stay tainted. The page does not identify or kill the trees the node could renew in the last 15 minutes (`OPS-Q10`) | Quarterly (`OPS-095`). The page has no Drill section. It names a local test and lists the evidence to record for `RMP-046`, but it does not set out how to run the quarterly drill |
| [Tenant re-key](rekey-a-tenant.md) | Suspected exposure of a tenant key, or offboarding | Two key custodians and platform security | 1 hour | That tenant's vault releases and stored content pause; third-party grants are revoked | Twice a year (`OPS-099`) |
| [Emergency issuer re-key](emergency-issuer-rekey.md) | Suspected exposure of a Token Service key | Two key custodians and the incident commander | 1 hour | Every token issued under the old key stops being accepted within 60 seconds of the new key set reaching verifiers; brief 503s | Twice a year (`OPS-098`) |
| [Revocation partition](revocation-partition.md) | Sustained-partition page at 30 seconds of staleness | Platform on-call | Decision within 15 minutes | From 5 seconds the affected cluster refuses every write, high-impact call and new delegation and starts no new tree; reads on live trees continue until their token expires | Twice a year (`OPS-100`); not built yet |
| [Key manager outage](key-manager-outage.md) | A failed renewal of any working key | Platform on-call and a key custodian | Second region's replica serving within 15 minutes | Key-dependent operations as each key expires | Each release (`OPS-087`); not built yet |
| [Database failover](database-failover.md) | Loss of the primary | Automatic, then platform on-call | 60 seconds | New trees, approvals and Registry changes; live trees count as tainted | Each release (`OPS-087`); not built yet |
| [Regional failover](regional-failover.md) | Loss of a region | Incident commander | Traffic moved in 15 minutes; stores restored in 30 | The lost cluster's trees and pending approvals; pinned tenants wait | Twice a year (`OPS-101`), and once before Phase 4 exits (`RMP-112`) |
| [Approval flood](approval-flood.md) | The approval-pressure alert | Security operations with the rota lead | Source identified and quarantined in 10 minutes | The source's delegation trees; approvers pause that queue | Quarterly (`OPS-096`); not built yet |
| [Approver compromise or lost authenticator](approver-compromise.md) | A report, or a drill failure pattern | Platform security on-call | Pending approvals voided in 5 minutes | That approver's approvals; recent ones are reviewed | Monthly with the phishing drill (`OPS-097`); the deployment supplies the loop that runs it |
| [Tool drift](tool-drift.md) | A pin mismatch | The tool's owner and a security reviewer | Triage within one working day | Only the changed tool, which is hidden and denied; the route too if pin-gate coverage is uncertain | Drifted fixture per integration |
| [Vulnerable component sweep](vulnerable-component-sweep.md) | An advisory naming a component version | Supply-chain security | Affected backends listed and quarantined in 30 minutes | The quarantined backends | Twice a year beside the release-pipeline drill (`OPS-102`); the specification sets none of its own, and nothing here runs it |
| [Release-pipeline compromise](release-pipeline-compromise.md) | An advisory, or a provenance mismatch | Release engineering and platform security | Fleet verified against known-good digests in 1 hour | Promotions frozen; reachable credentials rotated | Twice a year (`OPS-102`); the release half runs in the SLSA workflow, the admission half is not built |
| [Deep-path outage](deep-path-outage.md) | The deep-path availability alert | Platform on-call | Capacity restored or auditor swapped in 30 minutes | High-impact calls beyond the approval fallback | Each release (`OPS-087`); not built yet |
| [Clock fault](clock-fault.md) | A node reports skew above 500 ms | Platform on-call | Node drained in 5 minutes | That node, already stale | Controlled clock fault on an isolated fixture |
| [Restore from backup within a region](restore-from-backup.md) | PostgreSQL lost beyond its replicas, or a region lost in Release 1a | Platform on-call, with the incident commander for a region | Ordinary calls on restore; high-impact only after revocation replay and the running totals rebuild | Governed traffic while the primary is gone; after the restore, high-impact calls until replay completes and the running totals are rebuilt, and new delegations until replay completes | Once before Phase 3a exits (`RMP-080`), and with each adopting deployment (`RMP-135`) |
| [Legal holds](legal-holds.md) | A hold is requested or lifted | Platform security with the requesting authority | Hold in force before the next retention run | Deletion for the named subjects and trees | Each release for the in-memory model; the deployed writers before enabling deletion |

## Drills of the people

[Run approver drills](run-approver-drills.md) is the procedure for the
attack loop's synthetic approval tickets (`OPS-104` to `OPS-115`): what a
drill ticket is, how it is minted against a test identity and a sink backend
that the deployment supplies, and how each group's false-accept rate is
reported to its owner with its sample size and interval. The attack loop is
not built here, and the Token Service and the Engine do not yet refuse to
redeem a drill approval.

## Status

CLI checks and library tests cover only the operations they exercise.
The deployment supplies the remaining controls. A procedure with an
unavailable control must record that gap. Phase 3a requires a full
reference rehearsal of every runbook (`RMP-080`). These documents do
not establish that the rehearsals occurred.

For the offline check of dated receipts, recovery timings and continuous
soak coverage, see [Check operational evidence](check-operational-evidence.md).
