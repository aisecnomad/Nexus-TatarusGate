# Runbooks

Each runbook is a versioned document in this directory with its trigger,
its owner, its steps written as commands, its exit check and what stops
while it runs (`OPS-045`, `OPS-082`). The times are targets. A drill
confirms each, leaves a receipt and has its result reviewed (`OPS-046`,
`OPS-084`); a target that a drill misses is fixed or changed in the
runbook, never left standing (`OPS-047`).

| Runbook | Trigger | Owner | Target | What stops while it runs | Drill |
|---|---|---|---|---|---|
| [Suspected compromise of an enforcement point](recover-node-state.md) | Integrity alert, reconciliation mismatch, or an abnormal pattern of exchanges from one node | Platform security on-call | Contained in 5 minutes; state re-signed in 15 minutes per tenant | Trees the node served are tainted until re-signed; trees it could renew in the last 15 minutes are killed | Quarterly (`OPS-095`) |
| [Tenant re-key](rekey-a-tenant.md) | Suspected exposure of a tenant key, or offboarding | Two key custodians and platform security | 1 hour | That tenant's vault releases and stored content pause; third-party grants are revoked | Twice a year (`OPS-099`) |
| [Emergency issuer re-key](emergency-issuer-rekey.md) | Suspected exposure of a Token Service key | Two key custodians and the incident commander | 1 hour | Every outstanding token dies within 60 seconds; brief 503s | Twice a year (`OPS-098`) |
| [Revocation partition](revocation-partition.md) | Sustained-partition page at 30 seconds of staleness | Platform on-call | Decision within 15 minutes | High-impact calls and new delegations in the affected cluster | Twice a year (`OPS-100`) |
| [Key manager outage](key-manager-outage.md) | A failed renewal of any working key | Platform on-call and a key custodian | Second region's replica serving within 15 minutes | Nothing for 15 minutes, then vault releases and stored-content reads | Each release (`OPS-087`) |
| [Database failover](database-failover.md) | Loss of the primary | Automatic, then platform on-call | 60 seconds | New trees, approvals and Registry changes; live trees count as tainted | Each release (`OPS-087`) |
| [Regional failover](regional-failover.md) | Loss of a region | Incident commander | Traffic moved in 15 minutes; stores restored in 30 | The lost cluster's trees and pending approvals; pinned tenants wait | Twice a year (`OPS-101`), Phase 4 |
| [Approval flood](approval-flood.md) | The approval-pressure alert | Security operations with the rota lead | Source identified and quarantined in 10 minutes | The source agent's trees; approvers pause that queue | Quarterly (`OPS-096`) |
| [Approver compromise or lost authenticator](approver-compromise.md) | A report, or a drill failure pattern | Platform security on-call | Pending approvals voided in 5 minutes | That approver's approvals; recent ones are reviewed | Monthly with the phishing drill (`OPS-097`) |
| [Tool drift](tool-drift.md) | A pin mismatch | The tool's owner and a security reviewer | Triage within one working day | Only the changed tool, hidden and denied | Hourly canary probe |
| [Vulnerable component sweep](vulnerable-component-sweep.md) | An advisory naming a component version | Supply-chain security | Affected backends listed and quarantined in 30 minutes | The quarantined backends | Twice a year (`OPS-102`) |
| [Release-pipeline compromise](release-pipeline-compromise.md) | An advisory, or a provenance mismatch | Release engineering and platform security | Fleet verified against known-good digests in 1 hour | Promotions frozen; reachable credentials rotated | Twice a year (`OPS-102`) |
| [Deep-path outage](deep-path-outage.md) | The deep-path availability alert | Platform on-call | Capacity restored or auditor swapped in 30 minutes | High-impact calls beyond the approval fallback | Each release (`OPS-087`) |
| [Clock fault](clock-fault.md) | A node reports skew above 500 ms | Platform on-call | Node drained in 5 minutes | That node, already stale | Continuous kill-drill report |
| [Restore from backup within a region](restore-from-backup.md) | PostgreSQL lost beyond its replicas, or a region lost in Release 1a | Platform on-call | Ordinary calls on restore; high-impact only after revocation replay | High-impact calls and new delegations until replay completes | Once before Phase 3a exits (`RMP-080`) |
| [Legal holds](legal-holds.md) | A hold is requested or lifted | Platform security with the requesting authority | Hold in force before the next retention run | Deletion for the named subjects and trees | With the retention job's test |

## Drills of the people

[Run approver drills](run-approver-drills.md) is the procedure for the
attack loop's synthetic approval tickets (`OPS-104` to `OPS-115`): what a
drill ticket is, how it is minted so that it can never execute, and how
each group's false-accept rate is reported to its owner with its sample
size and interval.

## Status

Every runbook above states, under "Not yet automated", which of its steps
run today with the commands in this repository and which name an operator
command or a service behaviour that is specified and not yet built. Phase
3a does not exit until every runbook has been executed once on the
reference deployment (`RMP-080`); that execution has not happened, and no
drill receipt exists yet. The runbooks are delivered; their rehearsal is
not.
