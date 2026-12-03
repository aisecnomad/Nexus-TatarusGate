# Nexus-TatarusGate Operational Runbooks & Drills

Every runbook names its trigger, owner, measurable target, and explicitly declares **what stops while it runs**.

## Runbook Index

| Runbook | Trigger | Owner | Target | What Stops While It Runs |
| --- | --- | --- | --- | --- |
| **1. Compromised Enforcement Point** | Reconciliation mismatch, bad intent signature, abnormal exchanges | Platform Security On-Call | Contained in `5 min`; state re-signed in `15 min/tenant` | Trees served by node count as tainted until re-signed; default-mode trees renewed in last 15m are killed |
| **2. Tenant Re-Key** | Suspected tenant KEK exposure or offboarding | 2 Key Custodians + Platform Security | `1 hour` | Tenant's vault releases & encrypted content reads pause; third-party grants revoked |
| **3. Emergency Issuer Re-Key** | Suspected Token Service key compromise | 2 Key Custodians + Incident Commander | `1 hour` | All outstanding tokens die within `60 s`; brief 503s during workload re-exchange |
| **4. Revocation Partition** | Sustained-partition page (`30 s` staleness) | Platform On-Call | Decision within `15 min` (repair / failover / 2-admin partition mode) | High-impact calls and new delegations in affected cluster |
| **5. Key Manager Outage** | Failed working-key renewal alert | Platform On-Call + Key Custodian | Failover to 2nd region replica in `15 min` | Nothing for 15m (data keys) / 12h (signing keys); then vault/content reads return 503 |
| **6. Primary Database Failover** | Primary loss | Automatic + Platform On-Call | `60 seconds` | New trees, approvals, Registry writes; live trees run on fenced replica as tainted |
| **7. Regional Failover** | Loss of entire region | Incident Commander | Traffic moved `15 min`; stores restored `30 min` | Lost cluster's live trees & pending tickets end; region-pinned tenants wait |
| **8. Approval Flood** | Approval-pressure security alert | SecOps + Rota Lead | Source agent quarantined in `10 min` | Source agent's trees; approvers pause flooded queue |
| **9. Approver Compromise / Lost Device** | Compromise report or phishing drill failure | Platform Security On-Call | Unused approvals voided in `5 min` | Approver's pending/unused approvals; recent redemptions reviewed |
| **10. Tool Pin Drift** | `rfc8785-jcs-v2` digest mismatch alert | Tool Owner + Security Reviewer | Triaged in 1 working day | Only the drifted tool (hidden & denied); 3x drift quarantines backend |
| **11. Vulnerable Component Sweep** | CVE advisory naming a package/model version | Supply-Chain Security | Affected backends quarantined in `30 min` | Quarantined backends (`Registry.QuarantineByComponent`) |
| **12. Release-Pipeline Compromise** | Advisory or provenance mismatch | Release Eng + Platform Security | Fleet verified against known-good digests in `1 hour` | Promotions frozen; reachable credentials rotated |
| **13. Deep-Path Outage** | Deep-path availability alert | Platform On-Call | Restored or auditor swapped in `30 min` | High-impact calls beyond approver queue capacity (`503 Retry-After`) |
| **14. Clock Fault** | Node clock skew `> 500 ms` vs signed heartbeat | Platform On-Call | Node drained in `5 min` | That node (already self-marked `StateStaleClock`) |

## Automated & Scheduled Drills

- **Every 60 seconds (automated)**: `tatarusctl drill kill` — measures in-cluster (`< 1 s` p99) and cross-cluster (`< 5 s`) kill propagation.
- **Hourly (automated)**: `tatarusctl drill canary` — tainted drill identity attempts fixture external sink and fixture code execution; MUST be held by exact floor rules (`floor::taint_exfiltration_external_sink` & `floor::tainted_code_execution`).
- **Every release**: Dependency fault-injection matrix (WAL outage, OPA timeout, provenance index down, stale MNPI list, clock skew), rollback rehearsal, and adaptive attack loop.
- **Monthly**: Approval phishing drills per approver group (false-accept threshold `5%`; groups exceeding it move to entry mode for all approvals).
- **Quarterly / Semi-annual / Annual**: Node compromise & re-signing (Q), approval flood (Q), emergency issuer/tenant re-key (2x/yr), partition mode & reconciliation (2x/yr), regional failover (2x/yr), wrong-source release-pipeline rejection drill (2x/yr), HSM key ceremony rehearsal (1x/yr).
