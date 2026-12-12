# Phase 0 decision record and delivery estimate

Working estimate prepared 12 December 2026 against `ad5bc1ba`. RMP-026 stays open until the owner confirms scope, staffing and dates at exit. The [acceptance register](../traceability/acceptance.json) has no deployed candidate at this revision.

## Decisions that govern the estimate

| Date | Authority and record | Consequence |
| --- | --- | --- |
| 3 Dec 2026 | [Maintainer via the coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7383240070) | TatarusGate uses MIT. The dependency allowlist still applies to the distribution. |
| 4 Dec 2026 | [Maintainer-authorized language ballot](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7397124735) and [ADR 0001](../adr/0001-language-follows-the-plane.md) | Staff Rust trust and enforcement services separately from the Go controller. |
| 6 Dec 2026 | [Round 13 agreement](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7460640330) and [ADR 0026](../adr/0026-phase2-fork-retention.md) | Maintain the thin fork, replace the disallowed components, reserve operator kill capacity and retain session cutoffs. |
| 10 Dec 2026 | [Maintainer direction in ADR 0027](../adr/0027-release-1a-is-one-qualified-path.md) | Qualify one stock Envoy path with a buffered MCP read and reversible write. Continue the fork comparison separately. |
| 10 Dec 2026 | [Maintainer deferral](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592365448) | Continue implementation. Retain failover, soak, game days and external assessment in the Release 2 calendar. |
| 12 Dec 2026 | [Phase 0 and 1 scope recorded on the ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7639723200) | Prepare both hook changes inside this project. Publication and live infrastructure remain pending. |

## Planning assumptions

Use 4 January 2027 solely as an example start for a staffed and provisioned program. The dates below are **conditional targets**. Shift them by the actual start delay. Assume eight engineers across three parallel teams covering identity and custody, enforcement and policy, and reliability and evidence. This is a capacity assumption drawn from the low end of the [earlier staffing scenario](../spec/architecture.md#how-long), without a hiring or budget commitment. The ranges are engineering judgments, with the upper end allowing one remediation and repeat cycle per stage. They exclude procurement and waiting for an external test slot.

| Milestone | Additional calendar weeks | Cumulative weeks | Conditional target window | Work that controls the date |
| --- | ---: | ---: | --- | --- |
| Foundations | 8–12 | 8–12 | 1–29 Mar 2027 | Provision the rig, independent builder and witnessed key ceremony. Start the 30-day drill after validating measurement and membership. Resolve distribution findings and rerun the canary, rollback and wrong-source tests. |
| Identity and evidence | 10–16 | 18–28 | 10 May–19 Jul 2027 | Qualify SPIRE and IdP termination, fenced mint and running totals, WAL quorum and checkpoint reconciliation, multi-zone failures, node recovery and paired cost measurements. |
| Release 1a | 12–18 | 30–46 | 2 Aug–22 Nov 2027 | Integrate the signed floor, approval display and redemption, operation templates, connector, dispatch recovery and restore. Demonstrate the ten contract claims and complete independent review. |
| Release 1b | 10–16 | 40–62 | 11 Oct 2027–13 Mar 2028 | Calibrate text inspection and the auditor, qualify hold mode, live taint and degraded paths on the reference hardware. |
| Release 2 | 16–24 | 56–86 | 31 Jan–28 Aug 2028 | Qualify remaining modes, partner signatures, memory, vault, media, global revocation, failover and governance together. Reserve four consecutive weeks for soak after integration, then close external findings. |

Each endpoint adds to the corresponding endpoint in the previous row. For example, the earliest 1b target requires the earliest 1a target. Overlapping windows do not permit reordering. An invalid 30-day window or four-week soak can extend the upper end if a fresh run is needed.

## Evidence needed before adopting dates

1. Release engineering records the exact candidate, upstream revision, independent builder identity, licence result, both upstream submissions and the refused wrong-source build. Attach canary backend counts and recovery results. Keep distribution on hold while the [fork findings](../agentgateway-patches.md) remain.
2. Reliability records the eight-vCPU comparison with at most 15% overhead, the deployed rolling kill p99 under one second with no missing intervals, and the complete CI fixture replay for that commit. A synthetic window qualifies the checker only.
3. The owner identifies the hardware key manager, named custodians and witness, deployment, teams, review dates and accountable security owners. Capture the [ceremony evidence](../key-ceremony.md), reconcile the missing companion material and remaining [owner choices](../spec/open-questions.md), and record each decision with a date and link.
4. Recalculate the target windows from the actual start, remaining work, observed throughput and booked reviews. Record the accepted calendar and missing evidence in the ledger and update the roadmap in the same change. If a date slips, move the date or defer a whole optional capability. Preserve custody, approval integrity, receipts, WAL, emergency revocation, release checks and denial on errors.
