# 0035. Pre-Release 1a has a named test-environment qualification profile

Status: Accepted. The repository owner directed this change on 2026-12-29 so
Pre-Release 1a can be qualified in the only environment available: a
single-host, multi-node kind cluster under one administrator. Amends
[0027](0027-release-1a-is-one-qualified-path.md). The production bar in 0027
and in the [release contract](../release-contract.md) stays in force for a
later production qualification.

## Context

ADR 0027 made Release 1a one path and made progress the number of claims
shown on that path. Showing a claim required a deployment on separate
machines, a rolling 30-day revocation series, an independent second builder
and hardware key custody for an approved write. No external cluster, no
independent builder and no hardware security module are available. Waiting
for them would leave every claim unexercised.

A kind cluster, a short drill window and a second clean build under the same
administrator can still run the falsifying tests. They cannot show what a
production deployment would show. Mixing the two counts would let a reader
mistake a test-environment result for a production result.

## Decision

1. **Two profiles.** Production qualification keeps every requirement of
   ADR 0027. Test-environment qualification is a named profile,
   `test-environment`. The observation checker, cluster record and signed
   review require the profile explicitly and write it into their output.
   Test-environment evidence is refused as production evidence. Production
   evidence is refused as test-environment evidence.

2. **A distinct state and count.** A claim that passes the test-environment
   profile is **Shown in a test environment**. That state is not
   **Shown on the path**. The contract reports two counts. The production
   count remains the number of claims shown on the path.

3. **Relaxations that apply only to the test-environment profile.**
   - A three-node kind cluster is accepted. Its nodes share one kernel and
     one failure domain. The record still requires three Ready nodes and
     three WAL replicas on three distinct node names.
   - RC-6 uses 60 consecutive UTC minutes, one durable drill per minute,
     instead of 30 days. Sixty connected pairs give a nearest-rank p99
     equal to the slowest sample. The one-second dispatch bound, last-mint
     rule, arrival bound, 5-second stale boundary and never-verified case
     stay. This window does not support the 30-day claim.
   - The independent builder is replaced by a second clean build in a
     separate directory, cache and output path under the same
     administrator. Digest match is still required. Administrative
     independence is not shown.
   - RC-10 records the hardware actually used. The plan and budgets are
     fixed before sampling. The 100-pair floor, failing-dependency runs
     and published p99 figures stay. The figures describe that rig only.
   - An approved write may be signed under evaluation key custody. SoftHSM
     and a software key store both report evaluation custody, and no
     hardware slot is available. Production qualification still refuses
     that custody. The write still requires the task grant, three-party
     annotation, agent proof and a human approval.
   - The test-environment write path may co-locate the approval host and
     Token Service in the processor process, with the Token Service bound
     to loopback inside that Pod. Tickets remain unserialized. Independent
     process custody of the approval host is not shown.

4. **What is not relaxed.** Every falsifying test still runs against the
   deployed chart, stock Envoy, the connector and the backend. Negative
   cases stay. Thresholds are fixed before measurement. Maintainer
   signatures, branch policy, the 30-day production window, the
   three-machine production cluster check and live release signing stay
   as they are. No claim moves to **Shown on the path** from a
   test-environment run.

## Consequences

- A reader who sees **Shown in a test environment** knows the run used
  the named profile and its listed relaxations.
- Production qualification still needs separate machines, 30 days of
  drills, an independent builder, hardware custody and two maintainer
  signatures.
- The checker refuses a missing profile, a mixed profile and a kind
  inventory submitted as production evidence.

## What this does not decide

Publication, tag signing, repository settings and the second maintainer's
review remain owner actions. This record does not authorize a release.
