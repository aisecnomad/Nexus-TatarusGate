# 0036. Release 1a requires a current heartbeat even for reads

Status: Accepted by the maintainer on 2026-12-30. Amends decision 5 of
[0027](0027-release-1a-is-one-qualified-path.md) in both qualification profiles.

## Context

The shared enforcement library allows some reads on a tree that predates
the last verified heartbeat. The standalone gateway cannot establish that
start time from its current token. The Token Service also requires current
revocation state before issuing a credential. A successful stale read in
the old RC-6 procedure would contradict the standalone behavior.

## Decision

On the Release 1a path, at every revocation check refuse all calls with
a missing heartbeat or a heartbeat age of 5,000 ms or more. A known
revocation still takes precedence. A verified older session cannot confer
an exception. Keep the shared library ladder for other consumers.

## Consequences

A partition costs read availability. Until recovery, use the
[partition runbook](../how-to/revocation-partition.md). Test new and existing
trees at the last eligible millisecond, the first restricted millisecond
and without a verified heartbeat. Require proof of attempted reads and
explicit freshness refusals, since an idle route or a failed transport
could otherwise appear to pass. Earlier boundary files need new observations.
The [RC-6 procedure](../how-to/qualify-release-1a.md#rc-6-drill-series) still
requires independent evidence of a complete window on the same deployment.
