# Rehearse a gateway rollback on the Phase 0 rig

Run this check on the approved disposable Linux AMD64 rig for every candidate
fork release (RMP-012 and RMP-022). It starts local processes and a synthetic
backend on loopback. It changes no cluster deployments. Keep the host free of
credentials and isolate it from other workloads. Use a trusted checkout, a
private scratch directory that permits execution and a non-root account.

First collect [paired warm-path measurements](../ci-gates.md#paired-phase-0-reference-measurements).
Keep the same CPU affinity and kernel. Have release review authenticate both
raw reports including their configuration, CPU quota, workload and collector
digests against the approved run. Obtain the fork executable digest independently
from verified build provenance for the pinned fork plus compatibility patch.
Supply the three SHA-256 values and rig ID from protected release inputs.
Never let the submitted files choose these values. The checkout's
[agentgateway.lock](../../tools/ci/agentgateway.lock) pins both source revisions
and the upstream executable.

```sh
python3 -I tools/ci/reference_canary.py upstream.json fork.json \
  --rig-id "$RIG_ID" \
  --upstream-binary ./agentgateway-linux-amd64 --fork-binary ./fork-linux-amd64 \
  --fork-sha256 "$VERIFIED_FORK_SHA256" \
  --upstream-report-sha256 "$REVIEWED_UPSTREAM_REPORT_SHA256" \
  --fork-report-sha256 "$REVIEWED_FORK_REPORT_SHA256" > rehearsal.json
```

Require exit zero and the top-level `passes` flag. The original
`reference_rig.py` comparison is also available under `comparison`.
Its p99 must remain under 1 ms and within 15% of upstream.
The separate loopback fixture uses the same generated routing configuration
for all three stages. Its probes contribute no benchmark samples.

| Stage | Observation | Cumulative backend requests |
| --- | --- | --- |
| Stable upstream | Successful fixture read, then a missing-header 403 | 1 |
| Fork canary | Same checks, then an allowed read receives the injected backend 503 | 3 |
| Restored upstream | Original executable serves a fresh read and denies the missing header | 4 |

A canary error also triggers restoration. A masked 503, a denied read reaching
the backend, or a failed rollback fails the rehearsal. Every process is stopped
after its probes. Exit 1 signals a budget or rehearsal failure. Exit 2 signals
invalid inputs, unexpected executable bytes or a setup error. Treat any nonzero
exit, missing output or interrupted run as a release stop. Discard the disposable
rig after an interruption and repeat all three stages on a fresh matching rig.
Retain the reports, provenance, rehearsal output and exact checkout revision.

This check does not authenticate provenance or sign evidence. It cannot
establish the deployed Release 1a claims, which use
[stock Envoy](../adr/0027-release-1a-is-one-qualified-path.md).
