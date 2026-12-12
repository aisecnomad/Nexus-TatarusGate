# Deep-path outage

| | |
|---|---|
| Trigger | The deep-path availability alert (`OPS-078`). The specification does not define its threshold: the deployment sets it against the deep-path service's 99.95% availability budget. The deadline in play is the hold deadline (2,000 ms by default) for high-impact calls and the inline deadline (1,000 ms) for the rest |
| Owner | Platform on-call |
| Target | Capacity restored, or the auditor swapped for another pinned model of a distinct family, within 30 minutes |
| What stops while it runs | High-impact calls beyond the approval fallback. A high-impact call falls back to approval while an approver is configured and its queue has capacity; otherwise it is refused with 503 (`INS-184`, `INS-185`). Ordinary calls that would have gone to the auditor keep running on the fast path, and their trees are marked tainted (`INS-171`) |

`tatarus-inference` returns decisions for the embedding gateway. Inline
timeouts require tainting. Hold timeouts return a pending audit. During an
outage the human fallback requires a configured approver and available
queue capacity. Verify the gateway enforces those outcomes (`INS-184` to
`INS-186`).

## Steps

1. Check the integration's recorded `AuditDecision.reason`. Separate
   transport failures and timeouts from malformed responses and pin or
   family mismatches. Escalate unexpected model identities and withhold
   the affected endpoint pending verification.
2. Restore capacity when the cause is load: scale the auditor pool (its
   workers), or raise the tenants' `reserved` and `limit` together with
   `workers` in the auditor service's admission configuration (see
   [auditor admission](auditor-admission.md)). A pool's reservations cannot
   sum to more than its workers, and the limits of all pools together are
   capped at 4,096. In `tatarus-inspectd` the same workers and shares apply
   to every pool, so each tenant's limit counts three times against that cap.
   The service reads this configuration only at start, so restart it to apply
   a change. Do not raise the inline deadline; it is the user-facing latency
   budget.
3. Swap the auditor when the endpoint is down and will not return within the
   target. The replacement must carry its own pin: model id, weights digest,
   prompt-template digest and model family. The client treats any difference
   between its pin and the one the endpoint echoes as an outage. The family
   must be distinct from the proposer's; the client refuses an endpoint whose
   family matches. Roll the gateway with the new endpoint and pin through the
   deployment's authenticated configuration channel. If `tatarus-inspectd`
   serves the auditor, restart that service with the new `upstream_auditor`
   and `model_pin`. The service reads them only at start, answers `409` to a
   gateway whose pin differs from `model_pin`, and requires the upstream pin
   to match `model_pin` in weights digest, prompt-template digest and family.
   Verify the pin on a test response.

4. Reconcile each pending ticket with its final audit decision. The caller
   must retain the `PendingAudit` handle and record its result. Dropping
   the handle ends the audit. Never infer approval from a timeout.

## Exit check

- The deployment's deep-path availability alert is clear.
- A high-impact call on the reference workload is audited in hold mode within
  the hold deadline (2,000 ms by default), without an `audit_pending` ticket,
  and its answer echoes the expected pin exactly: model id, weights digest,
  prompt-template digest and model family.
- Time from the alert to the clear is recorded; the target is 30 minutes.

## Drill

On every release a fault-injection drill is specified to fail the auditor
dependency once and prove the dependency-table row: a pending ticket while
the auditor is slow, and approval or a 503 for a high-impact call while it is
down (`OPS-087`). That drill does not exist yet
([Dependency Failure Behaviour](../deployment.md#dependency-failure-behaviour)).
The auditor client's tests in `tatarus-inference` run against a fake endpoint
and fail no deployed auditor. Until the drill exists, check the behaviour by
hand on the reference deployment: stop the deep-path service, send a
high-impact call that the router sends to the deep path, and confirm it is
held for approval where the fallback applies and refused as a dependency
failure otherwise (`OPS-079`). Record the missing drill as an outstanding
drill gap.

## Not yet automated

The client returns typed outcomes. Counters, alert thresholds, ticket
persistence and endpoint configuration belong to the embedding service
(`OPS-078`). Verify those integrations before relying on the fallback. The
fault-injection drill for the auditor dependency (`OPS-087`) is not built.
