# Deep-path outage

| | |
|---|---|
| Trigger | The deep-path availability alert: the auditor endpoint's error or timeout rate over the inline deadline exceeds its budget (`OPS-078`) |
| Owner | Platform on-call |
| Target | Capacity restored, or the auditor swapped for another pinned model of a distinct family, within 30 minutes |
| What stops while it runs | High-impact calls beyond the approval fallback. Calls whose risk route needs the auditor and whose rule allows a human approval fall back to approval; the rest are refused. Ordinary calls keep running on the fast path, and their trees are marked tainted (`INS-171`) |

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
2. Restore capacity when the cause is load: scale the auditor pool, or raise
   the admission queue's reservations for the high-impact pool as
   `auditor-admission.md` describes. Do not raise the inline deadline; it is
   the user-facing latency budget.
3. Swap the auditor when the endpoint is down and will not return within the
   target. The replacement must carry its own pin (family, model id, digest)
   and must be of a family distinct from the proposer's; the client refuses an
   endpoint whose family matches the proposer. Roll the gateway with the new
   endpoint configuration through the deployment's authenticated
   configuration channel. Verify the pin on a test response.

4. Reconcile each pending ticket with its final audit decision. The caller
   must retain the `PendingAudit` handle and record its result. Dropping
   the handle ends the audit. Never infer approval from a timeout.

## Exit check

- The deep-path availability alert is clear.
- A high-impact call on the reference workload is audited inline within the
  deadline and its answer carries the expected pin.
- Time from the alert to the clear is recorded; the target is 30 minutes.

## Drill

On every release the fault-injection drill fails the auditor dependency once
(`OPS-087`) and proves the dependency-table row: inline tainting, hold
pending, and approval or refusal for high-impact calls.

## Not yet automated

The client returns typed outcomes. Counters, alert thresholds, ticket
persistence and endpoint configuration belong to the embedding service
(`OPS-078`). Verify those integrations before relying on the fallback.
