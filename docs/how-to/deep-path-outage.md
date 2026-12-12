# Deep-path outage

| | |
|---|---|
| Trigger | The deep-path availability alert: the auditor endpoint's error or timeout rate over the inline deadline exceeds its budget (`OPS-078`) |
| Owner | Platform on-call |
| Target | Capacity restored, or the auditor swapped for another pinned model of a distinct family, within 30 minutes |
| What stops while it runs | High-impact calls beyond the approval fallback. Calls whose risk route needs the auditor and whose rule allows a human approval fall back to approval; the rest are refused. Ordinary calls keep running on the fast path, and their trees are marked tainted (`INS-171`) |

Nothing in this runbook makes the deep path optional. The outage rules in
`tatarus-inference` already decide each call: inline timeouts taint the
tree, hold timeouts leave a pending audit, and a high-impact call during an
outage goes to approval when an approver is available and is refused when
none is (`INS-184` to `INS-186`).

## Steps

1. Confirm the outage is the endpoint and not the pin. A pin mismatch is a
   different incident (the model changed under us) and is handled as tool
   drift of the auditor. The client reports the two separately.

   ```bash
   kubectl -n tatarus-inspection logs deploy/tatarus-gateway --since=10m | grep -E 'audit (timeout|transport|pin_mismatch|malformed)' | awk '{print $NF}' | sort | uniq -c
   ```

2. Restore capacity when the cause is load: scale the auditor pool, or raise
   the admission queue's reservations for the high-impact pool as
   `auditor-admission.md` describes. Do not raise the inline deadline; it is
   the user-facing latency budget.
3. Swap the auditor when the endpoint is down and will not return within the
   target. The replacement must carry its own pin (family, model id, digest)
   and must be of a family distinct from the proposer's; the client refuses an
   endpoint whose family matches the proposer. Roll the gateway with the new
   endpoint configuration.

   ```bash
   kubectl -n tatarus-inspection set env deploy/tatarus-gateway TATARUS_AUDITOR_ENDPOINT="$AUDITOR_STANDBY_CONFIG"
   kubectl -n tatarus-inspection rollout status deploy/tatarus-gateway --timeout=5m
   ```

4. Drain the pending audits that accumulated during the outage: each held
   ticket is either completed within its continuation period or expires as
   refused. Report the count of each to the incident.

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

The deep-path availability alert is a metric and threshold the deployment
defines over the client's outcome counters; the counters exist, the alert
rule is tracked against `OPS-078`. There is no `tatarus-inspectd` service, so
"the gateway" above is whichever process embeds `tatarus-inference`; the
environment variable is the reference deployment's convention.
