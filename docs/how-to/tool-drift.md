# Tool drift

| | |
|---|---|
| Trigger | A pin mismatch: a tool definition or its instructions served by a backend no longer matches the pinned digest in the Registry (`OPS-071`) |
| Owner | The tool's owner and a security reviewer |
| Target | Triage within one working day |
| What stops while it runs | Only the tool whose pin no longer matches. It is hidden from tool listings and calls to it are denied. Other tools of the same server keep working (`OPS-072`) |

First confirm that both listing and dispatch pass through the deployed pin
gate. If coverage is uncertain, suspend the affected route until containment
is verified.

## Steps

1. Inspect the gateway's recorded finding and pinned Registry version.
   `tatarus-dataplane-diff` provides `mediate_tools_list` and
   `mediate_tool_call`. Verify a drifted fixture is hidden and denied
   through the actual integration before relying on that behaviour.
2. Compare the served and pinned definitions using
   `tatarus_registry::pin::canonical_preimage`. For instruction changes,
   compare `pin_instructions` against the reviewed pin. Keep both
   observations with the incident.

3. Triage with the tool's owner.
   - A change the owner made and can account for: the owner submits the new
     definition for review; the security reviewer approves; the Registry is
     re-pinned under two signatures and reloaded. The tool returns to the
     listing at the next tools-list check.
   - A change the owner did not make: treat the backend as compromised.
     Quarantine the backend, not only the tool (`drift.rs` records the
     quarantine time), and start the vulnerable-component sweep for whatever
     the backend runs.

     ```bash
     tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
       --tenant "$TENANT" --kind backend --value "$BACKEND" --owner "$REVIEWER" --reason-code tool_drift_unexplained
     ```

## Exit check

- The tool is either re-pinned and visible again, or its backend is
  quarantined with an incident open.
- Time from the first `not_exact` verdict to the triage decision is recorded;
  the target is one working day.

## Drill

On each qualified integration, test a drifted fixture and require both
listing and dispatch checks. The [hourly control canary](control-canary.md)
tests a separate sequence of calls. It does not establish drift coverage.

## Not yet automated

The deployment must integrate the pin gate on both paths and provide
the Registry publisher and comparison tooling. The CLI can commit a local
backend revocation. Verify propagation and enforcement before closing.
