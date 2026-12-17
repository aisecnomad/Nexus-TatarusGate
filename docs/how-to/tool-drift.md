# Tool drift

| | |
|---|---|
| Trigger | A pin mismatch: a tool definition or its instructions served by a backend no longer matches the pinned digest in the Registry (`OPS-071`) |
| Owner | The tool's owner and a security reviewer |
| Target | Triage within one working day |
| What stops while it runs | A drifted tool definition stops only that tool, which is hidden from tool listings and denied on call. Other tools of the same server keep working (`OPS-072`). A drifted instruction block hides no tool: the backend's instructions are withheld from the client (`ServerInitialize::verify_instructions`, which no gateway in this repository calls yet) |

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
     Quarantine the backend, not only the tool, by committing a backend
     revocation with the command below. The Registry's own quarantine
     (`backend_quarantined_at` in `drift.rs`) follows the review schedule
     only, records no time and is not set by this step. Note the time the
     command returned in the incident record. Then start the
     vulnerable-component sweep for whatever the backend runs.

     ```bash
     tatarusctl kill --dir "$REVOCATION_DIR" --cluster "$CLUSTER" --key "$REVOCATION_PUBKEY" \
       --tenant "$TENANT" --kind backend --value "$BACKEND" --owner "$REVIEWER" --reason-code tool_drift_unexplained
     ```

     Set `$REVIEWER` to an identifier of 1 to 256 characters from ASCII letters,
     digits and `._:/-`, for example `person:7f3a9c`. An email address or a
     name with spaces is refused. `$BACKEND` must be the backend's registered
     name: lowercase letters, digits and inner hyphens, up to 63 characters.
     `tatarusctl kill` and the authority refuse a value that is not a backend
     name. No tool in this repository lifts a committed backend revocation
     (`REV-059`). To stop one tool and leave the backend running, use
     `--kind tool --value "$BACKEND/$TOOL"`.

## Exit check

- The tool is either re-pinned and visible again, or its backend is
  quarantined with an incident open.
- Time from the first drifted verdict (`ToolVerdict::HiddenDrifted`, which the
  pin gate reports as `DriftKind::DriftedFromApprovedPin`) or instruction pin
  mismatch to the triage decision is recorded from the integration's own timestamps, because
  the library records none; the target is one working day.

## Drill

On each qualified integration, test a drifted fixture and require both
listing and dispatch checks. The [hourly control canary](control-canary.md)
tests a separate sequence of calls. It does not establish drift coverage.

## Not yet automated

The deployment must integrate the pin gate on both paths and provide
the Registry publisher and comparison tooling. The CLI can commit a local
backend revocation. Lifting a backend revocation is not built (`REV-059`).
Verify propagation and enforcement before closing.
