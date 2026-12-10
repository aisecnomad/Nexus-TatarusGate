# Tool drift

> **Today:** the pin check that hides and denies a changed tool exists only as
> library code (`tatarus-registry` and `tatarus-dataplane-diff`); no gateway
> runs it yet, and re-pinning has no command
> ([Read this first](README.md#read-this-first)). The steps say what each part
> must achieve and how to do it by hand until then.

## Trigger

A pin mismatch

A tool's definition, as its backend now serves it, no longer matches the
digest pinned in the Registry: its description, input schema or name changed,
a tool appeared that is not registered, or a registered one is missing. The
pin check reports each as a finding (`DriftFinding` in
`tatarus-dataplane-diff`), but nothing raises a finding to a person yet.

## Owner

The tool's owner and a security reviewer

The two must be different people. Neither is yet a role in the
specification's roles table (`OPS-Q5`).

## Target

Triage within one working day

From the finding to a recorded triage decision. The specification does not
say whose working day (`OPS-Q9`); use the tool owner's.

## What stops while it runs

Only the changed tool, which is hidden and denied

The backend's other tools keep working. A tool description is an instruction
to the model, so a changed description is treated as a possible attack until
it is triaged.

## Steps

1. Record the start.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Not yet available: hiding and denying the changed tool at the gateway,
   which the pin check does on its own in the specification. No gateway runs
   it yet. Instead, remove the tool from use through your deployment's route
   configuration, with a second approver, until the triage decision. Do not
   kill the tool: a re-pinned tool must come back, and no command lifts a
   kill.

3. Manual: record the finding: the tenant whose Registry entry pins the tool,
   the backend, the tool, the kind of drift, the pinned digest, and the
   definition the backend now serves, word for word. Keep the served
   definition as evidence even if it looks harmless.

4. Manual: triage, within one working day, and record the decision with both
   names and the time. Expected change: re-pin it (step 5). Unexplained
   change: keep the tool out of use and ask the backend's owner why. Malicious
   or repeated change: quarantine the backend (step 6).

5. Not yet available: re-pinning with fresh evidence and a second approver
   (`tatarusctl registry submit` and `registry approve` are planned, not
   built). Instead, change the Registry entry through its own change process,
   with the new digest, the evidence for the change, and a second approver.

6. Not yet available: quarantining the backend after repeated drift. No drift
   counter exists, and the controller's backend quarantine is library code.
   Instead, follow [Vulnerable component sweep](vulnerable-component-sweep.md)
   from its step 3 to stop the backend at the platform.

## Exit check

The triage decision is recorded with both names, within one working day of
the finding. The tool is either re-pinned and back in use, or still out of
use with the reason recorded.

## Drill record

Unconfirmed: no drill has run. No drill in the schedule
([Drills](../deployment.md#drills)) exercises this runbook, so its target
stays unconfirmed until one does (`OPS-046`). Record each run below; a miss
changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Triaged after | Target met | Record |
|---|---|---|---|---|---|
