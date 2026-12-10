# Tool drift

> **Today:** the pin check that hides and denies a changed tool exists only as
> library code (`tatarus-registry` and `tatarus-dataplane-diff`); no gateway
> runs it yet, and re-pinning has no command
> ([Read this first](README.md#read-this-first)). The steps say what each part
> must achieve and how to do it by hand until then.

## Trigger

A pin mismatch

A tool's definition, as its backend now serves it, no longer matches the
digest pinned in the Registry. The digest covers the tool's name, title,
description, input and output schemas, annotations and `_meta`, so a change
to any of them is drift. The pin check reports each changed tool as a finding
(`DriftFinding` in `tatarus-dataplane-diff`), and also a tool that is not
registered, a registered one that is missing, and a malformed or duplicate
definition, which includes one with a member outside those seven. A
`BackendQuarantined` finding means the backend's review is overdue or
missing, not that a tool changed. A changed instruction block fails the
server's handshake instead (`InstructionsPinMismatch` in `tatarus-mcp`). The
specification also pins prompt templates, which no code does yet. Nothing
raises a finding to a person yet.

## Owner

The tool's owner and a security reviewer

The two must be different people. Neither is yet a role in the
specification's roles table (`OPS-Q5`).

## Target

Triage within one working day

From `PAGED_AT`, when the finding reached the tool's owner or the security
reviewer, to a recorded triage decision. The specification does not say
whose working day (`OPS-Q9`); use the tool owner's.

## What stops while it runs

Only the changed tool, which is hidden and denied

The backend's other tools keep working, unless the whole backend is stopped
(steps 2 and 6). A tool description is an instruction to the model, so a
changed description is treated as a possible attack until it is triaged.

## Steps

1. Record when work starts. The target runs from `PAGED_AT`.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Not yet available: hiding and denying the changed tool at the gateway,
   which the pin check does on its own in the specification. No gateway runs
   it yet (`check_tools_list_at` in `tatarus-registry` is library code).
   Instead, keep the tool out of use, and out of the model's sight, until
   the triage decision, with a second approver. Denying calls to it is not
   enough: its changed description still reaches the model in every
   `tools/list` result, where it can steer calls to the backend's other
   tools.

   An MCP server takes every tool call at one endpoint, so
   a route on host and path cannot remove one tool, and a rule on the
   `Mcp-Name` header alone misses requests that leave it out, as clients of
   revisions before 2026-07-28 do. Use a rule that denies the one tool by the
   name in the request body if your gateway has one. The rule must parse the
   body as JSON and compare `params.name` of a `tools/call` request: a match
   on the raw bytes misses a name written with JSON escapes, such as
   `\u0064elete` for `delete`. It must also refuse a body that does not
   parse, a batch (a JSON array), and an object with a duplicate key, as
   `tatarus-mcp` does, because each of those can carry a call the rule did
   not read. The same gateway must also take the tool out of every
   `tools/list` result, or put the approved definition from the Registry in
   its place: in a result sent as a server-sent event stream as well as in
   a JSON body, and under the name clients see on an aggregated endpoint,
   with its prefix. A gateway that cannot rewrite responses can only deny the
   call, which leaves the changed description in front of the model.

   Where no gateway rule does both, the stopgaps that hold are the backend's
   owner removing the tool from the server, or stopping the whole backend
   (step 6). Record which one was used, with both names. If none can be done
   within the target, choose between leaving the tool in use and stopping
   the whole backend, and record the choice with both names. Do not kill the
   tool: a re-pinned tool must come back, and no command lifts a kill.

3. Manual: record the finding: the tenant whose Registry entry pins the tool,
   the backend, the tool, the kind of drift, the pinned digest, and the
   definition the backend now serves, word for word. Keep the served
   definition as evidence even if it looks harmless.

4. Manual: triage, within one working day, and record the decision with both
   names and the time. Expected change: re-pin it (step 5). Unexplained
   change: keep the tool out of use and ask the backend's owner why. Malicious
   or repeated change, or a change of the backend's identity or signature:
   quarantine the backend (step 6).

5. Not yet available: re-pinning with fresh evidence and a second approver
   (`tatarusctl registry submit` and `registry approve` are planned, not
   built). Instead, change the Registry entry through its own change process,
   with the approved definition, its new digest, the evidence for the change,
   and a second approver. Not yet available: a command that computes the
   digest. The specification gives that to CI, which signs it with the
   AgentBOM, under the scheme `rfc8785-jcs-v2`; the AgentBOM compiler is not
   built, and the Registry's pin code (`pin_tool_definition` in
   `tatarus-registry`) is library code that no command runs. Nothing checks
   the pin when the file changes today. The Registry's code refuses a file
   whose pin is not the digest of the definition stored beside it
   (`PinMismatch`) only when it loads the file, and no command, service or
   CI check loads it, so a wrong digest would pass the change unseen. Do not
   compute the digest by hand or with another implementation: the reference
   gateway's `descriptor_pin`, for one, hashes a `null` description that the
   Registry refuses. Until CI computes it, re-pinning waits for the
   Registry's owners to compute it with the Registry's own code, and the
   tool stays out of use.

6. Not yet available: quarantining the backend after repeated drift, or after
   a change of its identity or signature. No drift counter exists, and the
   controller's backend quarantine is library code. Instead, stop the backend
   at the platform as
   [Vulnerable component sweep](vulnerable-component-sweep.md) does in its
   steps 3 to 6. First create `stop.tsv`, `stop-checks.tsv` and
   `routes-removed.tsv` in `$EVIDENCE_DIR`, as its step 2 does, and write one
   line of `stop.tsv` for each workload that runs this backend in each
   cluster, as its step 2 says: its name, the `kubectl` context of that
   cluster, its namespace, and the workload as `kubectl` names it, such as
   `deployment/billing`, separated by tabs. For a backend you do not run,
   remove its routes as that runbook's step 5 says. Restore the backend only
   as its step 8 says: two people agree, and both names are recorded.

## Exit check

The triage decision is recorded with both names, within one working day of
`PAGED_AT`. The tool is either re-pinned and back in use, or still out of
use and out of every `tools/list` result, with the stopgap and the reason
recorded, or the backend is stopped, with both names and the reason.

## Drill record

Unconfirmed: no drill has run. No drill in the schedule
([Drills](../deployment.md#drills)) exercises this runbook, so its target
stays unconfirmed until one does (`OPS-046`). Record each run below; a miss
changes the steps or the target (`OPS-047`).

| Date | Where | Run by | Triaged after | Target met | Record |
|---|---|---|---|---|---|
