# Tool drift

| | |
|---|---|
| Trigger | A pin mismatch: a tool definition or its instructions served by a backend no longer matches the pinned digest in the Registry (`OPS-071`) |
| Owner | The tool's owner and a security reviewer |
| Target | Triage within one working day |
| What stops while it runs | Only the tool whose pin no longer matches. It is hidden from tool listings and calls to it are denied. Other tools of the same server keep working (`OPS-072`) |

The containment is automatic and happens before this runbook starts: the
Registry's drift check marks the served tool `not exact`, the gateway hides
it and denies calls to it. This runbook is the triage that follows.

## Steps

1. Read the verdict. The gateway's pin gate
   (`tatarus_dataplane_diff::pin_gate`, over
   `tatarus_registry::Registry::check_tools_list_at`) records a verdict per
   served tool with the served digest and the pinned digest, hides a tool
   that is not exact from `tools/list` and refuses `tools/call` for it; take
   the `not exact` or `invalid` verdict for the tool from its log.

   ```bash
   kubectl -n tatarus-gateway logs deploy/tatarus-extproc-server --since=1h | grep -i drift | grep -F "$TOOL"
   ```

2. Compare. Fetch the served definition from the backend as the gateway did,
   compute the canonical preimage and compare it with the pinned one. The
   difference is the drift.

   ```bash
   cargo run -q -p tatarus-registry --example pin-preimage -- --served "$INCIDENT_DIR/served.json" --pinned "$REGISTRY_DIR/pins/$TOOL.json"
   ```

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

Not scheduled separately. The control canary's probe set includes a drifted
fixture tool each hour, which must be hidden and denied; see
`control-canary.md`.

## Not yet automated

The pin gate hides and denies a drifted tool in the data-plane path that
`tatarus-dataplane-diff` mediates (`RMP-063`); whether a given deployment's
Envoy integration routes `tools/list` and `tools/call` through that gate is
part of the gateway qualification, not of this runbook. The `pin-preimage`
example does not exist;
`tatarus_registry::pin::canonical_preimage` is the library function it
would call. Re-pinning is the two-signer Registry envelope tool described in
`approver-compromise.md`, also not yet a command. Step 3's kill runs today.
