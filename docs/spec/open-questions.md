# Open questions in the specification

The specification depends on material it names and does not contain, and it leaves decisions to the owner. This list records each one. An item marked **open** is not answered here. An item marked **resolved** is a fact already in the repository, not a new design choice.

## Resolved

**C-2. Licence.** The source says "Core (MIT)" in the capability table and "TatarusGate's own code is Apache-2.0" in the licence section. The repository `LICENSE` is MIT, and the licence section of the published specification now says MIT (recorded in [ADR 0016](../adr/0016-licence.md), pending maintainer confirmation). Model weights stay as the source describes them: the default bundle may contain Apache-2.0 and MIT models, and Llama or Gemma weights are opt-in.

## Open, because the source does not contain the answer

**C-1. Missing tabs.** The source refers to a Control matrix, a Configuration reference, a Fork decision record, and an Open questions section. None of those tabs are in the source. The opening guarantee is conditional on the Control matrix acceptance tests passing, and several later sections point at the same tabs. Until the owner supplies them, those conditions cannot be checked from this repository. This file does not invent the tests, the configuration keys, or the fork record. The architecture document now carries a marked note at its first Control matrix reference, in the opening guarantees paragraph, that the tab is not yet published and that the guarantees table is informative only until it is; the later references stand unchanged, and this question stays open.
CR-21 (2026-12-09): [`control-matrix.md`](control-matrix.md) now stands in for the Control matrix tab, written from the code and tests on this branch, not from the owner's acceptance tests: one row per guarantee, each naming the tests that exist (all six rows have at least one) and saying `none` where nothing does (row 3's 100 ms fast path, row 4's unalterable display, row 5's 1 s and 5 s bounds). The architecture document's note now says which rows have no test, in place of "informative only", and all seven later references point at that file. The owner's own acceptance tests, the Configuration reference and the Fork decision record are still not supplied, and this question stays open for them.

**C-3. JSON-RPC `-32080`.** The source uses `-32080` for a policy or inspection refusal. That value sits inside the range `-32020` to `-32099`, which MCP 2026-07-28 reserves. The published Rust implementation currently emits `-32080` from one constant in `tatarus-core` per [ADR 0013](../adr/0013-mcp-mediation.md) and [Deviation D14](../kernel/deviations.md), while replacement of `-32080` in the specification itself remains an open owner choice.
CR-25 (data-plane tail): the MCP adapter (`tatarus-mcp`) now emits `-31080` (`tatarus_mcp::GATEWAY_REFUSAL_CODE`) for a refusal, a pending group approval and an unknown outcome, from one table in the application block `-31000..=-31099` outside the range JSON-RPC 2.0 reserves; this is a deliberate wire change, `-32020` and `-32042` keep the specification's values, and the owner's choice for the specification text stays open.

**C-4. Tool-pin allowlist.** The source refuses a tool descriptor whose top-level field is outside its list. MCP descriptors carry `icons` and `execution`. While the source specification text has not been amended, subsequent implementation decision [ADR 0019](../adr/0019-unsupported-tool-members.md) adopts fail-closed refusal of unsupported descriptor members in `tatarus-registry`, `reference/`, and `controller/internal/jcs` (`HashToolDefinition`) until explicitly pinned.

**C-5. Who approves a taint hold.** The taint rules do not name the approver. Leaving the approval with the subject is a risk when the subject is the person being deceived. Whether an exfiltration hold requires a group approver, and who that group is, is not chosen.
Implemented fail-closed default (CR-07): `tatarus_policy::evaluate` refuses a hold whose approver is `self` while the tree's taint has `untrusted_content` set, or its taint record cannot be read, with the fixed cause `SelfApprovalUnderUntrustedContent` (reason `policy_error`) naming that rule, and it does not read a self-approval fact on such a tree; a hold that names a group is routed to that group as before. Which group approves an exfiltration hold is still not chosen.

**C-6. Hook freshness and the offline profile.** At 15 minutes without a refresh the source switches a laptop to the `offline_local` profile for up to 72 hours, and it also says that at 15 minutes the hooks deny where they would have asked. Those two sentences agree if `offline_local` is entered only through a signed profile and replaces an ask with a deny. That reading is not confirmed, and the transition is not specified beyond the two sentences.

**C-7. One name for the Audit Ledger.** The source calls the Audit Ledger a Core component when it means reconciliation of receipts against the mint log, and an Enterprise component when it means countersigned storage in object-lock. The two functions are different. Whether they keep one name is not chosen.

**C-8. The 60-second kill bound outside one cluster.** The guarantee says 60 seconds in the worst case. Without the global tier the source says a kill has to be issued in every cluster it should reach. Token lifetime bounds a token-mediated call at 60 seconds. A local hook action is bounded by the pull interval, not by that lifetime. The Core multi-cluster bound per action type is not stated as its own row.

**C-9. Transaction data in the WebAuthn challenge.** The source puts the transaction digest in the challenge and records that W3C calls this a misuse of the field. It already requires entry mode for financial and destructive calls. Whether the challenge should instead be a domain-separated MAC over that digest is not chosen.

**C-10. `stateIsolation` is a claim about code.** The source says a compromised workload can mix trees whatever it declared, and that a deployment which cannot accept that runs the agent as `per_txn_pod`. Whether high-impact routes refuse every other mode unless the isolation is attested is not an additional rule here.

**C-11. Pasted text.** The source makes pasted text Zone 2 by default and calls that the route to goal hijack that survives the other controls. A different default per deployment class, including demoting pasted text on an unmanaged device, is not chosen.

**C-12. Provider-hosted tools.** The source states this as a blind spot. Whether a hosted tool is allowed at all on a high-impact route is not chosen.

**C-13. A second region for high-impact receipts.** The source says a regional loss can drop receipts up to the replication lag of object-lock storage, and it calls a synchronous witness in a second region an owner decision. Not chosen.

**C-14. RFC 8693 on the wire.** The source gives the token exchange RFC 8693 semantics on an internal JSON endpoint. Interoperating with an external security token service needs the form-encoded RFC 8693 body as well. Both forms are not specified. The architecture document's Token Service text has been annotated against the code: signing is ES256 only with RS256 a possibility that is not built, the PostgreSQL txn record is marked as the target design with the current library holding it in memory, and the mint-time approval and taint check is noted as sitting behind a caller-supplied lookup port; none of that settles the wire form of the exchange, and this question stays open.

**C-15. JSON Schema.** The source says gate 4 validates with JSON Schema 2020-12 in full. An implementation of a subset can fail closed and still not be the validator the sentence promises. Whether the sentence is qualified, or a full validator is required, is not chosen.
CR-18 (2026-12-09): what reaches that validator is now pinned across implementations by `tests/fixtures/conformance/canonical/vectors.json` (105 documents written by Rust, replayed by TypeScript and Python); the validator question itself is unchanged, and the decision vectors in `conformance/vectors/decisions.json` are still written by the TypeScript kernel, not by Rust.

**C-16. Schedule.** The source says the schedule is not yet estimated and is set at the Phase 0 exit. No estimate is added here.

**C-17. Where the Engine runs.** The source says the Engine is a separate process on a local socket with a peer-credential check. Subsequent session vote `V7` (`Library`) and [ADR 0018](../adr/0018-the-decision-path-is-a-library.md) ([Deviations D1–D2](../kernel/deviations.md)) settled that the decision path is built as a shared Rust library (`tatarus-pep`/`tatarus-engine`), while whether production deployments isolate the Engine behind a local socket or link it in process for Standalone remains a deployment/specification choice.

## Owner decisions that are not specification defects

These are not gaps in a sentence. They are choices only the maintainer can make.

- Whether this publication of the specification should remain public. Reverting or restricting publication is the maintainer's decision.
- Whether the maintainer controls `tatarusgate.dev`. Examples in this repository do not use that domain. The Kubernetes API group is undecided.
- Whether the repository merge convention is merge commits or squashes.
- Whether MIT code may sit inside an Apache-2.0 fork of agentgateway (see [ADR 0026](../adr/0026-phase2-fork-retention.md)). Moot since [ADR 0027](../adr/0027-retire-the-agentgateway-fork.md) retired the fork; no TatarusGate code is distributed inside agentgateway.
- How the Go controller is integrated: a thin fork of the upstream controller, or an import of a pinned release.
- Who the compliance owner is, and who the accountable AI owner is.
- Team size and calendar. The specification defers the estimate to the Phase 0 exit.
