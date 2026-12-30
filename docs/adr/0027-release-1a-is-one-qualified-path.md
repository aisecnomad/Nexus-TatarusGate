# 0027. Release 1a is one qualified path, and its contract is a short list of falsifiable claims

Status: Accepted. Amended by [0035](0035-pre-release-1a-test-environment-qualification.md),
which adds a named test-environment profile and leaves this production bar unchanged.
On 2026-12-10 the maintainer directed that the fixes recommended in issues
[#242](https://github.com/aisecnomad/Nexus-TatarusGate/issues/242),
[#243](https://github.com/aisecnomad/Nexus-TatarusGate/issues/243),
[#246](https://github.com/aisecnomad/Nexus-TatarusGate/issues/246),
[#247](https://github.com/aisecnomad/Nexus-TatarusGate/issues/247) and
[#248](https://github.com/aisecnomad/Nexus-TatarusGate/issues/248) be implemented. This record is
the decision those issues recommend, and its merge is the maintainer's confirmation of the wording.
Amends [0026](0026-phase2-fork-retention.md) in one respect, stated under Decision 1.
**Revises** rows 3 and 5 of the specification's guarantee table.

## Context

The repository holds a target architecture, 3,889 extracted requirements and 38 crates. It does
not hold a path that a request is forced through.

- [0018](0018-the-decision-path-is-a-library.md) made the decision path a library. No binary in
  this repository puts it in front of a backend.
- `examples/eight-gate` scripts identity and revocation and listens on no socket.
  `examples/envoy-baseline` runs stock Envoy with a synthetic credential, no Engine and no gate 8,
  and its backend receives the client's original body. Both say so.
- The policy crate ships no floor text. Invariant vector 10.2 installs its rule as a fixture.
- `docs/roadmap.md` reports progress as a percentage of libraries merged. A merged library is not
  a control: several modules on `main` have no caller at all.

Two rows of the guarantee table promise more than any mechanism delivers:

- "Untrusted content cannot instruct" depends on detection. The specification itself says that
  no inspection layer is the security boundary and that adaptive attackers have bypassed most
  published detectors.
- "Anything can be stopped" has a bound at the resource that the specification states in its
  kill-drill section and not in the guarantee: work a backend accepted before the kill is outside
  the figure, and token expiry does not undo a committed effect.

## Decision

1. **Release 1a is one path.** One cluster, one trust domain, one stock Envoy deployment, buffered
   MCP `tools/call`, and a first-party connector that offers one internal read and one reversible
   write. The connector alone holds the backend credential, narrowly scoped, and the backend is
   not reachable from the agent or from the proxy. One signed platform floor ships with the
   release.

   Everything else is experimental until that path is qualified: the agentgateway fork, streaming,
   arbitrary and provider-hosted tools, content inspection, the sidecar, middleware and hook modes,
   the global revocation tier and partition mode. This amends 0026: the fork is still kept and
   rebased as that record says, and it is not the Release 1a data plane.

2. **The release contract is [`docs/release-contract.md`](../release-contract.md).** It is a short
   list of claims about that path. Each names the test that would falsify it and says whether that
   test has run against the path. A claim that has no such test is not made.

3. **The requirements register is a design inventory.** It is not a measure of progress, and no
   count or percentage taken from it is reported as one. Progress is the number of contract claims
   shown on the path.

4. **Two guarantees are reworded.**
   - "Untrusted content cannot instruct" becomes "Untrusted content cannot grant authority".
     Authority comes from policy, from the task's grant and from a human approval, and from
     nothing a model or a classifier concludes. Taint can tighten what a task may do. A benign
     verdict never widens it. The boundary has to hold against a model that always proposes the
     wrong action.
   - "Anything can be stopped" becomes "New authority can be stopped, and an effect is bounded at
     the resource". The kill drill's figures are contract figures, each published on its own: last
     mint, last dispatch at a connected node, the longest a disconnected node can still admit a
     new effect, stream end, and arrival at the resource.

5. **A pilot write needs a fresh heartbeat.** On the Release 1a path a write is refused once the
   node is `Restricted`, with no partition mode and no override. [0036](0036-release-1a-requires-a-current-heartbeat.md) supersedes the original
   read exception. The gateway also refuses reads at this boundary.

6. **Evidence is described as what the code does.** The floor check is behavioural probes plus a
   structural subsumption check, which is sound and incomplete, and is not an SMT analysis.
   Reconciliation shows that the gateway's own three records agree, and is not proof of what
   changed at a resource. Latency is gated on the deployed route under representative load and
   with failing dependencies, not on a microbenchmark.

## Consequences

- Nothing on `main` meets Decision 1 yet. The contract page says so claim by claim.
- Decision 5 is applied at the enforcement point. `tatarus-pep` uses
  `Freshness::permits_without_stale_writes` at both of its revocation reads, so a write is refused
  with 503 once the node is `Restricted`. `Freshness::permits` stays the specification's ladder,
  under which an additive internal write on a live tree runs until the node is `Contained`, and
  `tatarus-revocation-state` and the global tier still use it. That difference from the
  specification is deviation D16.
- Work on a second proxy, hosted tools or deep inspection does not move a contract claim. It can
  continue, marked experimental.
- `docs/roadmap.md` keeps its phases as the build order. Its percentages are not progress toward
  a release.

## What this does not decide

The designs asked for by issues #238 to #241, #244 and #245: the task grant, the dispatch envelope,
commit-time approval evidence, backend authorization for irreversible effects, and per-tool kill
semantics. The contract lists the claims they would make true as not met.
