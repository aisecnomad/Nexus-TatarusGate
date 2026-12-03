# Decision conformance

This directory is the language-neutral contract for the decisions Nexus TatarusGate
must make the same way in every enforcement point. It is Phase 0 evidence: executable
vectors, not a gateway, not a Cedar implementation, and not a claim that a control
is supported in a deployment.

The rules are the ones the architecture pins down outside the model.

- An exchange narrows. One audience, at most 60 seconds, key binding, hop budget by
  what the callee is, no tenant claim, no caller-chosen actor.
- Scope strings are not copied across audiences.
- The floor beats a team permit. An advisor cannot grant. An evaluation error is a
  deny (`policy_error`, HTTP 403). A missed advisor is HTTP 503.
- A hold is not opened when the call would still be denied.
- Zone 3 is spotlighted. Forged markers are stripped. They do not instruct.
- Approval is a digest `H` over the exact request. A different body, a reused
  assertion, a stale challenge or a wrong entry-mode code voids it.
- A missing taint record counts as tainted. Cumulative totals only rise.
- A killed tree is refused at token verification. A stale freshness timestamp
  stops high-impact work with 503, not with a pretend allow.
- A call that was sent and not answered is `outcome_unknown` (HTTP 504), with no
  `Retry-After`.
- Every decision seals a hash-chained receipt. Rewriting the decision breaks the chain.

`npm test` in this directory runs the vectors. Rust crates and the reference
gateway can replay the same inputs. They are not imported here, so this package
does not collide with those workstreams.

The repository `LICENSE` is MIT. The architecture document also says the
product's own code is Apache-2.0. This package follows the licence file already
on `main` until the maintainer resolves that.

The architecture's Control matrix and Configuration reference were not in the
document package this work was built from. The scenario ids here belong to this
kernel. They are not release-gate ids from a missing sheet.

What this does not do: mutual TLS, SPIRE, a Cedar SMT proof, WebAuthn ceremonies,
the proxy, sandboxes, a full RFC 8785 implementation (fractions are rejected;
money is integer minor units before it is digested), or a measured latency
target. Those stay open until the workstream that owns them publishes evidence.
