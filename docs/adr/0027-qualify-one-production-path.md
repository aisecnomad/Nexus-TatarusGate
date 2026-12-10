# 0027. Qualify one production path end-to-end before expanding the platform

Status: Proposed

## Context

The Envoy baseline example (`examples/envoy-baseline/README.md:30-41`) is
explicit: "no Engine here," "gate 8 does not run," "the backend receives the
original body."  The security-invariants document (`docs/security-invariants-expanded.md:94`)
states that vector 10.2 "installs that rule as a fixture; this repository's
policy crate ships no floor text."

Both are commendably honest about what is not there yet.  The risk is
expanding to multiple proxies, hosted tools, and deep inspection before one
complete path is validated end-to-end.

## Decision

Qualify one complete production path before broadening the platform:

1. **One cluster** — a single trust domain with one SPIRE server.
2. **One proxy** — Envoy or agentgateway, not both simultaneously.
3. **One MCP write tool** — a real state-changing operation through a
   first-party connector, not a synthetic echo.
4. **One signed policy floor** — shipped as a production artifact, not
   installed via a test fixture.

The qualification must demonstrate the full eight-gate lifecycle with
production-grade components: JWT verification, live revocation, real SPIRE
identities, and a backend that is unreachable except through the gateway.

Keep the second proxy, hosted tools, and deep inspection experimental
until this path earns its claim.  Each new dimension multiplies the
validation matrix; depth on one path is worth more than breadth across
unqualified ones.

## Qualification criteria

- The path runs with mutual TLS, not shared secrets.
- The delegation token is minted, narrowed and exchanged on a live
  Token Service, not an in-process stub.
- Revocation is checked against a signed list served over the network.
- The write-ahead log records every gate transition.
- The backend credential is held only by the connector; the agent and
  proxy never see it.
- A human reviewer can replay the receipt chain and verify the checkpoint
  signature.

## Consequences

- The second proxy integration stays behind an `experimental/` path
  until it passes the same qualification.
- Deep inspection and provider-hosted tools remain documented gaps.
- RMP-054 and RMP-056 requirements already in the Envoy baseline README
  gate the first qualifying run.

## References

- Envoy baseline: `examples/envoy-baseline/README.md:28-46`
- Invariant vector 10.2: `docs/security-invariants-expanded.md:90-99`
- Eight-gate example: `examples/eight-gate/README.md`
- RMP-054/RMP-056 requirements in the Envoy baseline README
