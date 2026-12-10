# 0028. Shrink Release 1a to one defensible end-to-end path

Status: Proposed

## Context

Release 1a is the first deployment that puts a real backend behind the
gateway.  The architecture specification describes a broad surface — multiple
enforcement points, two data planes, content inspection, a token vault,
memory mediation, and a multi-cluster tier — but the existing examples
confirm the gap between what is built and what a production path requires:

- `examples/eight-gate/README.md` scripts identity and revocation
  in-process.  It explicitly notes what it does not prove: no JWT
  verification, no SPIRE, no live revocation, no inspection, nothing on
  a socket.
- `examples/envoy-baseline/README.md:30-41` uses a synthetic credential,
  has no Engine, skips Gate 8, and the backend receives the original body.

Both examples are useful for development.  Neither qualifies the path that
would be placed in front of a real backend.

## Decision

Release 1a delivers one defensible end-to-end path:

| Dimension           | In scope                                       | Out of scope (documented gap)       |
|---------------------|-------------------------------------------------|--------------------------------------|
| Cluster topology    | One cluster, one trust domain                   | Multi-cluster, federation            |
| Proxy               | One stock Envoy deployment                      | agentgateway, custom proxies         |
| Transport           | Buffered MCP `tools/call`                       | Streaming, SSE, fork                 |
| Connector           | First-party: one internal read, one reversible write | Arbitrary tools, provider-hosted tools |
| Backend credential  | Held only by the connector                      | Agent- or proxy-visible credentials  |
| Enforcement modes   | Standard (`Assurance::Standard`)                | High, BackendVerified                |
| Inspection          | Schema validation (Gate 4)                      | Deep inspection, classifier, auditor |
| Approval            | WebAuthn-bound single approval                  | Batch approval, delegated approval   |

The connector alone holds the narrowly scoped backend credential, and the
backend is unreachable directly from the agent or proxy.

## Consequences

- Every component that ships in 1a must pass the qualification criteria
  defined in ADR-0027.
- Fork, streaming, arbitrary tools, provider-hosted tools, extra
  enforcement modes, and deep inspection stay outside the pilot.
- The `experimental/` marker stays on code paths that are built but not
  qualified.
- The roadmap document (`docs/roadmap.md`) and architecture guarantee
  table (`docs/spec/architecture.md:13-26`) are updated to reflect what
  1a actually delivers versus what remains planned.

## References

- `examples/eight-gate/README.md` — "What this does not prove"
- `examples/envoy-baseline/README.md:28-46`
- `docs/spec/architecture.md` guarantee table (lines 13-26)
- ADR-0027: Qualify one production path end-to-end
- ADR-0002: Scope of the first release
