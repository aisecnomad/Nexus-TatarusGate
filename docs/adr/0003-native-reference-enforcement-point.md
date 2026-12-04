# 0003. A native reference enforcement point with the Engine in process

Status: Accepted. **Deviation** from the specification. Superseded in part by
[0018](0018-the-decision-path-is-a-library.md): the native reverse proxy is no
longer the decision; the Engine as a library with a request-in, decision-out
interface is.

## Context

The specification's gateway is "a thin fork of agentgateway" with a budget of
about twenty changed upstream files, or unmodified Envoy with its external
authorization and processing filters. In both, the Engine is "a separate
process in the same pod, or on the same host", reached over a local socket
through the data plane's extension hooks.

Neither data plane can be built and tested here to the standard the rest of
the product is held to. The fork needs two generic hooks that the
specification says are still to be submitted upstream, and a rebase and
conformance pipeline around a large third-party code base. Envoy and its
filters were not available in the build environment. Shipping an untested
fork would mean shipping enforcement nobody has seen enforce.

The specification also defines a Standalone topology: "one static binary and
a YAML file, a local signed policy bundle, and only the services the site
needs."

## Decision

The enforcement point in this repository is `tatarus-gateway`: a native Rust
reverse proxy for MCP over Streamable HTTP, built on the same crates as the
services. It implements the Standalone topology and serves as the reference
implementation of the eight gates.

The Engine (`tatarus-engine`) is a library. The gateway links it and calls it
in process. The Engine's interface is a request value in and a decision value
out, with no access to the connection, so that the same library can later sit
behind a local socket for the fork, for Envoy and for the other enforcement
modes.

## Consequences

- The gates, their order and the "no record, no action" rule are exercised
  end to end by tests in this repository, against real TLS, a real Token
  Service and a real revocation stream.
- **The process boundary the specification puts between proxy and Engine is
  absent.** A memory-corruption or logic bug in connection handling runs in
  the same address space as policy evaluation. The mitigations are a
  memory-safe language with `unsafe` forbidden in every first-party crate,
  and the fact that the Engine holds no signing key: tokens are signed by the
  Token Service, which is a separate process.
- Features the upstream proxy would have supplied are absent: the A2A and LLM
  routes, OpenAPI-to-MCP translation, and its operational surface.
- The gateway is not the hardened, load-tested data plane the specification
  intends for production at the edge. The documentation presents it as the
  reference enforcement point and says what it has not been tested for.

## Alternatives considered

- **Fork agentgateway now.** Rejected for this release: the hooks are not
  upstream, and a fork that cannot be rebased and qualified continuously is
  the thing the specification's "thin fork" rules exist to prevent.
- **Engine as a separate process from the start.** Deferred, not rejected.
  The interface is ready for it. Doing it now would add a local protocol and
  its failure modes without a second consumer to justify them.
