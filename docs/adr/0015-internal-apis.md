# 0015. Internal APIs are JSON over HTTP on mutual TLS

Status: Accepted. **Deviation** from the specification in one respect.

## Context

The enforcement point calls the Token Service (exchange, tickets, outcomes,
taint), the Revocation service (stream, pull, snapshot, enrolment) and the
WAL replicas. Each call crosses a trust boundary between processes with
different identities.

## Decision

- Every internal API is HTTP/1.1 or HTTP/2 over TLS 1.3 with client
  certificates. Both sides present SPIFFE identities. A server authorises
  each endpoint by the caller's SPIFFE ID against an allowlist from signed
  configuration, and denies by default.
- Bodies are JSON. They are parsed with `tatarus-canon` (size and depth
  limits, duplicate members refused) into types that deny unknown members.
- An error response is a `Refusal`: a reason from the fixed list, the stage
  and a trace ID. There is no free-text field.
- Nothing in a header or a body names the caller. Identity comes from the
  TLS connection. Where a service must learn about a third party (the
  gateway telling the Token Service which agent asked), the high-assurance
  path carries that party's own proof (record 0006).
- Requests carry a deadline. A caller that gets no answer in time treats
  the call as failed and fails closed; for a dispatch, "no answer" after the
  intent was written is the `unknown` outcome.

**Deviation.** The token exchange endpoint uses the parameter names of
RFC 8693 in a JSON body. RFC 8693 specifies a form-encoded request. JSON was
chosen because the request carries structured values (typed grants, the
operation's digests, an approval reference, a forwarded proof with a
certificate chain) that have no natural form encoding, and because one
strict parser for every internal message is easier to defend than two. The
endpoint is internal: no third-party OAuth client calls it. An
RFC 8693-conformant form endpoint for external clients is not built.

## Consequences

- One transport, one parser and one error type across all services.
- Off-the-shelf OAuth clients cannot call the exchange endpoint.
- No service mesh is assumed. In a mesh, the same SPIFFE identities come
  from the mesh's workload API; that integration is not built, and
  certificates are read from files that a SPIFFE helper or `tatarus-devpki`
  (development only) writes.

## Alternatives considered

- **gRPC.** Would add a code generator and a second serialisation format to
  the trusted computing base. The message volume does not need it.
