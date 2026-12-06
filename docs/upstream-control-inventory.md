# agentgateway v1.8.1 control inventory

This inventory uses upstream commit `b22a72a024a29699b559ea8df2deb32c7bcb4ccf` and the stock Linux amd64 executable with SHA-256 `69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191`. It covers the gateway boundary in the architecture and the TatarusGate controls that interface with it. [Pinned source][source] · [Release][release] · [Architecture](spec/architecture.md)

| Class | Meaning |
| --- | --- |
| inherited | Upstream supplies the mechanism at the pinned commit. |
| configured | Deployment must select and verify the upstream settings or supply a platform control. |
| built | TatarusGate owns implementation and release qualification. A row may describe work still to ship. |

## Inherited controls

| Control | Class | Finding at the pin | Evidence |
| --- | --- | --- | --- |
| HTTP routing | inherited | The proxy matches HTTP routes and forwards to the selected backend. The stock Kubernetes test verifies forwarding on one first-party route. | [Route matcher][routes] · [Hosted baseline][baseline] |
| MCP transport and sessions | inherited | MCP handles Streamable HTTP, SSE and session state. Source tests cover the upstream protocol behavior. | [MCP tests][mcp-tests] · [Session handling][mcp-session] |
| A2A message handling | inherited | The proxy handles A2A request and response forms. Cross-data-plane parity is a separate Phase 2 test. | [A2A implementation][a2a] |
| TLS and SPIFFE primitives | inherited | TLS builds and verifies peer credentials, including SPIFFE URI SANs and trust domains. The backend client supports explicit root bundles and SAN verification. | [TLS][tls] · [Backend TLS][backend-tls] |
| Issuer JWT verification | inherited | The JWT filter supports issuer and JWKS validation and checks configured audiences. | [JWT filter and configuration][jwt] |
| External authorizer transport | inherited | The authorization filter calls HTTP or gRPC services and supports denial on service failure. | [External authorization][ext-authz] |
| External processing transport | inherited | The processor exchanges request and response messages with the external service. Configuration governs body handling and failure behavior. | [External processing][ext-proc] |
| MCP guardrail callout | inherited | The gRPC client can send MCP request parameters and response results to configured guardrails. | [Guardrail client][mcp-guardrails] |
| Local request and token rate limits | inherited | The HTTP filter accounts for a configured request or token limit and exposes charge and refund operations. | [Local rate limit][rate-limit] |
| xDS resource updates | inherited | Upstream parses listener, route, policy and backend resources and applies discovery updates. | [Configuration translation][xds] · [Discovery store][discovery] |
| W3C Trace Context and OTLP spans | inherited | The tracer parses W3C trace context and exports spans. The Kubernetes run verifies the gateway's server span under the original parent and the client span received by the backend. | [Tracer][tracer] · [Hosted trace][trace] |

## Configured controls

| Control | Class | Deployment requirement | Evidence |
| --- | --- | --- | --- |
| Coarse route restrictions | configured | Install explicit CEL `require` predicates on governed routes. The stock fixture sees HTTP 403 when its predicate fails and verifies that the backend count stays unchanged by that request. | [CEL authorization][cel] · [Hosted baseline][baseline] |
| Workload trust at the gateway | configured | Set required mutual TLS, the expected trust domains and trusted issuers at the listener. Keep gateway and backend trust policies explicit. | [TLS][tls] · [xDS TLS configuration][xds] |
| Filter coverage and failure | configured | Attach the required filters to governed routes, set denial on service failure, and validate the effective body mode and deadlines in the deployed data plane. | [External authorization][ext-authz] · [External processing][ext-proc] · [Deployment](deployment.md) |
| Parsed model routes | configured | Use parsed model routing on governed traffic. The model router exposes a separate passthrough mode that a governed route must leave disabled. | [Model routing][models] |
| Retried request bodies | configured | Declare retries per route and size memory for the configured buffer and concurrency. The proxy can replay buffered requests. TatarusGate's unknown-outcome response must remain terminal. | [Retry policy][retry] · [Decision pipeline][pep] |
| Telemetry attributes and content capture | configured | Set the user attribute from the verified opaque `sub` and disable payload capture for governed traffic. Pin the GenAI conventions used by the configured collector. The hosted test checks a synthetic trace and header exclusion. | [Tracer][tracer] · [Payload logging][logging] · [Hosted trace][trace] |
| Network isolation | configured | Apply default-deny egress and connect each role only to its allowed peers. The test demonstrates client-to-gateway and gateway-to-backend traffic and refuses a direct backend connection. | [Fixture network policy](../examples/upstream-cluster/network.yaml) · [Hosted baseline][baseline] |

## Built controls

| Control | Class | TatarusGate responsibility | Evidence |
| --- | --- | --- | --- |
| Pod and request-bound caller identity | built | Verify the expected SPIFFE identity and pod UID. Where required, bind the request proof to the caller and exact request. | [Peer identity](../crates/tatarus-net/src/identity.rs) · [Delegation at a gateway](adr/0006-delegation-tokens-at-a-gateway.md) |
| Delegation token profile | built | Require `client_id`, opaque `sub`, one audience, sender confirmation and the allowed signature algorithm. Bind exchange and renewal to the authorized lineage and hop budget. | [Token contract](../conformance) · [Delegation at a gateway](adr/0006-delegation-tokens-at-a-gateway.md) |
| Authority revocation and freshness | built | Verify numbered signed journal entries and a separately signed freshness challenge at the known head. Apply the freshness ladder before admission and again before dispatch. | [Journal](../crates/tatarus-revocation-state/src/revocation.rs) · [Decision pipeline][pep] |
| Reset streams on revocation | built | Track live streams by verified revocation selectors and reset a matching stream when its signed kill is observed. The Phase 0 watcher rehearsal covers the denial gate. | [Revocation and freshness](adr/0011-revocation-and-freshness.md) |
| Identity-keyed admission, budgets and settlement | built | Use authenticated tenant, actor and target, and carry the reservation through the Engine and outcome. The local rate-limit filter is a separate control. | [Decision pipeline][pep] · [Engine boundary](adr/0018-the-decision-path-is-a-library.md) |
| Engine dispatch and response binding | built | Recheck the exact resolved operation at dispatch, relay pause or denial, and release only the response authorized for that operation. | [Decision pipeline][pep] · [Human approval](adr/0012-human-approval.md) |
| Signed Registry grants and definition pins | built | Validate versioned signed resources, provenance pins and the tool definition both at discovery and use. | [Registry](../crates/tatarus-registry) · [Typed grants](adr/0007-typed-grants.md) |
| Policy floor and restrict-only advisor | built | Evaluate the Cedar floor before team policy and accept only restrictive OPA advice. | [Policy crate](../crates/tatarus-policy) · [Policy evaluation](adr/0008-policy-evaluation.md) |
| Signed receipt spool and dispatch WAL | built | Retain per-node signed, hash-chained receipts and durably record high-impact intents before dispatch. A trace helps correlation. The signed receipt and WAL provide the audit evidence. | [Receipt spool](../crates/tatarus-revocation-state/src/receipt.rs) · [Receipt WAL](../crates/tatarus-wal) |
| Vault and pinned egress | built | Release credentials only inside the broker for the verified backend origin and retain the authorization boundary through dispatch. | [Deployment](deployment.md) · [Architecture](spec/architecture.md) |

The proxy hook, release and rebase decisions use this inventory as source evidence. The hosted stock run qualifies the route, isolation and tracing shown above. Other rows have source or specification evidence and require their own deployed acceptance tests. [Phase 0 status](phase-0.md)

[source]: https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf
[release]: https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1
[baseline]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47601927691
[trace]: https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47604952442
[routes]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/route.rs
[mcp-tests]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/mcp/mcp_tests.rs
[mcp-session]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/mcp/session.rs
[a2a]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/a2a/mod.rs
[tls]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/transport/tls.rs
[backend-tls]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/backendtls.rs
[jwt]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/jwt.rs
[ext-authz]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/ext_authz.rs
[ext-proc]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/ext_proc.rs
[mcp-guardrails]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/mcp/guardrails/client.rs
[rate-limit]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/localratelimit.rs
[xds]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/types/agent_xds.rs
[discovery]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/store/discovery.rs
[tracer]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/telemetry/trc.rs
[cel]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/authorization.rs
[models]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/llm/model_router.rs
[retry]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/retry/mod.rs
[logging]: https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/telemetry/log.rs
[pep]: ../crates/tatarus-pep/src/pipeline.rs
