# Deviations from the architecture specification

This is the reference list of places where the Rust workspace does something
other than what the architecture specification prescribes, and of what the
specification asks for that this release does not build. Each deviation
links to the decision record that argues for it. If something here is wrong,
the code is what runs. Read the code and fix this page.

**What exists on this branch.** The eleven foundation crates under
`crates/`, and `tatarus-pep`, the decision-path library that another session
built and that came in with `main`. There is no gateway, no Engine process, no
Token Service, no Revocation service, and no `tatarusctl` or any other binary
(`docs/kernel/status.md` has the list and the test counts of the eleven). The
table records the decisions of the architecture decision records for the whole
product, so in the "This release does" column read the rows below as "the
decision record decides" unless the row is in the next list.

- In code on this branch: D5 (`tatarus-schema` refuses `pattern` and the other
  keywords outside the subset), D9 in part (the software key store in
  `tatarus-crypto` reports `Evaluation` custody only; the refusal of
  high-impact calls is not built here, see the row), D13 (`tatarus-policy` refuses a
  floor that contains a `permit`), D14 (`JSONRPC_REFUSAL` in `tatarus-core`,
  used by `tatarus-mcp`) and D15 (the licence file).
- Decided but not built here: D1 to D4, D6 to D8, D10 to D12 and D16. Their rows
  state the design that a later change has to build or revise. No test on this
  branch shows any of them.

## Where the implementation differs

| # | Specification says | This release does | Why | Record |
| --- | --- | --- | --- | --- |
| D1 | The gateway is a thin fork of agentgateway, or unmodified Envoy with its external-authorization and external-processing filters. | A `tatarus-pep` library holds the decision path; the agentgateway fork and the Envoy adapters call it; a harness proxy that is not a product tests it. None of the three is on this branch. | Ledger vote V7: one decision path whichever proxy carries it, testable here today, with no dependence on an upstream tree this repository does not hold. | [0018](../adr/0018-the-decision-path-is-a-library.md), superseding [0003](../adr/0003-native-reference-enforcement-point.md) in part |
| D2 | The Engine is a separate process in the same pod, reached over a local socket. | The Engine is a library with a request-in, decision-out interface, called in process by whatever carries it. Whether an adapter puts it behind a socket is not decided. | One consumer; the interface is ready for a socket. Where it is linked in, the process boundary is absent, which is a security cost. | [0003](../adr/0003-native-reference-enforcement-point.md), [0018](../adr/0018-the-decision-path-is-a-library.md) |
| D3 | The Token Service and the Revocation service are replicated services on PostgreSQL, and a mint reads the revocation table in its own transaction. | One instance each, state in memory and made durable by a checksummed journal. The Token Service follows the signed revocation stream and checks its copy inside every mint. | No database driver in the two most sensitive processes; single-cluster scope. | [0017](../adr/0017-trust-service-state.md) |
| D4 | The token exchange is RFC 8693 (form-encoded). | RFC 8693 parameter names in a JSON body, on an internal endpoint. | The request carries structured values that have no natural form encoding. | [0015](../adr/0015-internal-apis.md) |
| D5 | Tool input schemas are checked as JSON Schema Draft 2020-12. | A documented subset. A schema that uses anything outside it, `pattern` included, does not compile and the tool cannot be registered. | A silently ignored keyword is an unenforced constraint, and a general library adds about fifty crates and a backtracking regex engine to the decision path. | [0014](../adr/0014-argument-schema-validation.md) |
| D6 | The receipt envelope is compatible with `nexus-symbiote/runtime-receipt/v1` and carries the specification's fields. | A receipt is a v1 record whose `request_digest` commits to a TatarusGate detail record that holds the other fields. | The Nexus-Symbiote verifier accepts exactly the 28 v1 members. | [0009](../adr/0009-receipts.md) |
| D7 | Receipts and kill entries are verified by the Audit Ledger service. | Offline verification and reconciliation in `tatarusctl`. | The service is not built. | [0002](../adr/0002-scope-of-the-first-release.md) |
| D8 | Node audit keys are enrolled through the SPIRE-attested path. | The Revocation service issues node certificates to the identity on the mutual-TLS connection. | SPIRE was not available. Enrolment authority sits with a service that is already protected. | [0004](../adr/0004-cryptography-and-key-custody.md) |
| D9 | Keys live in an HSM or a managed key service. | Only a software key store, which always reports `Evaluation` custody. The decision is that a gateway built from this repository refuses every high-impact call under that custody. On this branch the key store reports the custody and `tatarus-policy` hands it to rules as `context.key_custody`; the only rule that forbids a high-impact call under `evaluation` custody is a fixture in the policy tests, because no platform floor ships and no gateway is built. | No HSM or KMS to build against. A deployment adds a `KeyManager` adapter. | [0004](../adr/0004-cryptography-and-key-custody.md) |
| D10 | The identity provider's keys are fetched and refreshed. | A static, pinned JWK set from configuration. | Fetching is a network trust decision that is not built. | [0006](../adr/0006-delegation-tokens-at-a-gateway.md) |
| D11 | The Approval Verifier signs users in through the identity provider. | The approval link is a bearer capability to view and to start signing. Approving needs the registered authenticator with user verification. | Not built. | [0012](../adr/0012-human-approval.md) |
| D12 | Delegation of kill authority per namespace. | Kill authority is global, by role. | Not built. | [0011](../adr/0011-revocation-and-freshness.md) |
| D13 | Publish-time proofs by a solver. | Not built. Cedar's `forbid`-overrides-`permit` semantics carry the floor property, and a bundle with a `permit` in the floor is refused on load. | No solver available. | [0008](../adr/0008-policy-evaluation.md) |
| D14 | JSON-RPC error `-32080` for refusals. | Emitted, from one constant. MCP 2026-07-28 reserves that range. | The product specification is the contract. | [0013](../adr/0013-mcp-mediation.md) |
| D15 | The Core licence is MIT (capability table) and Apache-2.0 (licences section). | MIT. | The repository's licence. Pending the maintainer. | [0016](../adr/0016-licence.md) |
| D16 | Legacy session identifiers are sealed: the gateway puts the backend endpoint, the upstream session, the tenant, the user, the client, the Registry entry version and an expiry into the identifier it gives the client, so any replica can open it (line 926). Continuation state is sealed the same way (line 927). | The gateway mints its own identifiers, bound to the caller's identity, and maps them to the tool server's. `tatarus-mcp` validates an identifier and neither seals nor opens one. No continuation state exists, because the gateway refuses every request for input that a tool server makes. | The record decides the mapping and does not say why the sealed form was not chosen. A table has to be shared by every replica of the gateway, or the client has to be routed back to the same one. | [0013](../adr/0013-mcp-mediation.md) |

## What the specification asks for that is not built

Each item below has requirements in the register under
`docs/traceability/requirements/` whose status says so.

- Content inspection: classifiers, spotlighting, the deep path and auditor,
  the content cache, DLP, redaction and tokenisation, MNPI barriers. Receipts
  record `inspection: not_built`, and a route that requires inspection is
  refused.
- A2A mediation, LLM routes and model budgets, semantic caches, OpenAPI
  translation.
- The sidecar, middleware, tool-hook and offline-workstation enforcement
  modes, and the Envoy data plane.
- The Token Vault, memory mediation and the sandbox runtime, call handles
  and operation templates beyond the typed-grant and taint rules the kernel
  enforces.
- The Approval Broker's delivery integrations (only the `Notifier` interface
  exists), Secure Payment Confirmation, and approval lanes beyond the
  state-machine and throughput rules.
- The Audit Ledger service, search, the administration console, OCSF export
  and compliance evidence packs.
- The Kubernetes controller, admission webhooks and the Helm and image
  packaging.
- Multi-cluster revocation and the global tier.
- The Registry's lifecycle (specification lines 915 to 920 and 943).
  `tatarus-registry` loads a signed file, checks it, and pins and checks a
  tool's definition. It has no entry states (draft, staged, approved,
  quarantined, deprecated), no review date and no gradual expiry of one, no
  seven-day window in which a planned upgrade carries the old and the new
  digest, and no second approver for a re-pin. When they are built, an
  expired review and a quarantine fail closed and are checked at call time.
- The OPA advisor and the relationship store.
- Valkey-backed counters (rate limits and bulkheads are in-process).
- AgentBOM compilation and the discovery scanner.

## What is not measured

The specification sets performance targets (for example 5 ms p99 for the WAL
write, a one-second kill, a policy decision budget). The code implements the
deadlines. Measured numbers, where this repository has them, are in
`docs/kernel/measurements.md` with the machine they came from. A number that
is not there has not been measured.
