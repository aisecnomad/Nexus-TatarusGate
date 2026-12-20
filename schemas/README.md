# JSON Schemas

[JSON Schema draft 2020-12](https://json-schema.org/draft/2020-12/schema) definitions for wire formats and conformance examples. A schema validates structure. The runtime still checks byte limits, signatures, validity intervals and authorization before accepting a request.

| Schema | Rust type | Purpose |
|--------|-----------|---------|
| [`delegation-token.schema.json`](delegation-token.schema.json) | `tatarus-token::wire::Claims` | RFC 9068 at+jwt delegation token claims |
| [`receipt.schema.json`](receipt.schema.json) | Conformance example | Illustrative hash-chained decision record |
| [`policy-rule.schema.json`](policy-rule.schema.json) | Conformance kernel rule | Illustrative policy-composition contract |
| [`task-grant.schema.json`](task-grant.schema.json) | `tatarus-core::grant::TaskGrant` | Grant subject covered by a separate proof in `SignedTaskGrant` (ADR 0030) |
| [`refusal.schema.json`](refusal.schema.json) | `tatarus-core::refusal::Refusal` | Denied-request response (fixed reason list) |
| [`kill-switch-signal.schema.json`](kill-switch-signal.schema.json) | `tatarus-core::kill_switch::KillSwitchSignal` | Out-of-band kill-switch state transition |
| [`agent-manifest.schema.json`](agent-manifest.schema.json) | `tatarus-agentbom::manifest::AgentManifest` | Parsed AgentBOM manifest (facts + requests) |
| [`gateway-request.schema.json`](gateway-request.schema.json) | `tatarus-sdk::request::GatewayRequest` | SDK gateway request |

## Conventions

- Fixed field sets use `"additionalProperties": false` to catch typos and undocumented fields.
- `UnixMillis` fields use integer milliseconds since the Unix epoch. The JWT claims `iat` and `exp` use whole seconds.
- Digests are lowercase hex-encoded SHA-256 (`^[0-9a-f]{64}$`).
- Workload identities use SPIFFE IDs. The Rust parser checks the trust domain, individual path segments and total length.
- Optional fields follow the target Rust type's `serde` representation: fields annotated with `#[serde(skip_serializing_if = "Option::is_none")]` (such as `delegation-token` and `refusal`) are omitted when unset, whereas plain `Option<T>` fields (`agent-manifest`) serialize as `null` and accept absent or `null` when read.

## Validation

```bash
# Validate a task grant against the schema (requires ajv-cli or jsonschema)
jsonschema -i my-grant.json schemas/task-grant.schema.json
```
