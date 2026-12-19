# JSON Schemas

[JSON Schema draft 2020-12](https://json-schema.org/draft/2020-12/schema) definitions for the wire formats that cross trust boundaries or appear in SDK responses. Each schema is aligned with the Rust source type named in its `description`.

| Schema | Rust type | Purpose |
|--------|-----------|---------|
| [`delegation-token.schema.json`](delegation-token.schema.json) | `tatarus-token::wire::Claims` | RFC 9068 at+jwt delegation token claims |
| [`receipt.schema.json`](receipt.schema.json) | `tatarus-core` receipt types | Hash-chained decision record |
| [`policy-rule.schema.json`](policy-rule.schema.json) | Conformance kernel rule | Illustrative policy-composition contract |
| [`task-grant.schema.json`](task-grant.schema.json) | `tatarus-core::grant::TaskGrant` | Signed authority for bounded tool calls (ADR 0030) |
| [`refusal.schema.json`](refusal.schema.json) | `tatarus-core::refusal::Refusal` | Denied-request response (fixed reason list) |
| [`kill-switch-signal.schema.json`](kill-switch-signal.schema.json) | `tatarus-core::kill_switch::KillSwitchSignal` | Out-of-band kill-switch state transition |
| [`agent-manifest.schema.json`](agent-manifest.schema.json) | `tatarus-agentbom::manifest::AgentManifest` | Parsed AgentBOM manifest (facts + requests) |
| [`gateway-request.schema.json`](gateway-request.schema.json) | `tatarus-sdk::request::GatewayRequest` | SDK gateway request |

## Conventions

- Every object uses `"additionalProperties": false` to catch typos and undocumented fields.
- Timestamps are integers in milliseconds since the Unix epoch (`UnixMillis`).
- Digests are lowercase hex-encoded SHA-256 (`^[0-9a-f]{64}$`).
- SPIFFE IDs match `^spiffe://[^/]+/.+`.
- Optional fields follow the target Rust type's `serde` representation: fields annotated with `#[serde(skip_serializing_if = "Option::is_none")]` (such as `delegation-token` and `refusal`) are omitted when unset, whereas plain `Option<T>` fields (`agent-manifest`) serialize as `null` and accept absent or `null` when read.

## Validation

```bash
# Validate a task grant against the schema (requires ajv-cli or jsonschema)
jsonschema -i my-grant.json schemas/task-grant.schema.json
```
