# 0014. An in-house validator for a strict subset of JSON Schema

Status: Accepted. **Deviation** from the specification.

## Context

Gate 4 validates a tool call's arguments against the tool's pinned input
schema before policy reads them. MCP tool schemas are JSON Schema, by default
Draft 2020-12.

The validator runs on every call with attacker-influenced arguments and,
through tool definitions, attacker-influenced schemas. The general-purpose
Rust validator examined for this (`jsonschema` 0.64.1, default features off)
brings in about fifty crates, among them a backtracking regular-expression
engine and code for resolving remote references. JSON Schema also specifies
that an unknown keyword is ignored. For a security gate, a constraint that
is silently ignored is a constraint that is not enforced.

## Decision

`tatarus-schema` implements a documented subset of Draft 2020-12 and
**refuses to compile** any schema that uses a keyword outside it. A tool
whose schema does not compile cannot be registered, so the gap is seen by a
reviewer at registration and not by an attacker at run time.

Supported: `type`, `enum`, `const`, `properties`, `required`,
`additionalProperties`, `minProperties`, `maxProperties`, `items`,
`prefixItems`, `minItems`, `maxItems`, `uniqueItems`, `minLength`,
`maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`,
integer `multipleOf`, `allOf`, `anyOf`, `oneOf`, `not`, boolean schemas, and
`$ref` to a local `$defs` or `definitions` entry.

Accepted and not enforced, as the standard allows: annotations, `format`,
and members whose names start with `x-`. Registry lint lists the formats a
schema declares so a reviewer knows they are not checked.

Refused at compile time: `pattern`, `patternProperties`, `propertyNames`,
`if`/`then`/`else`, `contains`, `dependentRequired`, `dependentSchemas`,
`unevaluatedProperties`, `unevaluatedItems`, `$id`, `$anchor`, `$dynamicRef`,
non-local `$ref`, the `content*` keywords, and anything unrecognised,
including a misspelt keyword.

Work is bounded: schema size, depth and node count, reference depth, and the
number of violations reported. Violations name the location and the keyword
and never contain the value.

The crate is tested against the official JSON Schema test suite: every case
either compiles and gives the expected verdict, or is refused at compile
time.

## Consequences

- **Tools whose schemas use `pattern` or conditional keywords cannot be
  registered until the schema is rewritten.** `pattern` is common. This is
  the largest practical cost of the decision. A string constraint that
  matters for authorisation can be expressed as an `enum` or checked in
  policy.
- The trusted computing base for argument validation is one small crate
  with no regular-expression engine.
- `format` is not enforced. A policy must not assume that a value declared
  `format: uri` is a URI.

## Alternatives considered

- **`jsonschema` crate.** Full coverage, at the cost of the dependency
  surface above and of `pattern` evaluated by an engine with backtracking.
- **Ignore unsupported keywords.** Standard-conformant and unsafe here.
- **Support `pattern` with the linear-time `regex` crate.** Its syntax and
  semantics differ from ECMAScript's, which JSON Schema prescribes, so a
  pattern could accept at the gateway what the tool server rejects, or the
  reverse. Deferred until a translation with a proven-equivalent subset
  exists.
