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

## Addendum, 2026-12-04: names that a reader which ignores case would merge

An independent review found that an argument named `PATH` passes validation
against a schema that declares `path`, is invisible to policy, and is bound to
`path` by Go's `encoding/json`, which matches names with `bytes.EqualFold`
(`ſ` and the Kelvin sign included) and lets the later member win. Gate 4 says
"reject duplicate keys"; for a gate in front of such a reader, two names that
the reader treats as one are duplicates.

Decision: `compile` refuses an object schema that declares two names with one
fold key, and `validate` refuses a member that is not exactly a declared name
and has a declared name's key, whatever `additionalProperties` says. The key
is the uppercase and then the lowercase form of each character, twice, which is
at least as coarse as Go's folding (checked against all 1,424 simple-fold
orbits of Unicode 15.0.0) and coarser where other readers fold. A refusal is a
deny with the reason `invalid_arguments`.

Not decided here: making an object whose properties policy reads closed by
default (`additionalProperties: false`, unless the Registry entry opts in), which
would also answer readers that equate names in other ways. It changes which
third-party tools can register, so it goes to a vote. Until then
`known-limits.md` S7 records the residual risk.
