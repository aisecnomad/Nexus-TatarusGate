//! Argument schemas in Nexus TatarusGate: a strict JSON Schema subset
//! validator, and the typed projection that policy reads.
//!
//! Gate 4 of the request lifecycle checks the arguments of a tool call against
//! the tool's pinned `inputSchema` before policy sees them, and gate 5 lets
//! policy read typed values. This crate does both jobs:
//!
//! - [`compile`] turns a schema into a [`CompiledSchema`], or refuses it.
//! - [`validate`] checks arguments against it and lists, without a single
//!   value from the arguments, the rules that were broken.
//! - [`project`] turns validated arguments into a [`PolicyInput`], the record
//!   that Cedar reads as `context.input`, with exact decimals.
//! - [`policy_type`] and [`to_cedar_type`] describe that record's type, so
//!   that a policy schema can be generated from the same source.
//!
//! # Why this is not a general JSON Schema library
//!
//! The validator is in the decision path of every call. A general-purpose
//! library would add dozens of crates, network reference resolution and
//! backtracking regular expressions to the trusted computing base. The price
//! of an in-house validator is coverage, and the crate pays it in the open:
//! it implements a documented subset of JSON Schema Draft 2020-12 and
//! **refuses to compile** a schema that uses anything outside it.
//!
//! In JSON Schema an unknown keyword is silently an annotation. For a gate
//! that is exactly wrong: a keyword that is ignored is a constraint that is
//! not enforced. So [`compile`] walks the whole schema and fails on every
//! member it does not implement, naming the keyword and its JSON Pointer. A
//! misspelling (`"requried"`) is refused and is never ignored. A tool whose
//! schema does not compile cannot be registered, which a reviewer sees when
//! the tool is added and not when a call arrives.
//!
//! # The subset
//!
//! Enforced, with the semantics of the standard: boolean schemas; `type` (a
//! name or an array of names); `enum`; `const`; `properties`; `required`;
//! `additionalProperties`; `minProperties`; `maxProperties`; `items` (a
//! schema) and `prefixItems`; `minItems`; `maxItems`; `uniqueItems`;
//! `minLength` and `maxLength` (counted in code points); `minimum`,
//! `maximum`, `exclusiveMinimum` and `exclusiveMaximum` (the numeric forms);
//! `multipleOf` for an integer divisor; `allOf`; `anyOf`; `oneOf`; `not`;
//! `$ref` to `#`, `#/$defs/<name>` or `#/definitions/<name>`, with `$defs`
//! and `definitions`; and `$schema` when it names Draft 2020-12 or Draft-07.
//! Under Draft-07 the array form of `items`, and a `$ref` that has sibling
//! constraint keywords, are refused, because those two mean something else
//! there.
//!
//! Accepted as annotations and not enforced: `title`, `description`,
//! `default`, `examples`, `deprecated`, `readOnly`, `writeOnly`, `$comment`,
//! every member whose name starts with `x-` (which includes MCP's
//! `x-mcp-header`), and `format`. Draft 2020-12 makes `format` an annotation
//! by default, so this is the standard's behaviour, and
//! [`CompiledSchema::formats_declared`] lists them so that a reviewer knows
//! which formats are not checked.
//!
//! Refused, by name: `pattern`, `patternProperties` and `propertyNames` (an
//! ECMAScript regular expression cannot be evaluated here both faithfully and
//! in bounded time); `if`, `then` and `else`; `contains`, `minContains` and
//! `maxContains`; `dependentRequired` and `dependentSchemas`;
//! `unevaluatedProperties` and `unevaluatedItems`; `$anchor`, `$dynamicRef`,
//! `$dynamicAnchor`, `$id`, `$vocabulary` and every `$ref` that is not one of
//! the local forms; `contentEncoding`, `contentMediaType` and
//! `contentSchema`; a `multipleOf` whose divisor is not an integer; and every
//! other member.
//!
//! A schema is canonical JSON from [`tatarus_canon`], so duplicate member
//! names, integers beyond 2^53 - 1 and the like were refused when it was
//! read.
//!
//! # Numbers
//!
//! A number in an instance is a [`tatarus_canon::Number`]: a safe integer or
//! a finite double. `integer` accepts any number with a zero fractional part,
//! as the standard says. Bounds are compared exactly: two integers as
//! integers, anything else as the doubles they are. `enum`, `const` and
//! `uniqueItems` compare by JSON value equality: `1` and `1.0` are equal, and
//! the order of members does not matter.
//!
//! # Bounded work
//!
//! [`Limits`] bounds the schema: 64 KiB of canonical JSON, 32 levels, 10,000
//! subschemas, 16 `$ref` hops in a row, 16 violations. The limits are checked
//! while the schema is read.
//!
//! Validation must end, and in bounded depth. A subschema under `properties`,
//! `items` and the like applies to a part of the instance, so each step along
//! those edges goes deeper into a finite value. The other kind (`allOf`,
//! `anyOf`, `oneOf`, `not`, `$ref`) applies to the same value, so
//! [`compile`] refuses a schema in which a chain of them leads back to itself
//! (`{"$ref": "#"}` is the simplest) and a schema in which such a chain is
//! longer than the limits. The depth of the recursion is therefore at most
//! that chain length for each level of the instance.
//!
//! Validation cost is bounded for nests of `anyOf` and `oneOf`: it makes at
//! most `(E + 1) * N * V` evaluations of a subschema against a value, for `E`
//! violations allowed, `N` subschemas and `V` values in the instance,
//! however the nests are built. The bound is enforced: a run that would pass
//! it is refused with [`Keyword::WorkLimit`], and the memory that the run
//! keeps for it is capped. See [`validate`].
//!
//! `enum`, `const` and `uniqueItems` compare values, which costs time in
//! proportion to their size. A run names each value it compares once, by its
//! structure, so the comparisons together cost time in proportion to the size
//! of the instance and of the values the schema lists, however many
//! subschemas ask for them. That bound is enforced in the same way.
//!
//! The record that policy reads is bounded too. A definition that many
//! properties refer to counts at each of them, so [`compile`] refuses a
//! schema whose record would list more properties than
//! [`Limits::max_schema_nodes`], with [`SchemaError::PolicyTypeTooLarge`].
//!
//! # Policy's view of the arguments
//!
//! [`policy_type`] derives, from the top-level `properties` of the schema,
//! the shape that policy may read, and [`CompiledSchema::opaque_properties`]
//! lists what policy cannot see. [`project`] builds the value in the JSON
//! form Cedar reads for a context. Policy sees a `Long`, a `String`, a
//! `Bool`, a `Set`, a record, or a `decimal` with four fractional digits that
//! is held exactly. A number that does not convert exactly is an error, and
//! the caller refuses the call.
//!
//! # Names that a reader which ignores case would merge
//!
//! Policy reads an argument by its exact name. A tool server may not: Go's
//! `encoding/json` binds a member to a struct field with `bytes.EqualFold`, so
//! `PATH`, `Path` and `path` all reach a field tagged `path`, the Kelvin sign
//! (U+212A) reaches `k`, the long s (U+017F) reaches `s`, and where two members
//! bind to one field the later one wins. A member that only such a reader
//! takes for a declared name is an argument that the tool server acts on and
//! policy never reads, whatever `additionalProperties` says.
//!
//! So [`compile`] refuses an object schema that declares two names which fold
//! to one key ([`SchemaError::AmbiguousPropertyNames`]), and [`validate`]
//! refuses a member that is not exactly a declared name and has a declared
//! name's key ([`Keyword::AliasedName`]), in an open object as in a closed one.
//! A declared name is one that `properties` or `required` gives. The key is as
//! coarse as Go's folding, which a test checks against every simple-fold
//! orbit that Go knows, and coarser where other readers fold (`ß`, the
//! ligatures, `ı`, and `İ`, which Java's `equalsIgnoreCase` takes for `i`), so
//! a refusal can be a false alarm and never a miss.
//!
//! The refusal does not wait for the verdict of the subschema that declares
//! the name. It is recorded under `not`, `anyOf` and `oneOf`, in a branch that
//! is not taken, and before `type`, `enum`, `const` and the bounds on the
//! members can end the evaluation of that subschema. A verdict would not do:
//! under `not`, a subschema that fails makes the instance pass, and
//! `{"not": {"required": ["force"]}}` fails for `{"Force": true}` because
//! `Force` is not `force`, so the instance would be accepted while a reader
//! that ignores case binds the member as `force`, which the schema forbids.
//! The cost is that a variant is refused where the branch that declares the
//! name is not taken, and once for each subschema that declares it, up to the
//! error limit.
//!
//! Not covered: a member that no `properties` or `required` entry names, which
//! policy cannot read either way, a name inside a `const` or `enum` value,
//! which is compared exactly (`{"not": {"const": {"force": true}}}` lets
//! `{"Force": true}` through), and a reader that equates names by something
//! other than case (Unicode normalisation, or ignoring `_` and `-`). The
//! structural answer to all three is a closed object (`additionalProperties:
//! false`) wherever policy reads properties. ADR 0014 and `known-limits.md`
//! (S7) record the choice, which is the Registry's.
//!
//! # Failing closed
//!
//! Each function says what it returns when it cannot decide, and that is a
//! refusal. Errors carry a [`Reason`](tatarus_core::Reason) through
//! `reason()`, and none carries a value from the arguments.

mod compile;
mod error;
mod intern;
mod limits;
mod model;
mod policy;
mod project;
mod text;
mod validate;

pub use compile::compile;
pub use error::{Keyword, ProjectionError, SchemaError, Violation, Violations};
pub use limits::Limits;
pub use model::{CompiledSchema, DeclaredFormat, Dialect};
pub use policy::{OpaqueProperty, OpaqueReason, PolicyType, policy_type, to_cedar_type};
pub use project::{PolicyInput, project};
pub use validate::validate;
