#![no_main]
//! JSON-Schema validation (tatarus-schema).
//!
//! A fixed schema of the shape the Registry registers for tool arguments —
//! typed members, required members, patterns, enums, nesting — is compiled
//! once; every input is parsed as JSON and validated against it. The target
//! attacks the validator's bounded-work accounting (known limit S1): a
//! crash, a hang or a stack overflow is a finding.

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse, Limits};
use tatarus_schema::Limits as SchemaLimits;
use tatarus_schema::{compile, validate, CompiledSchema};

/// A tool-argument schema that exercises the keywords the supported subset
/// implements (`docs/kernel/known-limits.md`, S6: anything outside the
/// subset fails to compile). Deliberately awkward: bounded strings, numbers
/// with bounds and a multiple, `enum` and `const` members, `uniqueItems`,
/// nested objects and arrays, `allOf`/`anyOf`/`not`, and a declared format.
const SCHEMA: &str = r##"{
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "id": { "type": "string", "minLength": 8, "maxLength": 8 },
        "count": { "type": "integer", "minimum": 0, "maximum": 4096, "multipleOf": 2 },
        "mode": { "enum": ["read", "write", "admin"] },
        "pin": { "const": 42 },
        "tags": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 8, "uniqueItems": true },
        "inner": {
            "type": "object",
            "properties": {
                "when": { "type": "string", "format": "date-time" },
                "deep": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "flag": { "type": "boolean" },
                            "either": { "anyOf": [ { "type": "string" }, { "type": "integer" } ] },
                            "notThis": { "not": { "type": "null" } }
                        },
                        "required": ["flag"],
                        "allOf": [ { "maxProperties": 4 } ]
                    }
                }
            },
            "required": ["when"],
            "additionalProperties": false
        }
    },
    "required": ["id"],
    "additionalProperties": false
}"##;

fn compiled() -> &'static CompiledSchema {
    use std::sync::OnceLock;
    static COMPILED: OnceLock<CompiledSchema> = OnceLock::new();
    COMPILED.get_or_init(|| {
        let schema = parse(SCHEMA.as_bytes(), &Limits::DEFAULT)
            .unwrap_or_else(|e| panic!("the fixed schema must parse: {e}"));
        compile(&schema, &SchemaLimits::DEFAULT)
            .unwrap_or_else(|e| panic!("the fixed schema must compile: {e}"))
    })
}

fuzz_target!(|data: &[u8]| {
    if let Some(rest) = data.strip_prefix(&[0xFF]) {
        if let Some(sep) = rest.iter().position(|&b| b == 0) {
            let (raw_schema, after) = rest.split_at(sep);
            let raw_instance = &after[1..];
            if let (Ok(schema_val), Ok(instance_val)) = (
                parse(raw_schema, &Limits::DEFAULT),
                parse(raw_instance, &Limits::DEFAULT),
            ) {
                if let Ok(dynamic) = compile(&schema_val, &SchemaLimits::DEFAULT) {
                    let _ = validate(&dynamic, &instance_val);
                }
            }
        }
        return;
    }
    let Ok(instance) = parse(data, &Limits::DEFAULT) else {
        return;
    };
    let _ = validate(compiled(), &instance);
});
