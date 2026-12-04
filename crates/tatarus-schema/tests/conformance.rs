//! The official JSON Schema Test Suite, run against `tatarus_schema`.
//!
//! The validator implements a subset of Draft 2020-12 and refuses the rest, so
//! the suite is used in two directions. A case whose schema compiles must give
//! exactly the expected verdict for every instance: a compiled schema that
//! answers wrongly is a hole in the gate. A case whose schema uses something
//! outside the subset must fail to compile: it must never compile and then
//! answer.
//!
//! "Outside the subset" is decided here by a walk over the case's schema that
//! does not use the compiler, so that the two readings of the schema have to
//! agree.
//!
//! The summary is printed with `cargo test --test conformance -- --nocapture`.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stdout
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde_json::Value as Json;
use tatarus_canon::from_serde_json;
use tatarus_schema::{Limits, SchemaError, compile, validate};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/json-schema-test-suite")
}

/// Members that the subset enforces or accepts as annotations, written out
/// here again on purpose. Any other member of a schema is outside the subset.
const KNOWN: &[&str] = &[
    "$schema",
    "$ref",
    "$defs",
    "definitions",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "format",
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "minProperties",
    "maxProperties",
    "items",
    "prefixItems",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
];

/// The first thing in the schema that is outside the subset, if any. The walk
/// visits only the places where a schema can be, so that the data inside
/// `enum`, `const` and `default` is not read as keywords.
fn outside_subset(schema: &Json) -> Option<String> {
    let Json::Object(members) = schema else {
        return None;
    };
    for (keyword, value) in members {
        if !KNOWN.contains(&keyword.as_str()) && !keyword.starts_with("x-") {
            return Some(keyword.clone());
        }
        match (keyword.as_str(), value) {
            ("$schema", value) => {
                if !matches!(
                    value.as_str(),
                    Some(DRAFT_2020_12 | DRAFT_07 | "http://json-schema.org/draft-07/schema")
                ) {
                    return Some(keyword.clone());
                }
            }
            ("$ref", Json::String(target)) => {
                let local = target == "#"
                    || target
                        .strip_prefix("#/$defs/")
                        .or_else(|| target.strip_prefix("#/definitions/"))
                        .is_some_and(|name| !name.contains('/'));
                if !local {
                    return Some("$ref".to_owned());
                }
            }
            // Only an integer divisor is supported.
            ("multipleOf", Json::Number(divisor)) => {
                if divisor.as_i64().is_none_or(|divisor| divisor < 1)
                    && divisor
                        .as_f64()
                        .is_none_or(|divisor| divisor.fract() != 0.0)
                {
                    return Some(keyword.clone());
                }
            }
            // A schema for `items` is the only form that exists in 2020-12.
            ("items", Json::Array(_)) => return Some("items (array)".to_owned()),
            ("properties" | "$defs" | "definitions", Json::Object(entries)) => {
                for entry in entries.values() {
                    if let Some(found) = outside_subset(entry) {
                        return Some(found);
                    }
                }
            }
            ("items" | "additionalProperties" | "not", sub) => {
                if let Some(found) = outside_subset(sub) {
                    return Some(found);
                }
            }
            ("prefixItems" | "allOf" | "anyOf" | "oneOf", Json::Array(subs)) => {
                for sub in subs {
                    if let Some(found) = outside_subset(sub) {
                        return Some(found);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether a case applies to a release, by the algorithm in the suite's
/// README.
fn compatible(compatibility: Option<&str>, version: u32) -> bool {
    let Some(compatibility) = compatibility else {
        return true;
    };
    let mut valid = true;
    for part in compatibility.split(',') {
        let part = part.trim();
        let (operator, number) = if let Some(rest) = part.strip_prefix("<=") {
            ("<=", rest)
        } else if let Some(rest) = part.strip_prefix('=') {
            ("=", rest)
        } else {
            ("", part)
        };
        let release: u32 = number.parse().unwrap();
        valid = match operator {
            "" => version >= release,
            "<=" => version <= release,
            _ => version == release,
        };
        if version <= release {
            break;
        }
    }
    valid
}

#[derive(Default)]
struct Summary {
    files: usize,
    cases_run: usize,
    cases_skipped_not_for_release: usize,
    cases_skipped_format_assertion: usize,
    cases_compiled: usize,
    cases_refused: usize,
    instances_checked: usize,
    instances_unrepresentable: usize,
    schemas_unrepresentable: usize,
    refused_by: BTreeMap<String, usize>,
    wrong_verdicts: Vec<String>,
    unexplained_refusals: Vec<String>,
    compiled_but_outside: Vec<String>,
}

/// What the schema error says about why the schema was refused.
fn error_kind(error: &SchemaError) -> String {
    match error {
        SchemaError::UnsupportedKeyword { keyword, .. }
        | SchemaError::UnknownKeyword { keyword, .. } => keyword.clone(),
        SchemaError::UnsupportedRef { .. } => "$ref (not local)".to_owned(),
        SchemaError::UnresolvedRef { .. } => "$ref (unresolved)".to_owned(),
        other @ (SchemaError::TooLarge { .. }
        | SchemaError::TooDeep { .. }
        | SchemaError::TooManySubschemas { .. }
        | SchemaError::PolicyTypeTooLarge { .. }
        | SchemaError::InvalidKeyword { .. }
        | SchemaError::NotASchema { .. }
        | SchemaError::UnsupportedDialect { .. }
        | SchemaError::UnsupportedMultipleOf { .. }
        | SchemaError::Draft07ArrayItems { .. }
        | SchemaError::Draft07RefSiblings { .. }
        | SchemaError::ReferenceCycle { .. }
        | SchemaError::ReferenceChainTooLong { .. }
        | SchemaError::ChainTooDeep { .. }
        | SchemaError::AmbiguousPropertyNames { .. }) => format!("{other:?}"),
    }
}

/// Runs every file in `dir`. `must_refuse` is true for the files of the
/// keywords the subset refuses: every case there has to fail to compile.
fn run_dir(dir: &str, release: u32, dialect: Option<&str>, must_refuse: bool) -> Summary {
    let mut summary = Summary::default();
    let mut files: Vec<PathBuf> = fs::read_dir(fixtures().join(dir))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    for file in files {
        summary.files += 1;
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        // The fixtures are trusted files. `serde_json` is used for them
        // because some cases carry numbers that `tatarus_canon::parse` refuses
        // by design, and those are counted instead of failing the whole file.
        let suite: Json = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        for case in suite["tests"].as_array().unwrap() {
            let description = case["description"].as_str().unwrap();
            if !compatible(case.get("compatibility").and_then(Json::as_str), release) {
                summary.cases_skipped_not_for_release += 1;
                continue;
            }
            let assertion_tag = case["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|tag| tag == "format-assertion"));
            if assertion_tag {
                summary.cases_skipped_format_assertion += 1;
                continue;
            }
            summary.cases_run += 1;
            let label = format!("{name}: {description}");
            let mut schema = case["schema"].clone();
            let outside = outside_subset(&schema);
            if let (Some(uri), Json::Object(members)) = (dialect, &mut schema) {
                members
                    .entry("$schema")
                    .or_insert_with(|| Json::String(uri.to_owned()));
            }
            // A schema with an integer beyond 2^53 - 1 is refused by the parser
            // before it gets here.
            let Ok(schema) = from_serde_json(&schema) else {
                summary.schemas_unrepresentable += 1;
                continue;
            };
            match compile(&schema, &Limits::DEFAULT) {
                Err(error) => {
                    summary.cases_refused += 1;
                    *summary.refused_by.entry(error_kind(&error)).or_default() += 1;
                    let explained = outside.is_some()
                        || matches!(error, SchemaError::Draft07RefSiblings { .. });
                    if !explained {
                        summary
                            .unexplained_refusals
                            .push(format!("{label}: {error}"));
                    }
                }
                Ok(compiled) => {
                    summary.cases_compiled += 1;
                    if must_refuse || outside.is_some() {
                        summary.compiled_but_outside.push(label.clone());
                    }
                    for test in case["tests"].as_array().unwrap() {
                        let data = match from_serde_json(&test["data"]) {
                            Ok(data) => data,
                            Err(_) => {
                                summary.instances_unrepresentable += 1;
                                continue;
                            }
                        };
                        summary.instances_checked += 1;
                        let expected = test["valid"].as_bool().unwrap();
                        let got = validate(&compiled, &data).is_ok();
                        if got != expected {
                            summary.wrong_verdicts.push(format!(
                                "{label}: {}: expected {expected}, got {got}",
                                test["description"].as_str().unwrap()
                            ));
                        }
                    }
                }
            }
        }
    }
    summary
}

fn report(title: &str, summary: &Summary) {
    println!("== {title}");
    println!(
        "files {}, cases run {} (compiled {}, refused at compile {}), instances checked {} \
         (unrepresentable, skipped: {}), cases not for this release {}, format-assertion cases \
         skipped {}, schemas unrepresentable {}",
        summary.files,
        summary.cases_run,
        summary.cases_compiled,
        summary.cases_refused,
        summary.instances_checked,
        summary.instances_unrepresentable,
        summary.cases_skipped_not_for_release,
        summary.cases_skipped_format_assertion,
        summary.schemas_unrepresentable,
    );
    println!("refused at compile, by keyword:");
    for (keyword, count) in &summary.refused_by {
        println!("  {keyword}: {count}");
    }
}

fn assert_clean(summary: &Summary) {
    assert!(
        summary.wrong_verdicts.is_empty(),
        "compiled schemas gave wrong verdicts:\n{}",
        summary.wrong_verdicts.join("\n")
    );
    assert!(
        summary.compiled_but_outside.is_empty(),
        "schemas outside the subset compiled:\n{}",
        summary.compiled_but_outside.join("\n")
    );
    assert!(
        summary.unexplained_refusals.is_empty(),
        "schemas inside the subset were refused:\n{}",
        summary.unexplained_refusals.join("\n")
    );
}

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
const DRAFT_07: &str = "http://json-schema.org/draft-07/schema#";

#[test]
fn draft_2020_12_supported_keywords_agree_with_the_suite() {
    let summary = run_dir("supported", 2020, None, false);
    report("Draft 2020-12, supported keywords", &summary);
    assert_clean(&summary);
    // The numbers are pinned so that a change in what the runner skips, or in
    // what the compiler refuses, is a visible change in this file.
    assert_eq!(summary.files, 48);
    assert_eq!(summary.cases_run, 219);
    assert_eq!(summary.cases_compiled, 194);
    assert_eq!(summary.cases_refused, 24);
    assert_eq!(summary.schemas_unrepresentable, 1);
    assert_eq!(summary.instances_checked, 718);
    assert_eq!(summary.instances_unrepresentable, 0);
}

#[test]
fn draft_2020_12_keywords_outside_the_subset_never_compile() {
    let summary = run_dir("refused", 2020, None, true);
    report("Draft 2020-12, keywords outside the subset", &summary);
    assert_clean(&summary);
    assert_eq!(summary.cases_compiled, 0);
    assert_eq!(summary.cases_run, 190);
    assert_eq!(summary.cases_refused, 190);
}

#[test]
fn draft_2020_12_with_the_dialect_named_gives_the_same_answers() {
    let implicit = run_dir("supported", 2020, None, false);
    let named = run_dir("supported", 2020, Some(DRAFT_2020_12), false);
    assert_clean(&named);
    assert_eq!(implicit.cases_refused, named.cases_refused);
    assert_eq!(implicit.instances_checked, named.instances_checked);
}

#[test]
fn draft_07_cases_agree_with_the_suite_where_they_compile() {
    let summary = run_dir("supported", 7, Some(DRAFT_07), false);
    report("Draft-07, supported keywords", &summary);
    assert_clean(&summary);
    let refused = run_dir("refused", 7, Some(DRAFT_07), true);
    report("Draft-07, keywords outside the subset", &refused);
    assert_clean(&refused);
    assert_eq!(refused.cases_compiled, 0);
}
