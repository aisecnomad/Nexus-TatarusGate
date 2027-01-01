//! Argument data-zone derivation and projection validation (`NTG-SWARM-033`, `L-151-2`, `INV-10`).

use serde_json::{Map as JsonMap, Value as JsonValue};
use tatarus_core::{DataZone, Reason, TaintView};
use tatarus_crypto::HmacKey;
use tatarus_inspection::{ArgZoneIndex, ValueKind};

/// Derives a validated Cedar `arg_zones` JSON object (`{"arg": 1|2|3}`) directly from
/// canonical JSON tool arguments and a [`tatarus_inspection::ArgZoneIndex`] (`NTG-SWARM-033`, `L-151-2`).
///
/// # Errors
/// Returns [`Reason::InvalidArguments`] if `raw_arguments_json` fails RFC 8785 strict JSON
/// parsing or is not a top-level JSON object.
pub fn derive_arg_zones(
    raw_arguments_json: &[u8],
    index: &ArgZoneIndex,
    key: &HmacKey,
) -> Result<JsonValue, Reason> {
    let parsed = tatarus_canon::parse(raw_arguments_json, &tatarus_canon::Limits::DEFAULT)
        .map_err(|_| Reason::InvalidArguments)?;
    let tatarus_canon::Value::Object(entries) = parsed else {
        return Err(Reason::InvalidArguments);
    };
    let mut out = JsonMap::with_capacity(entries.len());
    for (name, val) in &entries {
        let zone = resolve_canon_value_zone(val, index, key);
        out.insert((*name).to_owned(), JsonValue::from(zone.as_number()));
    }
    Ok(JsonValue::Object(out))
}

fn resolve_string_zone(raw: &str, index: &ArgZoneIndex, key: &HmacKey) -> DataZone {
    let generic = index.resolve(key, raw, ValueKind::Generic);
    let mut worst = generic.effective_zone;
    let generic_matched = !generic.all_seen_zones.is_empty();
    for kind in [ValueKind::Identifier, ValueKind::Url, ValueKind::Path] {
        let res = index.resolve(key, raw, kind);
        if res.forced_zone3
            || res.matched_schema_literal
            || !res.all_seen_zones.is_empty()
            || (!generic_matched && res.confusable_of_trusted_value)
        {
            worst = worst.combine(res.effective_zone);
        }
    }
    worst
}

/// Checks whether `raw` matches any observed Zone 3 entry, confusable skeleton,
/// `tenant_forced_zone3` entry, or pinned schema/prompt literal (`INS-094`)
/// across all `ValueKind`s without forcing short schema keys (e.g. `"id"`) or
/// benign numeric literals (e.g. `10`) to Zone 3 on an untainted ephemeral tree.
fn resolve_matched_or_unmatched_zone(raw: &str, index: &ArgZoneIndex, key: &HmacKey) -> DataZone {
    if tatarus_inspection::has_stealth_chars(raw)
        || raw.len() > tatarus_inspection::MAX_NORMALIZE_BYTES
    {
        return DataZone::Zone3;
    }
    let mut worst = index.unmatched_zone();
    let generic = index.resolve(key, raw, ValueKind::Generic);
    let generic_matched = !generic.all_seen_zones.is_empty();
    if generic.forced_zone3
        || generic.matched_schema_literal
        || generic_matched
        || generic.confusable_of_trusted_value
    {
        worst = worst.combine(generic.effective_zone);
    }
    for kind in [ValueKind::Identifier, ValueKind::Url, ValueKind::Path] {
        let res = index.resolve(key, raw, kind);
        if res.forced_zone3
            || res.matched_schema_literal
            || !res.all_seen_zones.is_empty()
            || (!generic_matched && res.confusable_of_trusted_value)
        {
            worst = worst.combine(res.effective_zone);
        }
    }
    worst
}

fn resolve_canon_value_zone(
    value: &tatarus_canon::Value,
    index: &ArgZoneIndex,
    key: &HmacKey,
) -> DataZone {
    let mut worst: Option<DataZone> = None;
    let mut fold = |z: DataZone| {
        worst = Some(match worst {
            Some(prev) => prev.combine(z),
            None => z,
        });
    };
    let mut stack = vec![value];
    while let Some(cur) = stack.pop() {
        match cur {
            tatarus_canon::Value::String(s) => {
                fold(resolve_string_zone(s, index, key));
            }
            tatarus_canon::Value::Null => {
                fold(resolve_matched_or_unmatched_zone("null", index, key));
            }
            tatarus_canon::Value::Bool(b) => {
                fold(resolve_matched_or_unmatched_zone(
                    if *b { "true" } else { "false" },
                    index,
                    key,
                ));
            }
            tatarus_canon::Value::Number(_) => {
                let text = tatarus_canon::canonical_bytes_of(cur)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok());
                match text {
                    Some(s) => fold(resolve_matched_or_unmatched_zone(&s, index, key)),
                    None => fold(DataZone::Zone3),
                }
            }
            tatarus_canon::Value::Array(items) => {
                if items.is_empty() {
                    fold(index.unmatched_zone());
                } else {
                    stack.extend(items.iter());
                }
            }
            tatarus_canon::Value::Object(fields) => {
                if fields.is_empty() {
                    fold(index.unmatched_zone());
                } else {
                    for (k, v) in fields {
                        fold(resolve_matched_or_unmatched_zone(k, index, key));
                        stack.push(v);
                    }
                }
            }
        }
    }
    worst.unwrap_or_else(|| index.unmatched_zone())
}

/// Validates `arg_zones` against both raw `canonical` arguments and
/// schema-`projected` arguments, returning `(cedar_arg_zones, omitted_zone3)`:
///
/// - Every key in `projected` must have a `1 | 2 | 3` entry in `arg_zones`.
/// - Every key in `arg_zones` must exist in raw `canonical` top-level arguments
///   (so forged keys absent from the request fail closed, while valid
///   nullable-`null`, `Opaque`, and `additionalProperties` keys omitted by
///   [`tatarus_schema::project`] are accepted).
/// - If any argument omitted from `projected` carries Zone 3 (`untrusted`),
///   `omitted_zone3` is `true` so `CallContext.tree` raises `untrusted_content`
///   (`INV-10`), preventing opaque/extra arguments from bypassing taint guards.
pub(crate) fn validate_and_project_arg_zones(
    arg_zones: &JsonValue,
    canonical: &tatarus_canon::Value,
    projected_input: &JsonValue,
) -> Option<(JsonValue, bool)> {
    let zone_obj = arg_zones.as_object()?;
    let tatarus_canon::Value::Object(raw_map) = canonical else {
        return None;
    };
    let in_map = projected_input.as_object()?;
    if !in_map.keys().all(|k| zone_obj.contains_key(k)) {
        return None;
    }
    let mut projected_zones = JsonMap::with_capacity(in_map.len());
    let mut omitted_zone3 = false;
    for (k, v) in zone_obj {
        let num = v.as_u64()?;
        if !(1..=3).contains(&num) {
            return None;
        }
        if !raw_map.contains_key(k.as_str()) {
            return None;
        }
        if in_map.contains_key(k) {
            projected_zones.insert(k.clone(), v.clone());
        } else if num == 3 {
            omitted_zone3 = true;
        }
    }
    // Fail closed if a raw argument key was omitted from both the projected
    // Cedar input and `arg_zones`: treat unclassified omitted data as Zone 3.
    if raw_map.iter().any(|(k, _)| !zone_obj.contains_key(k)) {
        omitted_zone3 = true;
    }
    Some((JsonValue::Object(projected_zones), omitted_zone3))
}

pub(crate) fn raise_untrusted_taint(view: TaintView) -> TaintView {
    match view {
        TaintView::Known(mut flags) => {
            flags.untrusted_content = true;
            TaintView::Known(flags)
        }
        TaintView::Assumed | TaintView::Unknown => view,
    }
}
