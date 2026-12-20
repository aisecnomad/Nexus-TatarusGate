//! Regression tests for `INS-094` pinned schema/prompt literal folding in
//! [`tatarus_engine::derive_arg_zones`] (CA-H5).
//!
//! An argument matching a literal registered with
//! [`ArgZoneIndex::register_schema_or_prompt_literal`] but never observed in
//! content resolves to Zone 3 for the matching [`ValueKind`], yet carries no
//! seen zone, no tenant-forced flag, and no confusable flag. The engine must
//! still fold that Zone 3 instead of silently downgrading the argument to the
//! unmatched zone.

use serde_json::json;
use tatarus_core::DataZone;
use tatarus_crypto::{HmacKey, Secret};
use tatarus_engine::derive_arg_zones;
use tatarus_inspection::{ArgZoneIndex, ValueKind, WorkloadIsolation};

fn key() -> HmacKey {
    HmacKey::from_secret(&Secret::new(&[0x42; 32]))
}

fn clean_ephemeral_index() -> ArgZoneIndex {
    let mut index = ArgZoneIndex::new(WorkloadIsolation::Ephemeral, 64);
    index.observe_tree_zone(DataZone::Zone2);
    index
}

#[test]
fn identifier_kind_schema_literal_in_string_argument_folds_zone3() {
    let key = key();
    let mut index = clean_ephemeral_index();
    index.register_schema_or_prompt_literal(&key, "pinned/acct.73915562", ValueKind::Identifier);
    let arg = "PINNED-ACCT-73915562";

    // Precondition: the generic resolution alone does NOT see the literal and
    // would hand out the unmatched Zone 2; only the identifier resolution
    // matches it, so this exercises the multi-kind fold being fixed.
    let generic = index.resolve(&key, arg, ValueKind::Generic);
    assert!(!generic.matched_schema_literal);
    assert_eq!(generic.effective_zone, DataZone::Zone2);
    let identifier = index.resolve(&key, arg, ValueKind::Identifier);
    assert!(identifier.matched_schema_literal);
    assert!(identifier.all_seen_zones.is_empty());
    assert!(!identifier.forced_zone3 && !identifier.confusable_of_trusted_value);

    let raw = format!(r#"{{"account":"{arg}","memo":"ORDER-REF-48151623"}}"#);
    let zones = derive_arg_zones(raw.as_bytes(), &index, &key).unwrap();
    assert_eq!(zones["account"], json!(DataZone::Zone3.as_number()));
    // Benign unobserved high-entropy value keeps the unmatched zone.
    assert_eq!(zones["memo"], json!(DataZone::Zone2.as_number()));
}

#[test]
fn schema_literal_numbers_and_object_keys_fold_zone3() {
    let key = key();
    let mut index = clean_ephemeral_index();
    index.register_schema_or_prompt_literal(&key, "918273645501", ValueKind::Generic);
    index.register_schema_or_prompt_literal(&key, "pinned_routing_override", ValueKind::Generic);

    let raw = br#"{"account_num":918273645501,"other_num":918273645502,"headers":{"pinned_routing_override":"x"},"plain":{"benign_header_name":"x"},"small":10}"#;
    let zones = derive_arg_zones(raw, &index, &key).unwrap();
    assert_eq!(zones["account_num"], json!(DataZone::Zone3.as_number()));
    assert_eq!(zones["headers"], json!(DataZone::Zone3.as_number()));
    // Adversarial-negative: non-literal neighbours are not over-escalated.
    assert_eq!(zones["other_num"], json!(DataZone::Zone2.as_number()));
    assert_eq!(zones["small"], json!(DataZone::Zone2.as_number()));
}

#[test]
fn confusable_variant_of_schema_literal_still_folds_zone3() {
    let key = key();
    let mut index = clean_ephemeral_index();
    index.register_schema_or_prompt_literal(&key, "PINNED-ACCT-73915562", ValueKind::Identifier);

    // Fullwidth digits fold to the same confusable skeleton as the literal.
    let raw = r#"{"account":"PINNED-ACCT-７３９１５５６２"}"#;
    let zones = derive_arg_zones(raw.as_bytes(), &index, &key).unwrap();
    assert_eq!(zones["account"], json!(DataZone::Zone3.as_number()));
}
