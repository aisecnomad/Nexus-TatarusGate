//! Model pins: bounds, digests and the wire form.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use tatarus_crypto::sha256;
use tatarus_inference::{MAX_MODEL_FAMILY_BYTES, MAX_MODEL_ID_BYTES, ModelPin, PinError};

fn pin(model_id: &str, family: &str) -> Result<ModelPin, PinError> {
    ModelPin::new(model_id, sha256(b"weights"), sha256(b"template"), family)
}

#[test]
fn a_pin_is_built_from_bounded_names_and_two_digests() {
    let pin = pin("granite-guardian-3.2-5b", "ibm/granite").unwrap();
    assert_eq!(pin.model_id(), "granite-guardian-3.2-5b");
    assert_eq!(pin.model_family(), "ibm/granite");
    assert_eq!(pin.weights_digest(), sha256(b"weights"));
    assert_eq!(pin.prompt_template_digest(), sha256(b"template"));
    assert!(pin.is_echoed_by(&pin.clone()));
}

#[test]
fn names_are_bounded() {
    assert_eq!(pin("", "ibm").unwrap_err(), PinError::Empty("model_id"));
    assert_eq!(pin("   ", "ibm").unwrap_err(), PinError::Empty("model_id"));
    assert_eq!(pin("m", "").unwrap_err(), PinError::Empty("model_family"));
    assert_eq!(
        pin(&"a".repeat(MAX_MODEL_ID_BYTES + 1), "ibm").unwrap_err(),
        PinError::TooLong {
            field: "model_id",
            max: MAX_MODEL_ID_BYTES
        }
    );
    assert!(pin(&"a".repeat(MAX_MODEL_ID_BYTES), "ibm").is_ok());
    assert_eq!(
        pin("m", &"f".repeat(MAX_MODEL_FAMILY_BYTES + 1)).unwrap_err(),
        PinError::TooLong {
            field: "model_family",
            max: MAX_MODEL_FAMILY_BYTES
        }
    );
    assert_eq!(
        pin("m odel", "ibm").unwrap_err(),
        PinError::Charset("model_id")
    );
    assert_eq!(
        pin("model\n", "ibm").unwrap_err(),
        PinError::Charset("model_id")
    );
    assert_eq!(
        pin("modèle", "ibm").unwrap_err(),
        PinError::Charset("model_id")
    );
    assert_eq!(
        pin("m", "ibm<>").unwrap_err(),
        PinError::Charset("model_family")
    );
    assert!(pin("org/model-3.2_b:latest", "ibm/granite").is_ok());
}

#[test]
fn the_digest_changes_with_every_field_and_is_stable() {
    let base = pin("model", "ibm").unwrap();
    assert_eq!(base.pin_digest(), pin("model", "ibm").unwrap().pin_digest());
    assert_ne!(
        base.pin_digest(),
        pin("model2", "ibm").unwrap().pin_digest()
    );
    assert_ne!(
        base.pin_digest(),
        pin("model", "meta").unwrap().pin_digest()
    );
    assert_ne!(
        base.pin_digest(),
        ModelPin::new("model", sha256(b"other"), sha256(b"template"), "ibm")
            .unwrap()
            .pin_digest()
    );
    assert_ne!(
        base.pin_digest(),
        ModelPin::new("model", sha256(b"weights"), sha256(b"other"), "ibm")
            .unwrap()
            .pin_digest()
    );
    // Swapping the two digests is a different pin.
    assert_ne!(
        base.pin_digest(),
        ModelPin::new("model", sha256(b"template"), sha256(b"weights"), "ibm")
            .unwrap()
            .pin_digest()
    );
}

#[test]
fn the_wire_form_is_the_four_fields_and_refuses_anything_else() {
    let pin = pin("model", "ibm").unwrap();
    let json = serde_json::to_value(&pin).unwrap();
    let mut keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "model_family",
            "model_id",
            "prompt_template_digest",
            "weights_digest"
        ]
    );
    assert_eq!(json["weights_digest"], sha256(b"weights").to_hex());

    let back: ModelPin = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(back, pin);
    assert_eq!(back.pin_digest(), pin.pin_digest());

    let mut extra = json.clone();
    extra["digest"] = serde_json::Value::String("x".to_owned());
    assert!(serde_json::from_value::<ModelPin>(extra).is_err());

    let mut bad_name = json.clone();
    bad_name["model_id"] = serde_json::Value::String("a b".to_owned());
    assert!(serde_json::from_value::<ModelPin>(bad_name).is_err());

    let mut bad_digest = json;
    bad_digest["weights_digest"] = serde_json::Value::String("ABCD".to_owned());
    assert!(serde_json::from_value::<ModelPin>(bad_digest).is_err());
}

#[test]
fn an_echo_must_be_exact() {
    let pin = pin("model", "ibm").unwrap();
    assert!(!pin.is_echoed_by(&self::pin("model", "ibm/granite").unwrap()));
    assert!(!pin.is_echoed_by(
        &ModelPin::new("model", sha256(b"weights2"), sha256(b"template"), "ibm").unwrap()
    ));
}
