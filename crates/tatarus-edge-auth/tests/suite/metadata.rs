//! The protected resource metadata document (RFC 9728).

use serde_json::{Value, json};
use tatarus_edge_auth::{DPOP_ALGORITHMS, WELL_KNOWN_PATH, metadata_document};

use crate::common::*;

#[test]
fn the_document_is_made_from_configuration_alone() {
    let document: Value = serde_json::from_str(&metadata_document(&config(), false)).unwrap();
    assert_eq!(
        document,
        json!({
            "resource": RESOURCE,
            "authorization_servers": [OKTA, KEYCLOAK],
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
            "dpop_bound_access_tokens_required": false,
        })
    );
    let required: Value = serde_json::from_str(&metadata_document(&config(), true)).unwrap();
    assert_eq!(required["dpop_bound_access_tokens_required"], json!(true));
}

#[test]
fn the_document_is_the_same_bytes_every_time() {
    // There is no request input to vary, such as a Host header: the
    // signature of `metadata_document` takes configuration alone. Two
    // configurations built from the same text give the same bytes.
    let first = metadata_document(&config(), false);
    let second = metadata_document(&config(), false);
    assert_eq!(first, second);
    assert!(first.starts_with(&format!(r#"{{"resource":"{RESOURCE}","#)));
}

#[test]
fn the_published_algorithms_are_the_ones_accepted() {
    assert_eq!(DPOP_ALGORITHMS, ["ES256", "EdDSA"]);
    assert_eq!(WELL_KNOWN_PATH, "/.well-known/oauth-protected-resource");
}
