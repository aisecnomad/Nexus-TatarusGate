//! Replays Nexus-Symbiote's `rfc8785-jcs-v2` vectors: a digest Symbiote writes
//! into an AgentBOM must equal the digest TatarusGate computes at gate 4.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use tatarus_canon::{Limits, Object, Value, parse};
use tatarus_pin::{TOOL_FIELDS, TOOL_SCHEME, tool_pin};

const VECTORS: &str =
    include_str!("../../../testdata/vectors/nexus-symbiote/tool-definition-rfc8785-jcs-v2.json");

#[test]
fn every_symbiote_vector_matches() {
    let doc = parse(VECTORS.as_bytes(), &Limits::MCP_RESPONSE).unwrap();
    let doc = doc.as_object().unwrap();
    assert_eq!(
        doc.get("profile").and_then(Value::as_str),
        Some(TOOL_SCHEME)
    );
    let vectors = doc.get("vectors").and_then(Value::as_array).unwrap();
    assert_eq!(
        vectors.len(),
        14,
        "vector file changed; review PROVENANCE.md"
    );

    for vector in vectors {
        let v = vector.as_object().unwrap();
        let id = v.get("id").and_then(Value::as_str).unwrap();
        let mut descriptor = Object::new();
        for field in TOOL_FIELDS {
            if let Some(value) = v.get(field) {
                descriptor.insert(field, value.clone()).unwrap();
            }
        }
        let pin = tool_pin(&Value::Object(descriptor)).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            pin.canonical,
            v.get("canonical").and_then(Value::as_str).unwrap(),
            "{id}: canonical"
        );
        assert_eq!(
            pin.digest.prefixed(),
            v.get("digest").and_then(Value::as_str).unwrap(),
            "{id}: digest"
        );
    }
}
