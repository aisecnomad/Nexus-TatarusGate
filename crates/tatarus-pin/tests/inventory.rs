//! V10 `Split` and V11 `Refuse` (round 3 in #1). The inventory fingerprint
//! reproduces every outcome that Nexus-Symbiote records in the shared
//! descriptor contract (#12). Admission differs from it only by refusing a
//! present `description: null`, and nothing it refuses is ever served.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use tatarus_canon::{Limits, Value, parse};
use tatarus_crypto::sha256;
use tatarus_pin::{
    ApprovedItem, CallRefusal, ItemKey, PinError, PinVerifier, TOOL_SCHEME, inventory_fingerprint,
    tool_pin,
};

const CONTRACT: &str =
    include_str!("../../../testdata/vectors/nexus-symbiote/tool-descriptor-contract-388e0c8.json");

/// Symbiote's digest for `lookup` with the description absent or empty.
const EMPTY: &str = "sha256:73995212fc6bd61659d350a3c15cb94c9292d8ada0ceb7514c2af4735e6a1c2c";
/// Symbiote's digest for `lookup` with `description: null`.
const NULL: &str = "sha256:ea47630d39f6d8e2b2e12e418ba4819351bb94f5a966df125520ce3b0f77c323";

struct Case {
    id: String,
    descriptor: Value,
    /// Symbiote's pin, or `None` where Symbiote refuses the descriptor.
    pin: Option<String>,
}

fn cases() -> Vec<Case> {
    assert_eq!(
        sha256(CONTRACT.as_bytes()).hex(),
        "791cbabc22b98d6de2a198f345a138ca1c3854488c57701ed148c7f37dfc3580",
        "the contract changed; review PROVENANCE.md"
    );
    let doc = parse(CONTRACT.as_bytes(), &Limits::MCP_RESPONSE).unwrap();
    let doc = doc.as_object().unwrap();
    assert_eq!(
        doc.get("profile").and_then(Value::as_str),
        Some(TOOL_SCHEME)
    );
    doc.get("vectors")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|v| {
            let v = v.as_object().unwrap();
            Case {
                id: v.get("id").and_then(Value::as_str).unwrap().to_owned(),
                descriptor: v.get("descriptor").unwrap().clone(),
                pin: v.get("pin").and_then(Value::as_str).map(str::to_owned),
            }
        })
        .collect()
}

fn json(text: &str) -> Value {
    parse(text.as_bytes(), &Limits::CONTROL).unwrap()
}

fn approved(digest: tatarus_crypto::Sha256Digest, descriptor: &str) -> ApprovedItem {
    ApprovedItem {
        digest,
        upgrade: None,
        approved_descriptor: json(descriptor),
    }
}

#[test]
fn the_inventory_fingerprint_reproduces_every_symbiote_outcome() {
    let cases = cases();
    assert_eq!(cases.len(), 27);
    assert_eq!(cases.iter().filter(|c| c.pin.is_none()).count(), 9);
    for case in &cases {
        let got = inventory_fingerprint(&case.descriptor).map(|f| f.digest.prefixed());
        match &case.pin {
            Some(pin) => assert_eq!(got.as_ref(), Ok(pin), "{}", case.id),
            None => assert!(got.is_err(), "{}: Symbiote refuses it", case.id),
        }
    }
}

#[test]
fn admission_differs_only_by_refusing_a_present_null_description() {
    for case in cases() {
        let admitted = tool_pin(&case.descriptor);
        let inventory = inventory_fingerprint(&case.descriptor);
        if case.id == "description-null" {
            assert_eq!(admitted, Err(PinError::WrongType("description")));
            assert_eq!(inventory.unwrap().digest.prefixed(), NULL);
        } else {
            assert_eq!(
                admitted.map(|p| (p.scheme, p.digest, p.canonical)),
                inventory.map(|f| (f.scheme, f.digest, f.canonical)),
                "{}",
                case.id
            );
        }
    }
}

#[test]
fn each_description_boundary() {
    let both = |text: &str| {
        let d = json(text);
        (
            tool_pin(&d).map(|p| p.digest.prefixed()),
            inventory_fingerprint(&d).map(|f| f.digest.prefixed()),
        )
    };
    let empty = || Ok(EMPTY.to_owned());
    // Absent and empty hash alike under both.
    assert_eq!(both(r#"{"name":"lookup"}"#), (empty(), empty()));
    assert_eq!(
        both(r#"{"name":"lookup","description":""}"#),
        (empty(), empty())
    );
    // A present null is listed in an inventory and never admitted.
    assert_eq!(
        both(r#"{"name":"lookup","description":null}"#),
        (Err(PinError::WrongType("description")), Ok(NULL.to_owned()))
    );
    // Every other non-string is refused by both.
    for value in ["{}", "[]", "0", "false", r#"["lookup"]"#] {
        let text = format!(r#"{{"name":"lookup","description":{value}}}"#);
        let refused = Err(PinError::WrongType("description"));
        assert_eq!(both(&text), (refused.clone(), refused), "{value}");
    }
}

#[test]
fn an_unknown_top_level_member_is_refused_by_both() {
    for text in [
        r#"{"name":"lookup","unexpected":null}"#,
        r#"{"name":"lookup","description":null,"unexpected":"text the model reads"}"#,
    ] {
        let d = json(text);
        let refused = Err(PinError::UnknownField("unexpected".to_owned()));
        assert_eq!(tool_pin(&d).map(|p| p.digest), refused.clone(), "{text}");
        assert_eq!(
            inventory_fingerprint(&d).map(|f| f.digest),
            refused,
            "{text}"
        );
    }
}

#[test]
fn a_listed_null_description_is_never_served_even_under_an_inventory_digest() {
    // Someone approved the digest an AgentBOM carries for this descriptor.
    let null = r#"{"name":"lookup","description":null}"#;
    let key = ItemKey::tool("records", "lookup");
    let mut v = PinVerifier::default();
    let digest = inventory_fingerprint(&json(null)).unwrap().digest;
    v.approve(key.clone(), approved(digest, null), 1_000);
    let report = v.observe_listing("records", &[json(null)], &[], None, 1_000);
    assert!(report.verified.is_empty());
    assert_eq!(report.drifted, vec![key.clone()]);
    assert_eq!(v.may_call(&key, 1_001), Err(CallRefusal::Drifted));
    assert!(v.model_visible(&key, 1_001).is_none());
}

#[test]
fn a_served_tool_whose_listing_turns_null_or_grows_a_member_is_hidden() {
    let text = r#"{"name":"lookup","description":"Look up a record"}"#;
    for live in [
        r#"{"name":"lookup","description":null}"#,
        r#"{"name":"lookup","description":"Look up a record","unexpected":"text the model reads"}"#,
    ] {
        let key = ItemKey::tool("records", "lookup");
        let mut v = PinVerifier::default();
        v.approve(
            key.clone(),
            approved(tool_pin(&json(text)).unwrap().digest, text),
            1_000,
        );
        v.observe_listing("records", &[json(text)], &[], None, 1_000);
        assert!(v.may_call(&key, 1_001).is_ok());
        let report = v.observe_listing("records", &[json(live)], &[], None, 1_010);
        assert_eq!(report.drifted, vec![key.clone()], "{live}");
        assert_eq!(v.may_call(&key, 1_011), Err(CallRefusal::Drifted), "{live}");
    }
}
