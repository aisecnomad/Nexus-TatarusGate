//! The shared contract of tool-descriptor pins, replayed through the Registry.
//!
//! `fixtures/symbiote-tool-pins-vectors.json` is a byte-identical copy of
//! `tests/fixtures/contracts/symbiote-tool-pins/vectors.json` in PR 12 at
//! `388e0c8`. It holds 27 descriptors. Each has either the digest the pinned
//! reference release (Nexus-Symbiote at `76c28be`) computes, or the fact that
//! it refuses the descriptor. See `fixtures/README.md` for its provenance.
//!
//! The Registry agrees with the contract on 26 of the 27. The one difference is
//! the one ledger V10 `Split` makes on purpose: the reference pins
//! `description: null` under a digest of its own, and live registration,
//! observation and serving refuse it. Reproducing that digest is the job of the
//! inventory fingerprint, which is not this module and never admits a tool.
//! Ledger V11 `Refuse` is the other half: the descriptor with an unknown
//! member, which the contract refuses, is refused here too.

use tatarus_canon::{Limits, Value, parse};
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;
use tatarus_registry::pin::{PinError, SCHEME, pin_tool_definition};

const CONTRACT: &[u8] = include_bytes!("../fixtures/symbiote-tool-pins-vectors.json");

/// The SHA-256 of the file as PR 12 publishes it (`SHA256SUMS` there).
const CONTRACT_SHA256: &str =
    "sha256:791cbabc22b98d6de2a198f345a138ca1c3854488c57701ed148c7f37dfc3580";

/// What the reference does with a descriptor.
#[derive(Debug, PartialEq, Eq)]
enum Expected {
    Pin(Sha256Digest),
    Refused,
}

struct Case {
    id: String,
    descriptor: Value,
    expected: Expected,
}

fn file() -> Value {
    parse(CONTRACT, &Limits::DEFAULT).unwrap()
}

fn cases() -> Vec<Case> {
    let file = file();
    file.get("vectors")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|vector| Case {
            id: vector.get("id").and_then(Value::as_str).unwrap().to_owned(),
            descriptor: vector.get("descriptor").unwrap().clone(),
            expected: match (vector.get("pin"), vector.get("upstream_error")) {
                (Some(pin), None) => {
                    Expected::Pin(Sha256Digest::from_prefixed(pin.as_str().unwrap()).unwrap())
                }
                (None, Some(_)) => Expected::Refused,
                (pin, error) => panic!("a case has {pin:?} and {error:?}"),
            },
        })
        .collect()
}

#[test]
fn the_fixture_is_the_file_that_pr_12_publishes() {
    assert_eq!(
        sha256(CONTRACT),
        Sha256Digest::from_prefixed(CONTRACT_SHA256).unwrap()
    );
    let file = file();
    let member = |name: &str| file.get(name).and_then(Value::as_str).unwrap().to_owned();
    assert_eq!(member("repository"), "aisecnomad/Nexus-Symbiote");
    assert_eq!(member("commit"), "76c28bebd417f8ea55000740bf7dd1e762b40a1a");
    assert_eq!(member("profile"), SCHEME);
    assert_eq!(cases().len(), 27);
}

#[test]
fn the_registry_agrees_with_the_contract_on_all_but_the_one_case_v10_splits() {
    let mut pins = 0_usize;
    let mut refusals = 0_usize;
    let mut differences = Vec::new();
    for case in cases() {
        match (&case.expected, pin_tool_definition(&case.descriptor)) {
            (Expected::Pin(digest), Ok(pin)) if pin.digest == *digest && pin.scheme == SCHEME => {
                pins += 1;
            }
            (Expected::Refused, Err(_)) => refusals += 1,
            (_, outcome) => differences.push((case.id, outcome.map(|pin| pin.digest))),
        }
    }
    assert_eq!(
        differences,
        [(
            "description-null".to_owned(),
            Err(PinError::WrongType {
                member: "description"
            })
        )]
    );
    assert_eq!((pins, refusals), (17, 9));
}

#[test]
fn a_descriptor_with_an_unknown_member_is_refused_as_the_contract_requires() {
    // Ledger V11. Before it, the Registry trimmed the member and pinned the rest.
    let case = cases()
        .into_iter()
        .find(|case| case.id == "unknown-field")
        .unwrap();
    assert_eq!(case.expected, Expected::Refused);
    assert_eq!(
        pin_tool_definition(&case.descriptor),
        Err(PinError::UnsupportedMember)
    );
}

#[test]
fn the_reference_digest_of_a_null_description_is_the_digest_of_a_json_null() {
    // Ledger V10. The contract's digest for `description: null` is the SHA-256
    // of the canonical text with a JSON `null` in the description's place. It
    // is not the digest of an absent or an empty description, and the Registry
    // never produces it: that is for the inventory fingerprint to reproduce.
    let case = cases()
        .into_iter()
        .find(|case| case.id == "description-null")
        .unwrap();
    let preimage = r#"{"annotations":{},"description":null,"name":"lookup"}"#;
    assert_eq!(case.expected, Expected::Pin(sha256(preimage.as_bytes())));
    let absent = cases()
        .into_iter()
        .find(|case| case.id == "minimal")
        .unwrap();
    assert_ne!(case.expected, absent.expected);
}
