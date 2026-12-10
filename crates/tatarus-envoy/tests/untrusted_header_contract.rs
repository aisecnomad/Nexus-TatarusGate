//! The Envoy plane and the stock baseline strip the same untrusted-header
//! contract (`TG-AUD-002`). The Go controller loads the same file.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::Deserialize;
use tatarus_envoy::{HeaderMutation, STRIPPED_UNTRUSTED_HEADERS, STRIPPED_UNTRUSTED_PREFIXES};

#[derive(Debug, Deserialize)]
struct Policy {
    exact: Vec<String>,
    prefixes: Vec<String>,
    untrusted_spellings: Vec<String>,
    trusted_spellings: Vec<String>,
}

const POLICY: &str =
    include_str!("../../../tests/fixtures/contracts/untrusted-headers/policy.json");
const TEMPLATE: &str = include_str!("../../../examples/envoy-baseline/envoy.yaml.tmpl");

fn policy() -> Policy {
    serde_json::from_str(POLICY).expect("untrusted-header contract is json")
}

#[test]
fn the_envoy_lists_match_the_shared_contract() {
    let policy = policy();
    assert_eq!(policy.exact, STRIPPED_UNTRUSTED_HEADERS);
    assert_eq!(policy.prefixes, STRIPPED_UNTRUSTED_PREFIXES);
}

#[test]
fn separator_and_cgi_spellings_from_the_contract_are_stripped() {
    let policy = policy();
    for spelling in &policy.untrusted_spellings {
        let mut mutation = HeaderMutation::default();
        mutation.strip_untrusted_prefixes(&[spelling.as_str()]);
        assert_eq!(
            mutation.remove_headers,
            vec![spelling.to_ascii_lowercase()],
            "{spelling} must be stripped under the spelling the request used"
        );
    }
    for spelling in &policy.trusted_spellings {
        let mut mutation = HeaderMutation::default();
        mutation.strip_untrusted_prefixes(&[spelling.as_str()]);
        assert!(
            mutation.remove_headers.is_empty(),
            "{spelling} is not an identity header"
        );
    }
}

#[test]
fn the_stock_envoy_baseline_strips_the_contract_and_rejects_underscores() {
    let policy = policy();
    let config = TEMPLATE
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for name in &policy.exact {
        let line = format!("- remove: {name}");
        assert!(
            config.lines().any(|candidate| candidate.trim() == line),
            "envoy.yaml.tmpl does not remove {name}"
        );
    }
    for setting in [
        "headers_with_underscores_action: REJECT_REQUEST",
        "normalize_path: true",
        "merge_slashes: true",
        "path_with_escaped_slashes_action: REJECT_REQUEST",
        "forward_client_cert_details: SANITIZE",
    ] {
        assert!(
            config.contains(setting),
            "envoy.yaml.tmpl is missing {setting}"
        );
    }
}
