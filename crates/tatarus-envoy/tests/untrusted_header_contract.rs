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
    for (index, spelling) in policy.untrusted_spellings.iter().enumerate() {
        let mut mutation = HeaderMutation::default();
        mutation.strip_untrusted_prefixes(&[spelling.as_str()]);
        assert!(
            mutation.remove_headers == [spelling.to_ascii_lowercase()],
            "untrusted header case {index} must remove the exact request spelling"
        );
    }
    for (index, spelling) in policy.trusted_spellings.iter().enumerate() {
        let mut mutation = HeaderMutation::default();
        mutation.strip_untrusted_prefixes(&[spelling.as_str()]);
        assert!(
            mutation.remove_headers.is_empty(),
            "trusted header case {index} must be preserved"
        );
    }
}

fn config_lines() -> Vec<&'static str> {
    TEMPLATE
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect()
}

fn indent_of(line: &str) -> usize {
    line.len().saturating_sub(line.trim_start().len())
}

/// `start` and every following line that stays at its indent or deeper.
fn fields_from<'a>(lines: &[&'a str], start: &str) -> Vec<&'a str> {
    let (index, line) = lines
        .iter()
        .enumerate()
        .find(|(_, line)| line.trim() == start)
        .unwrap_or_else(|| panic!("envoy.yaml.tmpl has no `{start}`"));
    let indent = indent_of(line);
    lines
        .iter()
        .skip(index)
        .take_while(|line| line.trim().is_empty() || indent_of(line) >= indent)
        .copied()
        .collect()
}

/// Lines nested under the single `header` until the indent returns.
fn block_under<'a>(lines: &[&'a str], header: &str) -> Vec<&'a str> {
    let mut found = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim() == header);
    let Some((index, line)) = found.next() else {
        panic!("envoy.yaml.tmpl has no `{header}`");
    };
    assert!(
        found.next().is_none(),
        "`{header}` appears more than once in envoy.yaml.tmpl"
    );
    let header_indent = indent_of(line);
    lines
        .iter()
        .skip(index.saturating_add(1))
        .take_while(|line| line.trim().is_empty() || indent_of(line) > header_indent)
        .copied()
        .collect()
}

#[test]
fn the_stock_envoy_baseline_strips_the_contract_and_rejects_underscores() {
    let policy = policy();
    let lines = config_lines();
    for name in &policy.exact {
        let line = format!("- remove: {name}");
        assert!(
            lines.iter().any(|candidate| candidate.trim() == line),
            "envoy.yaml.tmpl does not remove {name}"
        );
    }
    // The static mutation list is exact names only. Unknown `x-envoy-*` and
    // `x-tatarus-*` spellings are not expressible here; the ext_proc path
    // strips those prefixes. This template does not.
    let hcm = fields_from(&lines, "stat_prefix: first_party");
    let protocol = block_under(&hcm, "common_http_protocol_options:");
    assert!(
        protocol
            .iter()
            .any(|line| line.trim() == "headers_with_underscores_action: REJECT_REQUEST"),
        "REJECT_REQUEST belongs to common_http_protocol_options, not HttpConnectionManager"
    );
    assert!(
        hcm.iter()
            .filter(|line| indent_of(line) == indent_of(hcm[0]))
            .all(|line| line.trim() != "headers_with_underscores_action: REJECT_REQUEST"),
        "Envoy 1.40 rejects headers_with_underscores_action on the connection manager"
    );
    for setting in [
        "normalize_path: true",
        "merge_slashes: true",
        "path_with_escaped_slashes_action: REJECT_REQUEST",
        "forward_client_cert_details: SANITIZE",
        "cert: false",
        "chain: false",
    ] {
        assert!(
            hcm.iter().any(|line| line.trim() == setting),
            "envoy.yaml.tmpl connection manager is missing {setting}"
        );
    }
}
