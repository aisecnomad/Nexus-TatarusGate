//! `examples/gateway` is a governed-route deployment: the Envoy
//! configuration it ships passes `tatarus-envoy`'s conformance audit, the
//! declaration in `gateway.json` (which the gateway audits again at
//! start-up) says the same as `envoy.yaml`, Envoy sets the
//! `x-forwarded-client-cert` chain the gateway verifies callers by and the
//! configuration file declares that it does, and the configuration file
//! parses with every member known.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_envoy::config::{ExtProcHeaderMode, ProcessingMode};
use tatarus_envoy::{
    EnvoyRuntimeConfig, EnvoyVersion, ExtAuthzConfig, ExtProcBodyMode, ExtProcConfig,
    audit_envoy_config, audit_stream_settings,
};
use tatarus_gateway::ForwardClientCert;
use tatarus_gateway::config::{GatewayConfig, StartupError};

const ENVOY_YAML: &str = include_str!("../../../examples/gateway/envoy.yaml");
const GATEWAY_JSON: &str = include_str!("../../../examples/gateway/gateway.json");

/// The configuration lines, without comments.
fn config_lines() -> impl Iterator<Item = &'static str> {
    ENVOY_YAML
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
}

fn indent(line: &str) -> usize {
    line.len().saturating_sub(line.trim_start().len())
}

/// The lines of the block that `name` (a filter name) opens.
fn filter_block(name: &str) -> Vec<&'static str> {
    let mut lines = config_lines();
    let start = lines
        .by_ref()
        .find(|l| l.trim() == format!("- name: {name}"))
        .unwrap_or_else(|| panic!("envoy.yaml has the {name} filter"));
    let depth = indent(start);
    lines.take_while(|l| indent(l) > depth).collect()
}

/// The value of `key:` in `block`, if set once.
fn value(block: &[&'static str], key: &str) -> Option<&'static str> {
    let mut found = block
        .iter()
        .filter_map(|l| l.trim().split_once(':'))
        .filter(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim());
    let first = found.next();
    assert!(found.next().is_none(), "{key} is set once");
    first
}

fn header_mode(block: &[&'static str], key: &str) -> ExtProcHeaderMode {
    match value(block, key) {
        None | Some("DEFAULT") => ExtProcHeaderMode::Default,
        Some("SEND") => ExtProcHeaderMode::Send,
        Some("SKIP") => ExtProcHeaderMode::Skip,
        Some(other) => panic!("unknown {key}: {other}"),
    }
}

fn body_mode(block: &[&'static str], key: &str) -> ExtProcBodyMode {
    match value(block, key) {
        None | Some("NONE") => ExtProcBodyMode::None,
        Some("BUFFERED") => ExtProcBodyMode::Buffered,
        Some("STREAMED") => ExtProcBodyMode::Streamed,
        Some("BUFFERED_PARTIAL") => ExtProcBodyMode::BufferedPartial,
        Some(other) => panic!("unsupported {key} in this example: {other}"),
    }
}

fn status_on_error(block: &[&'static str]) -> Option<u16> {
    value(block, "status_on_error").map(|v| match v {
        "{code: ServiceUnavailable}" => 503,
        other => panic!("unexpected status_on_error: {other}"),
    })
}

/// What `envoy.yaml` has Envoy do with `x-forwarded-client-cert`, in the
/// configuration file's terms. `SANITIZE_SET` counts only with the chain
/// set, which is what the gateway reads.
fn forward_client_cert_of_yaml() -> ForwardClientCert {
    let manager = filter_block("envoy.filters.network.http_connection_manager");
    let details: Vec<&str> = {
        let mut lines = manager.iter();
        match lines
            .by_ref()
            .find(|l| l.trim() == "set_current_client_cert_details:")
        {
            Some(start) => {
                let depth = indent(start);
                lines
                    .take_while(|l| indent(l) > depth)
                    .map(|l| l.trim())
                    .collect()
            }
            None => Vec::new(),
        }
    };
    match value(&manager, "forward_client_cert_details") {
        Some("SANITIZE") => ForwardClientCert::Sanitize,
        Some("SANITIZE_SET") => {
            assert_eq!(details, ["chain: true"], "the chain, and only the chain");
            ForwardClientCert::SanitizeSet
        }
        other => panic!("x-forwarded-client-cert must not pass a caller's value on: {other:?}"),
    }
}

fn duration(text: &str) -> Duration {
    let seconds = text.strip_suffix('s').expect("a duration in seconds");
    Duration::from_secs_f64(seconds.parse().unwrap())
}

/// The `EnvoyRuntimeConfig` that `envoy.yaml` describes.
fn runtime_of_yaml() -> EnvoyRuntimeConfig {
    let authz = filter_block("envoy.filters.http.ext_authz");
    let proc = filter_block("envoy.filters.http.ext_proc");
    let mutation = filter_block("envoy.filters.http.header_mutation");
    let bool_of = |block: &[&'static str], key| value(block, key) == Some("true");
    // Envoy's own header mutation removes the caller's credential after
    // `ext_authz` has read it, whether or not `ext_proc` runs.
    let strips_authorization = mutation
        .iter()
        .any(|l| l.trim() == "- remove: authorization");
    EnvoyRuntimeConfig {
        version: EnvoyVersion {
            major: 1,
            minor: 40,
            patch: 2,
        },
        ext_authz: ExtAuthzConfig {
            failure_mode_allow: bool_of(&authz, "failure_mode_allow"),
            status_on_error: status_on_error(&authz),
            disabled_route_overrides: config_lines()
                .filter(|l| l.contains("disabled: true"))
                .map(str::to_owned)
                .collect(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: bool_of(&proc, "failure_mode_allow"),
            processing_mode: ProcessingMode {
                request_header_mode: header_mode(&proc, "request_header_mode"),
                request_body_mode: body_mode(&proc, "request_body_mode"),
                request_trailer_mode: header_mode(&proc, "request_trailer_mode"),
                response_header_mode: header_mode(&proc, "response_header_mode"),
                response_body_mode: body_mode(&proc, "response_body_mode"),
                response_trailer_mode: header_mode(&proc, "response_trailer_mode"),
            },
            observability_mode: bool_of(&proc, "observability_mode"),
            allow_mode_override: bool_of(&proc, "allow_mode_override"),
            disable_immediate_response: bool_of(&proc, "disable_immediate_response"),
            status_on_error: status_on_error(&proc),
            mutation_rejection_is_error: bool_of(&proc, "disallow_is_error"),
            processing_request_modifier: value(&proc, "processing_request_modifier").is_some(),
            on_processing_response: value(&proc, "on_processing_response").is_some(),
            message_timeout: value(&proc, "message_timeout").map(duration),
            route_uses_inline_deep_path: false,
            route_uses_hold_mode: false,
            envoy_strips_inbound_authorization: strips_authorization,
            disabled_route_overrides: Vec::new(),
            route_overrides: Vec::new(),
        },
    }
}

#[test]
fn the_example_envoy_configuration_passes_the_conformance_audit() {
    let runtime = runtime_of_yaml();
    let verified = audit_envoy_config(&runtime)
        .unwrap_or_else(|violations| panic!("envoy.yaml is not conformant: {violations:?}"));
    assert_eq!(verified.version().minor, 40);
    // Nothing in the file sets a per-route ext_proc override or disables
    // either filter on a route.
    assert!(!ENVOY_YAML.contains("ExtProcPerRoute"));
    assert!(!ENVOY_YAML.contains("disabled: true"));
    // The handle `ext_authz` returns reaches `ext_proc`, and the route is
    // named to `ext_authz`.
    let proc = filter_block("envoy.filters.http.ext_proc");
    assert!(
        proc.iter()
            .any(|l| l.trim() == "- envoy.filters.http.ext_authz")
    );
    assert!(ENVOY_YAML.contains("tatarus_route: payments-mcp"));
    assert_eq!(
        value(
            &filter_block("envoy.filters.http.ext_authz"),
            "include_peer_certificate"
        ),
        Some("true")
    );
    // The connection manager sets the caller's chain for `ext_authz`, and
    // Envoy's own strip, after `ext_authz`, keeps it from the backend.
    assert_eq!(
        forward_client_cert_of_yaml(),
        ForwardClientCert::SanitizeSet
    );
    assert!(
        filter_block("envoy.filters.http.header_mutation")
            .iter()
            .any(|l| l.trim() == "- remove: x-forwarded-client-cert")
    );
    // Filter order: ext_authz, Envoy's own strip, ext_proc, then the router.
    let order: Vec<usize> = [
        "envoy.filters.http.ext_authz",
        "envoy.filters.http.header_mutation",
        "envoy.filters.http.ext_proc",
        "envoy.filters.http.router",
    ]
    .iter()
    .map(|name| ENVOY_YAML.find(&format!("- name: {name}")).unwrap())
    .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
}

#[test]
fn the_declared_configuration_is_the_shipped_one_and_parses() {
    let config = GatewayConfig::parse(GATEWAY_JSON.as_bytes()).unwrap();
    assert_eq!(
        config.envoy.runtime,
        runtime_of_yaml(),
        "gateway.json declares envoy.yaml"
    );
    assert_eq!(
        config.envoy.forward_client_cert_details,
        forward_client_cert_of_yaml(),
        "gateway.json declares what envoy.yaml does with x-forwarded-client-cert"
    );
    audit_envoy_config(&config.envoy.runtime).unwrap();
    audit_stream_settings(&config.envoy.stream_settings()).unwrap();
    // The gateway's decision deadline sits below Envoy's message timeout,
    // so Envoy never times out a decision the gateway would still make.
    let timeout = config.envoy.runtime.ext_proc.message_timeout.unwrap();
    assert!(Duration::from_millis(config.limits.decision_deadline_ms) < timeout);
}

#[test]
fn an_unknown_member_or_a_bad_value_is_a_fixed_startup_error() {
    let mut value: serde_json::Value = serde_json::from_str(GATEWAY_JSON).unwrap();
    value["tls"]["certificate_chian"] = serde_json::json!("/typo.pem");
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        GatewayConfig::parse(&bytes).unwrap_err(),
        StartupError::Config
    );

    let mut value: serde_json::Value = serde_json::from_str(GATEWAY_JSON).unwrap();
    value["limits"]["max_handels"] = serde_json::json!(1);
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        GatewayConfig::parse(&bytes).unwrap_err(),
        StartupError::Config
    );

    // Only the two modes that never pass a caller's header on can be
    // declared, and one must be.
    for mode in [
        "forward_only",
        "append_forward",
        "always_forward_only",
        "SANITIZE_SET",
    ] {
        let mut value: serde_json::Value = serde_json::from_str(GATEWAY_JSON).unwrap();
        value["envoy"]["forward_client_cert_details"] = serde_json::json!(mode);
        let bytes = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            GatewayConfig::parse(&bytes).unwrap_err(),
            StartupError::Config,
            "{mode}"
        );
    }
    let mut value: serde_json::Value = serde_json::from_str(GATEWAY_JSON).unwrap();
    value["envoy"]
        .as_object_mut()
        .unwrap()
        .remove("forward_client_cert_details");
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        GatewayConfig::parse(&bytes).unwrap_err(),
        StartupError::Config
    );

    assert_eq!(
        GatewayConfig::parse(b"{}").unwrap_err(),
        StartupError::Config
    );
    // The messages name the part, never a path or a value.
    for error in [
        StartupError::Config,
        StartupError::PolicyBundle,
        StartupError::Wal,
    ] {
        let text = error.to_string();
        assert!(!text.contains('/') && !text.contains("spiffe"), "{text}");
    }
}
