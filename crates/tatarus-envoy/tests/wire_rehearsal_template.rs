//! The stock-Envoy wire rehearsal template is not a governed-route
//! configuration, and the conformance audit says so (`MODE-076`, `MODE-081`,
//! `MODE-085`, CC-SWARM-004).
//!
//! `examples/envoy-baseline/envoy.yaml.tmpl` rehearses only the request path
//! against stock Envoy. Its `ext_proc` filter skips the response and the
//! trailers, and its `ext_authz` filter keeps Envoy's default error status.
//! This test reads the processing mode the template actually ships, runs it
//! through [`audit_envoy_config`], and checks that the audit refuses it and
//! that the template is labelled as not governed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_envoy::config::{
    ConfigViolation, ExtProcHeaderMode, ExtProcRouteOverride, ProcessingMode,
};
use tatarus_envoy::{
    EnvoyRuntimeConfig, EnvoyVersion, ExtAuthzConfig, ExtProcBodyMode, ExtProcConfig,
    audit_envoy_config,
};

const TEMPLATE: &str = include_str!("../../../examples/envoy-baseline/envoy.yaml.tmpl");

/// The template's configuration lines, without YAML comments.
fn config_lines() -> impl Iterator<Item = &'static str> {
    TEMPLATE
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
}

/// Whether some configuration line (not a comment) contains `setting`.
fn sets(setting: &str) -> bool {
    config_lines().any(|l| l.contains(setting))
}

fn indent(line: &str) -> usize {
    line.len().saturating_sub(line.trim_start().len())
}

/// The value of `key:` inside the template's `processing_mode:` block, if set.
fn processing_mode_value(key: &str) -> Option<&'static str> {
    let mut lines = config_lines();
    let block_indent = lines
        .by_ref()
        .find(|l| l.trim() == "processing_mode:")
        .map(indent)
        .expect("template has an ext_proc processing_mode block");
    lines
        .take_while(|l| indent(l) > block_indent)
        .filter_map(|l| l.trim().split_once(':'))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim())
}

/// Envoy's `HeaderSendMode`; an absent field is `DEFAULT`.
fn header_mode(key: &str) -> ExtProcHeaderMode {
    match processing_mode_value(key) {
        None | Some("DEFAULT") => ExtProcHeaderMode::Default,
        Some("SEND") => ExtProcHeaderMode::Send,
        Some("SKIP") => ExtProcHeaderMode::Skip,
        Some(other) => panic!("unknown {key} {other}"),
    }
}

/// Envoy's `BodySendMode`; an absent field is `NONE`. The rehearsal has no
/// processing server that holds a full-duplex body, so `FULL_DUPLEX_STREAMED`
/// is read as not held.
fn body_mode(key: &str) -> ExtProcBodyMode {
    match processing_mode_value(key) {
        None | Some("NONE") => ExtProcBodyMode::None,
        Some("BUFFERED") => ExtProcBodyMode::Buffered,
        Some("STREAMED") => ExtProcBodyMode::Streamed,
        Some("BUFFERED_PARTIAL") => ExtProcBodyMode::BufferedPartial,
        Some("FULL_DUPLEX_STREAMED") => ExtProcBodyMode::FullDuplexStreamed {
            server_holds_body_until_checked: false,
        },
        Some(other) => panic!("unknown {key} {other}"),
    }
}

fn template_processing_mode() -> ProcessingMode {
    ProcessingMode {
        request_header_mode: header_mode("request_header_mode"),
        request_body_mode: body_mode("request_body_mode"),
        request_trailer_mode: header_mode("request_trailer_mode"),
        response_header_mode: header_mode("response_header_mode"),
        response_body_mode: body_mode("response_body_mode"),
        response_trailer_mode: header_mode("response_trailer_mode"),
    }
}

/// Every other setting as the template has it, or as a governed route
/// needs it where the template has nothing to say.
fn template_config(processing_mode: ProcessingMode) -> EnvoyRuntimeConfig {
    assert!(sets("failure_mode_allow: false"));
    assert!(sets("observability_mode: false"));
    assert!(sets("allow_mode_override: false"));
    assert!(sets("message_timeout: 2s"));
    assert!(sets("- remove: authorization"));
    EnvoyRuntimeConfig {
        version: EnvoyVersion {
            major: 1,
            minor: 40,
            patch: 2,
        },
        ext_authz: ExtAuthzConfig {
            failure_mode_allow: false,
            status_on_error: sets("status_on_error:").then_some(503),
            disabled_route_overrides: Vec::new(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: false,
            processing_mode,
            observability_mode: false,
            allow_mode_override: false,
            disable_immediate_response: false,
            // The template sets no ext_proc status_on_error: Envoy's 500.
            status_on_error: None,
            mutation_rejection_is_error: sets("disallow_is_error: true"),
            processing_request_modifier: false,
            on_processing_response: false,
            message_timeout: Some(Duration::from_secs(2)),
            route_uses_inline_deep_path: true,
            route_uses_hold_mode: false,
            envoy_strips_inbound_authorization: true,
            disabled_route_overrides: Vec::new(),
            route_overrides: Vec::new(),
        },
    }
}

#[test]
fn wire_rehearsal_template_skips_the_response_and_the_audit_refuses_it() {
    let mode = template_processing_mode();
    assert_eq!(mode.request_header_mode, ExtProcHeaderMode::Send);
    assert_eq!(mode.request_body_mode, ExtProcBodyMode::Buffered);

    let errs = audit_envoy_config(&template_config(mode)).unwrap_err();
    assert!(
        errs.contains(&ConfigViolation::ResponseNotProcessed {
            header_mode: mode.response_header_mode,
            body_mode: mode.response_body_mode,
            trailer_mode: mode.response_trailer_mode,
        }),
        "the template skips the response, so the audit must name it: {errs:?}"
    );
    assert!(errs.contains(&ConfigViolation::ExtAuthzErrorStatusNot503 { status: 403 }));
    assert!(errs.contains(&ConfigViolation::ExtProcErrorStatusNot503 { status: 500 }));
    assert!(errs.contains(&ConfigViolation::ExtProcMutationRejectionSilent));

    // The same mode carried by a per-route override is refused on that route.
    let mut routed = template_config(ProcessingMode::buffered());
    routed.ext_authz.status_on_error = Some(503);
    routed.ext_proc.status_on_error = Some(503);
    routed.ext_proc.mutation_rejection_is_error = true;
    routed.ext_proc.route_overrides.push(ExtProcRouteOverride {
        route: "one_local_route".to_owned(),
        processing_mode: Some(mode),
        failure_mode_allow: None,
        grpc_service_overridden: false,
        processing_request_modifier: false,
        async_mode: None,
    });
    let errs = audit_envoy_config(&routed).unwrap_err();
    assert!(errs.iter().all(|e| matches!(
        e,
        ConfigViolation::ExtProcOverrideWeakensRoute { route, .. } if route == "one_local_route"
    )));
    assert!(errs.iter().any(|e| matches!(
        e,
        ConfigViolation::ExtProcOverrideWeakensRoute { violation, .. }
            if matches!(**violation, ConfigViolation::ResponseNotProcessed { .. })
    )));
}

#[test]
fn wire_rehearsal_template_says_it_is_not_a_governed_route_configuration() {
    // While the audit refuses the template's processing mode, the template
    // must say so, so nobody copies it as a governed-route configuration.
    if audit_envoy_config(&template_config(template_processing_mode())).is_err() {
        assert!(
            TEMPLATE.contains("NOT a governed-route configuration"),
            "envoy.yaml.tmpl must carry the not-governed label while the audit refuses it"
        );
    }
}
