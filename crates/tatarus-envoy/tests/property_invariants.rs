//! Property-based security invariants for `tatarus-envoy` (`MODE-074`, `MODE-077..088`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{ResourceUri, Sha256Digest};
use tatarus_envoy::config::{
    ConfigViolation, ExtProcHeaderMode, ExtProcRouteOverride, ProcessingMode,
};
use tatarus_envoy::{
    EnvoyRuntimeConfig, EnvoyVersion, ExchangedCredential, ExtAuthzConfig, ExtProcBodyMode,
    ExtProcConfig, HeaderMutation, StreamSettings, audit_envoy_config, audit_stream_settings,
    required_route_deadline,
};

fn valid_config(
    version: EnvoyVersion,
    timeout_ms: u64,
    inline_deep_path: bool,
    hold_mode: bool,
    allow_mode_override: bool,
) -> EnvoyRuntimeConfig {
    EnvoyRuntimeConfig {
        version,
        ext_authz: ExtAuthzConfig {
            failure_mode_allow: false,
            status_on_error: Some(503),
            disabled_route_overrides: Vec::new(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: false,
            processing_mode: ProcessingMode::buffered(),
            observability_mode: false,
            allow_mode_override,
            disable_immediate_response: false,
            status_on_error: Some(503),
            mutation_rejection_is_error: true,
            processing_request_modifier: false,
            on_processing_response: false,
            message_timeout: Some(Duration::from_millis(timeout_ms)),
            route_uses_inline_deep_path: inline_deep_path,
            route_uses_hold_mode: hold_mode,
            envoy_strips_inbound_authorization: true,
            disabled_route_overrides: Vec::new(),
            route_overrides: Vec::new(),
        },
    }
}

fn body_mode(idx: u8) -> ExtProcBodyMode {
    match idx {
        0 => ExtProcBodyMode::Buffered,
        1 => ExtProcBodyMode::FullDuplexStreamed {
            server_holds_body_until_checked: true,
        },
        2 => ExtProcBodyMode::FullDuplexStreamed {
            server_holds_body_until_checked: false,
        },
        3 => ExtProcBodyMode::Streamed,
        4 => ExtProcBodyMode::BufferedPartial,
        _ => ExtProcBodyMode::None,
    }
}

fn header_mode(idx: u8) -> ExtProcHeaderMode {
    match idx {
        0 => ExtProcHeaderMode::Send,
        1 => ExtProcHeaderMode::Default,
        _ => ExtProcHeaderMode::Skip,
    }
}

/// Envoy's own reading of a mode, written out independently of the crate:
/// headers are sent unless `SKIP`, trailers only when `SEND`.
fn header_sent(mode: ExtProcHeaderMode) -> bool {
    mode != ExtProcHeaderMode::Skip
}

fn trailer_sent(mode: ExtProcHeaderMode) -> bool {
    mode == ExtProcHeaderMode::Send
}

fn body_checked(mode: ExtProcBodyMode) -> bool {
    mode == ExtProcBodyMode::Buffered || body_held_full_duplex(mode)
}

fn body_held_full_duplex(mode: ExtProcBodyMode) -> bool {
    mode == ExtProcBodyMode::FullDuplexStreamed {
        server_holds_body_until_checked: true,
    }
}

fn processing_mode(idx: [u8; 6]) -> ProcessingMode {
    let [rq_h, rq_b, rq_t, rs_h, rs_b, rs_t] = idx;
    ProcessingMode {
        request_header_mode: header_mode(rq_h),
        request_body_mode: body_mode(rq_b),
        request_trailer_mode: header_mode(rq_t),
        response_header_mode: header_mode(rs_h),
        response_body_mode: body_mode(rs_b),
        response_trailer_mode: header_mode(rs_t),
    }
}

/// Whether every part of both messages reaches the processing server
/// (`MODE-076`, `MODE-081`; trailers per `ProcessingMode`'s documented choice).
fn every_part_processed(mode: &ProcessingMode) -> bool {
    header_sent(mode.request_header_mode)
        && body_checked(mode.request_body_mode)
        && trailer_sent(mode.request_trailer_mode)
        && header_sent(mode.response_header_mode)
        && body_checked(mode.response_body_mode)
        && trailer_sent(mode.response_trailer_mode)
}

fn mode_indices() -> impl Strategy<Value = [u8; 6]> {
    [0u8..3, 0u8..6, 0u8..3, 0u8..3, 0u8..6, 0u8..3]
}

fn sample_aud() -> ResourceUri {
    ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap()
}

fn sample_cnf() -> Sha256Digest {
    Sha256Digest::from_bytes([0xCC; 32])
}

proptest! {
    #[test]
    fn envoy_version_floor_is_strictly_1_40(
        major in 0u16..4,
        minor in 0u16..80,
        patch in 0u16..20,
    ) {
        let ver = EnvoyVersion { major, minor, patch };
        let cfg = valid_config(ver, 1_000, false, false, false);
        let expected_ok = major > 1 || (major == 1 && minor >= 40);
        prop_assert_eq!(ver.is_supported(), expected_ok);
        prop_assert_eq!(audit_envoy_config(&cfg).is_ok(), expected_ok);
    }

    #[test]
    fn buffered_timeout_must_exceed_inspection_deadline(
        timeout_ms in 0u64..4_500,
        inline_deep_path in any::<bool>(),
        hold_mode in any::<bool>(),
        allow_mode_override in any::<bool>(),
    ) {
        let ver = EnvoyVersion { major: 1, minor: 40, patch: 0 };
        let cfg = valid_config(ver, timeout_ms, inline_deep_path, hold_mode, allow_mode_override);
        let deadline = required_route_deadline(inline_deep_path, hold_mode);
        let expected_ok = !allow_mode_override && Duration::from_millis(timeout_ms) > deadline;
        prop_assert_eq!(audit_envoy_config(&cfg).is_ok(), expected_ok);
    }

    #[test]
    fn credential_rejects_control_or_whitespace_and_never_leaks_in_debug(
        token in "[\\x00-\\xFF]{0,64}",
    ) {
        let has_forbidden = token.is_empty() || token.bytes().any(|b| b <= 0x20 || b >= 0x7F);
        match ExchangedCredential::bound(&token, sample_aud(), None, sample_cnf()) {
            Ok(cred) => {
                prop_assert!(!has_forbidden);
                // Debug representation must never echo the bearer token when long enough to be distinctive.
                let cred_dbg = format!("{cred:?}");
                prop_assert_eq!(cred_dbg, "ExchangedCredential(redacted)");

                let mut hm = HeaderMutation::strip_untrusted();
                hm.set_authorization(&cred);
                prop_assert!(!hm.remove_headers.iter().any(|h| h.eq_ignore_ascii_case("authorization")));
                let hm_dbg = format!("{hm:?}");
                prop_assert!(hm_dbg.contains("<redacted>"));
                if token.len() >= 12 {
                    prop_assert!(!hm_dbg.contains(&token));
                }
            }
            Err(_) => {
                prop_assert!(has_forbidden);
            }
        }
    }

    #[test]
    fn stream_audit_fails_closed_on_any_misconfiguration(
        mode_idx in mode_indices(),
        observability_mode in any::<bool>(),
        allow_mode_override in any::<bool>(),
        failure_mode_allow in any::<bool>(),
        timeout_ms in prop::option::of(0u64..4_500),
        inline_deep_path in any::<bool>(),
        hold_mode in any::<bool>(),
        inbound_authorization_stripped in any::<bool>(),
        route_bypass_detected in any::<bool>(),
    ) {
        let mode = processing_mode(mode_idx);
        let settings = StreamSettings {
            processing_mode: mode,
            observability_mode,
            allow_mode_override,
            failure_mode_allow,
            message_timeout: timeout_ms.map(Duration::from_millis),
            route_uses_inline_deep_path: inline_deep_path,
            route_uses_hold_mode: hold_mode,
            inbound_authorization_stripped,
            route_bypass_detected,
        };

        let timeout_ok = (body_held_full_duplex(mode.request_body_mode)
            && body_held_full_duplex(mode.response_body_mode))
            || timeout_ms.is_some_and(|ms| {
                Duration::from_millis(ms) > required_route_deadline(inline_deep_path, hold_mode)
            });
        let expected_ok = every_part_processed(&mode)
            && !observability_mode
            && !allow_mode_override
            && !failure_mode_allow
            && timeout_ok
            && inbound_authorization_stripped
            && !route_bypass_detected;

        let audited = audit_stream_settings(&settings);
        prop_assert_eq!(audited.is_ok(), expected_ok);
        let response_flagged = audited.as_ref().err().is_some_and(|errs| {
            errs.iter()
                .any(|e| matches!(e, ConfigViolation::ResponseNotProcessed { .. }))
        });
        let response_processed = header_sent(mode.response_header_mode)
            && body_checked(mode.response_body_mode)
            && trailer_sent(mode.response_trailer_mode);
        prop_assert_eq!(response_flagged, !response_processed);
    }

    /// A per-route `processing_mode` override is refused exactly when the same
    /// mode would be refused at filter level, and the refusal names the route
    /// (`MODE-083`, `MODE-085`).
    #[test]
    fn route_override_is_refused_exactly_when_its_mode_is_not_governed(
        mode_idx in mode_indices(),
        override_fails_open in prop::option::of(any::<bool>()),
    ) {
        let ver = EnvoyVersion { major: 1, minor: 40, patch: 0 };
        let mut cfg = valid_config(ver, 4_000, true, false, false);
        let mode = processing_mode(mode_idx);
        cfg.ext_proc.route_overrides.push(ExtProcRouteOverride {
            route: "tools".to_owned(),
            processing_mode: Some(mode),
            failure_mode_allow: override_fails_open,
            grpc_service_overridden: false,
            processing_request_modifier: false,
                async_mode: None,
        });
        let expected_ok = every_part_processed(&mode) && override_fails_open != Some(true);
        let audited = audit_envoy_config(&cfg);
        prop_assert_eq!(audited.is_ok(), expected_ok);
        if let Err(errs) = audited {
            for e in errs {
                let names_route = matches!(
                    &e,
                    ConfigViolation::ExtProcOverrideWeakensRoute { route, .. } if route == "tools"
                );
                prop_assert!(names_route, "violation not attributed to the route: {e:?}");
            }
        }
    }

    #[test]
    fn untrusted_headers_prefixes_and_underscore_variants_are_always_stripped(
        suffix in "[a-z0-9_-]{1,16}",
        use_underscores in any::<bool>(),
        upper_case in any::<bool>(),
    ) {
        let candidates = [
            format!("x-tatarus-{suffix}"),
            format!("x-forwarded-{suffix}"),
            format!("x-envoy-{suffix}"),
            format!("mcp-param-{suffix}"),
            "authoriza_tion".to_owned(),
            "proxy_authorization".to_owned(),
            "x_client_cert".to_owned(),
            "x_real_ip".to_owned(),
        ];
        let transformed: Vec<String> = candidates
            .iter()
            .map(|h| {
                let sep = if use_underscores { h.replace('-', "_") } else { h.clone() };
                if upper_case { sep.to_ascii_uppercase() } else { sep }
            })
            .collect();

        let mut hm = HeaderMutation::strip_untrusted();
        hm.strip_untrusted_prefixes(&transformed);
        let cred = ExchangedCredential::bound("fresh-gate7-tok", sample_aud(), None, sample_cnf()).unwrap();
        hm.set_authorization(&cred);

        for raw in &transformed {
            let lower = raw.to_ascii_lowercase();
            if lower != "authorization" {
                prop_assert!(
                    hm.remove_headers.contains(&lower),
                    "expected untrusted header `{lower}` to be stripped"
                );
            }
        }
        prop_assert!(!hm.set_header("Authoriza_tion", "Bearer smuggled"));
        prop_assert!(!hm.set_header("Proxy_Authorization", "Basic smuggled"));
    }
}
