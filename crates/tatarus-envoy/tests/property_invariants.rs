//! Property-based security invariants for `tatarus-envoy` (`MODE-074`, `MODE-077..088`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{ResourceUri, Sha256Digest};
use tatarus_envoy::{
    EnvoyRuntimeConfig, EnvoyVersion, ExchangedCredential, ExtAuthzConfig, ExtProcBodyMode,
    ExtProcConfig, ExtProcHeaderMode, ExtProcTrailerMode, HeaderMutation, StreamSettings,
    audit_envoy_config, audit_stream_settings, required_route_deadline,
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
            disabled_route_overrides: Vec::new(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: false,
            request_header_mode: ExtProcHeaderMode::Send,
            body_mode: ExtProcBodyMode::Buffered,
            response_header_mode: ExtProcHeaderMode::Send,
            response_body_mode: ExtProcBodyMode::Buffered,
            response_trailer_mode: ExtProcTrailerMode::Skip,
            observability_mode: false,
            allow_mode_override,
            message_timeout: Some(Duration::from_millis(timeout_ms)),
            route_uses_inline_deep_path: inline_deep_path,
            route_uses_hold_mode: hold_mode,
            envoy_strips_inbound_authorization: true,
            disabled_route_overrides: Vec::new(),
            processing_mode_override_routes: Vec::new(),
        },
    }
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
    fn buffered_timeout_must_exceed_or_equal_inspection_deadline(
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
        body_mode_idx in 0u8..6,
        resp_body_mode_idx in 0u8..6,
        observability_mode in any::<bool>(),
        allow_mode_override in any::<bool>(),
        failure_mode_allow in any::<bool>(),
        timeout_ms in prop::option::of(0u64..4_500),
        inline_deep_path in any::<bool>(),
        hold_mode in any::<bool>(),
        inbound_authorization_stripped in any::<bool>(),
        route_bypass_detected in any::<bool>(),
        processing_mode_override_detected in any::<bool>(),
        protocol_config_verified in any::<bool>(),
    ) {
        let map_mode = |idx: u8| match idx {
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
        };
        let body_mode = map_mode(body_mode_idx);
        let response_body_mode = map_mode(resp_body_mode_idx);
        let settings = StreamSettings {
            request_header_mode: ExtProcHeaderMode::Send,
            body_mode,
            response_header_mode: ExtProcHeaderMode::Send,
            response_body_mode,
            response_trailer_mode: ExtProcTrailerMode::Send,
            observability_mode,
            allow_mode_override,
            failure_mode_allow,
            message_timeout: timeout_ms.map(Duration::from_millis),
            route_uses_inline_deep_path: inline_deep_path,
            route_uses_hold_mode: hold_mode,
            inbound_authorization_stripped,
            route_bypass_detected,
            processing_mode_override_detected,
            protocol_config_verified,
        };

        let timeout_ok = (body_mode.uses_full_duplex_stream()
            && response_body_mode.uses_full_duplex_stream())
            || timeout_ms.is_some_and(|ms| {
                Duration::from_millis(ms) > required_route_deadline(inline_deep_path, hold_mode)
            });
        let expected_ok = body_mode.is_permitted()
            && response_body_mode.is_permitted()
            && !observability_mode
            && !allow_mode_override
            && !failure_mode_allow
            && timeout_ok
            && inbound_authorization_stripped
            && !route_bypass_detected
            && !processing_mode_override_detected
            && protocol_config_verified;

        prop_assert_eq!(audit_stream_settings(&settings).is_ok(), expected_ok);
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
