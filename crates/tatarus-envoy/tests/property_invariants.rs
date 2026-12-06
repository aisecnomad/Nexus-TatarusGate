//! Property-based security invariants for `tatarus-envoy` (`MODE-074`, `MODE-077..088`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_envoy::{
    EnvoyRuntimeConfig, EnvoyVersion, ExchangedCredential, ExtAuthzConfig, ExtProcBodyMode,
    ExtProcConfig, HeaderMutation, StreamSettings, audit_envoy_config, audit_stream_settings,
    required_inspection_deadline,
};

fn valid_config(
    version: EnvoyVersion,
    timeout_ms: u64,
    inline_deep_path: bool,
) -> EnvoyRuntimeConfig {
    EnvoyRuntimeConfig {
        version,
        ext_authz: ExtAuthzConfig {
            failure_mode_allow: false,
            disabled_route_overrides: Vec::new(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: false,
            body_mode: ExtProcBodyMode::Buffered,
            observability_mode: false,
            message_timeout: Some(Duration::from_millis(timeout_ms)),
            route_uses_inline_deep_path: inline_deep_path,
            envoy_strips_inbound_authorization: true,
            disabled_route_overrides: Vec::new(),
        },
    }
}

proptest! {
    #[test]
    fn envoy_version_floor_is_strictly_1_40(
        major in 0u16..4,
        minor in 0u16..80,
        patch in 0u16..20,
    ) {
        let ver = EnvoyVersion { major, minor, patch };
        let cfg = valid_config(ver, 500, false);
        let expected_ok = major > 1 || (major == 1 && minor >= 40);
        prop_assert_eq!(ver.is_supported(), expected_ok);
        prop_assert_eq!(audit_envoy_config(&cfg).is_ok(), expected_ok);
    }

    #[test]
    fn buffered_timeout_must_exceed_or_equal_inspection_deadline(
        timeout_ms in 0u64..3_000,
        inline_deep_path in any::<bool>(),
    ) {
        let ver = EnvoyVersion { major: 1, minor: 40, patch: 0 };
        let cfg = valid_config(ver, timeout_ms, inline_deep_path);
        let deadline = required_inspection_deadline(inline_deep_path);
        let expected_ok = Duration::from_millis(timeout_ms) >= deadline;
        prop_assert_eq!(audit_envoy_config(&cfg).is_ok(), expected_ok);
    }

    #[test]
    fn credential_rejects_control_or_whitespace_and_never_leaks_in_debug(
        token in "[\\x00-\\x7F]{0,64}",
    ) {
        let has_forbidden = token.is_empty() || token.bytes().any(|b| b <= 0x20 || b == 0x7F);
        match ExchangedCredential::bearer(&token) {
            Ok(cred) => {
                prop_assert!(!has_forbidden);
                // Debug representation must never echo the bearer token when long enough to be distinctive.
                let cred_dbg = format!("{cred:?}");
                prop_assert_eq!(cred_dbg, "ExchangedCredential(redacted)");

                let mut hm = HeaderMutation::strip_untrusted();
                hm.set_authorization(&cred);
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
        observability_mode in any::<bool>(),
        failure_mode_allow in any::<bool>(),
        timeout_ms in prop::option::of(0u64..2_000),
        inline_deep_path in any::<bool>(),
        inbound_authorization_stripped in any::<bool>(),
        route_bypass_detected in any::<bool>(),
    ) {
        let body_mode = match body_mode_idx {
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
        let settings = StreamSettings {
            body_mode,
            observability_mode,
            failure_mode_allow,
            message_timeout: timeout_ms.map(Duration::from_millis),
            route_uses_inline_deep_path: inline_deep_path,
            inbound_authorization_stripped,
            route_bypass_detected,
        };

        let timeout_ok = body_mode.uses_full_duplex_stream()
            || timeout_ms.is_some_and(|ms| {
                Duration::from_millis(ms) >= required_inspection_deadline(inline_deep_path)
            });
        let expected_ok = body_mode.is_permitted()
            && !observability_mode
            && !failure_mode_allow
            && timeout_ok
            && inbound_authorization_stripped
            && !route_bypass_detected;

        prop_assert_eq!(audit_stream_settings(&settings).is_ok(), expected_ok);
    }
}
