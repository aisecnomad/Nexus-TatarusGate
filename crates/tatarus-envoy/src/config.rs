//! Envoy 1.40+ filter and route configuration conformance checks (`MODE-074`, `MODE-077..085`, `MODE-087`, `MODE-088`).
//!
//! Unmodified Envoy only enforces Nexus TatarusGate's security invariants when
//! both `ext_authz` and `ext_proc` are configured to fail closed, with
//! non-bypassable route bindings, `allow_mode_override = false`, valid body
//! buffering, timeouts strictly greater than all applicable inspection and
//! exchange deadlines, and Envoy-native stripping of inbound `Authorization`.
//! [`audit_envoy_config`] checks a live Envoy configuration snapshot and
//! returns every violation (`MODE-085`); [`audit_stream_settings`] checks the
//! per-stream settings presented to `ext_proc` before any credential is
//! injected (`MODE-084`).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum supported unmodified Envoy major version (`MODE-074`).
pub const MIN_ENVOY_MAJOR: u16 = 1;

/// Minimum supported unmodified Envoy minor version (`MODE-074`).
pub const MIN_ENVOY_MINOR: u16 = 40;

/// Deterministic Engine policy & schema evaluation deadline: 20 ms.
pub const ENGINE_DEADLINE: Duration = Duration::from_millis(20);

/// Fast-path inspection deadline (`MODE-077`): 250 ms.
pub const FAST_PATH_DEADLINE: Duration = Duration::from_millis(250);

/// Gate 7 Token Service exchange deadline (`MODE-086`): 250 ms.
pub const TOKEN_EXCHANGE_DEADLINE: Duration = Duration::from_millis(250);

/// Inline deep-path inspection deadline (`MODE-078`): 1,000 ms.
pub const INLINE_DEEP_PATH_DEADLINE: Duration = Duration::from_millis(1_000);

/// Hold-mode deep-path inspection deadline: 2,000 ms.
pub const HOLD_DEADLINE: Duration = Duration::from_millis(2_000);

/// Envoy's built-in `ext_proc` default per-message timeout (`MODE-079`): 200 ms,
/// which is shorter than the fast-path deadline and must never be inherited.
pub const ENVOY_DEFAULT_MESSAGE_TIMEOUT: Duration = Duration::from_millis(200);

/// Unmodified Envoy version (`major.minor.patch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvoyVersion {
    /// Major version number.
    pub major: u16,
    /// Minor version number.
    pub minor: u16,
    /// Patch version number.
    pub patch: u16,
}

impl EnvoyVersion {
    /// Whether this version meets `MODE-074` (Envoy 1.40 or later).
    #[must_use]
    pub const fn is_supported(self) -> bool {
        self.major > MIN_ENVOY_MAJOR
            || (self.major == MIN_ENVOY_MAJOR && self.minor >= MIN_ENVOY_MINOR)
    }
}

/// Body-processing mode configured on Envoy's `ext_proc` filter (`MODE-081`, `MODE-082`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtProcBodyMode {
    /// Full body buffered before forwarding (`MODE-081`, preferred).
    Buffered,
    /// Full-duplex streaming mode, allowed ONLY when the processing server
    /// holds the body until checked (`MODE-081`).
    FullDuplexStreamed {
        /// Whether the processing server buffers/holds the body before
        /// releasing bytes downstream.
        server_holds_body_until_checked: bool,
    },
    /// Forbidden plain streamed mode (`MODE-082`).
    Streamed,
    /// Forbidden buffered-partial mode (`MODE-082`).
    BufferedPartial,
    /// Forbidden no-body mode (cannot mediate MCP/LLM bodies).
    None,
}

impl ExtProcBodyMode {
    /// Whether this body mode is permitted on a governed route (`MODE-081`, `MODE-082`).
    #[must_use]
    pub const fn is_permitted(self) -> bool {
        matches!(
            self,
            Self::Buffered
                | Self::FullDuplexStreamed {
                    server_holds_body_until_checked: true
                }
        )
    }

    /// Whether this body mode uses held full-duplex streaming (`MODE-079`).
    #[must_use]
    pub const fn uses_full_duplex_stream(self) -> bool {
        matches!(
            self,
            Self::FullDuplexStreamed {
                server_holds_body_until_checked: true
            }
        )
    }
}

/// Header-processing mode configured on Envoy's `ext_proc` filter (`MODE-081`, `CC-SWARM-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtProcHeaderMode {
    /// Headers are sent to `ext_proc` (required for both request and response directions).
    Send,
    /// Headers are skipped (forbidden on governed routes; bypasses header mutation or Gate 8).
    Skip,
}

/// Trailer-processing mode configured on Envoy's `ext_proc` filter (`MODE-081`, `CC-SWARM-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtProcTrailerMode {
    /// Trailers are sent to `ext_proc` (required in full-duplex streamed response mode).
    Send,
    /// Trailers are skipped.
    Skip,
}

/// Configuration of Envoy's `ext_authz` HTTP filter on a governed route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtAuthzConfig {
    /// Must be `false` so unreachable/slow/erroring `ext_authz` fails closed
    /// (`MODE-080`).
    pub failure_mode_allow: bool,
    /// Any route or virtual-host names carrying a per-route override that
    /// disables `ext_authz` (must be empty per `MODE-083`).
    pub disabled_route_overrides: Vec<String>,
}

/// Configuration of Envoy's `ext_proc` HTTP filter on a governed route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtProcConfig {
    /// Must be `false` so unreachable/slow/erroring `ext_proc` fails closed
    /// (`MODE-080`).
    pub failure_mode_allow: bool,
    /// Request header processing mode (must be [`ExtProcHeaderMode::Send`] — `CC-SWARM-004`).
    pub request_header_mode: ExtProcHeaderMode,
    /// Request body processing mode (`MODE-081`, `MODE-082`).
    pub body_mode: ExtProcBodyMode,
    /// Response header processing mode (must be [`ExtProcHeaderMode::Send`] so Gate 8 runs — `CC-SWARM-004`).
    pub response_header_mode: ExtProcHeaderMode,
    /// Response body processing mode (must be permitted so Gate 8 mediates tool/model outputs — `CC-SWARM-004`).
    pub response_body_mode: ExtProcBodyMode,
    /// Response trailer processing mode (must be [`ExtProcTrailerMode::Send`] in full-duplex mode — `CC-SWARM-004`).
    pub response_trailer_mode: ExtProcTrailerMode,
    /// Must be `false`: observability mode never enforces (`MODE-082`).
    pub observability_mode: bool,
    /// Must be `false`: `ext_proc` processing mode must not be dynamically
    /// downgraded per message (`MODE-081`, `MODE-082`).
    pub allow_mode_override: bool,
    /// Explicit per-message timeout; `None` means Envoy's 200 ms default was
    /// inherited (`MODE-079`).
    pub message_timeout: Option<Duration>,
    /// Whether the route can wait on inline deep-path inspection (1,000 ms) in
    /// addition to Engine (20 ms), fast-path (250 ms), and Gate 7 exchange
    /// (250 ms) (`MODE-077..079`).
    pub route_uses_inline_deep_path: bool,
    /// Whether the route can wait on hold-mode deep-path inspection (2,000 ms).
    pub route_uses_hold_mode: bool,
    /// Whether Envoy's own route/filter configuration strips the caller's
    /// inbound `Authorization` header unconditionally, independent of
    /// `ext_proc` running (`MODE-087`, `MODE-088`).
    pub envoy_strips_inbound_authorization: bool,
    /// Any route or virtual-host names carrying a per-route override that
    /// disables `ext_proc` (must be empty per `MODE-083`).
    pub disabled_route_overrides: Vec<String>,
    /// Any route or virtual-host names carrying an `ExtProcPerRoute.overrides.processing_mode`
    /// override (must be empty per `MODE-083`, `CC-SWARM-004`).
    pub processing_mode_override_routes: Vec<String>,
}

/// Snapshot of an unmodified Envoy instance's running configuration for
/// conformance verification (`MODE-085`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvoyRuntimeConfig {
    /// Running Envoy version (`MODE-074`).
    pub version: EnvoyVersion,
    /// `ext_authz` filter configuration.
    pub ext_authz: ExtAuthzConfig,
    /// `ext_proc` filter configuration.
    pub ext_proc: ExtProcConfig,
}

/// Per-stream settings observed by the `ext_proc` server when a stream opens
/// (`MODE-084`, `CC-SWARM-004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamSettings {
    /// Effective request header mode on this stream (must be `Send`).
    pub request_header_mode: ExtProcHeaderMode,
    /// Effective request body mode on this stream.
    pub body_mode: ExtProcBodyMode,
    /// Effective response header mode on this stream (must be `Send`).
    pub response_header_mode: ExtProcHeaderMode,
    /// Effective response body mode on this stream (must be permitted).
    pub response_body_mode: ExtProcBodyMode,
    /// Effective response trailer mode on this stream (must be `Send` in full-duplex mode).
    pub response_trailer_mode: ExtProcTrailerMode,
    /// Whether Envoy opened the stream in observability mode.
    pub observability_mode: bool,
    /// Whether `allow_mode_override` is enabled on this stream (must be `false`).
    pub allow_mode_override: bool,
    /// Whether `failure_mode_allow` is enabled on this stream.
    pub failure_mode_allow: bool,
    /// Effective per-message timeout (`None` if inherited 200 ms default).
    pub message_timeout: Option<Duration>,
    /// Whether this route waits on inline deep-path inspection.
    pub route_uses_inline_deep_path: bool,
    /// Whether this route waits on hold-mode inspection.
    pub route_uses_hold_mode: bool,
    /// Whether Envoy stripped the caller's inbound `Authorization` header
    /// before forwarding (`MODE-087`, `MODE-088`).
    pub inbound_authorization_stripped: bool,
    /// Whether a per-route bypass override was detected on this route
    /// (`MODE-083`).
    pub route_bypass_detected: bool,
    /// Whether a per-route `ExtProcPerRoute.overrides.processing_mode` override
    /// was detected on this route (`CC-SWARM-004`).
    pub processing_mode_override_detected: bool,
    /// Whether these stream modes were extracted from Envoy's authenticated
    /// `ProcessingRequest.protocol_config` rather than unverified defaults (`CC-SWARM-004`).
    pub protocol_config_verified: bool,
}

/// A concrete conformance violation found in Envoy's runtime configuration or
/// per-stream settings (`MODE-074`, `MODE-077..088`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigViolation {
    /// Envoy version is older than 1.40 (`MODE-074`).
    #[error("Envoy version {major}.{minor}.{patch} is below minimum 1.40.0")]
    UnsupportedVersion {
        /// Observed major version.
        major: u16,
        /// Observed minor version.
        minor: u16,
        /// Observed patch version.
        patch: u16,
    },
    /// `ext_authz` is configured to fail open (`MODE-080`).
    #[error("ext_authz has failure_mode_allow=true; governed routes must fail closed")]
    ExtAuthzFailsOpen,
    /// `ext_proc` is configured to fail open (`MODE-080`).
    #[error("ext_proc has failure_mode_allow=true; governed routes must fail closed")]
    ExtProcFailsOpen,
    /// `ext_proc` uses a forbidden request body mode (`MODE-081`, `MODE-082`).
    #[error("ext_proc request body mode {0:?} is forbidden on governed routes")]
    ForbiddenBodyMode(ExtProcBodyMode),
    /// `ext_proc` uses a forbidden response body mode, bypassing Gate 8 (`MODE-081`, `CC-SWARM-004`).
    #[error("ext_proc response body mode {0:?} is forbidden on governed routes")]
    ForbiddenResponseBodyMode(ExtProcBodyMode),
    /// `ext_proc` skips request headers (`CC-SWARM-004`).
    #[error("ext_proc request header mode {0:?} is forbidden; governed routes require Send")]
    ForbiddenRequestHeaderMode(ExtProcHeaderMode),
    /// `ext_proc` skips response headers, bypassing Gate 8 (`CC-SWARM-004`).
    #[error("ext_proc response header mode {0:?} is forbidden; governed routes require Send")]
    ForbiddenResponseHeaderMode(ExtProcHeaderMode),
    /// `ext_proc` skips response trailers under full-duplex response streaming (`CC-SWARM-004`).
    #[error("ext_proc response trailer mode {0:?} is forbidden in full-duplex mode; require Send")]
    ForbiddenResponseTrailerMode(ExtProcTrailerMode),
    /// `ext_proc` is in observability mode (`MODE-082`).
    #[error("ext_proc observability_mode=true is forbidden on governed routes")]
    ObservabilityModeEnabled,
    /// `ext_proc` permits runtime processing-mode overrides (`MODE-081`, `MODE-082`).
    #[error("ext_proc allow_mode_override=true is forbidden on governed routes")]
    ModeOverrideAllowed,
    /// `ext_proc` inherited Envoy's 200 ms default message timeout (`MODE-079`).
    #[error("ext_proc inherits Envoy's default 200ms message_timeout; must set explicit timeout")]
    DefaultMessageTimeoutInherited,
    /// `ext_proc` message timeout is not strictly greater than the sum of
    /// required processing deadlines (`MODE-077..079`).
    #[error(
        "ext_proc message_timeout ({actual_ms}ms) must exceed required deadline sum ({required_ms}ms)"
    )]
    MessageTimeoutTooShort {
        /// Configured timeout in milliseconds.
        actual_ms: u64,
        /// Minimum deadline sum in milliseconds.
        required_ms: u64,
    },
    /// A route or virtual host disables `ext_authz` (`MODE-083`).
    #[error("route override disables ext_authz on `{route}`")]
    ExtAuthzBypassedOnRoute {
        /// Route or virtual-host identifier.
        route: String,
    },
    /// A route or virtual host disables `ext_proc` (`MODE-083`).
    #[error("route override disables ext_proc on `{route}`")]
    ExtProcBypassedOnRoute {
        /// Route or virtual-host identifier.
        route: String,
    },
    /// A route or virtual host overrides `ext_proc` `processing_mode` (`CC-SWARM-004`).
    #[error("route override alters ext_proc processing_mode on `{route}`")]
    ExtProcProcessingModeOverriddenOnRoute {
        /// Route or virtual-host identifier.
        route: String,
    },
    /// Envoy did not supply `ProcessingRequest.protocol_config` on the stream (`CC-SWARM-004`).
    #[error("ext_proc stream is missing Envoy-supplied protocol_config verification")]
    MissingEnvoyProtocolConfig,
    /// Envoy itself does not strip the caller's inbound `Authorization` header
    /// (`MODE-087`, `MODE-088`).
    #[error(
        "Envoy must strip inbound Authorization unconditionally so caller tokens never leak upstream"
    )]
    InboundAuthorizationNotStripped,
}

/// Proof token returned only when an [`EnvoyRuntimeConfig`] passes every
/// conformance check (`MODE-085`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvoyConfig {
    version: EnvoyVersion,
    required_timeout_floor: Duration,
}

impl VerifiedEnvoyConfig {
    /// Verified Envoy version.
    #[must_use]
    pub const fn version(&self) -> EnvoyVersion {
        self.version
    }

    /// Required processing deadline sum verified for this route.
    #[must_use]
    pub const fn required_timeout_floor(&self) -> Duration {
        self.required_timeout_floor
    }
}

/// Computes the minimum deadline sum that `ext_proc.message_timeout` must
/// strictly exceed when not in full-duplex streamed mode (`MODE-077..079`).
///
/// Includes Engine (`20 ms`) + fast-path (`250 ms`) + Gate 7 token exchange
/// (`250 ms`) = `520 ms`, plus inline deep-path (`1,000 ms`) when enabled.
#[must_use]
pub const fn required_inspection_deadline(route_uses_inline_deep_path: bool) -> Duration {
    required_route_deadline(route_uses_inline_deep_path, false)
}

/// Computes the full route deadline floor including optional hold-mode
/// inspection (`2,000 ms`) (`MODE-077..079`).
#[must_use]
pub const fn required_route_deadline(
    route_uses_inline_deep_path: bool,
    route_uses_hold_mode: bool,
) -> Duration {
    // Base: Engine (20 ms) + Fast path (250 ms) + Token Exchange (250 ms) = 520 ms.
    let mut ms: u64 = 20 + 250 + 250;
    if route_uses_inline_deep_path {
        ms = ms.saturating_add(1_000);
    }
    if route_uses_hold_mode {
        ms = ms.saturating_add(2_000);
    }
    Duration::from_millis(ms)
}

/// Audits a running Envoy configuration snapshot against `MODE-074` and
/// `MODE-077..088` (`MODE-085`, `CC-SWARM-004`).
///
/// # Errors
/// Returns every [`ConfigViolation`] discovered; fails closed on any single
/// violation.
pub fn audit_envoy_config(
    config: &EnvoyRuntimeConfig,
) -> Result<VerifiedEnvoyConfig, Vec<ConfigViolation>> {
    let mut violations = Vec::new();

    if !config.version.is_supported() {
        violations.push(ConfigViolation::UnsupportedVersion {
            major: config.version.major,
            minor: config.version.minor,
            patch: config.version.patch,
        });
    }

    if config.ext_authz.failure_mode_allow {
        violations.push(ConfigViolation::ExtAuthzFailsOpen);
    }
    for route in &config.ext_authz.disabled_route_overrides {
        violations.push(ConfigViolation::ExtAuthzBypassedOnRoute {
            route: route.clone(),
        });
    }

    if config.ext_proc.failure_mode_allow {
        violations.push(ConfigViolation::ExtProcFailsOpen);
    }
    if config.ext_proc.request_header_mode != ExtProcHeaderMode::Send {
        violations.push(ConfigViolation::ForbiddenRequestHeaderMode(
            config.ext_proc.request_header_mode,
        ));
    }
    if !config.ext_proc.body_mode.is_permitted() {
        violations.push(ConfigViolation::ForbiddenBodyMode(
            config.ext_proc.body_mode,
        ));
    }
    if config.ext_proc.response_header_mode != ExtProcHeaderMode::Send {
        violations.push(ConfigViolation::ForbiddenResponseHeaderMode(
            config.ext_proc.response_header_mode,
        ));
    }
    if !config.ext_proc.response_body_mode.is_permitted() {
        violations.push(ConfigViolation::ForbiddenResponseBodyMode(
            config.ext_proc.response_body_mode,
        ));
    }
    if config.ext_proc.response_body_mode.uses_full_duplex_stream()
        && config.ext_proc.response_trailer_mode != ExtProcTrailerMode::Send
    {
        violations.push(ConfigViolation::ForbiddenResponseTrailerMode(
            config.ext_proc.response_trailer_mode,
        ));
    }
    if config.ext_proc.observability_mode {
        violations.push(ConfigViolation::ObservabilityModeEnabled);
    }
    if config.ext_proc.allow_mode_override {
        violations.push(ConfigViolation::ModeOverrideAllowed);
    }
    for route in &config.ext_proc.disabled_route_overrides {
        violations.push(ConfigViolation::ExtProcBypassedOnRoute {
            route: route.clone(),
        });
    }
    for route in &config.ext_proc.processing_mode_override_routes {
        violations.push(ConfigViolation::ExtProcProcessingModeOverriddenOnRoute {
            route: route.clone(),
        });
    }
    if !config.ext_proc.envoy_strips_inbound_authorization {
        violations.push(ConfigViolation::InboundAuthorizationNotStripped);
    }

    let required_floor = required_route_deadline(
        config.ext_proc.route_uses_inline_deep_path,
        config.ext_proc.route_uses_hold_mode,
    );
    check_timeout(
        config.ext_proc.body_mode,
        config.ext_proc.response_body_mode,
        config.ext_proc.message_timeout,
        required_floor,
        &mut violations,
    );

    if violations.is_empty() {
        Ok(VerifiedEnvoyConfig {
            version: config.version,
            required_timeout_floor: required_floor,
        })
    } else {
        Err(violations)
    }
}

/// Audits the per-stream settings presented to the `ext_proc` server before
/// allowing Gate 7 credential injection (`MODE-084`, `CC-SWARM-004`).
///
/// # Errors
/// Returns every [`ConfigViolation`] found on the stream.
pub fn audit_stream_settings(settings: &StreamSettings) -> Result<(), Vec<ConfigViolation>> {
    let mut violations = Vec::new();

    if !settings.protocol_config_verified {
        violations.push(ConfigViolation::MissingEnvoyProtocolConfig);
    }
    if settings.failure_mode_allow {
        violations.push(ConfigViolation::ExtProcFailsOpen);
    }
    if settings.request_header_mode != ExtProcHeaderMode::Send {
        violations.push(ConfigViolation::ForbiddenRequestHeaderMode(
            settings.request_header_mode,
        ));
    }
    if !settings.body_mode.is_permitted() {
        violations.push(ConfigViolation::ForbiddenBodyMode(settings.body_mode));
    }
    if settings.response_header_mode != ExtProcHeaderMode::Send {
        violations.push(ConfigViolation::ForbiddenResponseHeaderMode(
            settings.response_header_mode,
        ));
    }
    if !settings.response_body_mode.is_permitted() {
        violations.push(ConfigViolation::ForbiddenResponseBodyMode(
            settings.response_body_mode,
        ));
    }
    if settings.response_body_mode.uses_full_duplex_stream()
        && settings.response_trailer_mode != ExtProcTrailerMode::Send
    {
        violations.push(ConfigViolation::ForbiddenResponseTrailerMode(
            settings.response_trailer_mode,
        ));
    }
    if settings.observability_mode {
        violations.push(ConfigViolation::ObservabilityModeEnabled);
    }
    if settings.allow_mode_override {
        violations.push(ConfigViolation::ModeOverrideAllowed);
    }
    if settings.route_bypass_detected {
        violations.push(ConfigViolation::ExtProcBypassedOnRoute {
            route: "<active-stream>".to_owned(),
        });
    }
    if settings.processing_mode_override_detected {
        violations.push(ConfigViolation::ExtProcProcessingModeOverriddenOnRoute {
            route: "<active-stream>".to_owned(),
        });
    }
    if !settings.inbound_authorization_stripped {
        violations.push(ConfigViolation::InboundAuthorizationNotStripped);
    }

    let required_floor = required_route_deadline(
        settings.route_uses_inline_deep_path,
        settings.route_uses_hold_mode,
    );
    check_timeout(
        settings.body_mode,
        settings.response_body_mode,
        settings.message_timeout,
        required_floor,
        &mut violations,
    );

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn check_timeout(
    request_body_mode: ExtProcBodyMode,
    response_body_mode: ExtProcBodyMode,
    message_timeout: Option<Duration>,
    required_floor: Duration,
    violations: &mut Vec<ConfigViolation>,
) {
    if request_body_mode.uses_full_duplex_stream() && response_body_mode.uses_full_duplex_stream() {
        // MODE-079: full-duplex streamed mode in both directions has no per-message timeout.
        return;
    }
    match message_timeout {
        None => violations.push(ConfigViolation::DefaultMessageTimeoutInherited),
        Some(actual) if actual <= required_floor => {
            violations.push(ConfigViolation::MessageTimeoutTooShort {
                actual_ms: u64::try_from(actual.as_millis()).unwrap_or(u64::MAX),
                required_ms: u64::try_from(required_floor.as_millis()).unwrap_or(u64::MAX),
            });
        }
        Some(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> EnvoyRuntimeConfig {
        EnvoyRuntimeConfig {
            version: EnvoyVersion {
                major: 1,
                minor: 40,
                patch: 0,
            },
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
                allow_mode_override: false,
                message_timeout: Some(Duration::from_millis(1_600)),
                route_uses_inline_deep_path: true,
                route_uses_hold_mode: false,
                envoy_strips_inbound_authorization: true,
                disabled_route_overrides: Vec::new(),
                processing_mode_override_routes: Vec::new(),
            },
        }
    }

    #[test]
    fn valid_envoy_1_40_buffered_config_passes_conformance() {
        let verified = audit_envoy_config(&valid_config()).unwrap();
        assert_eq!(verified.version().minor, 40);
        assert_eq!(
            verified.required_timeout_floor(),
            Duration::from_millis(1_520)
        );
    }

    #[test]
    fn rejects_every_forbidden_setting_and_default_200ms_timeout() {
        let mut cfg = valid_config();
        cfg.version.minor = 39;
        cfg.ext_authz.failure_mode_allow = true;
        cfg.ext_authz
            .disabled_route_overrides
            .push("health-bypass".to_owned());
        cfg.ext_proc.failure_mode_allow = true;
        cfg.ext_proc.request_header_mode = ExtProcHeaderMode::Skip;
        cfg.ext_proc.body_mode = ExtProcBodyMode::BufferedPartial;
        cfg.ext_proc.response_header_mode = ExtProcHeaderMode::Skip;
        cfg.ext_proc.response_body_mode = ExtProcBodyMode::None;
        cfg.ext_proc.observability_mode = true;
        cfg.ext_proc.allow_mode_override = true;
        cfg.ext_proc.message_timeout = None;
        cfg.ext_proc.envoy_strips_inbound_authorization = false;
        cfg.ext_proc
            .disabled_route_overrides
            .push("admin".to_owned());
        cfg.ext_proc
            .processing_mode_override_routes
            .push("mcp-bypass".to_owned());

        let errs = audit_envoy_config(&cfg).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| matches!(e, ConfigViolation::UnsupportedVersion { .. }))
        );
        assert!(errs.contains(&ConfigViolation::ExtAuthzFailsOpen));
        assert!(errs.contains(&ConfigViolation::ExtProcFailsOpen));
        assert!(errs.contains(&ConfigViolation::ForbiddenRequestHeaderMode(
            ExtProcHeaderMode::Skip
        )));
        assert!(errs.contains(&ConfigViolation::ForbiddenBodyMode(
            ExtProcBodyMode::BufferedPartial
        )));
        assert!(errs.contains(&ConfigViolation::ForbiddenResponseHeaderMode(
            ExtProcHeaderMode::Skip
        )));
        assert!(errs.contains(&ConfigViolation::ForbiddenResponseBodyMode(
            ExtProcBodyMode::None
        )));
        assert!(errs.contains(&ConfigViolation::ObservabilityModeEnabled));
        assert!(errs.contains(&ConfigViolation::ModeOverrideAllowed));
        assert!(errs.contains(&ConfigViolation::DefaultMessageTimeoutInherited));
        assert!(errs.contains(&ConfigViolation::InboundAuthorizationNotStripped));
        assert!(
            errs.iter()
                .any(|e| matches!(e, ConfigViolation::ExtAuthzBypassedOnRoute { .. }))
        );
        assert!(
            errs.iter()
                .any(|e| matches!(e, ConfigViolation::ExtProcBypassedOnRoute { .. }))
        );
        assert!(errs.iter().any(|e| matches!(
            e,
            ConfigViolation::ExtProcProcessingModeOverriddenOnRoute { .. }
        )));
    }

    #[test]
    fn rejects_251ms_timeout_and_enforces_hold_mode_floor() {
        let mut cfg = valid_config();
        cfg.ext_proc.route_uses_inline_deep_path = false;
        cfg.ext_proc.message_timeout = Some(Duration::from_millis(251));
        assert!(audit_envoy_config(&cfg).is_err());

        cfg.ext_proc.message_timeout = Some(Duration::from_millis(520));
        assert!(audit_envoy_config(&cfg).is_err());

        cfg.ext_proc.message_timeout = Some(Duration::from_millis(521));
        assert!(audit_envoy_config(&cfg).is_ok());

        cfg.ext_proc.route_uses_hold_mode = true;
        cfg.ext_proc.message_timeout = Some(Duration::from_millis(2_520));
        assert!(audit_envoy_config(&cfg).is_err());

        cfg.ext_proc.message_timeout = Some(Duration::from_millis(2_521));
        assert!(audit_envoy_config(&cfg).is_ok());
    }

    #[test]
    fn full_duplex_streamed_requires_server_hold_back_response_trailers_and_exempts_message_timeout()
     {
        let mut cfg = valid_config();
        cfg.ext_proc.body_mode = ExtProcBodyMode::FullDuplexStreamed {
            server_holds_body_until_checked: true,
        };
        cfg.ext_proc.response_body_mode = ExtProcBodyMode::FullDuplexStreamed {
            server_holds_body_until_checked: true,
        };
        cfg.ext_proc.response_trailer_mode = ExtProcTrailerMode::Send;
        cfg.ext_proc.message_timeout = None;
        assert!(audit_envoy_config(&cfg).is_ok());

        // Missing response trailer mode in full-duplex streamed response fails closed (`CC-SWARM-004`).
        cfg.ext_proc.response_trailer_mode = ExtProcTrailerMode::Skip;
        let errs = audit_envoy_config(&cfg).unwrap_err();
        assert!(
            errs.contains(&ConfigViolation::ForbiddenResponseTrailerMode(
                ExtProcTrailerMode::Skip
            ))
        );

        // Unheld full-duplex streaming fails closed.
        cfg.ext_proc.response_trailer_mode = ExtProcTrailerMode::Send;
        cfg.ext_proc.body_mode = ExtProcBodyMode::FullDuplexStreamed {
            server_holds_body_until_checked: false,
        };
        assert!(audit_envoy_config(&cfg).is_err());
    }
}
