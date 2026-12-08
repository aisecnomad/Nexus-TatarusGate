//! Envoy 1.40+ filter and route configuration conformance checks (`MODE-074`, `MODE-077..085`, `MODE-087`, `MODE-088`).
//!
//! Unmodified Envoy only enforces Nexus TatarusGate's security invariants when
//! both `ext_authz` and `ext_proc` are configured to fail closed, with
//! non-bypassable route bindings, per-route overrides that cannot weaken the
//! filter, `allow_mode_override = false`, a [`ProcessingMode`] that hands
//! every part of the request AND the response to `ext_proc` (so Gate 8 runs),
//! valid body buffering, timeouts strictly greater than all applicable
//! inspection and exchange deadlines, `ext_authz` and `ext_proc` answering a
//! failure of their server with `503`, an `ext_proc` that cannot ignore the
//! processing server's refusals (`disable_immediate_response = false`), fails
//! the call on a header mutation its rules refuse, and has no extension that
//! rewrites what passes between Envoy and the processing server, and
//! Envoy-native stripping of inbound `Authorization`.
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

    /// Whether this body mode is exempt from per-message timeout checks
    /// (`MODE-079`: full-duplex streamed mode has no message timeout).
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

/// How Envoy's `ext_proc` filter handles one header or trailer part of a
/// message (Envoy `ProcessingMode.HeaderSendMode`, `MODE-076`, `MODE-081`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtProcHeaderMode {
    /// `DEFAULT`: Envoy sends headers and skips trailers.
    Default,
    /// `SEND`: Envoy sends the part to the processing server.
    Send,
    /// `SKIP`: the part passes Envoy without reaching the processing server.
    Skip,
}

impl ExtProcHeaderMode {
    /// Whether Envoy sends a header part (`request_header_mode`,
    /// `response_header_mode`) in this mode. `DEFAULT` sends headers.
    #[must_use]
    pub const fn sends_headers(self) -> bool {
        matches!(self, Self::Default | Self::Send)
    }

    /// Whether Envoy sends a trailer part (`request_trailer_mode`,
    /// `response_trailer_mode`) in this mode. `DEFAULT` skips trailers.
    #[must_use]
    pub const fn sends_trailers(self) -> bool {
        matches!(self, Self::Send)
    }
}

/// Envoy's `ext_proc` `ProcessingMode`: six independent settings, one for
/// each part of the request and of the response (`MODE-076`, `MODE-081`,
/// `MODE-082`).
///
/// A governed route needs every part of both messages to pass through the
/// processing server:
///
/// - **Request** headers sent, and the request body [`ExtProcBodyMode::Buffered`]
///   or full-duplex streamed with the body held until checked (`MODE-081`), so
///   gates 4 to 7 see the whole call before anything is forwarded.
/// - **Response** headers sent, and the response body buffered or full-duplex
///   streamed with the body held (`MODE-081`: "the request and response body
///   modes are buffered or full-duplex streamed"). Otherwise Gate 8
///   ([`crate::server::process_ext_proc_response`]) never runs and the tool
///   server's answer reaches the caller unmediated (`MODE-076`).
/// - **Trailers** sent in both directions. The specification does not name
///   trailers. This crate requires `SEND` because a skipped trailer crosses
///   Envoy unseen: a request trailer is not covered by the header-removal
///   rules of `MODE-087`, so a caller could carry a credential upstream in one
///   (`MODE-088`), and a response trailer reaches the caller without Gate 8
///   ("nothing returns to the caller before gate 8"). Envoy also requires
///   `SEND` trailers for full-duplex streamed bodies, and a `SEND` trailer mode
///   costs one message only when trailers are present. What the processing
///   server does with trailers (strip untrusted names, hold response trailers
///   for the Gate 8 ruling) is the transport adapter's duty.
///
/// The processing server must also keep each stream open until Gate 8 has
/// ruled on the response: Envoy sends nothing on a stream the server has
/// closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessingMode {
    /// `request_header_mode`.
    pub request_header_mode: ExtProcHeaderMode,
    /// `request_body_mode`.
    pub request_body_mode: ExtProcBodyMode,
    /// `request_trailer_mode`.
    pub request_trailer_mode: ExtProcHeaderMode,
    /// `response_header_mode`.
    pub response_header_mode: ExtProcHeaderMode,
    /// `response_body_mode`.
    pub response_body_mode: ExtProcBodyMode,
    /// `response_trailer_mode`.
    pub response_trailer_mode: ExtProcHeaderMode,
}

impl ProcessingMode {
    /// The preferred governed mode: every part of both messages sent, both
    /// bodies buffered (`MODE-081`).
    #[must_use]
    pub const fn buffered() -> Self {
        Self {
            request_header_mode: ExtProcHeaderMode::Send,
            request_body_mode: ExtProcBodyMode::Buffered,
            request_trailer_mode: ExtProcHeaderMode::Send,
            response_header_mode: ExtProcHeaderMode::Send,
            response_body_mode: ExtProcBodyMode::Buffered,
            response_trailer_mode: ExtProcHeaderMode::Send,
        }
    }

    /// Whether the route is exempt from Envoy's per-message timeout
    /// (`MODE-079`): only when BOTH bodies use full-duplex streamed mode with
    /// the server holding them. A buffered body in either direction is one
    /// message that waits on the processing server under `message_timeout`.
    #[must_use]
    pub const fn exempt_from_message_timeout(&self) -> bool {
        self.request_body_mode.uses_full_duplex_stream()
            && self.response_body_mode.uses_full_duplex_stream()
    }
}

/// One `ExtProcPerRoute.overrides` entry on a route or virtual host
/// (`MODE-083`).
///
/// Envoy applies each field that is set in place of the filter-level value
/// on that route; a `processing_mode` override replaces all six modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtProcRouteOverride {
    /// Route or virtual-host name carrying the override.
    pub route: String,
    /// `overrides.processing_mode`, when set.
    pub processing_mode: Option<ProcessingMode>,
    /// `overrides.failure_mode_allow`, when set.
    pub failure_mode_allow: Option<bool>,
    /// Whether `overrides.grpc_service` sends this route's calls to a
    /// processing server other than the filter's. Must be `false`: the audit
    /// cannot tell that server is the Engine's enforcement point.
    pub grpc_service_overridden: bool,
    /// Whether `overrides.processing_request_modifier` is set. Must be
    /// `false` (see [`ExtProcConfig::processing_request_modifier`]).
    pub processing_request_modifier: bool,
    /// `overrides.async_mode`, when set. Must not be `Some(true)`: async mode
    /// makes Envoy forward the call without waiting for the processing server's
    /// verdict, bypassing mediation (`MODE-082`, `MODE-083`).
    #[serde(default)]
    pub async_mode: Option<bool>,
}

/// Status Envoy's `ext_proc` filter returns when the processing server errs,
/// fails to answer or cannot be reached and `status_on_error` is not set
/// (`504` on a message timeout).
pub const ENVOY_EXT_PROC_DEFAULT_STATUS_ON_ERROR: u16 = 500;

/// Status a governed route's `ext_proc` must return when the processing
/// server errs, fails to answer or cannot be reached: a dependency failure is
/// `503` (the Engine's 20 ms deadline: "a governed call that misses the
/// deadline gets 503").
pub const REQUIRED_EXT_PROC_STATUS_ON_ERROR: u16 = 503;

/// Status Envoy's `ext_authz` filter returns when the authorization server
/// errs or cannot be reached and `status_on_error` is not set.
pub const ENVOY_EXT_AUTHZ_DEFAULT_STATUS_ON_ERROR: u16 = 403;

/// Status a governed route's `ext_authz` must return when the authorization
/// server errs or cannot be reached: a dependency failure is `503`, never a
/// refusal.
pub const REQUIRED_EXT_AUTHZ_STATUS_ON_ERROR: u16 = 503;

/// Configuration of Envoy's `ext_authz` HTTP filter on a governed route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtAuthzConfig {
    /// Must be `false` so unreachable/slow/erroring `ext_authz` fails closed
    /// (`MODE-080`).
    pub failure_mode_allow: bool,
    /// `status_on_error`; `None` means Envoy's default
    /// ([`ENVOY_EXT_AUTHZ_DEFAULT_STATUS_ON_ERROR`]). Must be
    /// [`REQUIRED_EXT_AUTHZ_STATUS_ON_ERROR`].
    pub status_on_error: Option<u16>,
    /// Any route or virtual-host names carrying a per-route override that
    /// disables `ext_authz` (must be empty per `MODE-083`).
    pub disabled_route_overrides: Vec<String>,
}

/// Configuration of Envoy's `ext_proc` HTTP filter on a governed route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtProcConfig {
    /// Must be `false` so unreachable/slow/erroring `ext_proc` fails closed
    /// (`MODE-080`).
    pub failure_mode_allow: bool,
    /// Filter-level `processing_mode` (`MODE-076`, `MODE-081`, `MODE-082`).
    pub processing_mode: ProcessingMode,
    /// Must be `false`: observability mode never enforces (`MODE-082`).
    pub observability_mode: bool,
    /// Must be `false`: `ext_proc` processing mode must not be dynamically
    /// downgraded per message (`MODE-081`, `MODE-082`).
    pub allow_mode_override: bool,
    /// `disable_immediate_response`. Must be `false`. When `true`, Envoy
    /// ignores the processing server's `immediate_response`, which is how
    /// every refusal at gates 4 to 8 is sent ([`crate::EnvoyImmediateResponse`]):
    /// it closes the processing stream and lets the call continue unprocessed.
    pub disable_immediate_response: bool,
    /// `status_on_error`; `None` means Envoy's default
    /// ([`ENVOY_EXT_PROC_DEFAULT_STATUS_ON_ERROR`]). Must be
    /// [`REQUIRED_EXT_PROC_STATUS_ON_ERROR`].
    pub status_on_error: Option<u16>,
    /// `mutation_rules.disallow_is_error`; `false` when `mutation_rules` is
    /// not set. Must be `true`: otherwise Envoy drops a header mutation its
    /// rules refuse (for example a removal of an `x-envoy-` header) without an
    /// error, and the call goes upstream with the header the processing server
    /// meant to strip (`MODE-087`, `MODE-088`).
    pub mutation_rejection_is_error: bool,
    /// Whether `processing_request_modifier` is set. Must be `false`: the
    /// extension rewrites each `ProcessingRequest` before the processing server
    /// sees it, so the gates would rule on something other than the call.
    pub processing_request_modifier: bool,
    /// Whether `on_processing_response` is set. Must be `false`: the extension
    /// runs on each answer from the processing server before Envoy acts on it.
    pub on_processing_response: bool,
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
    /// Every per-route `overrides` entry; none may weaken the governed-route
    /// requirements (`MODE-083`).
    pub route_overrides: Vec<ExtProcRouteOverride>,
}

/// Snapshot of an unmodified Envoy instance's running configuration for
/// conformance verification (`MODE-085`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvoyRuntimeConfig {
    /// Running Envoy version (`MODE-074`).
    pub version: EnvoyVersion,
    /// `ext_authz` filter configuration.
    pub ext_authz: ExtAuthzConfig,
    /// `ext_proc` filter configuration.
    pub ext_proc: ExtProcConfig,
}

/// Per-stream settings observed by the `ext_proc` server when a stream opens
/// (`MODE-084`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSettings {
    /// Effective processing mode on this stream. The request and response
    /// body modes are the ones Envoy reports in
    /// `ProcessingRequest.protocol_config`; the header and trailer modes are
    /// the route's effective modes after any per-route override.
    pub processing_mode: ProcessingMode,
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
    /// `ext_proc` does not see the request headers or trailers
    /// (`MODE-076`, `MODE-088`; see [`ProcessingMode`]).
    #[error(
        "ext_proc does not process the whole request (request_header_mode={header_mode:?}, request_trailer_mode={trailer_mode:?})"
    )]
    RequestNotProcessed {
        /// Configured `request_header_mode`.
        header_mode: ExtProcHeaderMode,
        /// Configured `request_trailer_mode`.
        trailer_mode: ExtProcHeaderMode,
    },
    /// `ext_proc` does not see the whole response, so Gate 8 cannot mediate
    /// the tool server's answer (`MODE-076`, `MODE-081`).
    #[error(
        "ext_proc does not process the whole response, so Gate 8 is skipped (response_header_mode={header_mode:?}, response_body_mode={body_mode:?}, response_trailer_mode={trailer_mode:?})"
    )]
    ResponseNotProcessed {
        /// Configured `response_header_mode`.
        header_mode: ExtProcHeaderMode,
        /// Configured `response_body_mode`.
        body_mode: ExtProcBodyMode,
        /// Configured `response_trailer_mode`.
        trailer_mode: ExtProcHeaderMode,
    },
    /// `ext_proc` is in observability mode (`MODE-082`).
    #[error("ext_proc observability_mode=true is forbidden on governed routes")]
    ObservabilityModeEnabled,
    /// `ext_proc` route override enables `async_mode` (`MODE-082`, `MODE-083`).
    #[error("ext_proc async_mode=true is forbidden on governed routes")]
    ExtProcAsyncModeEnabled,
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
    /// A per-route `ext_proc` override leaves the route below the
    /// governed-route requirements (`MODE-083`, `MODE-085`).
    #[error("per-route ext_proc override on `{route}` weakens the governed mode: {violation}")]
    ExtProcOverrideWeakensRoute {
        /// Route or virtual-host identifier.
        route: String,
        /// What the override breaks on that route.
        violation: Box<ConfigViolation>,
    },
    /// `ext_proc` ignores the processing server's immediate responses, so no
    /// refusal at gates 4 to 8 would stop the call.
    #[error(
        "ext_proc has disable_immediate_response=true; every refusal would be ignored and the call forwarded"
    )]
    ExtProcImmediateResponseDisabled,
    /// `ext_proc` answers a processing-server failure with a status other than
    /// `503` (Envoy's default is `500`, or `504` on a timeout).
    #[error("ext_proc status_on_error is {status}; a processing-server failure must return 503")]
    ExtProcErrorStatusNot503 {
        /// Effective `status_on_error`.
        status: u16,
    },
    /// A header mutation that Envoy's `mutation_rules` refuse would be dropped
    /// without an error.
    #[error(
        "ext_proc mutation_rules do not set disallow_is_error=true; a refused header mutation would be dropped silently"
    )]
    ExtProcMutationRejectionSilent,
    /// An `ext_proc` extension that rewrites what the processing server sees
    /// or what Envoy does with its answer is configured.
    #[error(
        "ext_proc {field} is configured; nothing may stand between Envoy and the processing server"
    )]
    ExtProcDecoratorConfigured {
        /// The Envoy field that is set.
        field: &'static str,
    },
    /// A per-route override sends the route's calls to another processing
    /// server.
    #[error("a per-route override replaces ext_proc's grpc_service")]
    ExtProcServiceOverridden,
    /// `ext_authz` answers an authorization-server failure with a status
    /// other than `503` (Envoy's default is `403`), so an outage would look
    /// like a refusal.
    #[error(
        "ext_authz status_on_error is {status}; an authorization-server failure must return 503"
    )]
    ExtAuthzErrorStatusNot503 {
        /// Effective `status_on_error`.
        status: u16,
    },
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
/// `MODE-077..088` (`MODE-085`).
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
    let ext_authz_error_status = config
        .ext_authz
        .status_on_error
        .unwrap_or(ENVOY_EXT_AUTHZ_DEFAULT_STATUS_ON_ERROR);
    if ext_authz_error_status != REQUIRED_EXT_AUTHZ_STATUS_ON_ERROR {
        violations.push(ConfigViolation::ExtAuthzErrorStatusNot503 {
            status: ext_authz_error_status,
        });
    }
    for route in &config.ext_authz.disabled_route_overrides {
        violations.push(ConfigViolation::ExtAuthzBypassedOnRoute {
            route: route.clone(),
        });
    }

    if config.ext_proc.failure_mode_allow {
        violations.push(ConfigViolation::ExtProcFailsOpen);
    }
    check_processing_mode(&config.ext_proc.processing_mode, &mut violations);
    if config.ext_proc.disable_immediate_response {
        violations.push(ConfigViolation::ExtProcImmediateResponseDisabled);
    }
    let ext_proc_error_status = config
        .ext_proc
        .status_on_error
        .unwrap_or(ENVOY_EXT_PROC_DEFAULT_STATUS_ON_ERROR);
    if ext_proc_error_status != REQUIRED_EXT_PROC_STATUS_ON_ERROR {
        violations.push(ConfigViolation::ExtProcErrorStatusNot503 {
            status: ext_proc_error_status,
        });
    }
    if !config.ext_proc.mutation_rejection_is_error {
        violations.push(ConfigViolation::ExtProcMutationRejectionSilent);
    }
    if config.ext_proc.processing_request_modifier {
        violations.push(ConfigViolation::ExtProcDecoratorConfigured {
            field: "processing_request_modifier",
        });
    }
    if config.ext_proc.on_processing_response {
        violations.push(ConfigViolation::ExtProcDecoratorConfigured {
            field: "on_processing_response",
        });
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
    if !config.ext_proc.envoy_strips_inbound_authorization {
        violations.push(ConfigViolation::InboundAuthorizationNotStripped);
    }

    let required_floor = required_route_deadline(
        config.ext_proc.route_uses_inline_deep_path,
        config.ext_proc.route_uses_hold_mode,
    );
    check_timeout(
        &config.ext_proc.processing_mode,
        config.ext_proc.message_timeout,
        required_floor,
        &mut violations,
    );

    // MODE-083: a per-route override replaces the filter-level value on its
    // route, so the route must meet the governed-route requirements on its own.
    for route_override in &config.ext_proc.route_overrides {
        let mut on_route = Vec::new();
        if route_override.failure_mode_allow == Some(true) {
            on_route.push(ConfigViolation::ExtProcFailsOpen);
        }
        if route_override.grpc_service_overridden {
            on_route.push(ConfigViolation::ExtProcServiceOverridden);
        }
        if route_override.processing_request_modifier {
            on_route.push(ConfigViolation::ExtProcDecoratorConfigured {
                field: "processing_request_modifier",
            });
        }
        if route_override.async_mode == Some(true) {
            on_route.push(ConfigViolation::ExtProcAsyncModeEnabled);
        }
        if let Some(mode) = &route_override.processing_mode {
            check_processing_mode(mode, &mut on_route);
            check_timeout(
                mode,
                config.ext_proc.message_timeout,
                required_floor,
                &mut on_route,
            );
        }
        violations.extend(on_route.into_iter().map(|violation| {
            ConfigViolation::ExtProcOverrideWeakensRoute {
                route: route_override.route.clone(),
                violation: Box::new(violation),
            }
        }));
    }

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
/// allowing Gate 7 credential injection (`MODE-084`).
///
/// Envoy reports only the request and response body modes on a stream
/// (`ProcessingRequest.protocol_config`). The header and trailer modes in
/// [`StreamSettings::processing_mode`] are the adapter's account of the
/// route's effective modes, so this audit can only be as right as that
/// account: an adapter that reports them without reading them hides
/// [`ConfigViolation::RequestNotProcessed`] and
/// [`ConfigViolation::ResponseNotProcessed`]. [`audit_envoy_config`], run
/// on each Envoy's running configuration after every change to it, is the
/// control for those two modes.
///
/// # Errors
/// Returns every [`ConfigViolation`] found on the stream.
pub fn audit_stream_settings(settings: &StreamSettings) -> Result<(), Vec<ConfigViolation>> {
    let mut violations = Vec::new();

    if settings.failure_mode_allow {
        violations.push(ConfigViolation::ExtProcFailsOpen);
    }
    check_processing_mode(&settings.processing_mode, &mut violations);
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
    if !settings.inbound_authorization_stripped {
        violations.push(ConfigViolation::InboundAuthorizationNotStripped);
    }

    let required_floor = required_route_deadline(
        settings.route_uses_inline_deep_path,
        settings.route_uses_hold_mode,
    );
    check_timeout(
        &settings.processing_mode,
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

/// Checks that every part of both messages reaches the processing server
/// (`MODE-076`, `MODE-081`, `MODE-082`; see [`ProcessingMode`]).
fn check_processing_mode(mode: &ProcessingMode, violations: &mut Vec<ConfigViolation>) {
    if !mode.request_header_mode.sends_headers() || !mode.request_trailer_mode.sends_trailers() {
        violations.push(ConfigViolation::RequestNotProcessed {
            header_mode: mode.request_header_mode,
            trailer_mode: mode.request_trailer_mode,
        });
    }
    if !mode.request_body_mode.is_permitted() {
        violations.push(ConfigViolation::ForbiddenBodyMode(mode.request_body_mode));
    }
    // MODE-076: Gate 8 runs only on a response ext_proc is given in full.
    if !mode.response_header_mode.sends_headers()
        || !mode.response_body_mode.is_permitted()
        || !mode.response_trailer_mode.sends_trailers()
    {
        violations.push(ConfigViolation::ResponseNotProcessed {
            header_mode: mode.response_header_mode,
            body_mode: mode.response_body_mode,
            trailer_mode: mode.response_trailer_mode,
        });
    }
}

fn check_timeout(
    mode: &ProcessingMode,
    message_timeout: Option<Duration>,
    required_floor: Duration,
    violations: &mut Vec<ConfigViolation>,
) {
    if mode.exempt_from_message_timeout() {
        // MODE-079: full-duplex streamed mode has no per-message timeout.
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
                status_on_error: Some(503),
                disabled_route_overrides: Vec::new(),
            },
            ext_proc: ExtProcConfig {
                failure_mode_allow: false,
                processing_mode: ProcessingMode::buffered(),
                observability_mode: false,
                allow_mode_override: false,
                disable_immediate_response: false,
                status_on_error: Some(503),
                mutation_rejection_is_error: true,
                processing_request_modifier: false,
                on_processing_response: false,
                message_timeout: Some(Duration::from_millis(1_600)),
                route_uses_inline_deep_path: true,
                route_uses_hold_mode: false,
                envoy_strips_inbound_authorization: true,
                disabled_route_overrides: Vec::new(),
                route_overrides: Vec::new(),
            },
        }
    }

    const HELD: ExtProcBodyMode = ExtProcBodyMode::FullDuplexStreamed {
        server_holds_body_until_checked: true,
    };
    const NOT_HELD: ExtProcBodyMode = ExtProcBodyMode::FullDuplexStreamed {
        server_holds_body_until_checked: false,
    };
    const FORBIDDEN_BODIES: [ExtProcBodyMode; 4] = [
        NOT_HELD,
        ExtProcBodyMode::Streamed,
        ExtProcBodyMode::BufferedPartial,
        ExtProcBodyMode::None,
    ];

    fn response_not_processed(errs: &[ConfigViolation]) -> bool {
        errs.iter()
            .any(|e| matches!(e, ConfigViolation::ResponseNotProcessed { .. }))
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
        cfg.ext_proc.processing_mode.request_body_mode = ExtProcBodyMode::BufferedPartial;
        cfg.ext_proc.observability_mode = true;
        cfg.ext_proc.allow_mode_override = true;
        cfg.ext_proc.message_timeout = None;
        cfg.ext_proc.envoy_strips_inbound_authorization = false;
        cfg.ext_proc
            .disabled_route_overrides
            .push("admin".to_owned());

        let errs = audit_envoy_config(&cfg).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| matches!(e, ConfigViolation::UnsupportedVersion { .. }))
        );
        assert!(errs.contains(&ConfigViolation::ExtAuthzFailsOpen));
        assert!(errs.contains(&ConfigViolation::ExtProcFailsOpen));
        assert!(errs.contains(&ConfigViolation::ForbiddenBodyMode(
            ExtProcBodyMode::BufferedPartial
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
    fn full_duplex_streamed_requires_server_hold_back_and_exempts_message_timeout() {
        let mut cfg = valid_config();
        cfg.ext_proc.processing_mode.request_body_mode = HELD;
        cfg.ext_proc.processing_mode.response_body_mode = HELD;
        cfg.ext_proc.message_timeout = None;
        assert!(audit_envoy_config(&cfg).is_ok());

        cfg.ext_proc.processing_mode.request_body_mode = NOT_HELD;
        cfg.ext_proc.processing_mode.response_body_mode = NOT_HELD;
        assert!(audit_envoy_config(&cfg).is_err());
    }

    /// CC-SWARM-004: the stock-Envoy wire rehearsal template
    /// (`examples/envoy-baseline/envoy.yaml.tmpl`) buffers the request but
    /// sets `response_header_mode: SKIP`, `response_body_mode: NONE` and
    /// leaves trailers at `SKIP`, so Gate 8 never runs. The audit must refuse
    /// that shape (`MODE-076`, `MODE-081`, `MODE-085`).
    #[test]
    fn audit_refuses_config_that_skips_the_response_like_the_wire_rehearsal_template() {
        let mut cfg = valid_config();
        cfg.ext_proc.message_timeout = Some(Duration::from_secs(2));
        cfg.ext_proc.processing_mode = ProcessingMode {
            request_header_mode: ExtProcHeaderMode::Send,
            request_body_mode: ExtProcBodyMode::Buffered,
            request_trailer_mode: ExtProcHeaderMode::Skip,
            response_header_mode: ExtProcHeaderMode::Skip,
            response_body_mode: ExtProcBodyMode::None,
            response_trailer_mode: ExtProcHeaderMode::Skip,
        };

        let errs = audit_envoy_config(&cfg).unwrap_err();
        assert!(errs.contains(&ConfigViolation::ResponseNotProcessed {
            header_mode: ExtProcHeaderMode::Skip,
            body_mode: ExtProcBodyMode::None,
            trailer_mode: ExtProcHeaderMode::Skip,
        }));
        assert!(errs.contains(&ConfigViolation::RequestNotProcessed {
            header_mode: ExtProcHeaderMode::Send,
            trailer_mode: ExtProcHeaderMode::Skip,
        }));

        let stream = StreamSettings {
            processing_mode: cfg.ext_proc.processing_mode,
            observability_mode: false,
            allow_mode_override: false,
            failure_mode_allow: false,
            message_timeout: cfg.ext_proc.message_timeout,
            route_uses_inline_deep_path: true,
            route_uses_hold_mode: false,
            inbound_authorization_stripped: true,
            route_bypass_detected: false,
        };
        assert!(response_not_processed(
            &audit_stream_settings(&stream).unwrap_err()
        ));
    }

    #[test]
    fn response_headers_and_body_must_reach_the_processing_server() {
        // Accepted: headers SEND or DEFAULT, body BUFFERED or held full-duplex.
        for header_mode in [ExtProcHeaderMode::Send, ExtProcHeaderMode::Default] {
            for body_mode in [ExtProcBodyMode::Buffered, HELD] {
                let mut cfg = valid_config();
                cfg.ext_proc.processing_mode.response_header_mode = header_mode;
                cfg.ext_proc.processing_mode.response_body_mode = body_mode;
                assert!(
                    audit_envoy_config(&cfg).is_ok(),
                    "{header_mode:?}/{body_mode:?} must be accepted"
                );
            }
        }

        // Refused: response headers skipped, even with a buffered body.
        let mut cfg = valid_config();
        cfg.ext_proc.processing_mode.response_header_mode = ExtProcHeaderMode::Skip;
        assert_eq!(
            audit_envoy_config(&cfg).unwrap_err(),
            vec![ConfigViolation::ResponseNotProcessed {
                header_mode: ExtProcHeaderMode::Skip,
                body_mode: ExtProcBodyMode::Buffered,
                trailer_mode: ExtProcHeaderMode::Send,
            }]
        );

        // Refused: every forbidden response body mode, request side untouched.
        for body_mode in FORBIDDEN_BODIES {
            let mut cfg = valid_config();
            cfg.ext_proc.processing_mode.response_body_mode = body_mode;
            let errs = audit_envoy_config(&cfg).unwrap_err();
            assert!(
                response_not_processed(&errs),
                "{body_mode:?} must be refused"
            );
            assert!(
                !errs
                    .iter()
                    .any(|e| matches!(e, ConfigViolation::ForbiddenBodyMode(_))),
                "the request body is buffered; only the response is wrong"
            );
        }

        // Refused: response trailers skipped, explicitly or by DEFAULT.
        for trailer_mode in [ExtProcHeaderMode::Skip, ExtProcHeaderMode::Default] {
            let mut cfg = valid_config();
            cfg.ext_proc.processing_mode.response_trailer_mode = trailer_mode;
            assert!(response_not_processed(
                &audit_envoy_config(&cfg).unwrap_err()
            ));
        }
    }

    #[test]
    fn request_headers_and_trailers_must_reach_the_processing_server() {
        let mut cfg = valid_config();
        cfg.ext_proc.processing_mode.request_header_mode = ExtProcHeaderMode::Default;
        assert!(audit_envoy_config(&cfg).is_ok());

        cfg.ext_proc.processing_mode.request_header_mode = ExtProcHeaderMode::Skip;
        assert_eq!(
            audit_envoy_config(&cfg).unwrap_err(),
            vec![ConfigViolation::RequestNotProcessed {
                header_mode: ExtProcHeaderMode::Skip,
                trailer_mode: ExtProcHeaderMode::Send,
            }]
        );

        for trailer_mode in [ExtProcHeaderMode::Skip, ExtProcHeaderMode::Default] {
            let mut cfg = valid_config();
            cfg.ext_proc.processing_mode.request_trailer_mode = trailer_mode;
            assert_eq!(
                audit_envoy_config(&cfg).unwrap_err(),
                vec![ConfigViolation::RequestNotProcessed {
                    header_mode: ExtProcHeaderMode::Send,
                    trailer_mode,
                }]
            );
        }
    }

    #[test]
    fn message_timeout_exemption_needs_both_bodies_held_full_duplex() {
        for (request, response) in [
            (HELD, ExtProcBodyMode::Buffered),
            (ExtProcBodyMode::Buffered, HELD),
        ] {
            let mut cfg = valid_config();
            cfg.ext_proc.processing_mode.request_body_mode = request;
            cfg.ext_proc.processing_mode.response_body_mode = response;
            cfg.ext_proc.message_timeout = None;
            assert_eq!(
                audit_envoy_config(&cfg).unwrap_err(),
                vec![ConfigViolation::DefaultMessageTimeoutInherited],
                "a buffered {request:?}/{response:?} body still waits under message_timeout"
            );
            cfg.ext_proc.message_timeout = Some(Duration::from_millis(1_520));
            assert!(audit_envoy_config(&cfg).is_err());
            cfg.ext_proc.message_timeout = Some(Duration::from_millis(1_521));
            assert!(audit_envoy_config(&cfg).is_ok());
        }
    }

    /// Review of CC-SWARM-004: ext_proc settings outside `processing_mode`
    /// that let a call through unmediated, hide an outage, or put something
    /// between Envoy and the processing server.
    #[test]
    fn ext_proc_settings_that_bypass_or_disguise_mediation_are_refused() {
        let only = |cfg: &EnvoyRuntimeConfig| audit_envoy_config(cfg).unwrap_err();

        let mut cfg = valid_config();
        cfg.ext_proc.disable_immediate_response = true;
        assert_eq!(
            only(&cfg),
            vec![ConfigViolation::ExtProcImmediateResponseDisabled]
        );

        for (status, effective) in [
            (None, 500),
            (Some(500), 500),
            (Some(504), 504),
            (Some(403), 403),
        ] {
            let mut cfg = valid_config();
            cfg.ext_proc.status_on_error = status;
            assert_eq!(
                only(&cfg),
                vec![ConfigViolation::ExtProcErrorStatusNot503 { status: effective }]
            );
        }

        let mut cfg = valid_config();
        cfg.ext_proc.mutation_rejection_is_error = false;
        assert_eq!(
            only(&cfg),
            vec![ConfigViolation::ExtProcMutationRejectionSilent]
        );

        let mut cfg = valid_config();
        cfg.ext_proc.processing_request_modifier = true;
        cfg.ext_proc.on_processing_response = true;
        assert_eq!(
            only(&cfg),
            vec![
                ConfigViolation::ExtProcDecoratorConfigured {
                    field: "processing_request_modifier",
                },
                ConfigViolation::ExtProcDecoratorConfigured {
                    field: "on_processing_response",
                },
            ]
        );

        let mut cfg = valid_config();
        cfg.ext_proc.route_overrides = vec![ExtProcRouteOverride {
            route: "tools".to_owned(),
            processing_mode: None,
            failure_mode_allow: None,
            grpc_service_overridden: true,
            processing_request_modifier: true,
            async_mode: None,
        }];
        assert_eq!(
            only(&cfg),
            vec![
                ConfigViolation::ExtProcOverrideWeakensRoute {
                    route: "tools".to_owned(),
                    violation: Box::new(ConfigViolation::ExtProcServiceOverridden),
                },
                ConfigViolation::ExtProcOverrideWeakensRoute {
                    route: "tools".to_owned(),
                    violation: Box::new(ConfigViolation::ExtProcDecoratorConfigured {
                        field: "processing_request_modifier",
                    }),
                },
            ]
        );
    }

    #[test]
    fn per_route_override_cannot_weaken_the_governed_mode() {
        let weakened = |cfg: &EnvoyRuntimeConfig| -> Vec<(String, ConfigViolation)> {
            audit_envoy_config(cfg)
                .err()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|e| {
                    if let ConfigViolation::ExtProcOverrideWeakensRoute { route, violation } = e {
                        Some((route, *violation))
                    } else {
                        None
                    }
                })
                .collect()
        };

        // A conforming override, and one that only re-states failure_mode_allow=false.
        let mut cfg = valid_config();
        cfg.ext_proc.route_overrides = vec![
            ExtProcRouteOverride {
                route: "tools-held".to_owned(),
                processing_mode: Some(ProcessingMode {
                    request_body_mode: HELD,
                    response_body_mode: HELD,
                    ..ProcessingMode::buffered()
                }),
                failure_mode_allow: None,
                grpc_service_overridden: false,
                processing_request_modifier: false,
                async_mode: None,
            },
            ExtProcRouteOverride {
                route: "tools-closed".to_owned(),
                processing_mode: None,
                failure_mode_allow: Some(false),
                grpc_service_overridden: false,
                processing_request_modifier: false,
                async_mode: None,
            },
        ];
        assert!(audit_envoy_config(&cfg).is_ok());

        // An override that skips the response, and one that fails open.
        cfg.ext_proc.route_overrides = vec![
            ExtProcRouteOverride {
                route: "tools-skip-response".to_owned(),
                processing_mode: Some(ProcessingMode {
                    response_header_mode: ExtProcHeaderMode::Skip,
                    response_body_mode: ExtProcBodyMode::None,
                    ..ProcessingMode::buffered()
                }),
                failure_mode_allow: None,
                grpc_service_overridden: false,
                processing_request_modifier: false,
                async_mode: None,
            },
            ExtProcRouteOverride {
                route: "tools-open".to_owned(),
                processing_mode: None,
                failure_mode_allow: Some(true),
                grpc_service_overridden: false,
                processing_request_modifier: false,
                async_mode: None,
            },
        ];
        let found = weakened(&cfg);
        assert_eq!(
            found,
            vec![
                (
                    "tools-skip-response".to_owned(),
                    ConfigViolation::ResponseNotProcessed {
                        header_mode: ExtProcHeaderMode::Skip,
                        body_mode: ExtProcBodyMode::None,
                        trailer_mode: ExtProcHeaderMode::Send,
                    }
                ),
                ("tools-open".to_owned(), ConfigViolation::ExtProcFailsOpen),
            ]
        );
        // The listener-level settings are still fine: only the routes are named.
        assert_eq!(
            audit_envoy_config(&cfg).unwrap_err().len(),
            2,
            "listener-level mode is conforming"
        );

        // Every forbidden body mode on an override is refused, in either direction.
        for body_mode in FORBIDDEN_BODIES {
            let mut cfg = valid_config();
            cfg.ext_proc.route_overrides = vec![ExtProcRouteOverride {
                route: "r".to_owned(),
                processing_mode: Some(ProcessingMode {
                    request_body_mode: body_mode,
                    ..ProcessingMode::buffered()
                }),
                failure_mode_allow: None,
                grpc_service_overridden: false,
                processing_request_modifier: false,
                async_mode: None,
            }];
            assert_eq!(
                weakened(&cfg),
                vec![(
                    "r".to_owned(),
                    ConfigViolation::ForbiddenBodyMode(body_mode)
                )]
            );
        }

        // A held full-duplex listener has no message timeout; a route that
        // switches back to buffered would inherit Envoy's 200 ms default.
        let mut cfg = valid_config();
        cfg.ext_proc.processing_mode.request_body_mode = HELD;
        cfg.ext_proc.processing_mode.response_body_mode = HELD;
        cfg.ext_proc.message_timeout = None;
        cfg.ext_proc.route_overrides = vec![ExtProcRouteOverride {
            route: "tools-buffered".to_owned(),
            processing_mode: Some(ProcessingMode::buffered()),
            failure_mode_allow: None,
            grpc_service_overridden: false,
            processing_request_modifier: false,
            async_mode: None,
        }];
        assert_eq!(
            weakened(&cfg),
            vec![(
                "tools-buffered".to_owned(),
                ConfigViolation::DefaultMessageTimeoutInherited
            )]
        );

        let named = ConfigViolation::ExtProcOverrideWeakensRoute {
            route: "tools-open".to_owned(),
            violation: Box::new(ConfigViolation::ExtProcFailsOpen),
        }
        .to_string();
        assert!(named.contains("`tools-open`") && named.contains("failure_mode_allow=true"));
    }

    #[test]
    fn ext_authz_must_answer_an_authorizer_failure_with_503() {
        let mut cfg = valid_config();
        cfg.ext_authz.status_on_error = None;
        assert_eq!(
            audit_envoy_config(&cfg).unwrap_err(),
            vec![ConfigViolation::ExtAuthzErrorStatusNot503 {
                status: ENVOY_EXT_AUTHZ_DEFAULT_STATUS_ON_ERROR
            }]
        );
        for status in [200, 403, 500, 502, 504] {
            cfg.ext_authz.status_on_error = Some(status);
            assert_eq!(
                audit_envoy_config(&cfg).unwrap_err(),
                vec![ConfigViolation::ExtAuthzErrorStatusNot503 { status }]
            );
        }
        cfg.ext_authz.status_on_error = Some(REQUIRED_EXT_AUTHZ_STATUS_ON_ERROR);
        assert!(audit_envoy_config(&cfg).is_ok());
    }

    #[test]
    fn per_route_async_mode_override_is_refused() {
        let mut cfg = valid_config();
        cfg.ext_proc.route_overrides = vec![ExtProcRouteOverride {
            route: "async-bypass".to_owned(),
            processing_mode: None,
            failure_mode_allow: None,
            grpc_service_overridden: false,
            processing_request_modifier: false,
            async_mode: Some(true),
        }];
        assert_eq!(
            audit_envoy_config(&cfg).unwrap_err(),
            vec![ConfigViolation::ExtProcOverrideWeakensRoute {
                route: "async-bypass".to_owned(),
                violation: Box::new(ConfigViolation::ExtProcAsyncModeEnabled),
            }]
        );
        cfg.ext_proc.route_overrides[0].async_mode = Some(false);
        assert!(audit_envoy_config(&cfg).is_ok());
    }
}
