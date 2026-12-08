//! Egress enforcement point gateway: pinned-origin credential injection,
//! break-glass origin preservation, immediate kill enforcement, trace baggage
//! stripping, untrusted-tier pool isolation, and exactly-one injection receipts
//! (`SUP-056`, `OPS-030`, `IDN-139`, `IDN-140`, `IDN-142`, `OBS-008`,
//! `OBS-126`, `DEL-080`, `REV-032`, `DEP-035`, `RMP-055`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use http::HeaderName;
use serde::{Deserialize, Serialize};
use tatarus_core::{Reason, SpiffeId, TrustTier, Txn, UnixMillis};
use tatarus_crypto::Signer;
use thiserror::Error;
use zeroize::Zeroize;

use crate::origin::{OriginError, PinnedOrigin, validate_resolved_ips};
use crate::partner::{
    PartnerMessage, PartnerMessageSignature, PartnerSignatureError, sign_partner_message,
    valid_request_target,
};

/// Pool tier of the egress enforcement point (`DEP-034`, `DEP-035`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressPool {
    /// High-assurance / trusted enforcement pool.
    Trusted,
    /// Untrusted-tier pool (`TrustTier = 3`): forbidden from reaching internal backends (`DEP-035`).
    UntrustedTier,
}

impl EgressPool {
    /// Constructs an egress pool classification from a [`TrustTier`].
    #[must_use]
    pub const fn from_trust_tier(tier: TrustTier) -> Self {
        if tier.get() >= 3 {
            Self::UntrustedTier
        } else {
            Self::Trusted
        }
    }
}

/// Destination classification registered in egress routing (`DEL-080`, `DEP-035`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationClass {
    /// External third-party SaaS / remote MCP backend (`SUP-056`).
    ExternalRemoteSaas,
    /// External partner agent/API requiring partner message signatures (`RMP-055`).
    ExternalPartner,
    /// Internal mesh or corporate backend unreachable from untrusted-tier pools (`DEP-035`).
    InternalBackend,
}

/// Kind of egress traffic (`DEL-080`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressTrafficKind {
    /// Standard tool call.
    ToolCall,
    /// Model provider inference route (`DEL-080` requires caller registered as agentic).
    ModelRoute,
    /// Agent-to-agent route (`DEL-080` requires caller registered as agentic).
    AgentRoute,
}

/// Registered allowlist entry for an outbound destination (`SUP-056`, `DEL-080`, `REL-074`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRoutePolicy {
    /// Canonical pinned HTTPS origin.
    pub origin: PinnedOrigin,
    /// Destination classification (external SaaS, partner, or internal).
    pub class: DestinationClass,
    /// Registry-authoritative traffic kind enforced for `DEL-080` (`CC-SWARM-024`).
    pub traffic_kind: EgressTrafficKind,
    /// Partner ID used to sign outbound requests when `class == ExternalPartner` (`RMP-055`).
    pub partner_id: Option<String>,
}

/// Short-lived brokered credential pinned to a single [`PinnedOrigin`] (`SUP-056`, `OPS-030`).
///
/// - Zeroizes its secret value in memory on `Drop`.
/// - Redacts its secret value in `Debug`.
/// - Implements neither `Display` nor `Serialize`.
pub struct PinnedEgressCredential {
    pinned_origin: PinnedOrigin,
    header_name: String,
    header_prefix: String,
    secret: String,
    provider_ttl: Duration,
    expires_at: UnixMillis,
}

impl Drop for PinnedEgressCredential {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for PinnedEgressCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedEgressCredential")
            .field("pinned_origin", &self.pinned_origin)
            .field("header_name", &self.header_name)
            .field("secret", &"<redacted>")
            .field("provider_ttl", &self.provider_ttl)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Errors returned when constructing a [`PinnedEgressCredential`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PinnedCredentialError {
    /// Header name or prefix contained invalid or control characters.
    #[error("credential header name or prefix is invalid")]
    InvalidHeader,
    /// Secret value is empty or contains CR/LF/NUL/control bytes.
    #[error("credential secret value is invalid")]
    InvalidSecret,
    /// Credential is already expired.
    #[error("credential is already expired")]
    Expired,
}

impl PinnedEgressCredential {
    /// Constructs a credential pinned exclusively to `pinned_origin` (`SUP-056`).
    ///
    /// # Errors
    /// Returns [`PinnedCredentialError`] if header/secret validation fails or `expires_at <= now`.
    pub fn new(
        pinned_origin: PinnedOrigin,
        header_name: &str,
        header_prefix: &str,
        secret: String,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> Result<Self, PinnedCredentialError> {
        let header = HeaderName::from_bytes(header_name.as_bytes())
            .map_err(|_| PinnedCredentialError::InvalidHeader)?;
        let lower_header = header.as_str().to_owned();
        let folded_header = lower_header.replace('_', "-");
        if reserved_header(&folded_header)
            || folded_header.starts_with("mcp-")
            || header_prefix.bytes().any(|b| !(0x20..=0x7e).contains(&b))
        {
            return Err(PinnedCredentialError::InvalidHeader);
        }
        if secret.len() < 8 || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(PinnedCredentialError::InvalidSecret);
        }
        if expires_at.0 <= now.0 {
            return Err(PinnedCredentialError::Expired);
        }
        let provider_ttl = expires_at.since(now);
        Ok(Self {
            pinned_origin,
            header_name: lower_header,
            header_prefix: header_prefix.to_owned(),
            secret,
            provider_ttl,
            expires_at,
        })
    }

    /// The sole origin to which this credential may ever be attached (`SUP-056`, `OPS-030`).
    #[must_use]
    pub const fn pinned_origin(&self) -> &PinnedOrigin {
        &self.pinned_origin
    }

    /// Provider-honoured credential validity window recorded in receipts (`IDN-139`).
    #[must_use]
    pub const fn provider_ttl(&self) -> Duration {
        self.provider_ttl
    }

    /// Expiration timestamp.
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    fn formatted_value(&self) -> String {
        if self.header_prefix.is_empty() {
            self.secret.clone()
        } else {
            format!("{} {}", self.header_prefix, self.secret)
        }
    }

    /// Defense-in-depth scrubber ensuring an upstream echoing the injected secret
    /// verbatim or in JSON-escaped, URL-percent-encoded, HTML-entity, or Base64
    /// form never delivers it back to an agent.
    #[must_use]
    pub fn scrub_response_text(&self, text: &str) -> String {
        scrub_egress_secret(text, &self.secret, "[REDACTED_EGRESS_CREDENTIAL]")
    }
}

/// Audit receipt emitted for every single brokered credential injection
/// (`IDN-139`, `IDN-142`, `OBS-008`). Never carries raw secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialInjectionReceipt {
    /// Tenant owning the request.
    pub tenant_id: String,
    /// Calling workload SPIFFE ID.
    pub workload: SpiffeId,
    /// Delegation tree identifier.
    pub txn: Txn,
    /// Canonical pinned origin that received the credential.
    pub pinned_origin: String,
    /// Lowercase header name populated on the outbound request.
    pub header_name: String,
    /// Remaining lifetime (seconds) the provider will honour this credential (`IDN-139`).
    pub provider_ttl_secs: u64,
    /// Injection timestamp.
    pub injected_at: UnixMillis,
}

/// Specific reason an outbound request was refused by [`EgressGateway`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDenyReason {
    /// Calling workload was killed and blocked at egress (`REV-032`).
    WorkloadKilled,
    /// Delegation tree was killed; brokered credential stopped immediately (`IDN-140`).
    TreeKilled,
    /// Destination origin is not on the default-deny allowlist (`REL-074`).
    DestinationNotAllowlisted,
    /// Resolved IP set was empty or contained a private/loopback/metadata IP (SSRF defense).
    SsrfBlocked(OriginError),
    /// Untrusted-tier pool attempted to reach an internal backend (`DEP-035`).
    UntrustedPoolInternalBackendForbidden,
    /// Calling workload requested a model or agent route without agentic registration (`DEL-080`).
    ServerNotRegisteredAsAgentic,
    /// Request's declared traffic kind disagreed with the route's registered kind (`CC-SWARM-024`).
    TrafficKindMismatch,
    /// Brokered credential's pinned origin did not match request origin (`SUP-056`, `OPS-030`).
    CredentialOriginMismatch,
    /// Brokered credential was already expired at egress time.
    CredentialExpired,
    /// Outbound partner route required a signer or failed message signing (`RMP-055`).
    PartnerSigningFailed(String),
    /// Upstream returned a redirect to a different origin (`SUP-056`).
    CrossOriginRedirectForbidden,
    /// Method or request target is not a valid origin-form request.
    InvalidRequestTarget,
    /// An inbound header name or value was invalid.
    InvalidInboundHeader,
}

/// Outbound request submitted to [`EgressGateway::prepare_outbound`].
pub struct EgressRequest<'a> {
    /// Tenant identifier.
    pub tenant_id: &'a str,
    /// Calling workload SPIFFE ID.
    pub workload: &'a SpiffeId,
    /// Delegation tree (`Txn`) identifier.
    pub txn: &'a Txn,
    /// Caller/request pool tier (`DEP-035`; combined monotonically with the gateway's own deployment pool).
    pub pool: EgressPool,
    /// Traffic kind (`ToolCall`, `ModelRoute`, or `AgentRoute`; validated against route's registered kind).
    pub traffic_kind: EgressTrafficKind,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: &'a str,
    /// Target HTTPS [`PinnedOrigin`].
    pub destination: &'a PinnedOrigin,
    /// Request path and optional query string starting with `'/'`.
    pub path_and_query: &'a str,
    /// DNS-resolved IP addresses for `destination` checked before connecting.
    pub resolved_ips: &'a [IpAddr],
    /// Inbound request headers (will be sanitized: `baggage` and caller `authorization` stripped).
    pub inbound_headers: &'a [(String, String)],
    /// Request body bytes.
    pub body: &'a [u8],
    /// Optional brokered credential to inject strictly for its pinned origin (`SUP-056`).
    pub credential: Option<&'a PinnedEgressCredential>,
    /// Optional partner-route signing nonce (required on `ExternalPartner` routes).
    pub partner_nonce: Option<&'a str>,
    /// Break-glass bypass flag (`OPS-030`: NEVER widens pinned-origin or lifts kills!).
    pub break_glass_bypass: bool,
}

/// Approved outbound request ready for wire transmission.
///
/// Header values may hold injected credentials, so `Debug` redacts sensitive
/// header values to prevent accidental logging. Carries the exact vetted IP
/// address list (`CCA-002`) so the transport dials ONLY a pre-validated address
/// (with SNI/`Host` pinned to `destination`) and never re-resolves DNS.
pub struct ApprovedEgressRequest {
    /// Target origin.
    pub destination: PinnedOrigin,
    /// Exact pre-validated IP addresses the outbound transport is permitted to dial (`CCA-002`).
    vetted_ips: Vec<IpAddr>,
    /// Sanitized outbound headers (zero `baggage` on external routes; credential injected if applicable).
    pub headers: Vec<(String, String)>,
    /// Optional partner-route signature envelope (`RMP-055`).
    pub partner_signature: Option<PartnerMessageSignature>,
    /// Exactly one receipt if a credential was injected (`IDN-142`, `OBS-008`), else `None`.
    pub injection_receipt: Option<CredentialInjectionReceipt>,
    /// Number of `baggage` headers stripped (`OBS-126`).
    pub stripped_baggage_count: usize,
}

impl ApprovedEgressRequest {
    /// Exact IP addresses vetted by [`EgressGateway::prepare_outbound`] (`CCA-002`).
    ///
    /// Outbound transports MUST connect strictly to an address in this slice
    /// (with TLS SNI and `Host` set to `self.destination`) rather than performing
    /// a second DNS resolution.
    #[must_use]
    pub fn vetted_ips(&self) -> &[IpAddr] {
        &self.vetted_ips
    }

    /// Returns `true` iff `dial_ip` is present in [`Self::vetted_ips`] (`CCA-002`).
    #[must_use]
    pub fn permits_dial_addr(&self, dial_ip: IpAddr) -> bool {
        self.vetted_ips.contains(&dial_ip)
    }
}

impl fmt::Debug for ApprovedEgressRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovedEgressRequest")
            .field("destination", &self.destination)
            .field("vetted_ip_count", &self.vetted_ips.len())
            .field("header_count", &self.headers.len())
            .field("has_partner_signature", &self.partner_signature.is_some())
            .field("injection_receipt", &self.injection_receipt)
            .field("stripped_baggage_count", &self.stripped_baggage_count)
            .finish()
    }
}

impl Drop for ApprovedEgressRequest {
    fn drop(&mut self) {
        for (name, value) in &mut self.headers {
            name.zeroize();
            value.zeroize();
        }
    }
}

/// Outcome of [`EgressGateway::prepare_outbound`].
#[derive(Debug)]
pub enum EgressOutcome {
    /// Request cleared all egress invariants and is ready to dispatch.
    Allow(Box<ApprovedEgressRequest>),
    /// Request was refused fail-closed.
    Deny {
        /// HTTP status code (`403` or `502`).
        http_status: u16,
        /// Canonical [`Reason`].
        reason: Reason,
        /// Detailed egress refusal reason.
        detail: EgressDenyReason,
    },
}

/// Default maximum number of [`CredentialInjectionReceipt`] entries buffered in
/// memory on [`EgressGateway`] before oldest entries are evicted (`TG-AUD-058`).
pub const MAX_IN_MEMORY_RECEIPTS: usize = 16_384;

/// Errors returned when registering or updating an [`EgressRoutePolicy`] (`F104-2`, `CC-SWARM-024`, `CCA-016`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouteRegistrationError {
    /// An `ExternalPartner` route must specify a non-empty `partner_id`.
    #[error("ExternalPartner route requires a non-empty partner_id")]
    MissingPartnerId,
    /// Non-partner routes must not carry a `partner_id`.
    #[error("non-partner route must not declare a partner_id")]
    UnexpectedPartnerId,
    /// Overwriting an existing route attempted to change or downgrade its destination security class.
    #[error(
        "refusing destination class change from {existing:?} to {attempted:?} without explicit remove_route"
    )]
    SecurityClassDowngrade {
        /// Currently registered destination class.
        existing: DestinationClass,
        /// Attempted replacement destination class.
        attempted: DestinationClass,
    },
    /// Overwriting an existing route attempted to change its registered `traffic_kind` (`CC-SWARM-024`).
    #[error(
        "refusing traffic_kind change from {existing:?} to {attempted:?} without explicit remove_route"
    )]
    TrafficKindChange {
        /// Currently registered traffic kind.
        existing: EgressTrafficKind,
        /// Attempted replacement traffic kind.
        attempted: EgressTrafficKind,
    },
}

/// Stateful egress enforcement point (`egress` component).
#[derive(Debug)]
pub struct EgressGateway {
    pool: EgressPool,
    routes: BTreeMap<PinnedOrigin, EgressRoutePolicy>,
    agentic_callers: BTreeSet<SpiffeId>,
    killed_workloads: BTreeSet<String>,
    killed_trees: BTreeSet<String>,
    receipt_log: Vec<CredentialInjectionReceipt>,
    max_in_memory_receipts: usize,
    total_receipts_emitted: u64,
}

impl Default for EgressGateway {
    fn default() -> Self {
        Self {
            pool: EgressPool::Trusted,
            routes: BTreeMap::new(),
            agentic_callers: BTreeSet::new(),
            killed_workloads: BTreeSet::new(),
            killed_trees: BTreeSet::new(),
            receipt_log: Vec::new(),
            max_in_memory_receipts: MAX_IN_MEMORY_RECEIPTS,
            total_receipts_emitted: 0,
        }
    }
}

impl EgressGateway {
    /// Creates a new default-deny [`EgressGateway`] in the [`EgressPool::Trusted`] pool.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new default-deny [`EgressGateway`] pinned to its deployment [`EgressPool`]
    /// tier (`DEP-035`, `CC-SWARM-024`) so requests cannot downgrade an untrusted-tier gateway
    /// to reach internal backends.
    #[must_use]
    pub fn for_pool(pool: EgressPool) -> Self {
        Self {
            pool,
            ..Self::default()
        }
    }

    /// Pins this gateway instance to a deployment [`EgressPool`] tier (`DEP-035`, `CC-SWARM-024`).
    #[must_use]
    pub const fn with_pool(mut self, pool: EgressPool) -> Self {
        self.pool = pool;
        self
    }

    /// Deployment [`EgressPool`] tier configured on this gateway.
    #[must_use]
    pub const fn pool(&self) -> EgressPool {
        self.pool
    }

    /// Configures the maximum number of [`CredentialInjectionReceipt`] records
    /// buffered in memory before oldest entries are evicted (`TG-AUD-058`).
    #[must_use]
    pub fn with_max_in_memory_receipts(mut self, max_receipts: usize) -> Self {
        self.max_in_memory_receipts = max_receipts.max(1);
        self
    }

    /// Validates and registers an explicitly allowlisted destination route,
    /// refusing missing `partner_id` on `ExternalPartner` routes and refusing
    /// destination security-class or traffic-kind changes (`REL-074`, `F104-2`, `CC-SWARM-024`).
    ///
    /// # Errors
    /// Returns [`RouteRegistrationError`] if `policy` violates partner-ID or
    /// class/kind immutability invariants.
    pub fn try_register_route(
        &mut self,
        policy: EgressRoutePolicy,
    ) -> Result<(), RouteRegistrationError> {
        match policy.class {
            DestinationClass::ExternalPartner => {
                if policy
                    .partner_id
                    .as_deref()
                    .is_none_or(|id| id.trim().is_empty())
                {
                    return Err(RouteRegistrationError::MissingPartnerId);
                }
            }
            DestinationClass::ExternalRemoteSaas | DestinationClass::InternalBackend => {
                if policy.partner_id.is_some() {
                    return Err(RouteRegistrationError::UnexpectedPartnerId);
                }
            }
        }
        if let Some(existing) = self.routes.get(&policy.origin) {
            if existing.class != policy.class {
                return Err(RouteRegistrationError::SecurityClassDowngrade {
                    existing: existing.class,
                    attempted: policy.class,
                });
            }
            if existing.traffic_kind != policy.traffic_kind {
                return Err(RouteRegistrationError::TrafficKindChange {
                    existing: existing.traffic_kind,
                    attempted: policy.traffic_kind,
                });
            }
        }
        self.routes.insert(policy.origin.clone(), policy);
        Ok(())
    }

    /// Explicitly removes a previously allowlisted destination route so an
    /// operator can decommission or intentionally re-classify an origin (`F104-2`).
    pub fn remove_route(&mut self, origin: &PinnedOrigin) -> Option<EgressRoutePolicy> {
        self.routes.remove(origin)
    }

    /// Registers an explicitly allowlisted destination route (`REL-074`, `CCA-016`),
    /// returning any [`RouteRegistrationError`] instead of silently discarding it.
    ///
    /// # Errors
    /// Returns [`RouteRegistrationError`] on invalid partner metadata or attempted
    /// in-place class/kind reclassification.
    pub fn register_route(
        &mut self,
        policy: EgressRoutePolicy,
    ) -> Result<(), RouteRegistrationError> {
        self.try_register_route(policy)
    }

    /// Updates caller registration from the trusted Registry snapshot (`DEL-080`).
    pub fn set_agentic_caller(&mut self, workload: SpiffeId, registered: bool) {
        if registered {
            self.agentic_callers.insert(workload);
        } else {
            self.agentic_callers.remove(&workload);
        }
    }

    /// Applies a workload kill blocking that workload at egress immediately,
    /// even without a token (`REV-032`).
    pub fn kill_workload(&mut self, workload: &SpiffeId) {
        self.killed_workloads.insert(workload.as_str().to_owned());
    }

    /// Applies a tree kill stopping all brokered credential usage immediately (`IDN-140`).
    pub fn kill_tree(&mut self, txn: &Txn) {
        self.killed_trees.insert(txn.as_str().to_owned());
    }

    /// Currently buffered [`CredentialInjectionReceipt`] records (`OBS-008`, `IDN-142`).
    #[must_use]
    pub fn injection_receipts(&self) -> &[CredentialInjectionReceipt] {
        &self.receipt_log
    }

    /// Monotonic total count of [`CredentialInjectionReceipt`] records emitted
    /// since gateway startup, independent of ring eviction or draining (`TG-AUD-058`).
    #[must_use]
    pub const fn total_injection_receipts_emitted(&self) -> u64 {
        self.total_receipts_emitted
    }

    /// Drains all buffered [`CredentialInjectionReceipt`] records for durable
    /// WAL/audit spool flushing while freeing gateway memory (`TG-AUD-058`).
    pub fn drain_injection_receipts(&mut self) -> Vec<CredentialInjectionReceipt> {
        std::mem::take(&mut self.receipt_log)
    }

    /// Evaluates an HTTP redirect target against the original pinned origin (`SUP-056`, `OPS-030`).
    ///
    /// Redirects may only reuse the original allowlisted origin. A different
    /// origin requires a new request through the complete egress policy.
    ///
    /// # Errors
    /// Returns [`EgressDenyReason::CrossOriginRedirectForbidden`] on any origin change
    /// or malformed redirect origin.
    pub fn validate_redirect_target(
        &self,
        original_origin: &PinnedOrigin,
        redirect_raw_origin: &str,
        credential_was_injected: bool,
    ) -> Result<(), EgressDenyReason> {
        if credential_was_injected {
            return Err(EgressDenyReason::CrossOriginRedirectForbidden);
        }
        let Ok(target) = PinnedOrigin::parse(redirect_raw_origin) else {
            return Err(EgressDenyReason::CrossOriginRedirectForbidden);
        };
        if &target != original_origin {
            return Err(EgressDenyReason::CrossOriginRedirectForbidden);
        };
        if !self.routes.contains_key(&target) {
            return Err(EgressDenyReason::CrossOriginRedirectForbidden);
        }
        Ok(())
    }

    /// Evaluates an HTTP redirect target against the original pinned origin,
    /// re-validates its freshly resolved IP addresses against DNS-rebinding /
    /// SSRF when the route is external (`SUP-056`, `OPS-030`), and returns the
    /// exact vetted IP list the transport MUST dial (`CCA-002`).
    ///
    /// # Errors
    /// Returns [`EgressDenyReason::CrossOriginRedirectForbidden`] on origin mismatch
    /// and [`EgressDenyReason::SsrfBlocked`] if an external route resolves to a
    /// non-globally-routable IP set.
    pub fn validate_redirect_target_pinned(
        &self,
        original_origin: &PinnedOrigin,
        redirect_raw_origin: &str,
        resolved_ips: &[IpAddr],
        credential_was_injected: bool,
    ) -> Result<Vec<IpAddr>, EgressDenyReason> {
        self.validate_redirect_target(
            original_origin,
            redirect_raw_origin,
            credential_was_injected,
        )?;
        if let Some(route) = self.routes.get(original_origin)
            && route.class != DestinationClass::InternalBackend
            && let Err(err) = validate_resolved_ips(resolved_ips)
        {
            return Err(EgressDenyReason::SsrfBlocked(err));
        }
        Ok(resolved_ips.to_vec())
    }

    /// Evaluates an HTTP redirect target against the original pinned origin and
    /// re-validates the redirect target's freshly resolved IP addresses against
    /// DNS-rebinding / SSRF when the route is external (`SUP-056`, `OPS-030`).
    ///
    /// Prefer [`Self::validate_redirect_target_pinned`] when the transport needs
    /// the returned vetted IP list directly (`CCA-002`).
    ///
    /// # Errors
    /// Returns [`EgressDenyReason::CrossOriginRedirectForbidden`] on origin mismatch
    /// and [`EgressDenyReason::SsrfBlocked`] if an external route resolves to a
    /// non-globally-routable IP set.
    pub fn validate_redirect_target_with_ips(
        &self,
        original_origin: &PinnedOrigin,
        redirect_raw_origin: &str,
        resolved_ips: &[IpAddr],
        credential_was_injected: bool,
    ) -> Result<(), EgressDenyReason> {
        self.validate_redirect_target_pinned(
            original_origin,
            redirect_raw_origin,
            resolved_ips,
            credential_was_injected,
        )
        .map(|_| ())
    }

    /// Enforces all egress invariants and prepares an outbound request.
    ///
    /// Order of fail-closed checks:
    /// 1. Workload kill (`REV-032`) — enforced even without a token or under break-glass.
    /// 2. Tree kill (`IDN-140`) — stops brokered credential use immediately.
    /// 3. Default-deny destination allowlist (`REL-074`).
    /// 4. Untrusted-tier pool isolation (`DEP-035`, enforced on both gateway pool and request pool).
    /// 5. Non-agentic model/agent route refusal (`DEL-080`, enforced on Registry route kind + request kind).
    /// 6. SSRF check on resolved IP addresses for external destinations, bound into `ApprovedEgressRequest::vetted_ips`.
    /// 7. Pinned-origin credential verification (`SUP-056`, `OPS-030` — immune to bypass!).
    /// 8. Header sanitization: strip `baggage` on external destinations (`OBS-126`) and
    ///    caller `authorization` when injecting brokered credentials. Pin the authority.
    /// 9. Partner-route outbound cryptographic signature (`RMP-055`).
    /// 10. Exactly-one receipt emission per credential injection (`IDN-142`, `OBS-008`).
    pub fn prepare_outbound(
        &mut self,
        req: &EgressRequest<'_>,
        partner_signer: Option<&dyn Signer>,
        now: UnixMillis,
    ) -> EgressOutcome {
        // 1. Workload kill blocks at egress immediately, even with no token (`REV-032`).
        if self.killed_workloads.contains(req.workload.as_str()) {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::Revoked,
                detail: EgressDenyReason::WorkloadKilled,
            };
        }

        // 2. Tree kill stops brokered credential use immediately (`IDN-140`).
        if self.killed_trees.contains(req.txn.as_str()) {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::Revoked,
                detail: EgressDenyReason::TreeKilled,
            };
        }

        // 3. Default-deny destination allowlist (`REL-074`).
        let Some(route) = self.routes.get(req.destination) else {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: EgressDenyReason::DestinationNotAllowlisted,
            };
        };

        // 4. Untrusted-tier pool cannot reach an internal backend (`DEP-035`, `CC-SWARM-024`).
        //    Enforced monotonically against BOTH the gateway's fixed pool tier and `req.pool`.
        let effective_pool =
            if self.pool == EgressPool::UntrustedTier || req.pool == EgressPool::UntrustedTier {
                EgressPool::UntrustedTier
            } else {
                EgressPool::Trusted
            };
        if effective_pool == EgressPool::UntrustedTier
            && route.class == DestinationClass::InternalBackend
        {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: EgressDenyReason::UntrustedPoolInternalBackendForbidden,
            };
        }

        // 5. Model and agent routes require a server registered as agentic (`DEL-080`, `CC-SWARM-024`).
        //    Enforced against the route's Registry-authoritative `traffic_kind` first so a caller
        //    cannot bypass `DEL-080` by claiming `ToolCall`, AND any mismatch with `req.traffic_kind`
        //    fails closed.
        let requires_agentic = matches!(
            route.traffic_kind,
            EgressTrafficKind::ModelRoute | EgressTrafficKind::AgentRoute
        ) || matches!(
            req.traffic_kind,
            EgressTrafficKind::ModelRoute | EgressTrafficKind::AgentRoute
        );
        if requires_agentic && !self.agentic_callers.contains(req.workload) {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: EgressDenyReason::ServerNotRegisteredAsAgentic,
            };
        }
        if req.traffic_kind != route.traffic_kind {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: EgressDenyReason::TrafficKindMismatch,
            };
        }

        if !valid_request_target(req.method, req.path_and_query) {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyError,
                detail: EgressDenyReason::InvalidRequestTarget,
            };
        }

        // 6. External destinations MUST resolve strictly to globally routable IPs (SSRF defense).
        let is_external = matches!(
            route.class,
            DestinationClass::ExternalRemoteSaas | DestinationClass::ExternalPartner
        );
        if is_external && let Err(e) = validate_resolved_ips(req.resolved_ips) {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: EgressDenyReason::SsrfBlocked(e),
            };
        }
        let vetted_ips = req.resolved_ips.to_vec();

        // 7. Pinned-origin credential check (`SUP-056`, `OPS-030`).
        //    Notice `req.break_glass_bypass` is deliberately NOT allowed to relax this check!
        let _bypass_cannot_widen_origin = req.break_glass_bypass;
        if let Some(cred) = req.credential {
            if cred.pinned_origin() != req.destination {
                return EgressOutcome::Deny {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: EgressDenyReason::CredentialOriginMismatch,
                };
            }
            if cred.expires_at().0 <= now.0 {
                return EgressOutcome::Deny {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: EgressDenyReason::CredentialExpired,
                };
            }
        }

        // 8. Sanitize outbound headers: reject CRLF/control-byte header injection,
        //    strip `baggage` for external destinations (`OBS-126`), strip caller-supplied
        //    authority and signature fields on every route, and strip caller-supplied
        //    credential header before injection.
        let mut headers = Vec::with_capacity(req.inbound_headers.len().saturating_add(2));
        let mut stripped_baggage_count: usize = 0;
        let injected_header_name = req.credential.map(|c| c.header_name.as_str());
        let authority = req.destination.host_header();
        headers.push(("host".to_owned(), authority));

        for (k, v) in req.inbound_headers {
            let lower = k.to_ascii_lowercase();
            if HeaderName::from_bytes(k.as_bytes()).is_err()
                || v.bytes().any(|b| b != b'\t' && !(0x20..=0x7e).contains(&b))
            {
                return EgressOutcome::Deny {
                    http_status: 403,
                    reason: Reason::PolicyError,
                    detail: EgressDenyReason::InvalidInboundHeader,
                };
            }
            let folded = lower.replace('_', "-");
            let collapsed = lower.replace(['_', '-'], "");
            if is_external && (folded == "baggage" || collapsed == "baggage") {
                stripped_baggage_count = stripped_baggage_count.saturating_add(1);
                continue;
            }
            if is_external && (folded == "tracestate" || collapsed == "tracestate") {
                continue;
            }
            if reserved_header(&folded) || folded.starts_with("mcp-") {
                continue;
            }
            if let Some(target_hdr) = injected_header_name
                && (folded == target_hdr.replace('_', "-")
                    || collapsed == target_hdr.replace(['_', '-'], ""))
            {
                continue;
            }
            if matches!(
                folded.as_str(),
                "authorization" | "proxy-authorization" | "cookie"
            ) || matches!(
                collapsed.as_str(),
                "authorization" | "proxyauthorization" | "cookie"
            ) {
                continue;
            }
            headers.push((lower, v.clone()));
        }

        // 9. Partner-route outbound cryptographic message signature (`RMP-055`).
        let partner_signature = if route.class == DestinationClass::ExternalPartner {
            let Some(signer) = partner_signer else {
                return EgressOutcome::Deny {
                    http_status: 502,
                    reason: Reason::DependencyUnavailable,
                    detail: EgressDenyReason::PartnerSigningFailed(
                        "partner route requires a configured signing key".to_owned(),
                    ),
                };
            };
            let Some(partner_id) = route.partner_id.as_deref() else {
                return EgressOutcome::Deny {
                    http_status: 502,
                    reason: Reason::DependencyUnavailable,
                    detail: EgressDenyReason::PartnerSigningFailed(
                        "partner route missing configured partner_id".to_owned(),
                    ),
                };
            };
            let Some(nonce) = req.partner_nonce else {
                return EgressOutcome::Deny {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: EgressDenyReason::PartnerSigningFailed(
                        "partner route requires a fresh signing nonce".to_owned(),
                    ),
                };
            };
            let pmsg = PartnerMessage {
                method: req.method,
                origin: req.destination,
                path_and_query: req.path_and_query,
                body: req.body,
            };
            match sign_partner_message(
                signer,
                partner_id,
                &pmsg,
                nonce,
                now,
                crate::partner::DEFAULT_MAX_SIGNATURE_TTL,
            ) {
                Ok(sig) => {
                    headers.extend(sig.headers());
                    Some(sig)
                }
                Err(e) => {
                    return EgressOutcome::Deny {
                        http_status: 502,
                        reason: Reason::DependencyUnavailable,
                        detail: EgressDenyReason::PartnerSigningFailed(format_sig_err(&e)),
                    };
                }
            }
        } else {
            None
        };

        // 10. Inject brokered credential and emit EXACTLY ONE receipt (`IDN-139`, `IDN-142`, `OBS-008`).
        let injection_receipt = if let Some(cred) = req.credential {
            headers.push((cred.header_name.clone(), cred.formatted_value()));
            let receipt = CredentialInjectionReceipt {
                tenant_id: req.tenant_id.to_owned(),
                workload: req.workload.clone(),
                txn: req.txn.clone(),
                pinned_origin: cred.pinned_origin().canonical_string(),
                header_name: cred.header_name.clone(),
                provider_ttl_secs: cred.provider_ttl().as_secs(),
                injected_at: now,
            };
            if self.receipt_log.len() >= self.max_in_memory_receipts {
                let drop_count = if self.max_in_memory_receipts <= 1024 {
                    1
                } else {
                    self.max_in_memory_receipts / 8
                };
                self.receipt_log
                    .drain(0..drop_count.min(self.receipt_log.len()));
            }
            self.receipt_log.push(receipt.clone());
            self.total_receipts_emitted = self.total_receipts_emitted.saturating_add(1);
            Some(receipt)
        } else {
            None
        };

        EgressOutcome::Allow(Box::new(ApprovedEgressRequest {
            destination: req.destination.clone(),
            vetted_ips,
            headers,
            partner_signature,
            injection_receipt,
            stripped_baggage_count,
        }))
    }
}

fn reserved_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "signature"
            | "signature-input"
            | "content-digest"
            | "forwarded"
            | "x-forwarded"
            | "x-real-ip"
            | "x-client-ip"
            | "x-client-cert"
            | "content-length"
            | "transfer-encoding"
            | "te"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "upgrade"
            | "trailer"
    ) || name.starts_with("x-tatarus-")
        || name.starts_with("x-forwarded-")
        || name.starts_with("x-envoy-")
}

fn scrub_egress_secret(text: &str, secret: &str, replacement: &str) -> String {
    if secret.is_empty() {
        return text.to_owned();
    }
    let mut out = text.to_owned();
    let json_escaped = {
        let mut s = String::with_capacity(secret.len());
        for ch in secret.chars() {
            match ch {
                '"' => s.push_str("\\\""),
                '\\' => s.push_str("\\\\"),
                '/' => s.push_str("\\/"),
                _ => s.push(ch),
            }
        }
        s
    };
    let pct_part = |upper: bool| {
        let hex = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let mut s = String::with_capacity(secret.len());
        for b in secret.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                s.push(char::from(b));
            } else {
                s.push('%');
                if let Some(&hi) = hex.get(usize::from(b >> 4)) {
                    s.push(char::from(hi));
                }
                if let Some(&lo) = hex.get(usize::from(b & 0x0f)) {
                    s.push(char::from(lo));
                }
            }
        }
        s
    };
    let pct_all = |upper: bool| {
        let hex = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let mut s = String::with_capacity(secret.len().saturating_mul(3));
        for b in secret.bytes() {
            s.push('%');
            if let Some(&hi) = hex.get(usize::from(b >> 4)) {
                s.push(char::from(hi));
            }
            if let Some(&lo) = hex.get(usize::from(b & 0x0f)) {
                s.push(char::from(lo));
            }
        }
        s
    };
    let html_escaped = {
        let mut s = String::with_capacity(secret.len());
        for ch in secret.chars() {
            match ch {
                '&' => s.push_str("&amp;"),
                '<' => s.push_str("&lt;"),
                '>' => s.push_str("&gt;"),
                '"' => s.push_str("&quot;"),
                '\'' => s.push_str("&#39;"),
                _ => s.push(ch),
            }
        }
        s
    };
    let b64_std = tatarus_crypto::b64_encode(secret.as_bytes());
    let b64_std_nopad = b64_std.trim_end_matches('=').to_owned();
    let b64_url_nopad = tatarus_crypto::b64url_encode(secret.as_bytes());
    let b64_url = b64_std.replace('+', "-").replace('/', "_");

    for needle in [
        secret,
        &json_escaped,
        &pct_part(true),
        &pct_part(false),
        &pct_all(true),
        &pct_all(false),
        &html_escaped,
        &b64_std,
        &b64_std_nopad,
        &b64_url,
        &b64_url_nopad,
    ] {
        if !needle.is_empty() && out.contains(needle) {
            out = out.replace(needle, replacement);
        }
    }

    let decoded = decode_egress_escapes(&out);
    if decoded.contains(secret) {
        return replacement.to_owned();
    }
    out
}

fn decode_egress_escapes(text: &str) -> String {
    let stage1 = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#X27;", "'");
    let bytes = stage1.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\' {
            if let Some(&next) = bytes.get(i.saturating_add(1)) {
                match next {
                    b'"' | b'\\' | b'/' => {
                        out.push(char::from(next));
                        i = i.saturating_add(2);
                        continue;
                    }
                    b'u' => {
                        if let Some(hex_slice) = bytes.get(i.saturating_add(2)..i.saturating_add(6))
                            && let Ok(hex_str) = std::str::from_utf8(hex_slice)
                            && let Ok(code) = u32::from_str_radix(hex_str, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                            i = i.saturating_add(6);
                            continue;
                        }
                    }
                    _ => {}
                }
            }
        } else if b == b'%'
            && let Some(hex_slice) = bytes.get(i.saturating_add(1)..i.saturating_add(3))
            && let Ok(hex_str) = std::str::from_utf8(hex_slice)
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
            && val.is_ascii_graphic()
        {
            out.push(char::from(val));
            i = i.saturating_add(3);
            continue;
        }
        if let Some(ch) = stage1.get(i..).and_then(|rest| rest.chars().next()) {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn format_sig_err(err: &PartnerSignatureError) -> String {
    err.to_string()
}
