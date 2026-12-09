//! Egress enforcement point gateway: pinned-origin credential injection,
//! break-glass origin preservation, immediate kill enforcement, trace baggage
//! stripping, untrusted-tier pool isolation, and exactly-one injection receipts
//! (`SUP-056`, `OPS-030`, `IDN-139`, `IDN-140`, `IDN-142`, `OBS-008`,
//! `OBS-126`, `DEL-080`, `REV-032`, `DEP-035`, `RMP-055`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use http::HeaderName;
use serde::{Deserialize, Serialize};
use tatarus_core::{Reason, Sha256Digest, SpiffeId, TrustTier, Txn, UnixMillis};
use tatarus_crypto::{Signer, sha256};
use thiserror::Error;
use zeroize::Zeroize;

use crate::origin::{
    OriginError, PinnedOrigin, validate_internal_resolved_ips, validate_resolved_ips,
};
use crate::partner::{
    PartnerMessage, PartnerMessageSignature, PartnerSignatureError, sign_partner_message,
    valid_request_target,
};

/// Pool tier of the egress enforcement point (`DEP-034`, `DEP-035`).
///
/// It is a property of the deployment, fixed when the gateway is built with
/// [`EgressGateway::new`]. A request carries no pool of its own.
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
///
/// A route carries the kind the Registry records for its destination
/// ([`EgressRoutePolicy::kind`]); a request carries the kind the hosting data
/// plane classified the call as ([`EgressRequest::traffic_kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressTrafficKind {
    /// Standard tool call.
    ToolCall,
    /// Model provider inference route (`DEL-080` requires caller registered as agentic).
    ModelRoute,
    /// Agent-to-agent route (`DEL-080` requires caller registered as agentic).
    AgentRoute,
}

impl EgressTrafficKind {
    /// Whether traffic of this kind is refused to a caller not registered as
    /// agentic (`DEL-080`): true for a model route and an agent route.
    #[must_use]
    pub const fn needs_agentic_caller(self) -> bool {
        matches!(self, Self::ModelRoute | Self::AgentRoute)
    }
}

/// Registered allowlist entry for an outbound destination (`SUP-056`, `DEL-080`, `REL-074`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRoutePolicy {
    /// Canonical pinned HTTPS origin.
    pub origin: PinnedOrigin,
    /// Destination classification (external SaaS, partner, or internal).
    pub class: DestinationClass,
    /// What the Registry records the destination to be: a tool, a model or an
    /// agent (`DEL-080`). A route registered as a model or an agent is refused to
    /// any caller not registered as agentic, whatever kind the request declares.
    pub kind: EgressTrafficKind,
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
        if secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_graphic()) {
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
    /// never delivers it back to an agent.
    #[must_use]
    pub fn scrub_response_text(&self, text: &str) -> String {
        if self.secret.is_empty() || !text.contains(&self.secret) {
            return text.to_owned();
        }
        text.replace(&self.secret, "[REDACTED_EGRESS_CREDENTIAL]")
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
    /// The SHA-256 digest of the body the enforcement hook authorised, which
    /// is the digest of the body this gateway approved and the only body
    /// [`ApprovedEgressRequest::send`] puts on the wire (CR-13). A verifier
    /// matches the bytes that were sent to the decision with it.
    pub body_digest: Sha256Digest,
    /// The sequence number of the WAL record of the decision (the dispatch
    /// intent or the receipt) the hook bound the body to (CR-13).
    pub intent_seq: u64,
}

/// What the enforcement hook bound an outbound call to: the SHA-256 digest
/// of the canonical body it authorised, and the sequence number of the WAL
/// record of that decision (CR-13). It is the egress-side copy of
/// `tatarus_pep::Binding`, which `tatarus_pep::Bound::binding` gives the
/// adapter after every gate allowed the call.
///
/// This crate does not link `tatarus-pep`, so the binding arrives as two
/// values and the gateway cannot tell who made them. What it can do, and
/// does, is refuse every body whose digest is not the one in the binding:
/// at [`EgressGateway::prepare_outbound`], where the body is approved, and
/// again at [`ApprovedEgressRequest::send`], the only path that puts bytes
/// on the wire. An adapter must copy the values from the hook's binding and
/// from nothing else; a binding computed over the bytes to send instead
/// would make the check vacuous.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardBinding {
    body_digest: Sha256Digest,
    intent_seq: u64,
}

impl ForwardBinding {
    /// The binding of a decision: `body_digest` as the hook digested the
    /// authorised body, `intent_seq` as the WAL numbered the decision's record.
    #[must_use]
    pub const fn new(body_digest: Sha256Digest, intent_seq: u64) -> Self {
        Self {
            body_digest,
            intent_seq,
        }
    }

    /// The SHA-256 digest of the body the hook authorised.
    #[must_use]
    pub const fn body_digest(&self) -> Sha256Digest {
        self.body_digest
    }

    /// The WAL record of the decision.
    #[must_use]
    pub const fn intent_seq(&self) -> u64 {
        self.intent_seq
    }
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
    /// Resolved IP set was empty, or held an address the route's class refuses:
    /// any non-global address on an external route, a loopback, unspecified,
    /// link-local, multicast or cloud-metadata address on an internal one (SSRF
    /// defense).
    SsrfBlocked(OriginError),
    /// Untrusted-tier pool attempted to reach an internal backend (`DEP-035`).
    UntrustedPoolInternalBackendForbidden,
    /// Calling workload requested a model or agent route without agentic registration (`DEL-080`).
    ServerNotRegisteredAsAgentic,
    /// Brokered credential's pinned origin did not match request origin (`SUP-056`, `OPS-030`).
    CredentialOriginMismatch,
    /// Brokered credential was already expired at egress time.
    CredentialExpired,
    /// Outbound partner route required a signer or failed message signing (`RMP-055`).
    PartnerSigningFailed(String),
    /// Upstream returned a redirect to a different origin (`SUP-056`).
    CrossOriginRedirectForbidden,
    /// Upstream answered a request that carried a brokered credential with a
    /// redirect. A credentialed request follows no redirect, not even one to
    /// its own pinned origin (`IDN-128`, `TG-AUD-090`).
    RedirectAfterCredentialInjection,
    /// Method or request target is not a valid origin-form request.
    InvalidRequestTarget,
    /// An inbound header name or value was invalid.
    InvalidInboundHeader,
    /// The body is not the body the enforcement hook authorised: its SHA-256
    /// digest is not the one in the request's [`ForwardBinding`] (CR-13).
    /// Nothing is sent.
    BodyNotAuthorised,
    /// The injection receipt for this call could not be recorded: the
    /// in-memory receipt ring is full and nothing has drained it (CR-25).
    /// No record, no action: the credential is not injected and the request
    /// is not approved, so that no injection ever happens without a receipt
    /// that survives to the durable spool.
    ReceiptNotRecorded,
}

/// Outbound request submitted to [`EgressGateway::prepare_outbound`].
pub struct EgressRequest<'a> {
    /// Tenant identifier.
    pub tenant_id: &'a str,
    /// Calling workload SPIFFE ID.
    pub workload: &'a SpiffeId,
    /// Delegation tree (`Txn`) identifier.
    pub txn: &'a Txn,
    /// How the hosting data plane classifies this call (`DEL-080`). It can only
    /// add the agentic-caller check: a route registered as a model or an agent
    /// needs an agentic caller even when this says `ToolCall`.
    pub traffic_kind: EgressTrafficKind,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: &'a str,
    /// Target HTTPS [`PinnedOrigin`].
    pub destination: &'a PinnedOrigin,
    /// Request path and optional query string starting with `'/'`.
    pub path_and_query: &'a str,
    /// DNS-resolved IP addresses for `destination`. They must not be empty. On
    /// an external route they must all be globally routable; on an internal
    /// route none may be a loopback, unspecified, link-local, multicast or
    /// cloud-metadata address. On an allow they become the approval's
    /// [`ApprovedEgressRequest::vetted_ips`], the only addresses a transport may
    /// dial.
    pub resolved_ips: &'a [IpAddr],
    /// Inbound request headers (will be sanitized: `baggage` and caller `authorization` stripped).
    pub inbound_headers: &'a [(String, String)],
    /// Request body bytes. Their SHA-256 digest must be the one in `forward`,
    /// or the request is refused with [`EgressDenyReason::BodyNotAuthorised`].
    pub body: &'a [u8],
    /// What the enforcement hook bound this call to (CR-13): the digest of
    /// the body it authorised and the WAL record of the decision, copied
    /// from `tatarus_pep::Bound::binding`.
    pub forward: ForwardBinding,
    /// Optional brokered credential to inject strictly for its pinned origin (`SUP-056`).
    pub credential: Option<&'a PinnedEgressCredential>,
    /// Optional partner-route signing nonce (required on `ExternalPartner` routes).
    pub partner_nonce: Option<&'a str>,
    /// Break-glass bypass flag (`OPS-030`: NEVER widens pinned-origin or lifts kills!).
    pub break_glass_bypass: bool,
}

/// Why a dial address was refused by [`DialPermit::check_dial`] or
/// [`ApprovedEgressRequest::check_dial`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EgressDialError {
    /// The address is not one of the addresses the gateway approved.
    #[error("dial address {0} is not one of the approved addresses")]
    AddressNotVetted(IpAddr),
    /// The port is not the port of the pinned origin.
    #[error("dial port {attempted} is not the pinned origin port {pinned}")]
    PortNotPinned {
        /// Port of the pinned origin.
        pinned: u16,
        /// Port the transport tried to dial.
        attempted: u16,
    },
}

/// The addresses a transport may connect to for one approved hop to a pinned
/// origin (`SUP-056`, SSRF defense), and the identity the hop was admitted for.
///
/// Only [`EgressGateway`] builds one, and only after the hop has passed the
/// kill, allowlist, pool and agentic checks:
/// [`EgressGateway::prepare_outbound`] puts one in every
/// [`ApprovedEgressRequest`], and
/// [`EgressGateway::validate_redirect_target_with_ips`] returns one for a
/// redirect hop of an approved request.
///
/// The identity is every field of the request those checks read: the
/// [`workload`](Self::workload), the [`txn`](Self::txn), the
/// [`traffic_kind`](Self::traffic_kind) and the
/// [`pinned_origin`](Self::pinned_origin). A redirect hop is admitted again for
/// the identity of the approval it follows, and its permit carries the same
/// identity.
///
/// The addresses are the ones the gateway was shown, in the order it was
/// shown them:
///
/// - On an external route (`ExternalRemoteSaas`, `ExternalPartner`) they are
///   exactly the addresses that passed [`validate_resolved_ips`]. The set is
///   never empty and every address is globally routable.
/// - On an `InternalBackend` route they are exactly the addresses that passed
///   [`validate_internal_resolved_ips`]. Internal backends live on private
///   addresses, so these need not be globally routable, and an untrusted-tier
///   gateway never reaches them (`DEP-035`). The set is still never empty,
///   and no address is a loopback, unspecified, link-local, multicast or
///   cloud-metadata address in any spelling, `169.254.169.254` included.
///
/// A transport MUST dial only [`vetted_ips`](Self::vetted_ips), on the pinned
/// origin's port, and MUST check every address with
/// [`check_dial`](Self::check_dial) before connecting. It MUST NOT resolve the
/// pinned host again. The TLS server name (SNI) and the `host` header stay the
/// pinned host, [`pinned_origin`](Self::pinned_origin), never an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialPermit {
    hop: HopIdentity,
    ips: Vec<IpAddr>,
}

/// Every field of a request that hop admission reads
/// ([`EgressGateway::admit_hop`]): the kills read the workload and the tree,
/// the allowlist and the pool rule read the origin, and the agentic check
/// reads the workload, the origin's route and the traffic kind.
///
/// [`EgressGateway::prepare_outbound`] admits a request for this identity and
/// stores the same value in the approval's [`DialPermit`], so a redirect hop
/// is admitted for exactly what the first hop was.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HopIdentity {
    workload: SpiffeId,
    txn: Txn,
    traffic_kind: EgressTrafficKind,
    origin: PinnedOrigin,
}

impl HopIdentity {
    fn of(req: &EgressRequest<'_>) -> Self {
        Self {
            workload: req.workload.clone(),
            txn: req.txn.clone(),
            traffic_kind: req.traffic_kind,
            origin: req.destination.clone(),
        }
    }
}

impl DialPermit {
    /// Checks `resolved_ips` for a route of class `class` to `hop`'s origin,
    /// and binds them as the only addresses a transport may dial for `hop`.
    fn vet(
        hop: HopIdentity,
        class: DestinationClass,
        resolved_ips: &[IpAddr],
    ) -> Result<Self, OriginError> {
        match class {
            DestinationClass::ExternalRemoteSaas | DestinationClass::ExternalPartner => {
                validate_resolved_ips(resolved_ips)?;
            }
            DestinationClass::InternalBackend => {
                validate_internal_resolved_ips(resolved_ips)?;
            }
        }
        Ok(Self {
            hop,
            ips: resolved_ips.to_vec(),
        })
    }

    /// The pinned origin this permit is for. Its host is the TLS server name
    /// and the `host` header; its port is the only port a transport may dial.
    #[must_use]
    pub const fn pinned_origin(&self) -> &PinnedOrigin {
        &self.hop.origin
    }

    /// The calling workload the hop was admitted for.
    #[must_use]
    pub const fn workload(&self) -> &SpiffeId {
        &self.hop.workload
    }

    /// The delegation tree the hop was admitted for.
    #[must_use]
    pub const fn txn(&self) -> &Txn {
        &self.hop.txn
    }

    /// The traffic kind the data plane declared for the hop (`DEL-080`).
    #[must_use]
    pub const fn traffic_kind(&self) -> EgressTrafficKind {
        self.hop.traffic_kind
    }

    /// The only addresses a transport may dial.
    #[must_use]
    pub fn vetted_ips(&self) -> &[IpAddr] {
        &self.ips
    }

    /// Refuses `addr` unless its IP address is one of
    /// [`vetted_ips`](Self::vetted_ips), compared exactly, and its port is the
    /// pinned origin's port. An IPv4 address written as IPv4-mapped IPv6 is a
    /// different address and is refused.
    ///
    /// # Errors
    /// Returns [`EgressDialError::AddressNotVetted`] for an address outside the
    /// set and [`EgressDialError::PortNotPinned`] for another port.
    pub fn check_dial(&self, addr: SocketAddr) -> Result<(), EgressDialError> {
        if !self.ips.contains(&addr.ip()) {
            return Err(EgressDialError::AddressNotVetted(addr.ip()));
        }
        if addr.port() != self.hop.origin.port() {
            return Err(EgressDialError::PortNotPinned {
                pinned: self.hop.origin.port(),
                attempted: addr.port(),
            });
        }
        Ok(())
    }
}

/// Approved outbound request ready for wire transmission.
///
/// Header values may hold injected credentials, so `Debug` redacts sensitive
/// header values to prevent accidental logging.
///
/// The approval carries the addresses the gateway vetted for this request
/// (see [`DialPermit`]). This crate has no resolver and no transport. The
/// transport that sends the request MUST dial only
/// [`vetted_ips`](Self::vetted_ips), MUST check every address with
/// [`check_dial`](Self::check_dial) before connecting, and MUST NOT resolve
/// the host again. The TLS server name (SNI) is the host of
/// [`pinned_origin`](Self::pinned_origin). A redirect is followed only after
/// [`EgressGateway::validate_redirect_target`], dialing these same addresses,
/// or [`EgressGateway::validate_redirect_target_with_ips`] on this approval,
/// dialing only the addresses of the [`DialPermit`] it returns.
///
/// The destination and the headers, `host` included, are read-only: a
/// transport reads them through [`destination`](Self::destination) and
/// [`headers`](Self::headers) and cannot point the approval at another host
/// after the gateway approved it. Neither of these compiles:
///
/// ```compile_fail
/// fn retarget(
///     approved: &mut tatarus_egress::ApprovedEgressRequest,
///     other: tatarus_egress::PinnedOrigin,
/// ) {
///     approved.destination = other;
/// }
/// ```
///
/// ```compile_fail
/// fn rewrite_host(approved: &mut tatarus_egress::ApprovedEgressRequest) {
///     approved.headers[0].1 = "attacker.example:443".to_owned();
/// }
/// ```
pub struct ApprovedEgressRequest {
    /// Sanitized outbound headers (zero `baggage` on external routes; credential injected if applicable).
    headers: Vec<(String, String)>,
    /// Optional partner-route signature envelope (`RMP-055`).
    pub partner_signature: Option<PartnerMessageSignature>,
    /// Exactly one receipt if a credential was injected (`IDN-142`, `OBS-008`), else `None`.
    pub injection_receipt: Option<CredentialInjectionReceipt>,
    /// Number of `baggage` headers stripped (`OBS-126`).
    pub stripped_baggage_count: usize,
    /// The only addresses a transport may dial for this request, and the
    /// origin they are for.
    dial: DialPermit,
    /// Whether the gateway injected a brokered credential into this request.
    /// Kept apart from the public `injection_receipt`, which a caller may take
    /// to persist, so that a redirect of this request is refused whatever the
    /// caller reports (`IDN-128`).
    credential_injected: bool,
    /// The binding the request was approved under: the digest of the only
    /// body [`Self::send`] puts on the wire, and the decision's WAL record.
    forward: ForwardBinding,
}

/// What puts an approved request on the wire, for [`ApprovedEgressRequest::send`].
///
/// The gateway has no transport of its own. An adapter implements this for
/// its HTTP client; the gateway calls [`EgressTransport::send`] at most once
/// per call to [`ApprovedEgressRequest::send`], and only with a body whose
/// digest is the one the request was approved under. A transport dials only
/// [`ApprovedEgressRequest::vetted_ips`] and sends
/// [`ApprovedEgressRequest::headers`] with the body it is given.
pub trait EgressTransport {
    /// What the transport returns once the request is on the wire, such as
    /// the backend's response.
    type Sent;
    /// Why the transport could not send.
    type Error;

    /// Sends `body` as the request `approved` describes.
    ///
    /// # Errors
    /// The transport's own error, passed back in
    /// [`SendRefusal::Transport`].
    fn send(
        &mut self,
        approved: &ApprovedEgressRequest,
        body: &[u8],
    ) -> Result<Self::Sent, Self::Error>;
}

/// Why [`ApprovedEgressRequest::send`] did not return what the transport
/// sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendRefusal<E> {
    /// The bytes to send are not the bytes that were authorised: their
    /// SHA-256 digest is not the one the request was approved under. The
    /// transport was not called and nothing was sent (CR-13).
    BodyNotAuthorised,
    /// The transport was called and failed.
    Transport(E),
}

impl ApprovedEgressRequest {
    /// The binding this request was approved under: the SHA-256 digest of the
    /// body the enforcement hook authorised, and the WAL record of the
    /// decision. The receipt carries the same values.
    #[must_use]
    pub const fn forward(&self) -> ForwardBinding {
        self.forward
    }

    /// The one way to put a body on the wire for this approval (CR-13).
    ///
    /// `body` must be the very bytes the enforcement hook authorised: their
    /// SHA-256 digest is computed here and compared with the digest the
    /// request was approved under, which is the digest in the hook's
    /// binding. On a match `transport` is called once with this approval and
    /// the body. On a mismatch, of a single bit or of the whole body, the
    /// transport is not called and
    /// [`SendRefusal::BodyNotAuthorised`] is returned: nothing is sent.
    ///
    /// How many times a call may be sent is decided by the hook's
    /// `tatarus_pep::Dispatched`, which ends a call once; this method decides
    /// what may be sent for it. It takes `&self` so that the approval stays
    /// available to [`EgressGateway::validate_redirect_target_with_ips`]
    /// after the backend answers.
    ///
    /// # Errors
    /// [`SendRefusal::BodyNotAuthorised`] when the digest of `body` is not the
    /// approved one, with nothing sent; [`SendRefusal::Transport`] with the
    /// transport's error when it was called and failed.
    pub fn send<T: EgressTransport>(
        &self,
        body: &[u8],
        transport: &mut T,
    ) -> Result<T::Sent, SendRefusal<T::Error>> {
        if sha256(body) != self.forward.body_digest {
            return Err(SendRefusal::BodyNotAuthorised);
        }
        transport.send(self, body).map_err(SendRefusal::Transport)
    }

    /// Target origin: the origin the gateway approved, the same as
    /// [`pinned_origin`](Self::pinned_origin).
    #[must_use]
    pub const fn destination(&self) -> &PinnedOrigin {
        self.dial.pinned_origin()
    }

    /// Sanitized outbound headers, in the order to send them: the `host`
    /// header first, set to the pinned host and port, then the caller's
    /// headers that survived sanitization (no `baggage` on an external route),
    /// then the partner signature fields and the injected credential, if any.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// The origin the gateway approved: its host is the TLS server name and
    /// its port the only port a transport may dial (see
    /// [`DialPermit::pinned_origin`]).
    #[must_use]
    pub const fn pinned_origin(&self) -> &PinnedOrigin {
        self.dial.pinned_origin()
    }

    /// The only addresses a transport may dial for this request: exactly the
    /// addresses that passed [`validate_resolved_ips`] on an external route, or
    /// [`validate_internal_resolved_ips`] on an internal one (see
    /// [`DialPermit`]). Never empty.
    #[must_use]
    pub fn vetted_ips(&self) -> &[IpAddr] {
        self.dial.vetted_ips()
    }

    /// Whether the gateway injected a brokered credential into this request.
    /// A redirect of such a request is refused (`IDN-128`).
    #[must_use]
    pub const fn credential_injected(&self) -> bool {
        self.credential_injected
    }

    /// Refuses a dial address outside [`vetted_ips`](Self::vetted_ips) or on
    /// another port than the pinned origin's (see [`DialPermit::check_dial`]).
    ///
    /// # Errors
    /// Returns [`EgressDialError`] when `addr` may not be dialed.
    pub fn check_dial(&self, addr: SocketAddr) -> Result<(), EgressDialError> {
        self.dial.check_dial(addr)
    }
}

impl fmt::Debug for ApprovedEgressRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovedEgressRequest")
            .field("destination", self.destination())
            .field("header_count", &self.headers.len())
            .field("has_partner_signature", &self.partner_signature.is_some())
            .field("injection_receipt", &self.injection_receipt)
            .field("stripped_baggage_count", &self.stripped_baggage_count)
            .field("vetted_ips", &self.dial.vetted_ips())
            .field("credential_injected", &self.credential_injected)
            .field("forward", &self.forward)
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
/// memory on [`EgressGateway`] (`TG-AUD-058`). A credentialed request that
/// arrives while the ring is full is refused with
/// [`EgressDenyReason::ReceiptNotRecorded`] until
/// [`EgressGateway::drain_injection_receipts`] makes room (CR-25); no
/// receipt is evicted.
pub const MAX_IN_MEMORY_RECEIPTS: usize = 16_384;

/// Errors returned when registering or updating an [`EgressRoutePolicy`] (`F104-2`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouteRegistrationError {
    /// An `ExternalPartner` route must specify a non-empty `partner_id`.
    #[error("ExternalPartner route requires a non-empty partner_id")]
    MissingPartnerId,
    /// Non-partner routes must not carry a `partner_id`.
    #[error("non-partner route must not declare a partner_id")]
    UnexpectedPartnerId,
    /// Overwriting an existing route attempted to change its registered kind (`DEL-080`).
    #[error(
        "refusing route kind change from {existing:?} to {attempted:?} without explicit remove_route"
    )]
    RouteKindChange {
        /// Currently registered route kind.
        existing: EgressTrafficKind,
        /// Attempted replacement route kind.
        attempted: EgressTrafficKind,
    },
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
    /// Overwriting an existing `ExternalPartner` route attempted to change the
    /// partner ID its outbound requests are signed as (`RMP-055`).
    #[error(
        "refusing partner_id change from {existing:?} to {attempted:?} without explicit remove_route"
    )]
    PartnerIdChange {
        /// Currently registered partner ID.
        existing: String,
        /// Attempted replacement partner ID.
        attempted: String,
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

impl EgressGateway {
    /// Creates a new default-deny [`EgressGateway`] for the enforcement-point
    /// pool it is deployed in (`DEP-034`, `DEP-035`).
    ///
    /// The pool is fixed for the gateway's lifetime. A request carries no pool of
    /// its own, so no request can take an untrusted-tier gateway to an internal
    /// backend.
    #[must_use]
    pub const fn new(pool: EgressPool) -> Self {
        Self {
            pool,
            routes: BTreeMap::new(),
            agentic_callers: BTreeSet::new(),
            killed_workloads: BTreeSet::new(),
            killed_trees: BTreeSet::new(),
            receipt_log: Vec::new(),
            max_in_memory_receipts: MAX_IN_MEMORY_RECEIPTS,
            total_receipts_emitted: 0,
        }
    }

    /// The enforcement-point pool this gateway was built for (`DEP-035`).
    #[must_use]
    pub const fn pool(&self) -> EgressPool {
        self.pool
    }

    /// Configures the maximum number of [`CredentialInjectionReceipt`] records
    /// buffered in memory (`TG-AUD-058`), at least one. A credentialed request
    /// that finds the ring full is refused, not recorded over an older
    /// receipt (CR-25).
    #[must_use]
    pub fn with_max_in_memory_receipts(mut self, max_receipts: usize) -> Self {
        self.max_in_memory_receipts = max_receipts.max(1);
        self
    }

    /// Validates and registers an explicitly allowlisted destination route,
    /// refusing missing `partner_id` on `ExternalPartner` routes and refusing
    /// destination security-class changes/downgrades (`REL-074`, `F104-2`),
    /// changes of the registered route kind (`DEL-080`) and changes of the
    /// partner ID a partner route signs as (`RMP-055`). Registering exactly the
    /// policy already registered is accepted and changes nothing.
    ///
    /// # Errors
    /// Returns [`RouteRegistrationError`] if `policy` violates partner-ID,
    /// class-immutability, kind-immutability or partner-ID-immutability
    /// invariants.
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
            if existing.kind != policy.kind {
                return Err(RouteRegistrationError::RouteKindChange {
                    existing: existing.kind,
                    attempted: policy.kind,
                });
            }
            // Same class, so both carry a partner ID (`ExternalPartner`) or
            // neither does; any difference is a change of signing identity.
            if existing.partner_id != policy.partner_id {
                return Err(RouteRegistrationError::PartnerIdChange {
                    existing: existing.partner_id.clone().unwrap_or_default(),
                    attempted: policy.partner_id.clone().unwrap_or_default(),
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

    /// Registers an explicitly allowlisted destination route (`REL-074`),
    /// refusing malformed partner policies and any change of an existing
    /// origin's destination class, route kind or partner ID (`F104-2`,
    /// `DEL-080`, `RMP-055`).
    ///
    /// Runs the same checks as [`try_register_route`](Self::try_register_route)
    /// and returns its refusal to the caller. A refused policy leaves the
    /// registered route unchanged. To re-classify an origin, even to a stricter
    /// class, or to sign for it as another partner, remove it first with
    /// [`remove_route`](Self::remove_route).
    ///
    /// # Errors
    /// Returns [`RouteRegistrationError`] if `policy` violates partner-ID,
    /// class-immutability, kind-immutability or partner-ID-immutability
    /// invariants.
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
    /// since gateway startup, independent of draining (`TG-AUD-058`).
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
    /// origin requires a new request through the complete egress policy. A
    /// request that carried a brokered credential follows no redirect at all,
    /// to its own origin included: the credential is injected with redirects
    /// disabled (`IDN-128`, `TG-AUD-090`).
    ///
    /// This checks the origin only: it vets no addresses and runs no kill,
    /// pool or agentic check. A transport that follows the redirect after it
    /// dials only the original approval's
    /// [`ApprovedEgressRequest::vetted_ips`]. One that resolves the host again,
    /// or that must see a kill issued since the first hop, uses
    /// [`validate_redirect_target_with_ips`](Self::validate_redirect_target_with_ips)
    /// instead.
    ///
    /// # Errors
    /// Returns [`EgressDenyReason::CrossOriginRedirectForbidden`] on any origin change
    /// or malformed redirect origin, and
    /// [`EgressDenyReason::RedirectAfterCredentialInjection`] for a same-origin
    /// redirect when `credential_was_injected` is set.
    pub fn validate_redirect_target(
        &self,
        original_origin: &PinnedOrigin,
        redirect_raw_origin: &str,
        credential_was_injected: bool,
    ) -> Result<(), EgressDenyReason> {
        let Ok(target) = PinnedOrigin::parse(redirect_raw_origin) else {
            return Err(EgressDenyReason::CrossOriginRedirectForbidden);
        };
        if &target != original_origin {
            return Err(EgressDenyReason::CrossOriginRedirectForbidden);
        };
        if !self.routes.contains_key(&target) {
            return Err(EgressDenyReason::CrossOriginRedirectForbidden);
        }
        if credential_was_injected {
            return Err(EgressDenyReason::RedirectAfterCredentialInjection);
        }
        Ok(())
    }

    /// Evaluates an HTTP redirect of `approved`, the approval the first hop
    /// was given, and re-validates the redirect target's freshly resolved IP
    /// addresses against DNS-rebinding / SSRF when the route is external
    /// (`SUP-056`, `OPS-030`).
    ///
    /// The redirect is a new hop of the same request. It takes no request of
    /// its own: the workload, tree, traffic kind and origin are the ones
    /// `approved` was admitted for (see [`DialPermit`]), so no other identity
    /// can be put in their place. The redirect must stay on that pinned
    /// origin, and steps 1 to 5 of [`prepare_outbound`](Self::prepare_outbound)
    /// run again for that identity as the gateway stands now: workload and
    /// tree kills, the allowlist, the pool and the agentic registration. A
    /// workload or tree killed between the hops gets no permit. Then the same
    /// address rule applies: the returned [`DialPermit`] holds the addresses
    /// that passed and the same identity, and the transport MUST dial only
    /// those addresses for the redirect hop.
    ///
    /// A redirect of a request into which the gateway injected a brokered
    /// credential is refused whatever `credential_was_injected` says: the
    /// approval records the injection, and the flag can only add the refusal
    /// (`IDN-128`).
    ///
    /// # Errors
    /// Returns [`EgressDenyReason::CrossOriginRedirectForbidden`] on origin
    /// mismatch, [`EgressDenyReason::RedirectAfterCredentialInjection`] for a
    /// redirect of a credentialed request, the refusal of the first of steps 1 to 5 that fails, and
    /// [`EgressDenyReason::SsrfBlocked`] if the IP set is empty, or holds a
    /// non-globally-routable address on an external route or a loopback,
    /// unspecified, link-local, multicast or cloud-metadata address on an
    /// internal one.
    pub fn validate_redirect_target_with_ips(
        &self,
        approved: &ApprovedEgressRequest,
        redirect_raw_origin: &str,
        resolved_ips: &[IpAddr],
        credential_was_injected: bool,
    ) -> Result<DialPermit, EgressDenyReason> {
        let hop = &approved.dial.hop;
        self.validate_redirect_target(
            &hop.origin,
            redirect_raw_origin,
            credential_was_injected || approved.credential_injected,
        )?;
        let route = self.admit_hop(hop).map_err(|(_, detail)| detail)?;
        DialPermit::vet(hop.clone(), route.class, resolved_ips)
            .map_err(EgressDenyReason::SsrfBlocked)
    }

    /// Steps 1 to 5 of [`Self::prepare_outbound`] for one hop admitted for
    /// `hop`, as the gateway's state stands now. Every hop runs them, a
    /// redirect hop included ([`Self::validate_redirect_target_with_ips`]),
    /// so a kill or a change of registration between hops applies to the next
    /// one.
    fn admit_hop(
        &self,
        hop: &HopIdentity,
    ) -> Result<&EgressRoutePolicy, (Reason, EgressDenyReason)> {
        // 1. Workload kill blocks at egress immediately, even with no token (`REV-032`).
        if self.killed_workloads.contains(hop.workload.as_str()) {
            return Err((Reason::Revoked, EgressDenyReason::WorkloadKilled));
        }

        // 2. Tree kill stops brokered credential use immediately (`IDN-140`).
        if self.killed_trees.contains(hop.txn.as_str()) {
            return Err((Reason::Revoked, EgressDenyReason::TreeKilled));
        }

        // 3. Default-deny destination allowlist (`REL-074`).
        let Some(route) = self.routes.get(&hop.origin) else {
            return Err((
                Reason::PolicyDenied,
                EgressDenyReason::DestinationNotAllowlisted,
            ));
        };

        // 4. Untrusted-tier pool cannot reach an internal backend (`DEP-035`). The
        //    pool is the gateway's own, fixed at construction; the request has none.
        if self.pool == EgressPool::UntrustedTier
            && route.class == DestinationClass::InternalBackend
        {
            return Err((
                Reason::PolicyDenied,
                EgressDenyReason::UntrustedPoolInternalBackendForbidden,
            ));
        }

        // 5. Model and agent routes require a server registered as agentic (`DEL-080`).
        //    The kind the Registry recorded for the route decides; the data plane's
        //    classification of the call can add the check but never lift it.
        if (route.kind.needs_agentic_caller() || hop.traffic_kind.needs_agentic_caller())
            && !self.agentic_callers.contains(&hop.workload)
        {
            return Err((
                Reason::PolicyDenied,
                EgressDenyReason::ServerNotRegisteredAsAgentic,
            ));
        }
        Ok(route)
    }

    /// Enforces all egress invariants and prepares an outbound request.
    ///
    /// Order of fail-closed checks:
    /// 1. Workload kill (`REV-032`) — enforced even without a token or under break-glass.
    /// 2. Tree kill (`IDN-140`) — stops brokered credential use immediately.
    /// 3. Default-deny destination allowlist (`REL-074`).
    /// 4. Untrusted-tier pool isolation, on the gateway's own pool (`DEP-035`).
    /// 5. Non-agentic caller refusal on a route registered as a model or an
    ///    agent, or a call the data plane classified as one (`DEL-080`). Then
    ///    the request target must be a valid origin-form target, and the body
    ///    must be the body the enforcement hook authorised: its SHA-256
    ///    digest is the one in [`EgressRequest::forward`] (CR-13). The
    ///    approval keeps the binding, [`ApprovedEgressRequest::send`] sends
    ///    no other body, and the receipt records it.
    /// 6. SSRF check on the resolved IP addresses: never empty, globally
    ///    routable on an external route, and no loopback, unspecified,
    ///    link-local, multicast or cloud-metadata address on an internal one. On an
    ///    allow, the addresses checked are the approval's
    ///    [`ApprovedEgressRequest::vetted_ips`], the only ones a transport may dial.
    /// 7. Pinned-origin credential verification (`SUP-056`, `OPS-030` — immune to bypass!).
    /// 8. Header sanitization: strip `baggage` on external destinations (`OBS-126`) and
    ///    caller `authorization` when injecting brokered credentials. Pin the authority.
    /// 9. Partner-route outbound cryptographic signature (`RMP-055`).
    /// 10. Exactly-one receipt emission per credential injection (`IDN-142`, `OBS-008`).
    ///     A receipt that cannot be kept, because the in-memory ring is full
    ///     and nothing has drained it, refuses the request before the
    ///     credential is injected (CR-25): no record, no action. Nothing is
    ///     evicted to make room, so every receipt reaches
    ///     [`Self::drain_injection_receipts`].
    pub fn prepare_outbound(
        &mut self,
        req: &EgressRequest<'_>,
        partner_signer: Option<&dyn Signer>,
        now: UnixMillis,
    ) -> EgressOutcome {
        // Steps 1 to 5: kills, allowlist, pool and agentic registration. The
        // identity admitted here is the one the approval keeps for a redirect.
        let hop = HopIdentity::of(req);
        let route = match self.admit_hop(&hop) {
            Ok(route) => route,
            Err((reason, detail)) => {
                return EgressOutcome::Deny {
                    http_status: 403,
                    reason,
                    detail,
                };
            }
        };

        if !valid_request_target(req.method, req.path_and_query) {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyError,
                detail: EgressDenyReason::InvalidRequestTarget,
            };
        }

        // 5b. The body is the one the enforcement hook authorised (CR-13). A
        //     body that differs, in one bit or wholly, is not this decision's.
        if sha256(req.body) != req.forward.body_digest() {
            return EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyError,
                detail: EgressDenyReason::BodyNotAuthorised,
            };
        }

        // 6. External destinations MUST resolve strictly to globally routable IPs,
        //    and internal ones to no loopback, link-local or metadata address (SSRF
        //    defense). The addresses checked are bound to the approval as the only
        //    ones a transport may dial, so no later lookup can swap them.
        let is_external = matches!(
            route.class,
            DestinationClass::ExternalRemoteSaas | DestinationClass::ExternalPartner
        );
        let dial = match DialPermit::vet(hop, route.class, req.resolved_ips) {
            Ok(dial) => dial,
            Err(e) => {
                return EgressOutcome::Deny {
                    http_status: 403,
                    reason: Reason::PolicyDenied,
                    detail: EgressDenyReason::SsrfBlocked(e),
                };
            }
        };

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
        let authority = format!("{}:{}", req.destination.host(), req.destination.port());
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
            let collapsed = lower.replace('_', "");
            if is_external && (folded == "baggage" || collapsed == "baggage") {
                stripped_baggage_count = stripped_baggage_count.saturating_add(1);
                continue;
            }
            if reserved_header(&folded) || (is_external && folded.starts_with("mcp-")) {
                continue;
            }
            if let Some(target_hdr) = injected_header_name
                && (folded == target_hdr.replace('_', "-")
                    || collapsed == target_hdr.replace('_', ""))
            {
                continue;
            }
            if is_external
                && (matches!(
                    folded.as_str(),
                    "authorization" | "proxy-authorization" | "cookie"
                ) || matches!(
                    collapsed.as_str(),
                    "authorization" | "proxyauthorization" | "cookie"
                ))
            {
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
        //     The receipt is recorded first, and only if it can be kept: a full
        //     ring refuses the request with the credential still uninjected
        //     (CR-25, "no record, no action"). Nothing is evicted.
        let injection_receipt = if let Some(cred) = req.credential {
            if self.receipt_log.len() >= self.max_in_memory_receipts {
                return EgressOutcome::Deny {
                    http_status: 503,
                    reason: Reason::RecordUnavailable,
                    detail: EgressDenyReason::ReceiptNotRecorded,
                };
            }
            let receipt = CredentialInjectionReceipt {
                tenant_id: req.tenant_id.to_owned(),
                workload: req.workload.clone(),
                txn: req.txn.clone(),
                pinned_origin: cred.pinned_origin().canonical_string(),
                header_name: cred.header_name.clone(),
                provider_ttl_secs: cred.provider_ttl().as_secs(),
                injected_at: now,
                body_digest: req.forward.body_digest(),
                intent_seq: req.forward.intent_seq(),
            };
            self.receipt_log.push(receipt.clone());
            self.total_receipts_emitted = self.total_receipts_emitted.saturating_add(1);
            headers.push((cred.header_name.clone(), cred.formatted_value()));
            Some(receipt)
        } else {
            None
        };

        EgressOutcome::Allow(Box::new(ApprovedEgressRequest {
            headers,
            partner_signature,
            credential_injected: injection_receipt.is_some(),
            injection_receipt,
            stripped_baggage_count,
            dial,
            forward: req.forward,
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

fn format_sig_err(err: &PartnerSignatureError) -> String {
    err.to_string()
}
