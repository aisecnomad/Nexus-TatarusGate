//! Concrete mTLS contracts for independently operated login and delivery
//! services. These adapters do not implement an IdP, browser session login,
//! notification transport or enrollment UI. Their configured peers must
//! authenticate those authorities; responses from any other peer are refused.

use std::sync::{Arc, mpsc};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Request, StatusCode};
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use tatarus_approval::verifier::{Delivery, Login, Notifier};
use tatarus_approval::{IndependentNoticeView, NoticeCode, RelyingParty};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{
    Clock, Namespace, PersonId, RuleId, Sha256Digest, SpiffeId, TicketId, UnixMillis,
};
use tatarus_crypto::{b64url_encode, random::random_array, sha256};
use tatarus_net::{Address, Client, Destination, ExpectedServer, read_limited_within};
use tokio::time::Instant;
use zeroize::Zeroizing;

const SESSION_PATH: &str = "/v1/approval/session/introspect";
const DELIVERY_PATH: &str = "/v1/approval/notices/deliver";
const MAX_REQUEST: usize = 128 * 1024;
const REPLY_LIMITS: Limits = Limits::new(32 * 1024, 8, 128);

/// Fixed peer and deadline for one adapter. Paths are protocol constants,
/// never supplied by a browser, and redirects are not followed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Operator-pinned host name or IP address.
    pub host: String,
    /// Operator-pinned TLS port.
    pub port: u16,
    /// Exact SPIFFE identity the mTLS peer must prove.
    pub identity: SpiffeId,
    /// Whole-operation deadline, including queueing and body, from 1 to 1000 ms.
    pub timeout_ms: u64,
}

impl PeerConfig {
    fn destination(&self) -> Result<Destination, AdapterError> {
        if !(1..=1000).contains(&self.timeout_ms) {
            return Err(AdapterError::Config);
        }
        Ok(Destination {
            address: Address::new(&self.host, self.port).map_err(|_| AdapterError::Config)?,
            expected: ExpectedServer::Exact(self.identity.clone()),
        })
    }
}

/// Configuration for a dedicated IdP session-introspection bridge.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    /// The independent session authority.
    pub peer: PeerConfig,
    /// The sole tenant this adapter may authenticate.
    pub tenant: Namespace,
    /// Exact isolated HTTPS signing origin.
    pub origin: String,
    /// Exact host of that origin, not a parent-domain relying party.
    pub rp_id: String,
    /// Maximum remaining session lifetime, from 1 ms to one day.
    pub max_session_ttl_ms: u64,
}

/// Paired deployment configuration. Distinct service identities prevent
/// accidentally routing notices back to the signing-session authority.
/// Administrative independence and actual recipient delivery still require
/// operator qualification; different addresses alone cannot prove either.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAdaptersConfig {
    /// Independently authenticated session authority.
    pub session: SessionConfig,
    /// Separate independently authenticated delivery authority.
    pub notifier: PeerConfig,
}

impl ApprovalAdaptersConfig {
    /// Validate both peers before starting a worker or sending any request.
    ///
    /// # Errors
    /// Refuses the same service identity for both roles or invalid peer settings.
    pub fn build(
        self,
        client: Client,
        clock: Arc<dyn Clock>,
    ) -> Result<(SessionAuthenticator, RemoteNotifier), AdapterError> {
        if self.session.peer.identity == self.notifier.identity {
            return Err(AdapterError::Config);
        }
        let authenticator = SessionAuthenticator::new(self.session, client.clone(), clock)?;
        let notifier = RemoteNotifier::new(self.notifier, client)?;
        Ok((authenticator, notifier))
    }
}

/// An adapter failure never carries bearer credentials, assertions, notice
/// codes, HTTP bodies or identity-provider diagnostics.
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    /// Configuration did not meet the fixed protocol bounds.
    #[error("invalid approval adapter configuration")]
    Config,
    /// The peer, bounded response or worker was unavailable.
    #[error("approval adapter unavailable")]
    Unavailable,
    /// The authenticated service did not confirm the exact current authority.
    #[error("approval adapter refused the authority")]
    Denied,
}

/// Owned server-derived login facts. Fields are private and cannot be
/// deserialized from a browser request as an authenticated identity.
pub struct AuthenticatedLogin {
    origin: String,
    tenant: Namespace,
    person: PersonId,
    session: Sha256Digest,
    expires: UnixMillis,
}

impl AuthenticatedLogin {
    /// Borrow facts verified for this one request. Reauthenticate on the next
    /// signing-page action; do not cache this object across browser requests.
    #[must_use]
    pub fn login(&self) -> Login<'_> {
        Login {
            origin: &self.origin,
            tenant: &self.tenant,
            person: &self.person,
            session: self.session,
            expires: self.expires,
        }
    }
}

/// An authenticated request to a pinned IdP bridge. The bridge must verify
/// the opaque session with its real provider; `active` is never accepted from
/// an agent or browser body. Each request carries a fresh correlation nonce.
pub struct SessionAuthenticator {
    config: SessionConfig,
    destination: Destination,
    client: Client,
    clock: Arc<dyn Clock>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionReply {
    schema: String,
    nonce: String,
    active: bool,
    origin: String,
    tenant: Namespace,
    person: PersonId,
    session_sha256: Sha256Digest,
    expires_at: UnixMillis,
}

#[derive(Serialize)]
struct SessionRequest<'a> {
    schema: &'static str,
    nonce: &'a str,
    origin: &'a str,
    session: &'a str,
}

impl SessionAuthenticator {
    /// Validate operator configuration. The client holds the host's own
    /// workload identity and independently provisioned peer trust bundle.
    ///
    /// # Errors
    /// Refuses a non-isolated origin, invalid peer or excessive timeout/TTL.
    pub fn new(
        config: SessionConfig,
        client: Client,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AdapterError> {
        let rp =
            RelyingParty::new(&config.origin, &config.rp_id).map_err(|_| AdapterError::Config)?;
        if rp
            .origin()
            .strip_prefix("https://")
            .and_then(|host| host.split(':').next())
            != Some(rp.rp_id())
            || !(1..=86_400_000).contains(&config.max_session_ttl_ms)
        {
            return Err(AdapterError::Config);
        }
        let destination = config.peer.destination()?;
        Ok(Self {
            config,
            destination,
            client,
            clock,
        })
    }

    /// Extract the single actual HTTP Origin header and authenticate this
    /// request. Missing, repeated, non-UTF-8 and foreign origins are refused
    /// before an opaque session credential is sent to the IdP bridge.
    ///
    /// # Errors
    /// The same refusals as [`Self::authenticate`], including ambiguous headers.
    pub async fn authenticate_headers(
        &self,
        headers: &http::HeaderMap,
        session: &str,
    ) -> Result<AuthenticatedLogin, AdapterError> {
        let mut origins = headers.get_all(http::header::ORIGIN).iter();
        let origin = origins
            .next()
            .and_then(|value| value.to_str().ok())
            .ok_or(AdapterError::Denied)?;
        if origins.next().is_some() {
            return Err(AdapterError::Denied);
        }
        self.authenticate(origin, session).await
    }

    /// Authenticate an opaque browser session at the independently pinned
    /// authority. `origin` must come from the single actual Origin header,
    /// not a browser JSON field. No cached answer or permissive outage mode.
    ///
    /// # Errors
    /// Refuses absent/oversized session data, wrong origin/peer/tenant, stale
    /// or mismatched replies, inactive sessions and any network failure.
    pub async fn authenticate(
        &self,
        origin: &str,
        session: &str,
    ) -> Result<AuthenticatedLogin, AdapterError> {
        if origin != self.config.origin
            || session.is_empty()
            || session.len() > 4096
            || !session.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(AdapterError::Denied);
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(self.config.peer.timeout_ms))
            .ok_or(AdapterError::Unavailable)?;
        let nonce = b64url_encode(&random_array::<32>().map_err(|_| AdapterError::Unavailable)?);
        let session_hash = sha256(session.as_bytes());
        let request = Zeroizing::new(
            serde_json::to_vec(&SessionRequest {
                schema: "tatarus.approval.session-request.v1",
                nonce: &nonce,
                origin,
                session,
            })
            .map_err(|_| AdapterError::Unavailable)?,
        );
        let reply: SessionReply = request_json(
            &self.client,
            &self.destination,
            SESSION_PATH,
            request,
            deadline,
        )
        .await?;
        let now = self.clock.now();
        if reply.schema != "tatarus.approval.session.v1"
            || reply.nonce != nonce
            || !reply.active
            || reply.origin != self.config.origin
            || reply.tenant != self.config.tenant
            || reply.session_sha256 != session_hash
            || reply.expires_at <= now
            || reply.expires_at > now.plus(Duration::from_millis(self.config.max_session_ttl_ms))
        {
            return Err(AdapterError::Denied);
        }
        Ok(AuthenticatedLogin {
            origin: self.config.origin.clone(),
            tenant: reply.tenant,
            person: reply.person,
            session: session_hash,
            expires: reply.expires_at,
        })
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DeliveryWire {
    tenant: Namespace,
    recipient: PersonId,
    ticket: TicketId,
    h: Sha256Digest,
    rule: RuleId,
    nonce: String,
}

impl From<&Delivery> for DeliveryWire {
    fn from(delivery: &Delivery) -> Self {
        Self {
            tenant: delivery.tenant.clone(),
            recipient: delivery.recipient.clone(),
            ticket: delivery.ticket.clone(),
            h: delivery.h,
            rule: delivery.rule.clone(),
            nonce: b64url_encode(&delivery.nonce),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryReply {
    schema: String,
    status: String,
    delivery: DeliveryWire,
    delivered_at: UnixMillis,
}

struct DeliveryJob {
    bytes: Zeroizing<Vec<u8>>,
    deadline: Instant,
    result: mpsc::SyncSender<Result<DeliveryReply, AdapterError>>,
}

#[derive(Serialize)]
struct NoticeCodeWire<'a> {
    mode: &'static str,
    value: &'a str,
}

#[derive(Serialize)]
struct NoticeWire<'a> {
    ticket_id: &'a str,
    h: &'a str,
    tool: &'a str,
    target: &'a str,
    scopes: Vec<&'a str>,
    key_arguments: Vec<&'a str>,
    code: NoticeCodeWire<'a>,
    total_truncated_fields: usize,
}

#[derive(Serialize)]
struct NoticeRequest<'a> {
    schema: &'static str,
    delivery: &'a DeliveryWire,
    notice: NoticeWire<'a>,
}

/// A bounded synchronous adapter for the kernel's independent delivery port.
/// A dedicated worker owns its runtime, so calling from an async request
/// cannot panic by nesting `block_on`. The caller and worker share one fixed
/// deadline. There is no retry, cache, unbounded queue or queue-ack fallback.
pub struct RemoteNotifier {
    sender: mpsc::SyncSender<DeliveryJob>,
    timeout: Duration,
}

impl RemoteNotifier {
    /// Start one bounded worker for the independently authenticated delivery
    /// service. It resolves recipients in its own directory and confirms
    /// actual delivery; it must not treat enqueueing as delivery.
    ///
    /// # Errors
    /// Refuses invalid peer/deadline or failure to start the worker runtime.
    pub fn new(config: PeerConfig, client: Client) -> Result<Self, AdapterError> {
        let destination = config.destination()?;
        let timeout = Duration::from_millis(config.timeout_ms);
        let (sender, receiver) = mpsc::sync_channel::<DeliveryJob>(1);
        let (ready, readiness) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("approval-notifier".to_owned())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let _sent = ready.send(false);
                    return;
                };
                if ready.send(true).is_err() {
                    return;
                }
                while let Ok(job) = receiver.recv() {
                    let result = runtime.block_on(request_json(
                        &client,
                        &destination,
                        DELIVERY_PATH,
                        job.bytes,
                        job.deadline,
                    ));
                    let _sent = job.result.try_send(result);
                }
            })
            .map_err(|_| AdapterError::Unavailable)?;
        if readiness.recv_timeout(Duration::from_secs(1)).ok() != Some(true) {
            return Err(AdapterError::Unavailable);
        }
        Ok(Self { sender, timeout })
    }
}

impl Notifier for RemoteNotifier {
    fn deliver(
        &mut self,
        expected: &Delivery,
        notice: &IndependentNoticeView,
    ) -> Option<(Delivery, UnixMillis)> {
        if notice.ticket_id != expected.ticket.as_str()
            || notice.h_prefixed != expected.h.to_prefixed()
        {
            return None;
        }
        let deadline = Instant::now().checked_add(self.timeout)?;
        let delivery = DeliveryWire::from(expected);
        let (mode, code) = match &notice.code {
            NoticeCode::Compare(code) => ("compare", code.as_str()),
            NoticeCode::Entry(code) => ("entry", code.expose()),
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&NoticeRequest {
                schema: "tatarus.approval.notice-request.v1",
                delivery: &delivery,
                notice: NoticeWire {
                    ticket_id: &notice.ticket_id,
                    h: &notice.h_prefixed,
                    tool: notice.tool.as_str(),
                    target: notice.target.as_str(),
                    scopes: notice.scopes.iter().map(|scope| scope.as_str()).collect(),
                    key_arguments: notice
                        .key_arguments
                        .iter()
                        .map(|field| field.as_str())
                        .collect(),
                    code: NoticeCodeWire { mode, value: code },
                    total_truncated_fields: notice.total_truncated_fields,
                },
            })
            .ok()?,
        );
        if bytes.len() > MAX_REQUEST {
            return None;
        }
        let (result, received) = mpsc::sync_channel(1);
        self.sender
            .try_send(DeliveryJob {
                bytes,
                deadline,
                result,
            })
            .ok()?;
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let reply = received.recv_timeout(remaining).ok()?.ok()?;
        if Instant::now() >= deadline
            || reply.schema != "tatarus.approval.delivery.v1"
            || reply.status != "delivered"
            || reply.delivery != delivery
        {
            return None;
        }
        Some((expected.clone(), reply.delivered_at))
    }
}

async fn request_json<T: serde::de::DeserializeOwned>(
    client: &Client,
    destination: &Destination,
    path: &str,
    bytes: Zeroizing<Vec<u8>>,
    deadline: Instant,
) -> Result<T, AdapterError> {
    if bytes.len() > MAX_REQUEST || Instant::now() >= deadline {
        return Err(AdapterError::Unavailable);
    }
    let request = Request::post(path)
        .header(CONTENT_TYPE, "application/json")
        .header("accept", "application/json")
        .body(Full::new(Bytes::from_owner(bytes)))
        .map_err(|_| AdapterError::Unavailable)?;
    let response = client
        .send_until(destination, request, deadline)
        .await
        .map_err(|_| AdapterError::Unavailable)?;
    let mut types = response.headers().get_all(CONTENT_TYPE).iter();
    if response.status() != StatusCode::OK
        || response.headers().contains_key(CONTENT_ENCODING)
        || !types
            .next()
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
    {
        return Err(AdapterError::Denied);
    }
    let bytes = read_limited_within(response.into_body(), REPLY_LIMITS.max_bytes, deadline)
        .await
        .map_err(|_| AdapterError::Unavailable)?;
    if Instant::now() >= deadline {
        return Err(AdapterError::Unavailable);
    }
    parse_as(&bytes, &REPLY_LIMITS).map_err(|_| AdapterError::Denied)
}
