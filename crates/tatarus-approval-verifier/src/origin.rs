//! The browser-facing listener: the relying-party origin (`APR-011`,
//! `APR-063`).
//!
//! A browser holds no workload certificate, so this listener speaks
//! server-only TLS with the origin's own certificate, and the approver is
//! identified by the WebAuthn assertion alone. Everything a browser controls is
//! bounded: connections in total and per address, the handshake, the request
//! head, the body, the request and the life of the connection. Every response
//! carries the headers that keep the page from being framed, cached or scripted
//! by anyone but itself.
//!
//! The listener serves two pages: the signing page under `/t/{ticket}` with
//! its challenge and assertion routes, and, when an [`EnrolmentDesk`] is
//! attached, the enrolment page under `/enrol/{session}` with its challenge
//! and attestation routes (`APR-017`). Both state-changing route sets apply
//! the same same-origin rule. The instrument icon the browser's payment dialog
//! fetches is served at [`SPC_INSTRUMENT_ICON_PATH`].

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, ORIGIN, REFERRER_POLICY,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tatarus_approval::RelyingParty;
use tatarus_core::{RuleId, TicketId};
use tatarus_net::{read_limited, strip_untrusted_headers};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::desk::TicketDesk;
use crate::desk_api::{error, json};
use crate::enrol::{AttestationSubmission, EnrolmentDesk, is_session_token};
use crate::enrol_api::enrol_result;
use crate::local::SPC_INSTRUMENT_ICON_PATH;
use crate::page::{
    SPC_INSTRUMENT_ICON, content_security_policy, render_enrol_not_found, render_enrol_page,
    render_not_found, render_page,
};
use crate::wire::{AssertionSubmission, ChallengeRequest};

/// The most certificates a chain may hold.
const MAX_CHAIN_CERTIFICATES: usize = 8;
/// The largest request head hyper buffers.
const MAX_HEAD_BYTES: usize = 32 * 1024;

/// What the origin listener bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginLimits {
    /// Connections served at once, over all browsers.
    pub max_connections: usize,
    /// Connections one remote address may hold at once.
    pub max_connections_per_address: usize,
    /// How long a browser has to finish the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// How long a browser has to send a complete request head.
    pub header_read_timeout: Duration,
    /// How long one request may take, desk included.
    pub request_timeout: Duration,
    /// How long a connection lives, whatever it does.
    pub connection_lifetime: Duration,
    /// The largest request body.
    pub max_body_bytes: usize,
    /// How long requests in flight get at shutdown.
    pub shutdown_grace: Duration,
}

impl Default for OriginLimits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_connections_per_address: 32,
            tls_handshake_timeout: Duration::from_secs(5),
            header_read_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(15),
            connection_lifetime: Duration::from_secs(600),
            max_body_bytes: 16 * 1024,
            shutdown_grace: Duration::from_secs(5),
        }
    }
}

/// Why the origin's certificate could not be used.
#[derive(Debug, thiserror::Error)]
pub enum OriginTlsError {
    /// The chain is not PEM, is empty or is too long.
    #[error("the origin certificate chain is unusable: {0}")]
    Chain(&'static str),
    /// The key is not a PEM private key.
    #[error("the origin private key is unusable")]
    Key,
    /// The TLS library refused the configuration.
    #[error("the TLS library refused the origin configuration: {0}")]
    Rustls(#[source] rustls::Error),
}

/// Server-only TLS for the origin.
#[derive(Clone)]
pub struct OriginTls {
    config: Arc<rustls::ServerConfig>,
}

impl std::fmt::Debug for OriginTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginTls").finish_non_exhaustive()
    }
}

impl OriginTls {
    /// TLS 1.3 only, HTTP/1.1 only, no tickets, no early data, with
    /// `chain_pem` presented and `key_pem` as its key.
    ///
    /// # Errors
    /// [`OriginTlsError`] when either file is unusable.
    pub fn from_pem(chain_pem: &[u8], key_pem: &[u8]) -> Result<Self, OriginTlsError> {
        let mut chain = Vec::new();
        for certificate in CertificateDer::pem_slice_iter(chain_pem) {
            let certificate = certificate.map_err(|_| OriginTlsError::Chain("not PEM"))?;
            if chain.len() >= MAX_CHAIN_CERTIFICATES {
                return Err(OriginTlsError::Chain("too many certificates"));
            }
            chain.push(certificate);
        }
        if chain.is_empty() {
            return Err(OriginTlsError::Chain("no certificate"));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| OriginTlsError::Key)?;
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(OriginTlsError::Rustls)?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(OriginTlsError::Rustls)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// The configuration of the TLS library.
    #[must_use]
    pub fn rustls_config(&self) -> Arc<rustls::ServerConfig> {
        self.config.clone()
    }
}

/// What [`serve_origin`] reports when it stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OriginReport {
    /// Connections accepted over the listener's life.
    pub connections_accepted: usize,
    /// Connections refused for a limit.
    pub connections_refused: usize,
    /// Connections still open when the grace period ended.
    pub connections_cut_off: usize,
}

/// The page and the ceremony on the origin.
pub struct OriginApp {
    desk: Arc<dyn TicketDesk>,
    rp: RelyingParty,
    enrolment: Option<Arc<EnrolmentDesk>>,
    max_body_bytes: usize,
    csp: HeaderValue,
}

impl std::fmt::Debug for OriginApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginApp")
            .field("origin", &self.rp.origin())
            .finish_non_exhaustive()
    }
}

impl OriginApp {
    /// The page for `origin` (`https://host[:port]`, no path), backed by
    /// `desk`.
    ///
    /// # Errors
    /// Returns the origin back when it is not `https://` with a host and no
    /// path, or the content-security policy is not a header value (it always
    /// is).
    pub fn new(
        desk: Arc<dyn TicketDesk>,
        origin: &str,
        limits: &OriginLimits,
    ) -> Result<Self, String> {
        let rest = origin
            .strip_prefix("https://")
            .ok_or_else(|| format!("{origin}: the origin must start with https://"))?;
        let host = rest.split(':').next().unwrap_or(rest);
        let rp = RelyingParty::new(origin, host).map_err(|failure| failure.to_string())?;
        let csp = HeaderValue::from_str(content_security_policy())
            .map_err(|_| "the content security policy is not a header value".to_owned())?;
        Ok(Self {
            desk,
            rp,
            enrolment: None,
            max_body_bytes: limits.max_body_bytes,
            csp,
        })
    }

    /// Serves the enrolment page and its ceremony for `enrolment` too
    /// (`APR-017`).
    #[must_use]
    pub fn with_enrolment(mut self, enrolment: Arc<EnrolmentDesk>) -> Self {
        self.enrolment = Some(enrolment);
        self
    }

    /// Answers one request from a browser.
    pub async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let (mut parts, body) = request.into_parts();
        strip_untrusted_headers(&mut parts.headers, &[]);
        let path = parts.uri.path().to_owned();
        let segments: Vec<&str> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let response = match (parts.method.clone(), segments.as_slice()) {
            (Method::GET, ["t", id]) => match TicketId::parse(id) {
                Ok(ticket) => match self.desk.page(&ticket).await {
                    Ok(model) if model.rp_id == self.rp.rp_id() => {
                        html(StatusCode::OK, render_page(&model))
                    }
                    Ok(_) => error(StatusCode::SERVICE_UNAVAILABLE, "rp_mismatch"),
                    Err(refusal) => {
                        if matches!(refusal, crate::desk::DeskError::UnknownTicket) {
                            html(StatusCode::NOT_FOUND, render_not_found())
                        } else {
                            tracing::info!(code = refusal.code(), %refusal, "page not served");
                            error(refusal.status(), refusal.code())
                        }
                    }
                },
                Err(_) => html(StatusCode::NOT_FOUND, render_not_found()),
            },
            (Method::POST, ["t", id, "challenge"]) => {
                if let Err(refused) = self.same_origin(&parts.headers) {
                    return self.finish(refused);
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return self.finish(error(StatusCode::NOT_FOUND, "unknown_ticket"));
                };
                let request: ChallengeRequest = match self.read_json(body).await {
                    Ok(request) => request,
                    Err(refused) => return self.finish(refused),
                };
                let Ok(rule) = RuleId::parse(&request.rule) else {
                    return self.finish(error(StatusCode::BAD_REQUEST, "malformed"));
                };
                match self.desk.challenge(&ticket, &rule, request.decision).await {
                    Ok(challenge)
                        if challenge.rp_id == self.rp.rp_id()
                            && challenge.decision == request.decision =>
                    {
                        json(StatusCode::CREATED, &challenge)
                    }
                    // A desk that answers for another relying party, or with a
                    // challenge for a decision the page did not ask for, is
                    // not handed on: the approver would sign for something
                    // other than what they chose.
                    Ok(challenge) if challenge.rp_id != self.rp.rp_id() => {
                        error(StatusCode::SERVICE_UNAVAILABLE, "rp_mismatch")
                    }
                    Ok(_) => error(StatusCode::SERVICE_UNAVAILABLE, "decision_mismatch"),
                    Err(refusal) => {
                        tracing::info!(code = refusal.code(), %refusal, "challenge refused");
                        error(refusal.status(), refusal.code())
                    }
                }
            }
            (Method::POST, ["t", id, "assertions"]) => {
                if let Err(refused) = self.same_origin(&parts.headers) {
                    return self.finish(refused);
                }
                let Ok(ticket) = TicketId::parse(id) else {
                    return self.finish(error(StatusCode::NOT_FOUND, "unknown_ticket"));
                };
                let submission: AssertionSubmission = match self.read_json(body).await {
                    Ok(submission) => submission,
                    Err(refused) => return self.finish(refused),
                };
                match self.desk.submit(&ticket, submission).await {
                    Ok(outcome) => json(StatusCode::OK, &outcome),
                    Err(refusal) => {
                        tracing::info!(code = refusal.code(), %refusal, "assertion refused");
                        error(refusal.status(), refusal.code())
                    }
                }
            }
            (Method::GET, [icon]) if format!("/{icon}") == SPC_INSTRUMENT_ICON_PATH => {
                let mut response =
                    Response::new(Full::new(Bytes::from_static(SPC_INSTRUMENT_ICON)));
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("image/png"));
                response
            }
            (Method::GET, ["enrol", session]) => match self.enrolment_session(session) {
                Ok((enrolment, session)) => match enrolment.page(session) {
                    Ok(model) => html(StatusCode::OK, render_enrol_page(&model)),
                    Err(_) => html(StatusCode::NOT_FOUND, render_enrol_not_found()),
                },
                Err(_) => html(StatusCode::NOT_FOUND, render_enrol_not_found()),
            },
            (Method::POST, ["enrol", session, "challenge"]) => {
                if let Err(refused) = self.same_origin(&parts.headers) {
                    return self.finish(refused);
                }
                let (enrolment, session) = match self.enrolment_session(session) {
                    Ok(found) => found,
                    Err(refused) => return self.finish(refused),
                };
                enrol_result(enrolment.challenge(session), StatusCode::CREATED)
            }
            (Method::POST, ["enrol", session, "attestation"]) => {
                if let Err(refused) = self.same_origin(&parts.headers) {
                    return self.finish(refused);
                }
                let (enrolment, session) = match self.enrolment_session(session) {
                    Ok(found) => found,
                    Err(refused) => return self.finish(refused),
                };
                let submission: AttestationSubmission = match self.read_json(body).await {
                    Ok(submission) => submission,
                    Err(refused) => return self.finish(refused),
                };
                enrol_result(enrolment.attest(session, submission), StatusCode::OK)
            }
            (Method::GET | Method::POST, _) => error(StatusCode::NOT_FOUND, "no_such_route"),
            _ => error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
        };
        self.finish(response)
    }

    /// The enrolment desk and a well-formed session token, or the refusal:
    /// `no_such_route` when no desk is attached, `unknown_session` when the
    /// token is not one this desk could have issued.
    fn enrolment_session<'a>(
        &'a self,
        session: &'a str,
    ) -> Result<(&'a EnrolmentDesk, &'a str), Response<Full<Bytes>>> {
        let Some(enrolment) = &self.enrolment else {
            return Err(error(StatusCode::NOT_FOUND, "no_such_route"));
        };
        if !is_session_token(session) {
            return Err(error(StatusCode::NOT_FOUND, "unknown_session"));
        }
        Ok((enrolment.as_ref(), session))
    }

    /// Require one exact Origin for every POST route. Fetch metadata can
    /// contradict a request but cannot establish its origin by itself.
    fn same_origin(&self, headers: &http::HeaderMap) -> Result<(), Response<Full<Bytes>>> {
        let mut origins = headers.get_all(ORIGIN).iter();
        let mut sites = headers.get_all(SEC_FETCH_SITE).iter();
        if origins.next().map(HeaderValue::as_bytes) != Some(self.rp.origin().as_bytes())
            || origins.next().is_some()
            || sites.next().is_some_and(|site| site != "same-origin")
            || sites.next().is_some()
        {
            return Err(error(StatusCode::FORBIDDEN, "cross_origin"));
        }
        Ok(())
    }

    async fn read_json<T: serde::de::DeserializeOwned>(
        &self,
        body: Incoming,
    ) -> Result<T, Response<Full<Bytes>>> {
        let bytes =
            read_limited(body, self.max_body_bytes)
                .await
                .map_err(|failure| match failure {
                    tatarus_net::BodyError::TooLarge { .. } => {
                        error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
                    }
                    tatarus_net::BodyError::Read(_) | tatarus_net::BodyError::DeadlineExceeded => {
                        error(StatusCode::BAD_REQUEST, "body_unreadable")
                    }
                })?;
        serde_json::from_slice(&bytes).map_err(|_| error(StatusCode::BAD_REQUEST, "malformed"))
    }

    /// Adds the headers every response on the origin carries.
    fn finish(&self, mut response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
        let headers = response.headers_mut();
        headers.insert(CONTENT_SECURITY_POLICY, self.csp.clone());
        headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
        headers.insert(
            CROSS_ORIGIN_OPENER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
        headers.insert(
            CROSS_ORIGIN_RESOURCE_POLICY,
            HeaderValue::from_static("same-origin"),
        );
        headers.insert(
            PERMISSIONS_POLICY,
            HeaderValue::from_static(
                "publickey-credentials-get=(self), publickey-credentials-create=(self), payment=(self)",
            ),
        );
        response
    }
}

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const CONTENT_SECURITY_POLICY: HeaderName = HeaderName::from_static("content-security-policy");
const CROSS_ORIGIN_OPENER_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-opener-policy");
const CROSS_ORIGIN_RESOURCE_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-resource-policy");
const PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");

fn html(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// Tracks connections per remote address and releases the slot on drop.
struct AddressSlot {
    address: IpAddr,
    table: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl AddressSlot {
    fn take(
        address: IpAddr,
        table: &Arc<Mutex<HashMap<IpAddr, usize>>>,
        limit: usize,
    ) -> Option<Self> {
        let mut map = table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = map.entry(address).or_insert(0);
        if *count >= limit {
            if *count == 0 {
                map.remove(&address);
            }
            return None;
        }
        *count = count.saturating_add(1);
        Some(Self {
            address,
            table: table.clone(),
        })
    }
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut map = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = map.get_mut(&self.address) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.address);
            }
        }
    }
}

/// Serves `app` on `listener` until `shutdown` resolves.
pub async fn serve_origin<S>(
    listener: TcpListener,
    tls: OriginTls,
    limits: OriginLimits,
    app: Arc<OriginApp>,
    shutdown: S,
) -> OriginReport
where
    S: Future<Output = ()>,
{
    let graceful = GracefulShutdown::new();
    let total = Arc::new(Semaphore::new(limits.max_connections));
    let per_address: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let live = Arc::new(AtomicUsize::new(0));
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.rustls_config());
    let mut report = OriginReport::default();
    let mut shutdown = pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let (tcp, remote) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::debug!(%error, "accept failed");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let Ok(permit) = total.clone().try_acquire_owned() else {
                    report.connections_refused = report.connections_refused.saturating_add(1);
                    continue;
                };
                let Some(slot) = AddressSlot::take(remote.ip(), &per_address, limits.max_connections_per_address) else {
                    report.connections_refused = report.connections_refused.saturating_add(1);
                    continue;
                };
                report.connections_accepted = report.connections_accepted.saturating_add(1);
                live.fetch_add(1, Ordering::SeqCst);
                let connection = connection(
                    tcp,
                    remote,
                    acceptor.clone(),
                    app.clone(),
                    limits,
                    graceful.watcher(),
                );
                let live = live.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _slot = slot;
                    connection.await;
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    }
    drop(listener);
    if tokio::time::timeout(limits.shutdown_grace, graceful.shutdown())
        .await
        .is_err()
    {
        report.connections_cut_off = live.load(Ordering::SeqCst);
    }
    report
}

async fn connection(
    tcp: tokio::net::TcpStream,
    remote: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    app: Arc<OriginApp>,
    limits: OriginLimits,
    watcher: hyper_util::server::graceful::Watcher,
) {
    let stream =
        match tokio::time::timeout(limits.tls_handshake_timeout, acceptor.accept(tcp)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                tracing::debug!(%remote, %error, "TLS handshake failed");
                return;
            }
            Err(_) => {
                tracing::debug!(%remote, "TLS handshake timed out");
                return;
            }
        };
    let service = service_fn(move |request: Request<Incoming>| {
        let app = app.clone();
        async move {
            let response =
                match tokio::time::timeout(limits.request_timeout, app.handle(request)).await {
                    Ok(response) => response,
                    Err(_) => app.finish(error(StatusCode::SERVICE_UNAVAILABLE, "timeout")),
                };
            Ok::<_, Infallible>(response)
        }
    });
    let served = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .max_buf_size(MAX_HEAD_BYTES)
        .keep_alive(true)
        .serve_connection(TokioIo::new(stream), service);
    let served = watcher.watch(served);
    if tokio::time::timeout(limits.connection_lifetime, served)
        .await
        .is_err()
    {
        tracing::debug!(%remote, "connection reached its lifetime");
    }
}
