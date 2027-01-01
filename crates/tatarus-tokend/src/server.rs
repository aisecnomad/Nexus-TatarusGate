//! The Token Service's endpoints on mutual TLS.
//!
//! # Who the caller is
//!
//! The caller is the SPIFFE ID, and the pod instance, of the certificate it proved on the
//! connection ([`tatarus_net::serve`]). No header and no member of a body names a caller: headers
//! that claim an identity are removed before the request is read, and the messages have no member
//! for one. Where a forwarding gateway exchanges for an agent, the agent is the one its own
//! X.509-SVID chain proves, checked against the service's own trust bundle for exactly the
//! SPIFFE ID and pod the gateway names ([`ActorBody`]).
//!
//! # Who may call what
//!
//! Every endpoint has an allowlist, taken from the signed entry catalog the service mints under
//! and denying by default (ADR 0015): the edge initiators start trees, the registered agents and
//! the forwarding gateways exchange and renew. A caller that is in none is refused before its
//! body is read. The service repeats these checks where it mints; this is the first refusal, not
//! the only one.
//!
//! # What a mint costs a caller
//!
//! In order, each of which fails closed:
//!
//! 1. the caller must have something left of its allowance ([`crate::admission`]): each workload
//!    may ask for so many mints at once and so many a minute after that, and a request over the
//!    allowance is refused before its body is read;
//! 2. the request must still have time: a request that waited for the service past its deadline
//!    is shed and mints nothing;
//! 3. the service mints under its lock, which holds the tree state, so that two requests for one
//!    tree are serialised as the transactional store requires. The revocation evidence is read
//!    and the clock is taken under that same lock, so a mint is never cleared by a verdict that
//!    is older than the mint, and the evidence must be fresh enough for the kind of mint
//!    ([`RevocationSource`]);
//! 4. the approval use, when present, and the mint record must each reach a Receipt WAL
//!    quorum ([`MintLog`]) before the request deadline for the token to leave;
//! 5. only then does the token leave.
//!
//! # The deadline
//!
//! A request has [`EndpointParts::request_timeout`], from the moment the endpoint starts on it,
//! for everything: reading the body, waiting for the service, minting, and the record. The
//! caller's own deadline cannot lengthen it. A token is never released after the deadline, so a
//! caller that gave up and a service that answered agree that the call failed (ADR 0015).

mod session_worker;
pub use session_worker::SessionChecks;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use http::header::RETRY_AFTER;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use rustls_pki_types::CertificateDer;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tatarus_canon::{canonical_bytes_of, parse_as};
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_core::limits::size::MCP_REQUEST_MAX;
use tatarus_core::{Clock, Reason, ReasonKind, Refusal, SpiffeId, Stage, TraceId, UnixMillis};
use tatarus_crypto::SignatureAlgorithm;
use tatarus_crypto::{KeyManager, b64_decode_strict, b64url_decode_strict};
use tatarus_net::{
    BodyError, IdentitySource, PeerIdentity, ServerLimits, ServerTls, ShutdownReport,
    json_response, read_limited_within, strip_untrusted_headers,
};
use tatarus_token_service::{
    AuthFlow, Confirmation, EdgeSession, ExchangeCaller, ExchangeRequest, Expectation,
    FederatedRootMintRequest, FeedError, FeedReport, ForwardedProof, IntentFeed, IssuerName,
    MintError, MintedToken, PodBindingChange, ProviderKind, RenewalRequest, RevocationSet,
    RootMintRequest, SessionKey, TokenService, Withdrawn,
};
use tatarus_trust::TrustRoots;
use tatarus_wal::wire::ReadResponse;
use tokio::net::TcpListener;
use tokio::time::Instant;

use crate::admission::{Admission, AdmissionLimits, Charge, Class};
use crate::bindings::{PodBindingJournal, WriteStop, block_off_worker};
use crate::mintlog::MintLog;
use crate::refusal::{Refused, detail_of, new_trace, refusal_for, trace_text};
use crate::refusals::{RefusalLimiter, Verdict};
use crate::replay::{Authority, MemoryReplayStore, Writer};
use crate::revocation::RevocationSource;
use crate::wire::{
    ACCESS_TOKEN_TYPE, ActorBody, ConfirmationBody, EXCHANGE_PATH, EgressBody, ExchangeBody,
    FEDERATED_ROOT_PATH, FederatedRootBody, FlowBody, HEALTH_PATH, HealthBody, KEYS_PATH, KeysBody,
    MAX_CHAIN_CERTIFICATES, MAX_REQUEST_BYTES, ProviderBody, RENEW_PATH, REQUEST_LIMITS, ROOT_PATH,
    RenewBody, RootBody, SessionBody, TOKEN_EXCHANGE_GRANT, TokenResponse,
};
use tatarus_exchange_proof::{ProofError, ReplayError};
use tatarus_postgres_replay::MintReservationError;

/// How old the active working key is when the process replaces it: half the life its certificate
/// has. A replacement that fails is tried again, with the other half of the life to spare.
pub const ROTATE_AFTER: Duration = Duration::from_secs(WORKING_KEY_TTL.as_secs() / 2);

/// The least life the active working key's certificate may have left for the service to say it
/// is healthy. Below it the process has been unable to replace the key for most of the half of
/// the life it had to do so in, and the replica should stop being sent mints before it can mint
/// none.
pub const MIN_KEY_LIFE_FOR_HEALTH: Duration = Duration::from_secs(60 * 60);

/// What a check of the working key found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// The active key has more than half its life left.
    NotDue,
    /// The key was replaced. The new certificate covers the service until `valid_until`.
    Rotated {
        /// When the new key's certificate ends.
        valid_until: UnixMillis,
    },
}

/// Why the working key was not replaced.
#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    /// The service's lock was poisoned by a panic. The endpoint refuses everything.
    #[error("the token service is unavailable")]
    Unavailable,
    /// The Key Manager would not certify a new key, or too many superseded ones are in grace.
    #[error("the working key could not be replaced")]
    Refused(#[source] MintError),
}

/// The routes the service answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Exchange,
    Renew,
    Root,
    FederatedRoot,
    Health,
    Keys,
}

impl Route {
    /// The name the log gives the route.
    const fn name(self) -> &'static str {
        match self {
            Self::Exchange => "exchange",
            Self::Renew => "renew",
            Self::Root => "root",
            Self::FederatedRoot => "root_federated",
            Self::Health => "health",
            Self::Keys => "keys",
        }
    }
}

/// The service and everything an endpoint needs besides it.
pub struct TokenEndpoint {
    service: Mutex<TokenService>,
    checks: Option<Arc<SessionChecks>>,
    intent_changed: tokio::sync::Notify,
    roots: Arc<TrustRoots>,
    revocation: Arc<dyn RevocationSource>,
    log: Arc<dyn MintLog>,
    key_manager: Arc<dyn KeyManager>,
    clock: Arc<dyn Clock>,
    identity: Arc<IdentitySource>,
    replay: Option<Authority>,
    request_timeout: Duration,
    refusals: RefusalLimiter,
    admission: Admission,
    bindings: PodBindingJournal,
    require_gateway_intent: bool,
}

impl std::fmt::Debug for TokenEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenEndpoint")
            .field("proofs", &self.replay.is_some())
            .field("require_gateway_intent", &self.require_gateway_intent)
            .finish_non_exhaustive()
    }
}

/// What an endpoint is built from.
pub struct EndpointParts {
    /// The service, with its catalog, session policies and federation router set.
    pub service: TokenService,
    /// The pinned deployment trust roots tokens are verified under.
    pub roots: Arc<TrustRoots>,
    /// Where the revocation set comes from.
    pub revocation: Arc<dyn RevocationSource>,
    /// Where mint records are kept.
    pub log: Arc<dyn MintLog>,
    /// The Key Manager the service signs and derives under.
    pub key_manager: Arc<dyn KeyManager>,
    /// The service's clock.
    pub clock: Arc<dyn Clock>,
    /// The service's own workload identity: the trust bundle a forwarded chain is checked against.
    pub identity: Arc<IdentitySource>,
    /// The nonce store of the high-assurance exchange, if the deployment has one. Without it a
    /// request that carries a proof is refused.
    pub replay: Option<Arc<MemoryReplayStore>>,
    /// How long a request has, from the first byte, to be answered.
    pub request_timeout: Duration,
    /// How fast each kind of caller may ask for mints.
    pub admission: AdmissionLimits,
    /// Where the service's pod bindings are kept across a restart. It was opened over
    /// `service`, which already holds what it stored.
    pub bindings: PodBindingJournal,
}

impl TokenEndpoint {
    /// An endpoint over `parts`.
    #[must_use]
    pub fn new(parts: EndpointParts) -> Self {
        Self {
            service: Mutex::new(parts.service),
            checks: None,
            intent_changed: tokio::sync::Notify::new(),
            roots: parts.roots,
            revocation: parts.revocation,
            log: parts.log,
            key_manager: parts.key_manager,
            clock: parts.clock,
            identity: parts.identity,
            replay: parts.replay.map(Authority::Memory),
            request_timeout: parts.request_timeout,
            refusals: RefusalLimiter::new(),
            admission: Admission::new(parts.admission),
            bindings: parts.bindings,
            require_gateway_intent: false,
        }
    }

    /// Runs the supplied provider policies when [`serve`] starts. Every user
    /// root must name a verified session, including federated user roots.
    /// The supplied policies replace the signed catalog's expiry-only defaults.
    #[must_use]
    pub fn new_with_session_checks(mut parts: EndpointParts, checks: SessionChecks) -> Self {
        parts.service.configure_hosted_sessions(&checks.policies);
        let mut endpoint = Self::new(parts);
        endpoint.checks = Some(Arc::new(checks));
        endpoint
    }

    /// Requires every forwarding-gateway exchange to name an operation and
    /// WAL-attested `intent_digest`. Enabled whenever an intent feed is active
    /// so a compromised Envoy holding `envoy-client` cannot mint unbound tokens.
    #[must_use]
    pub const fn with_require_gateway_intent(mut self, required: bool) -> Self {
        self.require_gateway_intent = required;
        self
    }

    pub(crate) fn with_writer(mut self, writer: Writer) -> Self {
        self.replay = Some(Authority::Postgres(Box::new(writer)));
        self
    }

    /// Runs `f` on the service. A lock that a panic poisoned means the tree state may be torn:
    /// the endpoint refuses everything from then on, and the operator restarts the process.
    ///
    /// This helper never drains the journal. Only the writer that holds the gate can
    /// change a binding and take its records, including on a refused exchange.
    fn with_service<T>(
        &self,
        f: impl FnOnce(&mut TokenService) -> T,
    ) -> Result<T, ServiceUnavailable> {
        let mut guard = self.service.lock().map_err(|_| ServiceUnavailable)?;
        Ok(f(&mut guard))
    }

    /// Both a mint and a withdrawal acquire the journal gate before mutating the
    /// service. Hold it through the append and any replacement. Otherwise a delayed
    /// release could overwrite the journal with a snapshot missing a newer mint.
    fn persist_bindings(
        &self,
        _gate: &MutexGuard<'_, ()>,
        changes: Vec<PodBindingChange>,
    ) -> Result<(), WriteStop> {
        if changes.is_empty() {
            return Ok(());
        }
        self.bindings.commit(changes)?;
        let live = self
            .with_service(|service| service.pod_binding_snapshot())
            .map_err(|_| WriteStop::Poisoned)?;
        self.bindings.maybe_compact(&live)
    }

    fn withdraw(&self, token: &MintedToken) -> Result<Withdrawn, ServiceUnavailable> {
        block_off_worker(|| {
            let gate = self.bindings.lock_gate();
            let (done, changes) = self.with_service(|service| {
                let done = service.withdraw(token, self.clock.now());
                (done, service.take_pod_binding_changes())
            })?;
            match self.persist_bindings(&gate, changes) {
                Ok(()) => {}
                Err(WriteStop::TimedOut) => {
                    // The release is in flight or deferred behind an earlier append.
                    drop(gate);
                    self.bindings.spawn_recovery();
                    tracing::error!("pod binding release deferred until journal recovery");
                }
                Err(WriteStop::Poisoned) => {
                    tracing::error!("pod binding release failed; mints are refused until restart");
                }
            }
            Ok(done)
        })
    }

    /// Hand a ticket from the host's approval verifier to the running
    /// service. This is an in-process capability. Neither the exchange body
    /// nor proxy headers can supply a ticket. At mint the service verifies
    /// the approvers against its own preconfigured Registry, and the final
    /// request against the ticket and the attested intent.
    ///
    /// # Errors
    /// Returns `DependencyUnavailable` if the lock is poisoned and
    /// `ApprovalRequired` if the service refuses to hold this ticket.
    pub fn hold_approval_ticket(
        &self,
        ticket: tatarus_token_service::ApprovalTicket,
    ) -> Result<(), Reason> {
        self.with_service(|service| service.hold_approval_ticket_at(ticket, self.clock.now()))
            .map_err(|ServiceUnavailable| Reason::DependencyUnavailable)?
            .map_err(|_| Reason::ApprovalRequired)
    }

    /// Reports the current lifecycle state of a held approval ticket, if still
    /// present in the embedded Token Service.
    #[must_use]
    pub fn approval_ticket_state(
        &self,
        ticket_id: &tatarus_core::TicketId,
    ) -> Option<tatarus_approval::TicketState> {
        self.service.lock().ok()?.approval_ticket_state(ticket_id)
    }

    /// Installs a fail-closed [`tatarus_token_service::TaintSource`] on the
    /// running Token Service (`DEL-068`). This is an in-process host capability;
    /// neither exchange bodies nor proxy headers can supply taint evidence.
    ///
    /// # Errors
    /// Returns [`Reason::DependencyUnavailable`] if the service lock is poisoned.
    pub fn set_taint_source(
        &self,
        source: Arc<dyn tatarus_token_service::TaintSource>,
    ) -> Result<(), Reason> {
        self.with_service(|service| service.set_taint_source(source))
            .map_err(|ServiceUnavailable| Reason::DependencyUnavailable)
    }

    /// Hands one page of Receipt WAL records to the service's intent registry, as of `now`.
    ///
    /// # Errors
    /// [`IntentPageError::Unavailable`] when the service's lock was poisoned, and
    /// [`IntentPageError::Feed`] when the page is not a page after the feed's cursor.
    pub fn apply_intent_page(
        &self,
        feed: &mut IntentFeed,
        page: ReadResponse,
        now: UnixMillis,
    ) -> Result<FeedReport, IntentPageError> {
        self.apply_intent_page_observed(feed, page, now)
            .map(|(report, _)| report)
    }

    /// Hands one page of Receipt WAL records to the service's intent registry and returns
    /// both the [`FeedReport`] and cryptographically verified cursor observations (`TD3`).
    ///
    /// # Errors
    /// [`IntentPageError::Unavailable`] when the service's lock was poisoned, and
    /// [`IntentPageError::Feed`] when the page is not a page after the feed's cursor.
    pub fn apply_intent_page_observed(
        &self,
        feed: &mut IntentFeed,
        page: ReadResponse,
        now: UnixMillis,
    ) -> Result<
        (
            FeedReport,
            Vec<tatarus_token_service::VerifiedFeedObservation>,
        ),
        IntentPageError,
    > {
        let (report, observations) = self
            .with_service(|service| feed.apply_page_observed(page, service, now))
            .map_err(|ServiceUnavailable| IntentPageError::Unavailable)?
            .map_err(IntentPageError::Feed)?;
        if report.intents_stored > 0 {
            self.intent_changed.notify_waiters();
        }
        Ok((report, observations))
    }

    /// What `caller` may do on `route`, if anything: the allowlist, from the signed catalog.
    ///
    /// A caller of a route that mints is given the class its allowance is kept under. A
    /// forwarding gateway that is also a registered agent exchanges as a gateway.
    fn admits(
        &self,
        route: Route,
        caller: &SpiffeId,
    ) -> Result<Option<Standing>, ServiceUnavailable> {
        self.with_service(|service| {
            let catalog = service.catalog();
            let edge = catalog.is_edge_initiator(caller);
            let gateway = catalog.is_forwarding_gateway(caller);
            let agent = catalog.agent_by_spiffe(caller).is_some();
            match route {
                Route::Root | Route::FederatedRoot => edge.then_some(Standing::Mints(Class::Edge)),
                Route::Exchange | Route::Renew => {
                    if gateway {
                        Some(Standing::Mints(Class::Gateway))
                    } else if agent {
                        Some(Standing::Mints(Class::Agent))
                    } else {
                        None
                    }
                }
                Route::Health => (edge || gateway || agent).then_some(Standing::Reads),
                // The keys are public, and every workload that checks a token needs them: the
                // backends the tokens are for as well as the callers. The catalog is still the
                // list of who may ask.
                Route::Keys => {
                    (edge || gateway || agent || catalog.backends().any(|b| &b.spiffe_id == caller))
                        .then_some(Standing::Reads)
                }
            }
        })
    }

    /// Answers one request, and logs it if it is refused (see [`crate::refusals`]).
    pub async fn handle(
        &self,
        request: Request<Incoming>,
        peer: &PeerIdentity,
    ) -> Response<Full<Bytes>> {
        let route = route_of(request.method(), request.uri().path());
        let response = self.answer(request, route, peer).await;
        if let Some(refused) = response.extensions().get::<Refused>() {
            self.log_refusal(route, peer.spiffe_id(), refused);
        }
        response
    }

    /// Writes the line for one refusal, if the limiter allows it.
    fn log_refusal(&self, route: Option<Route>, peer: &SpiffeId, refused: &Refused) {
        let Verdict::Write { unlogged, limited } = self.refusals.verdict(peer.as_str()) else {
            return;
        };
        // A field that is `None` is not written, so a line says `unlogged` and `limited` only
        // when there is something to say. The route is a name from this file: the path a caller
        // asked for is its own text, and it is not logged.
        let trace = trace_text(&refused.trace);
        let reason = refused.reason.as_str();
        let stage = refused.stage.as_str();
        let route = route.map_or("unknown", Route::name);
        let peer = peer.as_str();
        let detail = refused.detail.as_deref();
        let unlogged = (unlogged > 0).then_some(unlogged);
        let limited = limited.then_some(true);
        if refused.reason.kind() == ReasonKind::Outage {
            tracing::warn!(
                trace, reason, stage, route, peer, detail, unlogged, limited, "refused"
            );
        } else {
            tracing::info!(
                trace, reason, stage, route, peer, detail, unlogged, limited, "refused"
            );
        }
    }

    async fn answer(
        &self,
        mut request: Request<Incoming>,
        route: Option<Route>,
        peer: &PeerIdentity,
    ) -> Response<Full<Bytes>> {
        // Nothing in a header names a caller; one that claims to is dropped before anything
        // can read it.
        strip_untrusted_headers(request.headers_mut(), &[]);
        let trace = new_trace();
        let started = Instant::now();
        let deadline = started.checked_add(self.request_timeout).unwrap_or(started);

        let Some(route) = route else {
            return refuse(Reason::UnsupportedOperation, Stage::Validate, trace);
        };
        let standing = match self.admits(route, peer.spiffe_id()) {
            Ok(Some(standing)) => standing,
            Ok(None) => return refuse(Reason::RouteForbidden, Stage::Admit, trace),
            Err(ServiceUnavailable) => {
                return refuse(Reason::DependencyUnavailable, Stage::Dispatch, trace);
            }
        };
        let class = match (route, standing) {
            (Route::Health, _) => return self.health(trace),
            (Route::Keys, _) => return self.keys(trace),
            (
                Route::Exchange | Route::Renew | Route::Root | Route::FederatedRoot,
                Standing::Mints(class),
            ) => class,
            // The allowlist gives every caller of a minting route a class. One without would
            // have no allowance to be charged to, and is refused, not served unmetered.
            (
                Route::Exchange | Route::Renew | Route::Root | Route::FederatedRoot,
                Standing::Reads,
            ) => return refuse(Reason::RouteForbidden, Stage::Admit, trace),
        };
        // The allowance is charged here: after the allowlist, so that only workloads the signed
        // catalog names are ever counted, and before the body is read and the mint takes its
        // turn at the lock. The caller is the connection's peer and nothing the body will say.
        // The request stays charged whatever becomes of it.
        if let Some(refused) = unadmitted(self.admission.charge(class, peer), class, &trace) {
            return refused;
        }
        // Checking the allowlist waits for the service lock, which a slow Key Manager call can
        // hold. Time that ran out there is the service's own, not the caller's: it is answered
        // as a shed request the caller may retry, and not as a body that was too slow.
        if Instant::now() >= deadline {
            return shed(trace);
        }
        let body = match read_limited_within(request.into_body(), MAX_REQUEST_BYTES, deadline).await
        {
            Ok(body) => body,
            Err(BodyError::TooLarge { .. }) => {
                return refuse(Reason::TooLarge, Stage::Validate, trace);
            }
            Err(BodyError::Read(_) | BodyError::DeadlineExceeded) => {
                return refuse(Reason::MalformedRequest, Stage::Validate, trace);
            }
        };
        let minted = match route {
            Route::Exchange => match parse::<ExchangeBody>(&body) {
                Some(parsed) => self.exchange(peer, parsed, deadline).await,
                None => return refuse(Reason::MalformedRequest, Stage::Validate, trace),
            },
            Route::Renew => match parse::<RenewBody>(&body) {
                Some(parsed) => self.renew(peer, parsed, deadline),
                None => return refuse(Reason::MalformedRequest, Stage::Validate, trace),
            },
            Route::Root => match parse::<RootBody>(&body) {
                Some(parsed) => self.root(peer, parsed, deadline),
                None => return refuse(Reason::MalformedRequest, Stage::Validate, trace),
            },
            Route::FederatedRoot => match parse::<FederatedRootBody>(&body) {
                Some(parsed) => self.federated_root(peer, parsed, deadline).await,
                None => return refuse(Reason::MalformedRequest, Stage::Validate, trace),
            },
            Route::Health | Route::Keys => {
                return refuse(Reason::UnsupportedOperation, Stage::Validate, trace);
            }
        };
        drop(body);
        let minted = match minted {
            Ok(minted) => minted,
            Err(failure) => return failure.into_response(trace),
        };

        // Both exchange routes arrive here. The local signature is private
        // until PostgreSQL commits the mint identity and both reservations,
        // and the independent Receipt WAL acknowledges the record.
        if let Err((reason, detail)) = self.reserve_cumulative(&minted, deadline).await {
            return self.withhold(&minted, reason, detail, trace);
        }

        // The record comes before the token. A token that leaves with no record behind it is
        // one the audit trail cannot account for. The record has until the request's deadline
        // and no longer, whatever the log's own deadline is: a token whose record is not
        // acknowledged by then is withheld, and the record that may or may not have been
        // written is one for a token nobody holds. The future is dropped, not finished in the
        // background, so a slow log cannot make the process hold work for requests that are over.
        if Instant::now() >= deadline {
            return self.withhold(
                &minted,
                Reason::RecordUnavailable,
                "the request deadline passed before the mint record could be written",
                trace,
            );
        }
        let record = self.log.record_mint(
            &minted.token.mint_record,
            minted.token.approval_use.as_ref(),
        );
        match tokio::time::timeout_at(deadline, record).await {
            Ok(Ok(())) => {}
            Ok(Err(unavailable)) => {
                return self.withhold(
                    &minted,
                    unavailable.reason(),
                    "the mint record could not be written",
                    trace,
                );
            }
            Err(_elapsed) => {
                return self.withhold(
                    &minted,
                    Reason::RecordUnavailable,
                    "the mint record was not acknowledged before the request deadline",
                    trace,
                );
            }
        }
        if !self.still_current(&minted) || Instant::now() >= deadline {
            let reason = if minted.token.cumulative_charge().is_none()
                && self.checks.is_some()
                && matches!(minted.token.claims.sub, tatarus_core::Subject::User(_))
                && matches!(
                    self.with_service(|svc| {
                        svc.session_allows_release(&minted.token, self.clock.now())
                    }),
                    Ok(false)
                ) {
                Reason::TreeExpired
            } else if Instant::now() >= deadline && minted.token.cumulative_charge().is_none() {
                Reason::Overloaded
            } else {
                Reason::DependencyUnavailable
            };
            return self.withhold(
                &minted,
                reason,
                "mint authority changed during recording",
                trace,
            );
        }
        ok_response(&token_response(&minted.token, minted.at))
    }

    async fn reserve_cumulative(
        &self,
        minted: &Minted,
        deadline: Instant,
    ) -> Result<(), (Reason, &'static str)> {
        let Some(charge) = minted.token.cumulative_charge() else {
            return Ok(());
        };
        let Some(Authority::Postgres(writer)) = &self.replay else {
            return Err((Reason::DependencyUnavailable, "missing cumulative writer"));
        };
        let expiry = minted
            .token
            .claims
            .exp
            .checked_mul(1000)
            .ok_or((Reason::DependencyUnavailable, "invalid mint expiry"))?;
        if !self.still_current(minted) || Instant::now() >= deadline {
            return Err((
                Reason::DependencyUnavailable,
                "stale mint before cumulative commit",
            ));
        }
        let request = tatarus_postgres_replay::LimitedMint {
            operation: charge.operation,
            mint: tatarus_crypto::sha256(minted.token.compact_jws.as_bytes()),
            user: charge.user,
            agent: charge.agent,
            amount: charge.amount,
            ceiling: charge.ceiling,
            window: charge.window,
            expires_at: UnixMillis(expiry),
        };
        match tokio::time::timeout_at(deadline, writer.reserve_mint(&request)).await {
            Ok(Ok(())) if self.still_current(minted) => Ok(()),
            Ok(Ok(())) => Err((
                Reason::DependencyUnavailable,
                "mint authority changed during cumulative commit",
            )),
            Ok(Err(
                error @ (MintReservationError::Duplicate | MintReservationError::OverLimit),
            )) => {
                self.with_service(|service| service.discard_declined_charge(&minted.token))
                    .map_err(|_| (Reason::DependencyUnavailable, "local service unavailable"))?;
                if error == MintReservationError::OverLimit {
                    Err((Reason::BudgetExhausted, "cumulative limit exhausted"))
                } else {
                    Err((Reason::PolicyDenied, "duplicate cumulative mint"))
                }
            }
            Ok(Err(MintReservationError::Unavailable)) | Err(_) => Err((
                Reason::DependencyUnavailable,
                "cumulative commit unavailable",
            )),
        }
    }

    fn still_current(&self, minted: &Minted) -> bool {
        self.with_service(|service| {
            let now = self.clock.now();
            now >= minted.at
                && now.as_secs() < minted.token.claims.exp
                && (minted.token.cumulative_charge().is_none()
                    || service.cumulative_intent_current(&minted.token, now))
                && (self.checks.is_none()
                    || !matches!(minted.token.claims.sub, tatarus_core::Subject::User(_))
                    || service.session_allows_release(&minted.token, now))
                && self
                    .revocation
                    .current()
                    .is_ok_and(|current| current == minted.revocations)
        })
        .unwrap_or(false)
    }

    /// Refuses a request whose token cannot be released, after taking the mint back as far
    /// as it can be taken back ([`TokenService::withdraw`]).
    ///
    /// The token is dropped here and nobody holds it. What the mint committed to the service is
    /// the part that would stay: a root's tree and the pod bound to it would refuse that pod's
    /// next root for as long as the process runs, and a renewal would refuse the renewal of the
    /// token it replaced. An exchange is charged to its tree and stays so. What was done is in
    /// the detail on the log line, with `why`. The caller gets only the public refusal.
    fn withhold(
        &self,
        minted: &Minted,
        reason: Reason,
        why: &str,
        trace: Option<TraceId>,
    ) -> Response<Full<Bytes>> {
        let done = self
            .withdraw(&minted.token)
            .map_or("the service lock is poisoned", Withdrawn::describe);
        with_detail(
            refuse(reason, Stage::Dispatch, trace),
            format!("{why}; {done}"),
        )
    }

    fn health(&self, trace: Option<TraceId>) -> Response<Full<Bytes>> {
        let now = self.clock.now();
        let current = self.revocation.current().is_ok();
        let state = self
            .with_service(|service| (service.catalog().version(), service.working_key_window().1));
        match state {
            Ok((catalog_version, key_ends)) => {
                let key_valid_secs =
                    u64::try_from(key_ends.as_secs().saturating_sub(now.as_secs())).unwrap_or(0);
                if !current {
                    refuse(Reason::StaleFreshness, Stage::Dispatch, trace)
                } else if self.bindings.has_failed() {
                    // A poisoned log refuses mints until restart. A sync that has not
                    // finished yet refuses them only until recovery sees the disk answer.
                    // Either way the service does not say it is healthy.
                    refuse(Reason::RecordUnavailable, Stage::Dispatch, trace)
                } else if key_valid_secs < MIN_KEY_LIFE_FOR_HEALTH.as_secs() {
                    // The key's certificate is about to end, or has: a service that cannot mint
                    // for much longer does not say it is healthy.
                    refuse(Reason::DependencyUnavailable, Stage::Dispatch, trace)
                } else {
                    ok_response(&HealthBody {
                        catalog_version,
                        revocation_current: true,
                        working_key_valid_secs: key_valid_secs,
                    })
                }
            }
            Err(ServiceUnavailable) => {
                refuse(Reason::DependencyUnavailable, Stage::Dispatch, trace)
            }
        }
    }

    /// The certificates of the keys that sign the service's tokens: the active one and the
    /// superseded ones still in their grace.
    fn keys(&self, trace: Option<TraceId>) -> Response<Full<Bytes>> {
        let now = self.clock.now();
        let certificates = self.with_service(|service| {
            service.prune_working_certificates(now);
            service.published_working_certificates().to_vec()
        });
        match certificates {
            Ok(certificates) => ok_response(&KeysBody { certificates }),
            Err(ServiceUnavailable) => {
                refuse(Reason::DependencyUnavailable, Stage::Dispatch, trace)
            }
        }
    }

    /// Replaces the working key if it is older than [`ROTATE_AFTER`].
    ///
    /// The service mints under a key the Key Manager certified for twelve hours, and mints
    /// nothing once that certificate ends, so the process calls this on a timer
    /// ([`crate::config::Running::run`]). The certificate of the key it replaces stays published
    /// for the grace that lets the tokens it signed expire.
    ///
    /// # Errors
    /// [`RotationError`]. The key in use is left as it was, and the call can be repeated.
    pub fn rotate_working_key_if_due(&self) -> Result<Rotation, RotationError> {
        let now = self.clock.now();
        self.with_service(|service| {
            let (issued, _) = service.working_key_window();
            if now < issued.plus(ROTATE_AFTER) {
                return Ok(Rotation::NotDue);
            }
            service
                .rotate_working_key(SignatureAlgorithm::Es256, self.key_manager.as_ref(), now)
                .map_err(RotationError::Refused)?;
            Ok(Rotation::Rotated {
                valid_until: service.working_key_window().1,
            })
        })
        .map_err(|ServiceUnavailable| RotationError::Unavailable)?
    }

    // The quorum append can precede the feed by a poll interval. Wait for
    // exactly the acknowledged record, without holding the service lock
    // or retrying a mint. Register the waiter before inspecting the store.
    async fn wait_for_intent(
        &self,
        operation: &tatarus_core::OperationId,
        digest: tatarus_core::Sha256Digest,
        deadline: Instant,
    ) -> Result<(), Failure> {
        loop {
            let changed = self.intent_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self
                .with_service(|service| service.holds_intent(operation, digest))
                .map_err(|ServiceUnavailable| Failure::Unavailable)?
            {
                return Ok(());
            }
            tokio::time::timeout_at(deadline, changed)
                .await
                .map_err(|_| Failure::Late)?;
        }
    }

    async fn exchange(
        &self,
        peer: &PeerIdentity,
        body: ExchangeBody,
        deadline: Instant,
    ) -> Result<Minted, Failure> {
        if body.grant_type != TOKEN_EXCHANGE_GRANT
            || body.subject_token_type != ACCESS_TOKEN_TYPE
            || body
                .requested_token_type
                .as_deref()
                .is_some_and(|requested| requested != ACCESS_TOKEN_TYPE)
        {
            return Err(Failure::Malformed);
        }
        let canonical_request = match body.canonical_request.as_deref() {
            None => None,
            Some(text) => {
                let bytes = b64url_decode_strict(text).map_err(|_| Failure::Malformed)?;
                if bytes.len() > MCP_REQUEST_MAX {
                    return Err(Failure::TooLarge);
                }
                Some(bytes)
            }
        };
        let (caller, with_proof) = self.caller_of(
            peer,
            body.actor.as_ref(),
            body.egress.as_ref(),
            self.clock.now(),
        )?;
        if self.require_gateway_intent
            && matches!(
                caller,
                ExchangeCaller::Gateway { .. }
                    | ExchangeCaller::GatewayWithProof { .. }
                    | ExchangeCaller::GatewayForEgress { .. }
                    | ExchangeCaller::GatewayForEgressWithProof { .. }
            )
        {
            let Some(binding) = &body.operation else {
                return Err(Failure::Malformed);
            };
            let Some(digest) = binding.intent_digest else {
                return Err(Failure::Malformed);
            };
            self.wait_for_intent(&binding.operation_id, digest, deadline)
                .await?;
        } else if let Some(binding) = &body.operation
            && let Some(digest) = binding.intent_digest
        {
            self.wait_for_intent(&binding.operation_id, digest, deadline)
                .await?;
        }
        let request = ExchangeRequest {
            approval: None,
            subject_token: body.subject_token,
            caller,
            target_backend: body.audience,
            target_tool: body.tool,
            requested_scopes: body.scope,
            operation_binding: body
                .operation
                .map(|binding| (binding.operation_id, binding.request_digest)),
            canonical_request,
        };
        if !with_proof {
            return self.mint(deadline, |service, revocations, now| {
                service.exchange(request, &self.roots, revocations, now)
            });
        }
        let store = self.replay.as_ref().ok_or(Failure::Unavailable)?;
        let target = self
            .with_service(|service| {
                start_mint(
                    service,
                    deadline,
                    self.revocation.as_ref(),
                    self.clock.as_ref(),
                    |svc, revocations, now| {
                        svc.proof_target(&request, &self.roots, revocations, now)
                    },
                )
            })
            .map_err(|ServiceUnavailable| Failure::Unavailable)??
            .0;
        // No service lock is held across the database transaction. The immutable
        // request that consumed the nonce goes through the full exchange again
        // under the lock, with fresh time, revocations and trust.
        let receipt =
            tokio::time::timeout_at(deadline, store.admit(&self.identity, &request, &target))
                .await
                .map_err(|_| Failure::Late)?
                .map_err(|error| match error {
                    ProofError::Replay(ReplayError::Unavailable) => Failure::Unavailable,
                    ProofError::Binding
                    | ProofError::Invalid
                    | ProofError::Time
                    | ProofError::Signing
                    | ProofError::Key
                    | ProofError::Replay(ReplayError::AlreadyUsed) => {
                        Failure::Mint(MintError::InvalidActorProof(error.to_string()))
                    }
                })?;
        self.mint(deadline, |service, revocations, now| {
            service.exchange_with_proof(
                request,
                &self.roots,
                revocations,
                &self.identity,
                &receipt,
                now,
            )
        })
    }

    /// The caller of an exchange: the peer, or, where a forwarding gateway exchanges for an
    /// agent, the agent its SVID chain proves (plus an optional attested egress gateway SVID
    /// whose public certificate binds `cnf` without cross-pod private key sharing).
    /// The flag says the exchange carries a proof.
    fn caller_of(
        &self,
        peer: &PeerIdentity,
        actor: Option<&ActorBody>,
        egress: Option<&EgressBody>,
        now: UnixMillis,
    ) -> Result<(ExchangeCaller, bool), Failure> {
        let Some(actor) = actor else {
            if egress.is_some() {
                return Err(Failure::Malformed);
            }
            return Ok((ExchangeCaller::Direct(peer.clone()), false));
        };
        if actor.certificate_chain.is_empty()
            || actor.certificate_chain.len() > MAX_CHAIN_CERTIFICATES
        {
            return Err(Failure::Malformed);
        }
        let chain: Vec<CertificateDer<'static>> = actor
            .certificate_chain
            .iter()
            .map(|text| b64_decode_strict(text).map(CertificateDer::from))
            .collect::<Result<_, _>>()
            .map_err(|_| Failure::Malformed)?;
        // The chain is checked against this service's own trust bundle for exactly the identity
        // and pod the gateway names. What the gateway says is a claim to be matched, never the
        // identity.
        let proven = self
            .identity
            .current()
            .verify_forwarded_svid(&chain, &actor.spiffe_id, &actor.pod_uid, now)
            .map_err(|_| Failure::BadActor)?;
        // The actor did not connect: it is a name a gateway sent with a chain that checks out,
        // held as a `ForwardedActor`. That type is not accepted where a connection's peer is
        // (`ExchangeCaller::Direct`), so no body can make its sender into somebody else.
        let forwarded = proven.actor().clone();
        let verified_egress = if let Some(egress) = egress {
            if egress.certificate_chain.is_empty()
                || egress.certificate_chain.len() > MAX_CHAIN_CERTIFICATES
            {
                return Err(Failure::Malformed);
            }
            let egress_chain: Vec<CertificateDer<'static>> = egress
                .certificate_chain
                .iter()
                .map(|text| b64_decode_strict(text).map(CertificateDer::from))
                .collect::<Result<_, _>>()
                .map_err(|_| Failure::Malformed)?;
            let proven_egress = self
                .identity
                .current()
                .verify_forwarded_svid(&egress_chain, &egress.spiffe_id, &egress.pod_uid, now)
                .map_err(|_| Failure::BadActor)?;
            Some(proven_egress.actor().clone())
        } else {
            None
        };
        match (&actor.proof, verified_egress) {
            (None, None) => Ok((
                ExchangeCaller::Gateway {
                    peer: peer.clone(),
                    actor: forwarded,
                },
                false,
            )),
            (None, Some(egress)) => Ok((
                ExchangeCaller::GatewayForEgress {
                    peer: peer.clone(),
                    egress,
                    actor: forwarded,
                },
                false,
            )),
            (Some(proof), egress) => {
                if self.replay.is_none() {
                    return Err(Failure::Mint(MintError::HighAssuranceRequiresFreshPop));
                }
                let method =
                    Method::from_bytes(proof.method.as_bytes()).map_err(|_| Failure::Malformed)?;
                let body = b64url_decode_strict(&proof.body).map_err(|_| Failure::Malformed)?;
                if body.len() > MCP_REQUEST_MAX {
                    return Err(Failure::TooLarge);
                }
                let proof = ForwardedProof {
                    chain,
                    compact_proof: proof.compact_proof.clone(),
                    method,
                    body,
                };
                match egress {
                    None => Ok((
                        ExchangeCaller::GatewayWithProof {
                            peer: peer.clone(),
                            actor: forwarded,
                            proof,
                        },
                        true,
                    )),
                    Some(egress) => Ok((
                        ExchangeCaller::GatewayForEgressWithProof {
                            peer: peer.clone(),
                            egress,
                            actor: forwarded,
                            proof,
                        },
                        true,
                    )),
                }
            }
        }
    }

    fn renew(
        &self,
        peer: &PeerIdentity,
        body: RenewBody,
        deadline: Instant,
    ) -> Result<Minted, Failure> {
        let request = RenewalRequest {
            current_token: body.subject_token,
            target_backend: body.audience,
            caller: peer.clone(),
        };
        self.mint(deadline, |service, revocations, now| {
            service.renew(request, &self.roots, revocations, now)
        })
    }

    fn root(
        &self,
        peer: &PeerIdentity,
        body: RootBody,
        deadline: Instant,
    ) -> Result<Minted, Failure> {
        let session = body.session.map(edge_session).transpose()?;
        let request = RootMintRequest {
            edge_caller: peer.spiffe_id().clone(),
            edge_pod: peer.pod_uid().cloned(),
            client_id: body.client_id,
            sub: body.sub,
            session_started_at: body.session_started_at,
            session_ends_at: body.session_ends_at,
            entry_agent: body.entry_agent,
            agent_pod_uid: body.agent_pod_uid,
            agent_cnf: confirmation(body.agent_cnf),
            target_backend: body.audience,
            target_tool: body.tool,
            requested_scopes: body.scope,
            requested_hops: body.requested_hops,
            requested_tree_ttl: body.requested_tree_ttl_secs.map(Duration::from_secs),
            high_assurance: body.high_assurance,
            advisory_label: body.advisory_label,
            // A root mint that names an operation is refused: no intent can be on record for a
            // tree that does not exist yet.
            operation_binding: None,
            session,
        };
        self.mint(deadline, |service, revocations, now| {
            service.mint_root(request, &self.roots, revocations, now)
        })
    }

    async fn federated_root(
        &self,
        peer: &PeerIdentity,
        body: FederatedRootBody,
        deadline: Instant,
    ) -> Result<Minted, Failure> {
        let session_issuer = body
            .session_issuer
            .as_deref()
            .map(IssuerName::parse)
            .transpose()
            .map_err(|_| Failure::Malformed)?;
        let request = FederatedRootMintRequest {
            edge_caller: peer.spiffe_id().clone(),
            edge_pod: peer.pod_uid().cloned(),
            client_id: body.client_id,
            provider: provider(body.provider),
            flow: flow(body.flow),
            tenant: body.tenant,
            credential: body.credential,
            session_started_at: body.session_started_at,
            session_issuer,
            entry_agent: body.entry_agent,
            agent_pod_uid: body.agent_pod_uid,
            agent_cnf: confirmation(body.agent_cnf),
            target_backend: body.audience,
            target_tool: body.tool,
            requested_scopes: body.scope,
            requested_hops: body.requested_hops,
            requested_tree_ttl: body.requested_tree_ttl_secs.map(Duration::from_secs),
            high_assurance: body.high_assurance,
            advisory_label: body.advisory_label,
        };
        // Authenticate before charging a shared slot. Do not hold the mint
        // lock across a database wait. A retry after an uncertain commit or
        // a later refusal always needs a fresh provider credential.
        let (pending, _, _) = self
            .with_service(|service| {
                start_mint(
                    service,
                    deadline,
                    self.revocation.as_ref(),
                    self.clock.as_ref(),
                    |svc, _, now| {
                        svc.prepare_federated_root(request, self.key_manager.as_ref(), now)
                    },
                )
            })
            .map_err(|ServiceUnavailable| Failure::Unavailable)??;
        let Some(authority) = &self.replay else {
            return Err(Failure::Unavailable);
        };
        let (key, expires_at) = pending.replay_slot();
        tokio::time::timeout_at(deadline, authority.admit_federated(key, expires_at))
            .await
            .map_err(|_| Failure::Late)?
            .map_err(|error| match error {
                ReplayError::Unavailable => Failure::Unavailable,
                ReplayError::AlreadyUsed => Failure::BadActor,
            })?;
        self.mint(deadline, |service, revocations, now| {
            service
                .complete_federated_root(pending, &self.roots, revocations, now)
                .map(|federated| federated.token)
        })
    }

    /// Runs one mint.
    ///
    /// Everything the verdict rests on is taken once the service lock is held, not before it
    /// is waited for: the time the request has left, the revocation set and the clock. A
    /// request that queued behind a slow mint or a rotation past its deadline is shed instead
    /// of minted, its caller having been told, or being about to be told, that it failed. A
    /// kill that reached the revocation set while the request waited is seen by it. The lock
    /// order is the journal gate, then the service, then the revocation view. The service lock
    /// is dropped before the disk is waited on, and the wait is [`block_off_worker`].
    fn mint(
        &self,
        deadline: Instant,
        mint: impl FnOnce(
            &mut TokenService,
            &RevocationSet,
            UnixMillis,
        ) -> Result<MintedToken, MintError>
        + Send,
    ) -> Result<Minted, Failure> {
        block_off_worker(|| self.mint_durable(deadline, mint))
    }

    fn mint_durable(
        &self,
        deadline: Instant,
        mint: impl FnOnce(
            &mut TokenService,
            &RevocationSet,
            UnixMillis,
        ) -> Result<MintedToken, MintError>
        + Send,
    ) -> Result<Minted, Failure> {
        let gate = self.bindings.lock_gate();
        if self.bindings.has_failed() {
            // A timed-out sync is finished by the recovery thread. A poisoned log stays
            // refused. Drop the gate first so recovery can take it.
            drop(gate);
            self.bindings.spawn_recovery();
            return Err(Failure::Unrecorded);
        }
        let (attempt, changes) = {
            let mut service = self.service.lock().map_err(|_| Failure::Unavailable)?;
            if self.bindings.has_failed() {
                return Err(Failure::Unrecorded);
            }
            // An exchange or renewal can establish pod isolation before a later
            // check refuses it. Drain those changes under the same gate too.
            let attempt = start_mint(
                &mut *service,
                deadline,
                self.revocation.as_ref(),
                self.clock.as_ref(),
                mint,
            );
            (attempt, service.take_pod_binding_changes())
        };
        if let Err(stop) = self.persist_bindings(&gate, changes) {
            if let Ok((token, at, _)) = attempt {
                let release = self
                    .with_service(|service| {
                        let _ = service.withdraw(&token, at);
                        service.take_pod_binding_changes()
                    })
                    .map_err(|_| Failure::Unavailable)?;
                if stop == WriteStop::TimedOut {
                    self.bindings.defer(release);
                }
            }
            if stop == WriteStop::TimedOut {
                drop(gate);
                self.bindings.spawn_recovery();
            }
            return Err(Failure::Unrecorded);
        }
        attempt.map(|(token, at, revocations)| Minted {
            token,
            at,
            revocations,
        })
    }
}

/// A token the service has minted and not yet released, and the time it was minted at.
struct Minted {
    token: MintedToken,
    at: UnixMillis,
    revocations: Arc<RevocationSet>,
}

/// What must hold at the moment a mint starts, checked in this order with the service's lock
/// already held, and then the mint itself.
///
/// 1. The request still has time. A request that waited for the lock past its deadline is not
///    started: its caller has been, or is about to be, told that it failed, and a mint that is
///    then withheld is state committed for nothing.
/// 2. The revocation evidence clears a mint now. It is read here and not before the wait for the
///    lock, so a kill that reached the set while the request waited is seen by it.
/// 3. The time the mint is made at is the time after the wait.
///
/// The service is a type parameter only so that the order can be tested without one; `mint` is
/// the only thing that touches it.
fn start_mint<S, T>(
    service: &mut S,
    deadline: Instant,
    revocation: &dyn RevocationSource,
    clock: &dyn Clock,
    mint: impl FnOnce(&mut S, &RevocationSet, UnixMillis) -> Result<T, MintError>,
) -> Result<(T, UnixMillis, Arc<RevocationSet>), Failure> {
    if Instant::now() >= deadline {
        return Err(Failure::Late);
    }
    let revocations = revocation.current().map_err(|_| Failure::Stale)?;
    let at = clock.now();
    let token = mint(service, &revocations, at).map_err(Failure::Mint)?;
    Ok((token, at, revocations))
}

/// The lock on the service is poisoned.
#[derive(Debug, Clone, Copy)]
struct ServiceUnavailable;

/// What the allowlist lets a caller do on a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Ask for what the route reports. Nothing is minted and nothing is charged.
    Reads,
    /// Ask for a mint, charged to its allowance as this class of caller.
    Mints(Class),
}

/// Why a page of Receipt WAL records was not applied.
#[derive(Debug, thiserror::Error)]
pub enum IntentPageError {
    /// The service's lock was poisoned by a panic. The endpoint refuses everything.
    #[error("the token service is unavailable")]
    Unavailable,
    /// The page is not a page of records after the cursor.
    #[error(transparent)]
    Feed(FeedError),
}

/// Why a request did not mint, before it is turned into a refusal.
#[derive(Debug)]
enum Failure {
    /// The body is well-formed JSON of the right shape and says something that is not valid.
    Malformed,
    /// A member is larger than the limit for it.
    TooLarge,
    /// The forwarded chain did not prove the agent the gateway named.
    BadActor,
    /// The revocation evidence cannot clear this mint.
    Stale,
    /// The request's time ran out while it waited for the service, and nothing was minted.
    Late,
    /// The service lock is poisoned.
    Unavailable,
    /// A pod binding could not be made durable, now or earlier. What was minted is withdrawn.
    Unrecorded,
    /// The service refused.
    Mint(MintError),
}

impl Failure {
    fn into_response(self, trace: Option<TraceId>) -> Response<Full<Bytes>> {
        match self {
            Self::Malformed => refuse(Reason::MalformedRequest, Stage::Validate, trace),
            Self::TooLarge => refuse(Reason::TooLarge, Stage::Validate, trace),
            Self::BadActor => refuse(Reason::Unauthenticated, Stage::Authenticate, trace),
            Self::Stale => refuse(Reason::StaleFreshness, Stage::Dispatch, trace),
            Self::Late => shed(trace),
            Self::Unavailable => refuse(Reason::DependencyUnavailable, Stage::Dispatch, trace),
            Self::Unrecorded => with_detail(
                refuse(Reason::RecordUnavailable, Stage::Dispatch, trace),
                "the pod binding journal is not writable; restart after the disk is repaired"
                    .to_owned(),
            ),
            Self::Mint(error) => {
                let response = refusal_response(&refusal_for(&error, trace));
                // The detail is the operator's, under the trace the caller was given: it goes
                // on the line `handle` writes and not into the body.
                with_detail(response, detail_of(&error))
            }
        }
    }
}

fn route_of(method: &Method, path: &str) -> Option<Route> {
    match (method, path) {
        (&Method::POST, EXCHANGE_PATH) => Some(Route::Exchange),
        (&Method::POST, RENEW_PATH) => Some(Route::Renew),
        (&Method::POST, ROOT_PATH) => Some(Route::Root),
        (&Method::POST, FEDERATED_ROOT_PATH) => Some(Route::FederatedRoot),
        (&Method::GET, HEALTH_PATH) => Some(Route::Health),
        (&Method::GET, KEYS_PATH) => Some(Route::Keys),
        _ => None,
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    parse_as(body, &REQUEST_LIMITS).ok()
}

fn confirmation(body: ConfirmationBody) -> Confirmation {
    match body {
        ConfirmationBody::X5tS256(digest) => Confirmation::SvidThumbprint(digest),
        ConfirmationBody::Jkt(digest) => Confirmation::DpopThumbprint(digest),
    }
}

fn confirmation_body(cnf: Confirmation) -> ConfirmationBody {
    match cnf {
        Confirmation::SvidThumbprint(digest) => ConfirmationBody::X5tS256(digest),
        Confirmation::DpopThumbprint(digest) => ConfirmationBody::Jkt(digest),
    }
}

fn provider(body: ProviderBody) -> ProviderKind {
    match body {
        ProviderBody::Keycloak => ProviderKind::Keycloak,
        ProviderBody::Entra => ProviderKind::Entra,
        ProviderBody::Okta => ProviderKind::Okta,
        ProviderBody::AwsSts => ProviderKind::AwsSts,
        ProviderBody::GcpSts => ProviderKind::GcpSts,
    }
}

fn flow(body: FlowBody) -> AuthFlow {
    match body {
        FlowBody::TwoLegged => AuthFlow::TwoLegged,
        FlowBody::ThreeLegged => AuthFlow::ThreeLegged,
    }
}

fn edge_session(body: SessionBody) -> Result<EdgeSession, Failure> {
    let mut expect = Expectation::new(
        &body.expect_issuer,
        &body.expect_subject,
        &body.expect_client_id,
    )
    .map_err(|_| Failure::Malformed)?;
    if let Some(sid) = &body.expect_sid {
        expect = expect.with_sid(sid).map_err(|_| Failure::Malformed)?;
    }
    if let Some(jti) = &body.expect_jti {
        expect = expect.with_jti(jti).map_err(|_| Failure::Malformed)?;
    }
    Ok(EdgeSession {
        key: SessionKey::parse(&body.key).map_err(|_| Failure::Malformed)?,
        issuer: IssuerName::parse(&body.issuer).map_err(|_| Failure::Malformed)?,
        expect,
    })
}

fn token_response(minted: &MintedToken, now: UnixMillis) -> TokenResponse {
    let claims = &minted.claims;
    let scope = claims
        .scope
        .names()
        .map(tatarus_core::ScopeName::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    TokenResponse {
        access_token: minted.compact_jws.clone(),
        issued_token_type: ACCESS_TOKEN_TYPE.to_owned(),
        token_type: "Bearer".to_owned(),
        expires_in: u64::try_from(claims.exp.saturating_sub(now.as_secs())).unwrap_or(0),
        scope,
        audience: claims.aud.clone(),
        cnf: confirmation_body(claims.cnf),
        txn: claims.txn.clone(),
        jti: claims.jti.clone(),
        hops_left: claims.hops_left,
    }
}

fn refuse(reason: Reason, stage: Stage, trace: Option<TraceId>) -> Response<Full<Bytes>> {
    refusal_response(&Refusal {
        trace_id: trace,
        ..Refusal::new(reason, stage)
    })
}

/// The answer to a request whose time ran out before the service could start on it: the service
/// is busy, nothing was minted, and the caller may retry.
fn shed(trace: Option<TraceId>) -> Response<Full<Bytes>> {
    with_detail(
        refuse(Reason::Overloaded, Stage::Admit, trace),
        "the request deadline passed before the mint could start".to_owned(),
    )
}

/// The answer to a request that was not admitted, and `None` for one that was.
///
/// A caller whose allowance is spent is told `rate_limited` and the whole seconds until the
/// allowance holds a request again. One the admission table has no room for cannot be metered,
/// so it is not served: it is told `overloaded`, and may retry. Which allowance it was, and that
/// the table was full, go on the log line and not to the caller.
fn unadmitted(
    charge: Charge,
    class: Class,
    trace: &Option<TraceId>,
) -> Option<Response<Full<Bytes>>> {
    match charge {
        Charge::Admitted => None,
        Charge::Spent { retry_after_secs } => {
            let refusal = Refusal {
                trace_id: trace.clone(),
                ..Refusal::new(Reason::RateLimited, Stage::Admit)
                    .with_retry_after_secs(retry_after_secs)
            };
            Some(with_detail(
                refusal_response(&refusal),
                format!(
                    "the caller has spent its allowance as {}",
                    match class {
                        Class::Edge => "an edge initiator",
                        Class::Agent => "an agent",
                        Class::Gateway => "a forwarding gateway",
                    }
                ),
            ))
        }
        Charge::Crowded => Some(with_detail(
            refuse(Reason::Overloaded, Stage::Admit, trace.clone()),
            "the admission table is full and this caller is not in it".to_owned(),
        )),
    }
}

/// `response` with `detail` on the line the endpoint logs for it. The detail is the operator's,
/// under the trace the caller was given, and it is never in the body.
fn with_detail(mut response: Response<Full<Bytes>>, detail: String) -> Response<Full<Bytes>> {
    if let Some(refused) = response.extensions_mut().get_mut::<Refused>() {
        refused.detail = Some(detail);
    }
    response
}

/// A successful answer: `200` with the canonical JSON of `body`.
fn ok_response<T: Serialize>(body: &T) -> Response<Full<Bytes>> {
    match canonical_bytes_of(body) {
        Ok(bytes) => json_response(StatusCode::OK, bytes),
        Err(_) => refuse(Reason::DependencyUnavailable, Stage::Dispatch, new_trace()),
    }
}

/// A refusal: the status its reason carries, the refusal as the body, and `Retry-After` where the
/// reason invites a retry.
fn refusal_response(refusal: &Refusal) -> Response<Full<Bytes>> {
    let status =
        StatusCode::from_u16(refusal.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = canonical_bytes_of(refusal).unwrap_or_default();
    let mut response = json_response(status, body);
    response.extensions_mut().insert(Refused {
        reason: refusal.reason,
        stage: refusal.stage,
        trace: refusal.trace_id.clone(),
        detail: None,
    });
    if let Some(seconds) = refusal.retry_after_secs
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

/// How often [`rotate_working_keys`] looks at the key.
const ROTATION_CHECK_EVERY: Duration = Duration::from_secs(30);

/// Replaces the working key whenever it is due, until the task is stopped.
///
/// A failure is logged and tried again on the next turn: the key in use is good for the other
/// half of its life, and the health check says so when that half is nearly gone.
pub async fn rotate_working_keys(endpoint: Arc<TokenEndpoint>) {
    let mut turns = tokio::time::interval(ROTATION_CHECK_EVERY);
    turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        turns.tick().await;
        match endpoint.rotate_working_key_if_due() {
            Ok(Rotation::NotDue) => {}
            Ok(Rotation::Rotated { valid_until }) => {
                tracing::info!(valid_until = valid_until.0, "replaced the working key");
            }
            Err(error) => {
                let cause = std::error::Error::source(&error).map(ToString::to_string);
                tracing::warn!(%error, cause, "could not replace the working key");
            }
        }
    }
}

/// Serves `endpoint` on `listener` until `shutdown` resolves.
///
/// Connections are authenticated and limited by [`tatarus_net::serve`]; a handler that cannot
/// decide answers with a refusal and mints nothing.
pub async fn serve<S>(
    listener: TcpListener,
    tls: ServerTls,
    limits: ServerLimits,
    endpoint: Arc<TokenEndpoint>,
    shutdown: S,
) -> ShutdownReport
where
    S: std::future::Future<Output = ()>,
{
    let monitor = endpoint.clone();
    let supervised = async move {
        if let Some(ports) = monitor.checks.clone() {
            tokio::select! {
                () = shutdown => {}
                () = session_worker::run(monitor, ports) => {}
            }
        } else {
            shutdown.await;
        }
    };
    let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
        let endpoint = endpoint.clone();
        async move { endpoint.handle(request, &peer).await }
    };
    tatarus_net::serve(listener, tls, limits, handler, supervised).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tatarus_core::ManualClock;
    use tatarus_token_service::RevocationSelector;

    use super::*;
    use crate::revocation::StaleRevocation;

    /// A revocation source that counts how often it is asked.
    struct Counting {
        asked: AtomicUsize,
        fresh: bool,
        set: Arc<RevocationSet>,
    }

    impl Counting {
        fn new(fresh: bool, set: RevocationSet) -> Self {
            Self {
                asked: AtomicUsize::new(0),
                fresh,
                set: Arc::new(set),
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl RevocationSource for Counting {
        fn current(&self) -> Result<Arc<RevocationSet>, StaleRevocation> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.fresh {
                Ok(self.set.clone())
            } else {
                Err(StaleRevocation)
            }
        }
    }

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    fn with_time_left() -> Instant {
        Instant::now().checked_add(Duration::from_secs(60)).unwrap()
    }

    #[test]
    fn a_request_whose_time_ran_out_while_it_waited_is_not_started() {
        let source = Counting::new(true, RevocationSet::new());
        let clock = ManualClock::new(NOW);
        let mut started = false;
        // The deadline is this instant: by the time the lock is held it has been reached.
        let result = start_mint(&mut started, Instant::now(), &source, &clock, |s, _, _| {
            *s = true;
            Ok(())
        });
        assert!(matches!(result, Err(Failure::Late)), "{result:?}");
        assert!(!started, "a mint was made for a request that was over");
        assert_eq!(
            source.asked(),
            0,
            "the evidence was read for a dead request"
        );
    }

    #[test]
    fn evidence_that_cannot_clear_the_mint_stops_it_before_it_starts() {
        let source = Counting::new(false, RevocationSet::new());
        let clock = ManualClock::new(NOW);
        let mut started = false;
        let result = start_mint(
            &mut started,
            with_time_left(),
            &source,
            &clock,
            |s, _, _| {
                *s = true;
                Ok(())
            },
        );
        assert!(matches!(result, Err(Failure::Stale)), "{result:?}");
        assert!(!started);
        assert_eq!(source.asked(), 1);
    }

    #[test]
    fn the_mint_is_given_the_set_and_the_time_taken_after_the_checks() {
        let mut held = RevocationSet::new();
        held.insert(RevocationSelector::Workload(
            SpiffeId::parse("spiffe://prod.tatarus.internal/ns/finance/sa/specialist-agent")
                .unwrap(),
        ));
        let source = Counting::new(true, held.clone());
        let clock = ManualClock::new(NOW);
        let (seen, at, snapshot) = start_mint(
            &mut (),
            with_time_left(),
            &source,
            &clock,
            |(), set, now| {
                // What the mint sees is the set the source holds now, and the clock's time.
                assert_eq!(now, NOW);
                Ok(set.clone())
            },
        )
        .unwrap();
        assert_eq!(seen, held);
        assert_eq!(*snapshot, held);
        assert_eq!(at, NOW);
        assert_eq!(source.asked(), 1);
    }

    fn refused(response: &Response<Full<Bytes>>) -> Refused {
        response.extensions().get::<Refused>().unwrap().clone()
    }

    #[test]
    fn a_request_that_is_admitted_has_no_refusal() {
        for class in [Class::Edge, Class::Agent, Class::Gateway] {
            assert!(unadmitted(Charge::Admitted, class, &new_trace()).is_none());
        }
    }

    #[test]
    fn a_spent_allowance_is_a_throttle_with_the_wait_the_bucket_gave() {
        for (class, what) in [
            (Class::Edge, "an edge initiator"),
            (Class::Agent, "an agent"),
            (Class::Gateway, "a forwarding gateway"),
        ] {
            let trace = new_trace();
            let response = unadmitted(
                Charge::Spent {
                    retry_after_secs: 37,
                },
                class,
                &trace,
            )
            .unwrap();
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            // The wait is the bucket's, and not the default a throttle has without one.
            assert_eq!(response.headers().get(RETRY_AFTER).unwrap(), "37");
            let refused = refused(&response);
            assert_eq!(refused.reason, Reason::RateLimited);
            assert_eq!(refused.stage, Stage::Admit);
            assert_eq!(refused.trace, trace);
            assert_eq!(
                refused.detail.as_deref(),
                Some(format!("the caller has spent its allowance as {what}").as_str())
            );
        }
    }

    #[test]
    fn a_caller_the_table_has_no_room_for_is_refused_and_not_served_unmetered() {
        let trace = new_trace();
        let response = unadmitted(Charge::Crowded, Class::Agent, &trace).unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key(RETRY_AFTER));
        let refused = refused(&response);
        assert_eq!(refused.reason, Reason::Overloaded);
        assert_eq!(refused.stage, Stage::Admit);
        assert_eq!(refused.trace, trace);
        assert_eq!(
            refused.detail.as_deref(),
            Some("the admission table is full and this caller is not in it")
        );
    }

    #[test]
    fn a_refusal_of_the_mint_is_passed_on_as_it_is() {
        let source = Counting::new(true, RevocationSet::new());
        let clock = ManualClock::new(NOW);
        let result: Result<((), UnixMillis, Arc<RevocationSet>), Failure> =
            start_mint(&mut (), with_time_left(), &source, &clock, |(), _, _| {
                Err(MintError::HighAssuranceRequiresFreshPop)
            });
        assert!(
            matches!(
                result,
                Err(Failure::Mint(MintError::HighAssuranceRequiresFreshPop))
            ),
            "{result:?}"
        );
    }
}
