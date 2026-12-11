//! The server: who may speak, how one request's two calls are joined, and
//! the seam to the enforcement.
//!
//! [`Shell`] answers Envoy's two methods. It is the transport half of the
//! Envoy data plane and does no enforcement of its own: for each `Check` it
//! hands the request to an [`Enforcement`] and relays the verdict, and for
//! each `Process` stream it hands the stream to the enforcement call that
//! admitted the request.
//!
//! # The life of one request
//!
//! ```text
//!  Envoy                    Shell                      Enforcement task
//!    | -- Check ----------->  |  permit, decode,
//!    |                        |  register claim,
//!    |                        |  spawn ------------->  gates 1-3
//!    | <- verdict + claim --- | <-------- Lane::allow
//!    | -- Process(headers,    |                         (waits, bounded,
//!    |    claim in metadata)->|  redeem claim --------> Lane::stream
//!    | <- answers ----------- | <---- Stream::send ---  gates 4-8
//! ```
//!
//! # What the shell decides itself
//!
//! - **Who may speak.** Only a peer whose SPIFFE ID is on the allowlist gets
//!   an answer to either method. A caller who can reach `Process` can obtain
//!   a minted credential and one who can reach `Check` can have headers
//!   stripped, so the allowlist is not optional and an empty one is refused.
//! - **How much it will carry.** A Check holds a permit from admission to the
//!   end of its stream. When none is free the Check is refused as
//!   overloaded (`429` with `Retry-After`) before anything is read. Every
//!   message has a size cap, every wait has a deadline, and the claim table
//!   has a capacity.
//! - **That a failure is a refusal.** A verdict that is lost, late or never
//!   made is a refusal (`503`), a stream that does not arrive in time
//!   releases what the Check reserved, and a task that ends without a
//!   verdict is answered as a refusal. Nothing is ever allowed by default.
//!
//! # Limits an operator must know
//!
//! `tatarus_net::ServerLimits::request_timeout` bounds a handler until it
//! has returned its response head, which for a stream is at once, so it does
//! not cut a stream short. A connection that is closed for age or idle time
//! is drained for as long as `request_timeout`, though, so it should be at
//! least [`ShellConfig::stream_deadline`] for those streams to finish.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use prost::Message;
use tatarus_core::limits::size::MCP_RESPONSE_MAX;
use tatarus_core::{Reason, Refusal, SpiffeId, Stage};
use tatarus_envoy::EnvoyImmediateResponse;
use tatarus_net::{BoxError, PeerIdentity};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::{Instant, timeout};

use crate::claims::{ClaimError, ClaimId, ClaimTable, Holder, RegisterError, Registration};
use crate::echo::{self, Echoes};
use crate::grpc::{self, Code, MessageReader, ResponseBody, Rpc, RpcMethod, Status};
use crate::proto::{CheckRequest, CheckResponse};
use crate::stream::{self, Decoded, Event, Observed, RequestBody, Stream};
use crate::translate::{self, AuthzRequest, CLAIM_KEY};

/// What the enforcement answers a Check with.
#[derive(Debug)]
pub enum Verdict {
    /// Let the request go on to `ext_proc`. `remove_headers` are removed
    /// from the request, and `claim` is how the stream will say which call it
    /// belongs to.
    Allow {
        /// Header names to remove from the request.
        remove_headers: Vec<String>,
        /// The claim for the call's stream.
        claim: ClaimId,
    },
    /// Refuse the request.
    Deny(EnvoyImmediateResponse),
}

/// The Check call went away, or already had its answer: there is nobody to
/// give a verdict to, so nothing that depends on one can proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the check call is no longer waiting for a verdict")]
pub struct LaneClosed;

/// The enforcement's two ends of one request: where to put the verdict and
/// where the stream arrives.
///
/// A lane also holds the request's permit, so the request counts against
/// the shell's capacity until the enforcement is finished with it, and the
/// request's claim, which is removed when the lane is dropped.
pub struct Lane {
    verdict: Option<oneshot::Sender<Verdict>>,
    registration: Registration<Stream>,
    claim_ttl: Duration,
    _permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for Lane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lane")
            .field("verdict_pending", &self.verdict.is_some())
            .finish_non_exhaustive()
    }
}

impl Lane {
    /// Lets the request through, naming the headers to remove.
    ///
    /// # Errors
    /// [`LaneClosed`] when the Check call has already ended or been
    /// answered. The enforcement must then give up on the request: no claim
    /// reached Envoy, so no stream will come.
    pub fn allow(&mut self, remove_headers: Vec<String>) -> Result<(), LaneClosed> {
        let claim = self.registration.id();
        self.verdict
            .take()
            .ok_or(LaneClosed)?
            .send(Verdict::Allow {
                remove_headers,
                claim,
            })
            .map_err(|_| LaneClosed)
    }

    /// Refuses the request. Does nothing if the Check was already answered.
    pub fn deny(&mut self, response: EnvoyImmediateResponse) {
        if let Some(verdict) = self.verdict.take() {
            // A Check that has gone away has nobody to refuse.
            verdict.send(Verdict::Deny(response)).ok();
        }
    }

    /// Waits for the stream that redeems this request's claim, for the
    /// shell's claim time to live. `None` when it did not come.
    ///
    /// Call it only after [`Lane::allow`] has succeeded: before that no one
    /// holds the claim.
    pub async fn stream(&mut self) -> Option<Stream> {
        self.registration.arrival(self.claim_ttl).await
    }
}

#[cfg(test)]
impl Lane {
    /// A lane over `claims`, as the shell makes one for a Check, and the
    /// end that the Check reads its verdict from.
    pub(crate) fn open_for_test(
        claims: &Arc<ClaimTable<Stream>>,
        holder: Holder,
        claim_ttl: Duration,
    ) -> (Self, oneshot::Receiver<Verdict>) {
        let registration = claims.register(holder).unwrap();
        let (verdict_sender, verdict) = oneshot::channel();
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        (
            Self {
                verdict: Some(verdict_sender),
                registration,
                claim_ttl,
                _permit: permit,
            },
            verdict,
        )
    }
}

/// What does the enforcement of a request: gates 1 to 8 over a Check and the
/// stream that follows it.
///
/// The shell spawns [`Enforcement::run`] once per admitted Check and does not
/// wait for it. `run` must give a verdict through the lane, then, if it
/// allowed the request, take the stream, and in every path settle what the
/// call holds. A `run` that ends without a verdict is answered as a refusal.
///
/// The future should not block a thread of the runtime. The gate state
/// machines of `tatarus_pep` are synchronous and their ports can wait on a
/// network, so an implementation runs those calls with
/// [`tokio::task::block_in_place`], which needs the multi-threaded runtime.
pub trait Enforcement: Send + Sync + 'static {
    /// Enforces one request.
    fn run(&self, request: AuthzRequest, lane: Lane) -> impl Future<Output = ()> + Send;
}

/// Why a [`ShellConfig`] is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// No Envoy is allowed to call the server.
    #[error("the Envoy peer allowlist is empty")]
    NoPeers,
    /// The in-flight capacity is zero.
    #[error("max_in_flight must be at least 1")]
    NoCapacity,
    /// A duration is zero, so every call would time out at once.
    #[error("a deadline is zero")]
    ZeroDeadline,
    /// A size cap is zero, so every message would be refused.
    #[error("a size cap is zero")]
    ZeroSize,
    /// The metadata namespace or key is empty.
    #[error("the metadata namespace and claim key must not be empty")]
    EmptyName,
    /// The platform's random source failed, so the key that authenticates the server's own
    /// refusals could not be drawn.
    #[error("the random source failed")]
    NoRandomness,
}

/// How the shell is set up.
///
/// The defaults suit the governed profile: a few seconds for gates 1 to 3,
/// a minute for a call, and message caps that hold the largest MCP response
/// the platform inspects. [`ShellConfig::new`] needs only the Envoys that
/// may call.
#[derive(Debug, Clone)]
pub struct ShellConfig {
    /// The SPIFFE IDs of the Envoy workloads that may call either method.
    /// Must not be empty.
    pub envoy_peers: Vec<SpiffeId>,
    /// How many requests are in flight at once, from admission of the Check
    /// to the end of its stream. Also the capacity of the claim table.
    pub max_in_flight: usize,
    /// The longest a Check may take to be answered, and the cap on the
    /// deadline Envoy sends. A Check that takes longer is refused.
    pub check_deadline: Duration,
    /// How long an admitted request waits for its stream, and how long the
    /// first message of a stream may take.
    pub claim_ttl: Duration,
    /// How long a stream may live, from its first message: the longest the
    /// backend may take to answer plus the time for gates 4 to 8. Cap on the
    /// deadline Envoy sends.
    pub stream_deadline: Duration,
    /// The largest Check message.
    pub max_check_bytes: usize,
    /// The largest message on a stream. A buffered body is one message, so
    /// this is the largest request or response that can be mediated, and it
    /// bounds the memory one stream can hold.
    pub max_stream_message_bytes: usize,
    /// The metadata namespace the `ext_authz` filter's dynamic metadata is
    /// forwarded in. Must match the `ext_proc` filter's
    /// `forwarding_namespaces`.
    pub authz_namespace: String,
    /// The key of the claim in that metadata.
    pub claim_key: String,
}

impl ShellConfig {
    /// The namespace Envoy's `ext_authz` filter writes its dynamic metadata
    /// in.
    pub const AUTHZ_NAMESPACE: &'static str = "envoy.filters.http.ext_authz";

    /// A configuration with the defaults, for the given Envoy peers.
    #[must_use]
    pub fn new(envoy_peers: Vec<SpiffeId>) -> Self {
        Self {
            envoy_peers,
            max_in_flight: 1024,
            check_deadline: Duration::from_secs(5),
            claim_ttl: Duration::from_secs(10),
            stream_deadline: Duration::from_secs(60),
            max_check_bytes: 256 * 1024,
            // The largest response that is inspected, and room for the
            // message that carries it.
            max_stream_message_bytes: MCP_RESPONSE_MAX.saturating_add(64 * 1024),
            authz_namespace: Self::AUTHZ_NAMESPACE.to_owned(),
            claim_key: CLAIM_KEY.to_owned(),
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.envoy_peers.is_empty() {
            return Err(ConfigError::NoPeers);
        }
        if self.max_in_flight == 0 {
            return Err(ConfigError::NoCapacity);
        }
        if [self.check_deadline, self.claim_ttl, self.stream_deadline]
            .iter()
            .any(Duration::is_zero)
        {
            return Err(ConfigError::ZeroDeadline);
        }
        if self.max_check_bytes == 0 || self.max_stream_message_bytes == 0 {
            return Err(ConfigError::ZeroSize);
        }
        if self.authz_namespace.is_empty() || self.claim_key.is_empty() {
            return Err(ConfigError::EmptyName);
        }
        Ok(())
    }
}

struct Inner<E> {
    config: ShellConfig,
    peers: HashSet<SpiffeId>,
    enforcement: E,
    claims: Arc<ClaimTable<Stream>>,
    permits: Arc<Semaphore>,
    /// Authenticates the refusals this server gives a Check, so they can come back through
    /// `ext_proc`.
    echoes: Echoes,
    /// How many of those refusals may be coming back at once.
    echo_permits: Arc<Semaphore>,
}

/// The future a handler returns, in the form `tatarus_net::serve` takes.
pub type Handled = Pin<Box<dyn Future<Output = Response<ResponseBody>> + Send>>;

/// The gRPC server for Envoy's `ext_authz` and `ext_proc` filters.
pub struct Shell<E> {
    inner: Arc<Inner<E>>,
}

impl<E> Clone for Shell<E> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<E> std::fmt::Debug for Shell<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shell")
            .field("pending_claims", &self.inner.claims.len())
            .finish_non_exhaustive()
    }
}

impl<E: Enforcement> Shell<E> {
    /// A server over `enforcement`.
    ///
    /// # Errors
    /// [`ConfigError`] for a configuration that cannot work, an empty peer
    /// allowlist first among them.
    pub fn new(config: ShellConfig, enforcement: E) -> Result<Self, ConfigError> {
        config.validate()?;
        let echoes = Echoes::new(config.claim_ttl).map_err(|_| ConfigError::NoRandomness)?;
        Ok(Self {
            inner: Arc::new(Inner {
                peers: config.envoy_peers.iter().cloned().collect(),
                claims: ClaimTable::new(config.max_in_flight),
                permits: Arc::new(Semaphore::new(config.max_in_flight)),
                echoes,
                echo_permits: Arc::new(Semaphore::new(config.max_in_flight)),
                enforcement,
                config,
            }),
        })
    }

    /// The handler to give `tatarus_net::serve`.
    pub fn handler(
        &self,
    ) -> impl Fn(Request<Incoming>, Arc<PeerIdentity>) -> Handled + Clone + Send + Sync + 'static
    {
        let shell = self.clone();
        move |request, peer| {
            let shell = shell.clone();
            Box::pin(async move { shell.handle(request, &peer).await })
        }
    }

    /// How many requests are waiting for their stream.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.inner.claims.len()
    }

    /// A token for a refusal that no Check made, so that a test can offer the server a shape of
    /// refusal it would never give (one with no body).
    #[cfg(test)]
    pub(crate) fn echo_token(&self, holder: &Holder, status: u16, body: &[u8]) -> String {
        self.inner.echoes.mint(holder, status, body)
    }

    /// Answers one call.
    pub async fn handle(
        &self,
        request: Request<Incoming>,
        peer: &PeerIdentity,
    ) -> Response<ResponseBody> {
        // Who may speak comes before anything about what they said, so a
        // peer that is not an Envoy learns nothing about the methods.
        if !self.inner.peers.contains(peer.spiffe_id()) {
            tracing::warn!(peer = %peer.spiffe_id(), "a peer that is not an allowed Envoy called the server");
            return grpc::trailers_only(Status::new(Code::PermissionDenied, "permission denied"));
        }
        let rpc = match grpc::classify(&request) {
            Ok(rpc) => rpc,
            Err(rejection) => return rejection.into_response(),
        };
        let body: RequestBody =
            Box::pin(request.into_body().map_err(|e| -> BoxError { Box::new(e) }));
        match rpc.method {
            RpcMethod::Check => self.check(body, peer, rpc).await,
            RpcMethod::Process => self.process(body, peer, rpc).await,
        }
    }

    // ---- Check -------------------------------------------------------------------------

    async fn check(
        &self,
        body: RequestBody,
        peer: &PeerIdentity,
        rpc: Rpc,
    ) -> Response<ResponseBody> {
        let config = &self.inner.config;
        let started = Instant::now();
        let deadline = rpc.timeout.map_or(config.check_deadline, |sent| {
            sent.min(config.check_deadline)
        });

        let holder = Holder::of(peer);

        // The permit comes before anything is read, so a flood is turned away
        // for the price of a header.
        let Ok(permit) = Arc::clone(&self.inner.permits).try_acquire_owned() else {
            return self.refuse(&holder, Reason::Overloaded, Stage::Admit);
        };

        let mut reader = MessageReader::new(body, config.max_check_bytes);
        let payload = match timeout(deadline, reader.next()).await {
            Ok(Ok(Some(payload))) => payload,
            Ok(Ok(None)) => {
                return grpc::trailers_only(Status::new(Code::InvalidArgument, "no message"));
            }
            Ok(Err(error)) => return grpc::trailers_only(error.status()),
            Err(_elapsed) => {
                return grpc::trailers_only(Status::new(
                    Code::DeadlineExceeded,
                    "deadline exceeded",
                ));
            }
        };
        let Ok(wire) = CheckRequest::decode(payload) else {
            return grpc::trailers_only(Status::new(Code::InvalidArgument, "malformed message"));
        };
        let request = match AuthzRequest::from_wire(wire) {
            Ok(request) => request,
            Err(error) => {
                tracing::debug!(%error, "a check request was refused as malformed");
                return self.refuse(&holder, Reason::MalformedRequest, Stage::Authenticate);
            }
        };

        let registration = match self.inner.claims.register(holder.clone()) {
            Ok(registration) => registration,
            Err(RegisterError::Full) => {
                return self.refuse(&holder, Reason::Overloaded, Stage::Admit);
            }
            Err(RegisterError::NoClaim) => {
                tracing::error!("no claim could be drawn; refusing the request");
                return self.refuse(&holder, Reason::DependencyUnavailable, Stage::Authenticate);
            }
        };
        let (verdict_sender, verdict) = oneshot::channel();
        let lane = Lane {
            verdict: Some(verdict_sender),
            registration,
            claim_ttl: config.claim_ttl,
            _permit: permit,
        };
        let shell = self.clone();
        // The task outlives this call: a Check that is abandoned still has a
        // reservation to settle, and only the task can do it.
        tokio::spawn(async move { shell.inner.enforcement.run(request, lane).await });

        let left = deadline.saturating_sub(started.elapsed());
        let answer = match timeout(left, verdict).await {
            Ok(Ok(Verdict::Allow {
                remove_headers,
                claim,
            })) => translate::check_allow(&remove_headers, claim, &config.claim_key),
            Ok(Ok(Verdict::Deny(response))) => {
                self.echoable(&holder, translate::check_deny(&response))
            }
            // The task ended without a verdict, or took too long: either
            // way nothing admitted the request.
            Ok(Err(_)) | Err(_) => self.echoable(
                &holder,
                refusal_answer(Reason::DependencyUnavailable, Stage::Authenticate),
            ),
        };
        check_response(&answer)
    }

    /// Refuses a Check before the enforcement was involved.
    fn refuse(&self, holder: &Holder, reason: Reason, stage: Stage) -> Response<ResponseBody> {
        check_response(&self.echoable(holder, refusal_answer(reason, stage)))
    }

    /// `answer`, when it refuses the request, with the token that lets the refusal come back
    /// through `ext_proc`. Envoy makes a local reply of a refusal and runs it through every
    /// filter, so a refusal arrives at `ext_proc` as a stream of its own: see [`echo`].
    fn echoable(&self, holder: &Holder, answer: CheckResponse) -> CheckResponse {
        let Some((status, body)) = translate::denial(&answer) else {
            return answer;
        };
        let token = self.inner.echoes.mint(holder, status, body);
        translate::with_echo(answer, &self.inner.config.claim_key, &token)
    }

    // ---- The echo of a refusal -----------------------------------------------------------

    /// A stream that starts with response headers: a refusal of this server's own coming back
    /// through `ext_proc`, or nothing it will pass. See [`echo`].
    fn echo(
        &self,
        mut reader: MessageReader<RequestBody>,
        decoded: Decoded,
        peer: &PeerIdentity,
        rpc: &Rpc,
    ) -> Response<ResponseBody> {
        let config = &self.inner.config;
        let refused =
            || grpc::trailers_only(Status::new(Code::PermissionDenied, "permission denied"));
        let token = decoded
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.string(&config.authz_namespace, &config.claim_key))
            .and_then(|text| self.inner.echoes.open(text));
        // Envoy ignores the answers of a filter in observability mode: nothing here would be
        // enforced.
        let Some(token) = token.filter(|_| !decoded.observability_mode) else {
            return refused();
        };
        let Ok(permit) = Arc::clone(&self.inner.echo_permits).try_acquire_owned() else {
            return grpc::trailers_only(Status::new(Code::ResourceExhausted, "resource exhausted"));
        };
        // What follows is one body of a refusal's size.
        reader.lower_cap(echo::MESSAGE_MAX);
        let lifetime = rpc.timeout.map_or(config.check_deadline, |sent| {
            sent.min(config.check_deadline)
        });
        let deadline = Instant::now()
            .checked_add(lifetime)
            .unwrap_or_else(Instant::now);
        let (response, writer) = grpc::streaming();
        let observed = Observed::of_first(decoded.observability_mode, decoded.protocol);
        let stream = Stream::new(reader, decoded.event, observed, writer, deadline);
        let (shell, holder, peer) = (self.clone(), Holder::of(peer), peer.spiffe_id().clone());
        tokio::spawn(async move {
            echo::pass_through(stream, &shell.inner.echoes, &holder, &token, &peer).await;
            drop(permit);
        });
        response
    }

    // ---- Process -----------------------------------------------------------------------

    async fn process(
        &self,
        body: RequestBody,
        peer: &PeerIdentity,
        rpc: Rpc,
    ) -> Response<ResponseBody> {
        let config = &self.inner.config;
        let mut reader = MessageReader::new(body, config.max_stream_message_bytes);

        // The first message says which call this is.
        let payload = match timeout(config.claim_ttl, reader.next()).await {
            Ok(Ok(Some(payload))) => payload,
            Ok(Ok(None)) => {
                return grpc::trailers_only(Status::new(Code::InvalidArgument, "no message"));
            }
            Ok(Err(error)) => return grpc::trailers_only(error.status()),
            Err(_elapsed) => {
                return grpc::trailers_only(Status::new(
                    Code::DeadlineExceeded,
                    "deadline exceeded",
                ));
            }
        };
        let decoded = match stream::decode(&payload) {
            Ok(decoded) => decoded,
            Err(_) => {
                return grpc::trailers_only(Status::new(
                    Code::InvalidArgument,
                    "malformed message",
                ));
            }
        };
        // A stream that starts with response headers has no call to join: it is the local reply
        // of a request Envoy already refused, coming through the filter. Only a refusal this
        // server made is passed.
        if matches!(decoded.event, Event::ResponseHeaders { .. }) {
            return self.echo(reader, decoded, peer, &rpc);
        }
        let claim = decoded
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.string(&config.authz_namespace, &config.claim_key))
            .and_then(ClaimId::parse);
        let Some(claim) = claim else {
            return grpc::trailers_only(Status::new(Code::PermissionDenied, "permission denied"));
        };
        // A stream starts with the request's headers: the settings Envoy
        // reports and the headers the cross-check reads are there.
        if !matches!(decoded.event, Event::RequestHeaders { .. }) {
            return grpc::trailers_only(Status::new(
                Code::FailedPrecondition,
                "unexpected first message",
            ));
        }

        let lifetime = rpc.timeout.map_or(config.stream_deadline, |sent| {
            sent.min(config.stream_deadline)
        });
        // A deadline too far off to represent cannot arise from the caps
        // above; if it did, the stream would end at once.
        let deadline = Instant::now()
            .checked_add(lifetime)
            .unwrap_or_else(Instant::now);
        let (response, writer) = grpc::streaming();
        let observed = Observed::of_first(decoded.observability_mode, decoded.protocol);
        let stream = Stream::new(reader, decoded.event, observed, writer, deadline);

        match self.inner.claims.take(claim, &Holder::of(peer), stream) {
            Ok(()) => response,
            Err(error) => {
                // The reason is for the operator; the caller is told only
                // that the claim is not good, so a probe learns nothing.
                match error {
                    ClaimError::Unknown | ClaimError::WrongHolder | ClaimError::Gone => {
                        tracing::warn!(%error, peer = %peer.spiffe_id(), "a stream presented a claim that was not accepted");
                    }
                }
                grpc::trailers_only(Status::new(Code::PermissionDenied, "permission denied"))
            }
        }
    }
}

fn refusal_answer(reason: Reason, stage: Stage) -> CheckResponse {
    translate::check_deny(&EnvoyImmediateResponse::from_refusal(Refusal::new(
        reason, stage,
    )))
}

fn check_response(answer: &CheckResponse) -> Response<ResponseBody> {
    grpc::encode_message(answer).map_or_else(
        |_| grpc::trailers_only(Status::new(Code::Internal, "internal error")),
        grpc::unary,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_id() -> SpiffeId {
        SpiffeId::parse("spiffe://corp.example/ns/edge/sa/envoy").unwrap()
    }

    #[test]
    fn a_configuration_must_name_an_envoy_and_have_room_and_time() {
        assert!(ShellConfig::new(vec![peer_id()]).validate().is_ok());
        assert_eq!(
            ShellConfig::new(Vec::new()).validate(),
            Err(ConfigError::NoPeers)
        );
        type Edit = fn(&mut ShellConfig);
        let cases: [(Edit, ConfigError); 8] = [
            (|c| c.max_in_flight = 0, ConfigError::NoCapacity),
            (
                |c| c.check_deadline = Duration::ZERO,
                ConfigError::ZeroDeadline,
            ),
            (|c| c.claim_ttl = Duration::ZERO, ConfigError::ZeroDeadline),
            (
                |c| c.stream_deadline = Duration::ZERO,
                ConfigError::ZeroDeadline,
            ),
            (|c| c.max_check_bytes = 0, ConfigError::ZeroSize),
            (|c| c.max_stream_message_bytes = 0, ConfigError::ZeroSize),
            (|c| c.authz_namespace.clear(), ConfigError::EmptyName),
            (|c| c.claim_key.clear(), ConfigError::EmptyName),
        ];
        for (edit, expected) in cases {
            let mut config = ShellConfig::new(vec![peer_id()]);
            edit(&mut config);
            assert_eq!(config.validate(), Err(expected));
        }
    }

    #[test]
    fn the_default_stream_cap_holds_the_largest_inspected_response() {
        let config = ShellConfig::new(vec![peer_id()]);
        assert!(config.max_stream_message_bytes > MCP_RESPONSE_MAX);
        assert_eq!(config.authz_namespace, "envoy.filters.http.ext_authz");
    }

    struct Nothing;
    impl Enforcement for Nothing {
        async fn run(&self, _request: AuthzRequest, _lane: Lane) {}
    }

    #[test]
    fn a_shell_cannot_be_built_without_an_allowlist() {
        assert_eq!(
            Shell::new(ShellConfig::new(Vec::new()), Nothing).err(),
            Some(ConfigError::NoPeers)
        );
        assert!(Shell::new(ShellConfig::new(vec![peer_id()]), Nothing).is_ok());
    }

    #[test]
    fn the_shell_debug_output_shows_no_claims() {
        let shell = Shell::new(ShellConfig::new(vec![peer_id()]), Nothing).unwrap();
        assert_eq!(format!("{shell:?}"), "Shell { pending_claims: 0, .. }");
    }
}
