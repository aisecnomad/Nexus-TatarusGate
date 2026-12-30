//! Opt-in mTLS write-authority control plane for the standalone processing
//! server (`QL-1`, `GR-1`).
//!
//! Runs on a dedicated mutual-TLS listener separate from Envoy's gRPC port so
//! Envoy, connectors, the Token Service, and the Approval Verifier cannot reach
//! it. Three endpoints close the deployed multi-pod write path without ever
//! serializing an approved [`tatarus_approval::Ticket`] across a network
//! boundary:
//!
//! - `POST /v1/task-grants`: verifies a cryptographically signed
//!   [`SignedTaskGrant`] against the processor's active signed Registry and
//!   operator-pinned [`RelyingParty`], then installs it in [`Deployment`].
//! - `POST /v1/write-ceremonies`: authenticates the calling agent's mTLS SVID
//!   and sender-constrained delegation JWT, evaluates the processor's live
//!   Registry, revocation replica, relationship gate, OPA advisor, and Cedar
//!   `PolicyStore` without mutating budgets or grant counters, derives every
//!   holding rule and exact `policy_version` locally (never from caller input),
//!   and registers the ticket with the Token Service's Approval Desk over
//!   pinned mTLS (`ExpectedServer::Exact(token_service)`).
//! - `POST /v1/write-ceremonies/{ticket_id}/commit`: polls the Token Service's
//!   Approval Desk over pinned mTLS, confirms `state == approved` with matching
//!   digest `H` and all required holding rules, re-checks Registry, policy
//!   version, and live revocation freshness, consumes the pending ceremony at
//!   most once, and stages the [`ApprovedWrite`](crate::deployment) in
//!   [`Deployment`] for the agent's upcoming MCP call.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Body;
use serde::{Deserialize, Serialize};
use tatarus_approval::{
    ApprovalSubject, ApproverCount, Approvers, CodeMode, DEFAULT_MIN_READ_DURATION,
    MAX_WRONG_CODE_ATTEMPTS, PreviewBinding, RelyingParty, SINGLE_APPROVER_TTL, TWO_APPROVER_TTL,
    VerifiedTaskGrant,
};
use tatarus_approval_verifier::wire::{
    ApproversWire, CodeModeWire, DisplayWire, ExclusionsWire, HoldIntake, IntakeReceipt,
    PreviewBindingWire, StateWire, SubjectWire, TicketIntake, TicketStatus,
};
use tatarus_canon::to_serde_json;
use tatarus_core::limits::{delegation::TOKEN_MAX_TTL, freshness::MAX_CLOCK_SKEW};
use tatarus_core::{
    BackendName, Jti, Namespace, PersonId, PodUid, ResourceUri, RouteId, RuleId, Sha256Digest,
    SignedTaskGrant, SpiffeId, TicketId, UnixMillis,
};
use tatarus_crypto::jws::{b64url_encode, split_compact, verify_compact_pinned};
use tatarus_crypto::random::random_array;
use tatarus_crypto::{
    PublicKey, SignatureAlgorithm, b64url_decode_strict, constant_time_eq, sha256,
};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, PeerIdentity, json_response,
    read_limited, strip_untrusted_headers,
};
use tatarus_policy::VerifiedApprovals;
use tokio::sync::{Semaphore, oneshot};

use crate::deployment::{CeremonyAssessError, Deployment, ExchangeSource, StageRemoteWriteError};
use crate::gateway::Gateway as _;

/// Maximum request body size for `POST /v1/task-grants`.
const MAX_GRANT_BODY_BYTES: usize = 64 * 1024;
/// Maximum request body size for `POST /v1/write-ceremonies`.
const MAX_CEREMONY_BODY_BYTES: usize = 128 * 1024;
/// Maximum canonical MCP `tools/call` body inside a write ceremony request.
const MAX_MCP_BODY_BYTES: usize = 64 * 1024;
/// Maximum preview summary length displayed on the signing page.
const MAX_PREVIEW_SUMMARY_BYTES: usize = 4 * 1024;
/// Maximum compact agent request-bound proof length (matches `tatarus-exchange-proof`).
const MAX_PROOF_BYTES: usize = 8 * 1024;
/// Maximum request body size for `POST /v1/write-ceremonies/{ticket_id}/commit`.
const MAX_COMMIT_BODY_BYTES: usize = MAX_PROOF_BYTES + 1024;
/// Maximum response size accepted from the Token Service Approval Desk.
const MAX_DESK_RESPONSE_BYTES: usize = 256 * 1024;
/// Maximum concurrent pending ceremonies held in memory per processor pod.
const MAX_PENDING_CEREMONIES: usize = 256;
/// Maximum concurrent pending ceremonies held per caller workload identity.
const MAX_PENDING_PER_CALLER: usize = 32;
/// Maximum concurrent synchronous ceremony assessments (OpenFGA / OPA / Cedar)
/// running on dedicated blocking worker threads.
const MAX_CONCURRENT_ASSESSMENTS: usize = 16;
/// Default timeout for control-plane mTLS calls to the Approval Desk.
pub const DEFAULT_DESK_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`WriteAuthorityApi`].
#[derive(Debug, Clone)]
pub struct WriteAuthorityConfig {
    /// Address of the Token Service's Approval Desk (`tokend:8444`).
    pub approval_desk_address: Address,
    /// SPIFFE ID the Approval Desk must prove on mutual TLS.
    pub token_service: SpiffeId,
    /// Operator-pinned relying party used to verify `SignedTaskGrant`
    /// WebAuthn assertions on `POST /v1/task-grants`.
    pub relying_party: RelyingParty,
    /// Workloads allowed to install verified task grants (`POST /v1/task-grants`).
    pub task_grant_callers: BTreeSet<SpiffeId>,
    /// Workloads allowed to open and commit write ceremonies
    /// (`POST /v1/write-ceremonies`, `POST /v1/write-ceremonies/{id}/commit`).
    pub write_ceremony_callers: BTreeSet<SpiffeId>,
    /// Deadline per outbound request to the Token Service Approval Desk.
    pub desk_timeout: Duration,
}

/// Request body for `POST /v1/write-ceremonies`.
///
/// The caller supplies only the route, its own sender-constrained delegation
/// JWT, the exact canonical MCP JSON-RPC `tools/call` body, the preview digest
/// from the preceding preview call, an optional sanitized preview summary, and
/// an optional initial request-bound agent proof (which may also be supplied
/// fresh on `POST /v1/write-ceremonies/{ticket_id}/commit` after human approval
/// so ceremonies outlasting the 60-second proof lifetime succeed cleanly).
/// Policy holds, scopes, tool pins, targets, `policy_version`, `ticket_id`, and
/// `ticket_nonce` are derived strictly on the processor from its signed
/// Registry and live Decision Engine.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WriteCeremonyRequest {
    /// Registered route identifier.
    pub route: String,
    /// Calling agent's sender-constrained delegation JWT (bound to the mTLS
    /// peer certificate and pod UID).
    pub subject_token: String,
    /// Exact RFC 8785 canonical JSON-RPC 2.0 `tools/call` UTF-8 message body.
    pub body: String,
    /// Preview digest (`sha256:<64 hex>`) bound into `H` and enforced at commit.
    pub preview_digest: String,
    /// Optional human-readable preview summary shown on the signing page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_summary: Option<String>,
    /// Optional initial compact request-bound agent proof checked by the Token
    /// Service at Gate 7. Leave empty or refresh at `/commit` when human
    /// approval may take longer than the 60-second proof lifetime.
    #[serde(default)]
    pub proof: String,
}

impl fmt::Debug for WriteCeremonyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteCeremonyRequest")
            .field("route", &self.route)
            .field("subject_token", &"<redacted>")
            .field("body_bytes", &self.body.len())
            .field("preview_digest", &self.preview_digest)
            .field(
                "preview_summary_bytes",
                &self.preview_summary.as_ref().map(String::len),
            )
            .field("proof", &"<redacted>")
            .finish()
    }
}

/// Optional request body for `POST /v1/write-ceremonies/{ticket_id}/commit`.
///
/// Permits the calling agent to present a fresh request-bound exchange proof
/// after human approval completes (supporting 15–30 minute approval ceremonies
/// without weakening the 60-second `TOKEN_MAX_TTL` exchange proof window).
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommitWriteRequest {
    /// Fresh compact request-bound agent proof checked at `/commit` for
    /// signature, leaf-certificate thumbprint, target, canonical body hash, and
    /// freshness, and verified/consumed by the Token Service at Gate 7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

impl fmt::Debug for CommitWriteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitWriteRequest")
            .field("proof", &self.proof.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Response body for `POST /v1/task-grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskGrantResponse {
    /// Canonical SHA-256 digest of the verified task grant (`sha256:<hex>`).
    pub digest: String,
    /// `"installed"` when newly inserted, `"already_installed"` when idempotent.
    pub status: String,
}

/// Response body for `POST /v1/write-ceremonies`.
///
/// Intentionally omits `notice.code`, `ticket_nonce`, and `proof` so no
/// verification secret is ever returned to the requesting agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteCeremonyResponse {
    /// Processor-generated opaque ticket identifier.
    pub ticket_id: String,
    /// Canonical request digest `H` (`sha256:<hex>`).
    pub h: String,
    /// Effective code mode enforced by the Approval Desk.
    pub code_mode: CodeModeWire,
    /// Ticket expiry timestamp (Unix milliseconds).
    pub expires_at: UnixMillis,
    /// Policy rule identifiers that must be satisfied before `/commit`.
    pub holding_rules: Vec<String>,
}

/// Response body for `POST /v1/write-ceremonies/{ticket_id}/commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitWriteResponse {
    /// Ticket identifier that was committed and staged.
    pub ticket_id: String,
    /// Canonical request digest `H` (`sha256:<hex>`).
    pub h: String,
    /// Lifecycle state after staging (`"staged"`).
    pub state: String,
    /// Expiry timestamp of the staged write approval (Unix milliseconds).
    pub expires_at: UnixMillis,
}

/// Closed JSON error response carrying only a short machine code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorResponse {
    /// Machine-readable error code.
    pub error: String,
}

#[derive(Clone)]
struct PendingCeremony {
    caller: SpiffeId,
    caller_pod: PodUid,
    agent_name: BackendName,
    actor_namespace: Namespace,
    backend_namespace: Namespace,
    registry_digest: Sha256Digest,
    subject: ApprovalSubject,
    holds: Vec<tatarus_approval::HoldingRule>,
    expected_h: Sha256Digest,
    preview_digest: Sha256Digest,
    body_digest: Sha256Digest,
    subject_token_hash: Sha256Digest,
    body: Vec<u8>,
    proof: String,
    required_counts: BTreeMap<RuleId, u8>,
    self_user_rules: BTreeSet<RuleId>,
    supplemental: bool,
}

enum CeremonySlot {
    /// Capacity reserved while registering the ticket with `tokend:8444`.
    /// Invisible to `/commit` (`unknown_ticket`) and automatically removed by
    /// [`PendingReservation`] on error, cancellation, or Registry reload.
    Reserving {
        caller: SpiffeId,
        txn: tatarus_core::Txn,
        body_digest: Sha256Digest,
        registry_digest: Sha256Digest,
        expires_at: UnixMillis,
    },
    /// Registered on `tokend:8444` and awaiting `/commit`.
    Pending(Box<PendingCeremony>),
    /// Currently staging onto `Authority`. Prevents concurrent double-staging
    /// while preserving [`CeremonySlot::Pending`] if staging refuses transiently.
    Committing {
        caller: SpiffeId,
        txn: tatarus_core::Txn,
        body_digest: Sha256Digest,
        registry_digest: Sha256Digest,
        expires_at: UnixMillis,
    },
}

impl CeremonySlot {
    fn is_live(&self, now: UnixMillis, live_registry: &Sha256Digest) -> bool {
        match self {
            Self::Reserving {
                registry_digest,
                expires_at,
                ..
            }
            | Self::Committing {
                registry_digest,
                expires_at,
                ..
            } => *expires_at > now && registry_digest == live_registry,
            Self::Pending(entry) => {
                entry.subject.expires_at > now && entry.registry_digest == *live_registry
            }
        }
    }

    fn caller(&self) -> &SpiffeId {
        match self {
            Self::Reserving { caller, .. } | Self::Committing { caller, .. } => caller,
            Self::Pending(entry) => &entry.caller,
        }
    }

    fn txn(&self) -> &tatarus_core::Txn {
        match self {
            Self::Reserving { txn, .. } | Self::Committing { txn, .. } => txn,
            Self::Pending(entry) => &entry.subject.txn,
        }
    }

    fn matches_call(
        &self,
        txn: &tatarus_core::Txn,
        caller: &SpiffeId,
        body_digest: &Sha256Digest,
    ) -> bool {
        match self {
            Self::Reserving {
                caller: slot_caller,
                txn: slot_txn,
                body_digest: slot_body,
                ..
            }
            | Self::Committing {
                caller: slot_caller,
                txn: slot_txn,
                body_digest: slot_body,
                ..
            } => slot_txn == txn && slot_caller == caller && slot_body == body_digest,
            Self::Pending(entry) => {
                entry.subject.txn == *txn
                    && entry.caller == *caller
                    && entry.body_digest == *body_digest
            }
        }
    }
}

/// RAII capacity guard for an in-flight `desk_register_ticket` call.
struct PendingReservation<'a, X: ExchangeSource> {
    api: &'a WriteAuthorityApi<X>,
    ticket_id: Option<TicketId>,
}

impl<X: ExchangeSource> PendingReservation<'_, X> {
    fn disarm(mut self) {
        self.ticket_id = None;
    }
}

impl<X: ExchangeSource> Drop for PendingReservation<'_, X> {
    fn drop(&mut self) {
        if let Some(id) = self.ticket_id.take() {
            let mut guard = self
                .api
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(guard.get(&id), Some(CeremonySlot::Reserving { .. })) {
                guard.remove(&id);
            }
        }
    }
}

/// Mutual-TLS handler serving the processor's write-authority control plane.
pub struct WriteAuthorityApi<X: ExchangeSource> {
    deployment: Arc<Deployment<X>>,
    config: WriteAuthorityConfig,
    client: Client,
    desk_destination: Destination,
    pending: Mutex<BTreeMap<TicketId, CeremonySlot>>,
    assess_workers: Arc<Semaphore>,
}

impl<X: ExchangeSource> fmt::Debug for WriteAuthorityApi<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteAuthorityApi")
            .field("desk_destination", &self.desk_destination)
            .field("task_grant_callers", &self.config.task_grant_callers)
            .field(
                "write_ceremony_callers",
                &self.config.write_ceremony_callers,
            )
            .finish_non_exhaustive()
    }
}

impl<X: ExchangeSource> WriteAuthorityApi<X> {
    /// Creates a write-authority API handler backed by `deployment` and using
    /// `identity` to authenticate to the Token Service's Approval Desk over
    /// pinned mutual TLS.
    #[must_use]
    pub fn new(
        deployment: Arc<Deployment<X>>,
        identity: Arc<IdentitySource>,
        config: WriteAuthorityConfig,
    ) -> Self {
        let desk_destination = Destination {
            address: config.approval_desk_address.clone(),
            expected: ExpectedServer::Exact(config.token_service.clone()),
        };
        Self {
            deployment,
            config,
            client: Client::new(identity),
            desk_destination,
            pending: Mutex::new(BTreeMap::new()),
            assess_workers: Arc::new(Semaphore::new(MAX_CONCURRENT_ASSESSMENTS)),
        }
    }

    /// Returns the number of currently pending or reserving ceremonies held
    /// locally.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Handles one inbound mutual-TLS request from `peer`.
    pub async fn handle<B>(&self, request: Request<B>, peer: &PeerIdentity) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let (mut parts, body) = request.into_parts();
        strip_untrusted_headers(&mut parts.headers, &[]);
        if parts.uri.query().is_some() {
            return error_reply(StatusCode::NOT_FOUND, "no_such_route");
        }
        let path = parts.uri.path().to_owned();
        let segments: Vec<&str> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let caller = peer.spiffe_id();
        let Some(peer_pod) = peer.pod_uid() else {
            return error_reply(StatusCode::FORBIDDEN, "pod_uid_required");
        };

        match (parts.method, segments.as_slice()) {
            (Method::POST, ["v1", "task-grants"]) => {
                if !self.config.task_grant_callers.contains(caller) {
                    return error_reply(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                self.handle_install_task_grant(body).await
            }
            (Method::POST, ["v1", "write-ceremonies"]) => {
                if !self.config.write_ceremony_callers.contains(caller) {
                    return error_reply(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                self.handle_open_ceremony(body, peer, peer_pod).await
            }
            (Method::POST, ["v1", "write-ceremonies", id, "commit"]) => {
                if !self.config.write_ceremony_callers.contains(caller) {
                    return error_reply(StatusCode::FORBIDDEN, "caller_not_allowed");
                }
                let raw = match read_limited(body, MAX_COMMIT_BODY_BYTES).await {
                    Ok(bytes) => bytes,
                    Err(tatarus_net::BodyError::TooLarge { .. }) => {
                        return error_reply(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
                    }
                    Err(_) => return error_reply(StatusCode::BAD_REQUEST, "body_unreadable"),
                };
                let commit_req = if raw.is_empty() {
                    CommitWriteRequest::default()
                } else {
                    match serde_json::from_slice::<CommitWriteRequest>(&raw) {
                        Ok(parsed) => parsed,
                        Err(_) => return error_reply(StatusCode::BAD_REQUEST, "malformed"),
                    }
                };
                self.handle_commit_ceremony(id, peer, peer_pod, commit_req)
                    .await
            }
            _ => error_reply(StatusCode::NOT_FOUND, "no_such_route"),
        }
    }

    async fn handle_install_task_grant<B>(&self, body: B) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let raw = match read_limited(body, MAX_GRANT_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(tatarus_net::BodyError::TooLarge { .. }) => {
                return error_reply(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
            }
            Err(_) => return error_reply(StatusCode::BAD_REQUEST, "body_unreadable"),
        };
        let signed: SignedTaskGrant = match serde_json::from_slice(&raw) {
            Ok(grant) => grant,
            Err(_) => return error_reply(StatusCode::BAD_REQUEST, "malformed"),
        };
        let trust = self.deployment.trust();
        let now = self.deployment.now();
        let verified = match VerifiedTaskGrant::verify(
            signed,
            &trust.registry,
            &self.config.relying_party,
            now,
        ) {
            Ok(grant) => grant,
            Err(error) => {
                tracing::info!(%error, "task grant verification failed");
                return error_reply(StatusCode::FORBIDDEN, "invalid_task_grant");
            }
        };
        let digest = verified.digest().to_prefixed();
        match self.deployment.install_task_grant_checked(verified) {
            Some(true) => json_reply(
                StatusCode::CREATED,
                &TaskGrantResponse {
                    digest,
                    status: "installed".to_owned(),
                },
            ),
            Some(false) => json_reply(
                StatusCode::OK,
                &TaskGrantResponse {
                    digest,
                    status: "already_installed".to_owned(),
                },
            ),
            None => error_reply(StatusCode::CONFLICT, "grant_refused"),
        }
    }

    async fn handle_open_ceremony<B>(
        &self,
        body: B,
        peer: &PeerIdentity,
        peer_pod: &PodUid,
    ) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let raw = match read_limited(body, MAX_CEREMONY_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(tatarus_net::BodyError::TooLarge { .. }) => {
                return error_reply(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
            }
            Err(_) => return error_reply(StatusCode::BAD_REQUEST, "body_unreadable"),
        };
        let req: WriteCeremonyRequest = match serde_json::from_slice(&raw) {
            Ok(parsed) => parsed,
            Err(_) => return error_reply(StatusCode::BAD_REQUEST, "malformed"),
        };
        if req.subject_token.is_empty()
            || req.body.is_empty()
            || req.body.len() > MAX_MCP_BODY_BYTES
            || req.proof.len() > MAX_PROOF_BYTES
            || req
                .preview_summary
                .as_ref()
                .is_some_and(|s| s.len() > MAX_PREVIEW_SUMMARY_BYTES)
        {
            return error_reply(StatusCode::BAD_REQUEST, "invalid_request");
        }
        let Ok(route) = RouteId::parse(&req.route) else {
            return error_reply(StatusCode::BAD_REQUEST, "invalid_route");
        };
        let Ok(preview_digest) = parse_prefixed_sha256(&req.preview_digest) else {
            return error_reply(StatusCode::BAD_REQUEST, "invalid_preview_digest");
        };
        let mcp_body = req.body.into_bytes();
        let body_digest = sha256(&mcp_body);
        let subject_token_hash = sha256(req.subject_token.as_bytes());

        // Fast pre-thread capacity and per-caller quota gate: refuse exhausted
        // global slots or looping callers BEFORE acquiring an assessment worker
        // permit, spawning an OS thread, or contacting OpenFGA / OPA / Cedar.
        match self.deployment.with_live_registry(|live_registry, now| {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|_, slot| slot.is_live(now, live_registry));
            if guard.len() >= MAX_PENDING_CEREMONIES {
                return Err(error_reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ceremony_capacity_exhausted",
                ));
            }
            let caller_live = guard
                .values()
                .filter(|slot| slot.caller() == peer.spiffe_id())
                .count();
            if caller_live >= MAX_PENDING_PER_CALLER {
                return Err(error_reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    "caller_ceremony_quota_exceeded",
                ));
            }
            Ok(())
        }) {
            Some(Ok(())) => {}
            Some(Err(reply)) => return reply,
            None => return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable"),
        }

        // Run synchronous Gate 4, OpenFGA relationship gate, OPA advisor, and
        // Cedar evaluation on a bounded dedicated OS worker thread so blocking
        // adapter timeouts never stall Tokio workers hosting Envoy ext_proc or
        // revocation updates.
        let Ok(worker_permit) = self.assess_workers.clone().try_acquire_owned() else {
            return error_reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "ceremony_capacity_exhausted",
            );
        };
        let (tx, rx) = oneshot::channel();
        let deployment = Arc::clone(&self.deployment);
        let peer_owned = peer.clone();
        let subject_token = req.subject_token;
        let body_for_assess = mcp_body.clone();
        let spawned = std::thread::Builder::new()
            .name("tatarus-ceremony-assess".to_owned())
            .spawn(move || {
                let _held = worker_permit;
                let outcome = deployment.assess_write_ceremony(
                    &peer_owned,
                    &route,
                    &subject_token,
                    &body_for_assess,
                );
                drop(tx.send(outcome));
            });
        if let Err(error) = spawned {
            tracing::error!(%error, "no thread for write ceremony assessment");
            return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable");
        }
        let assessed = match rx.await {
            Ok(Ok(assessed)) => assessed,
            Ok(Err(CeremonyAssessError::Unauthenticated)) => {
                return error_reply(StatusCode::UNAUTHORIZED, "unauthenticated");
            }
            Ok(Err(CeremonyAssessError::Revoked)) => {
                return error_reply(StatusCode::FORBIDDEN, "revoked");
            }
            Ok(Err(CeremonyAssessError::PolicyDenied)) => {
                return error_reply(StatusCode::FORBIDDEN, "policy_denied");
            }
            Ok(Err(CeremonyAssessError::InvalidRequest(code))) => {
                return error_reply(StatusCode::BAD_REQUEST, code);
            }
            Ok(Err(CeremonyAssessError::Unavailable)) | Err(_) => {
                return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable");
            }
        };

        // If an initial request-bound proof was supplied at ceremony open,
        // verify its pinned SVID signature, leaf thumbprint, target, canonical
        // body hash, presented `subject_token` (`ath`), and freshness BEFORE
        // contacting `tokend:8444` or notifying human approvers.
        if !req.proof.is_empty()
            && let Err(code) = validate_commit_proof(
                &req.proof,
                peer,
                &assessed.target,
                &mcp_body,
                Some(&subject_token_hash),
                assessed.now,
            )
        {
            return error_reply(StatusCode::BAD_REQUEST, code);
        }

        let Ok(ticket_rand) = random_array::<16>() else {
            return error_reply(StatusCode::SERVICE_UNAVAILABLE, "randomness_unavailable");
        };
        let Ok(ticket_nonce) = random_array::<32>() else {
            return error_reply(StatusCode::SERVICE_UNAVAILABLE, "randomness_unavailable");
        };
        let ticket_id = TicketId::from_random(ticket_rand);
        let ttl = if assessed
            .holds
            .iter()
            .any(|h| h.approver_count == ApproverCount::Two)
        {
            TWO_APPROVER_TTL
        } else {
            SINGLE_APPROVER_TTL
        };
        let expires_at = assessed.now.plus(ttl);
        let holding_rules: BTreeSet<RuleId> =
            assessed.holds.iter().map(|h| h.rule.clone()).collect();
        let required_counts: BTreeMap<RuleId, u8> = assessed
            .holds
            .iter()
            .map(|h| (h.rule.clone(), h.approver_count.get()))
            .collect();
        let self_user_rules: BTreeSet<RuleId> = assessed
            .holds
            .iter()
            .filter(|h| matches!(h.approvers, tatarus_approval::Approvers::SelfUser))
            .map(|h| h.rule.clone())
            .collect();

        let subject = ApprovalSubject {
            backend: assessed.backend.clone(),
            tool: assessed.tool.clone(),
            tool_pin: assessed.tool_pin,
            arguments: assessed.arguments.clone(),
            idempotency_key: Some(assessed.idempotency_key.clone()),
            target: assessed.target.clone(),
            sub: assessed.sub.clone(),
            actor_chain: assessed.actor_chain.clone(),
            txn: assessed.txn.clone(),
            policy_version: assessed.policy_version.to_prefixed(),
            holding_rules: holding_rules.clone(),
            scopes: BTreeSet::from([assessed.scope.clone()]),
            ticket_nonce,
            expires_at,
            preview: PreviewBinding::Digest {
                digest: preview_digest,
                enforced_at_commit: true,
            },
        };
        let Ok(expected_h) = subject.digest() else {
            return error_reply(StatusCode::INTERNAL_SERVER_ERROR, "subject_digest_failed");
        };
        let Ok(arguments_json) = to_serde_json(&assessed.arguments) else {
            return error_reply(StatusCode::BAD_REQUEST, "invalid_arguments");
        };

        let intake = TicketIntake {
            ticket_id: ticket_id.as_str().to_owned(),
            tenant: assessed.tenant.as_str().to_owned(),
            subject: SubjectWire {
                backend: assessed.backend.as_str().to_owned(),
                tool: assessed.tool.as_str().to_owned(),
                tool_pin: assessed.tool_pin,
                arguments: arguments_json,
                idempotency_key: Some(assessed.idempotency_key),
                target: assessed.target,
                sub: assessed.sub,
                actor_chain: assessed.actor_chain,
                txn: assessed.txn.as_str().to_owned(),
                policy_version: assessed.policy_version.to_prefixed(),
                holding_rules: holding_rules.iter().cloned().collect(),
                scopes: vec![assessed.scope],
                ticket_nonce: Sha256Digest::from_bytes(ticket_nonce).to_hex(),
                expires_at,
                preview: PreviewBindingWire::Digest {
                    digest: preview_digest,
                    enforced_at_commit: true,
                },
            },
            action_classes: assessed.action_classes.iter().collect(),
            effect: assessed.effect,
            holds: assessed
                .holds
                .iter()
                .map(|hold| HoldIntake {
                    rule: hold.rule.as_str().to_owned(),
                    approvers: match &hold.approvers {
                        Approvers::SelfUser => ApproversWire::SelfUser,
                        Approvers::Group { group, rota } => ApproversWire::Group {
                            group: group.as_str().to_owned(),
                            rota: rota.as_str().to_owned(),
                        },
                    },
                    approver_count: hold.approver_count.get(),
                    code_mode: match hold.code_mode {
                        CodeMode::Compare => CodeModeWire::Compare,
                        CodeMode::Entry => CodeModeWire::Entry,
                    },
                })
                .collect(),
            created_at: assessed.now,
            async_ttl_ms: None,
            max_wrong_code_attempts: Some(MAX_WRONG_CODE_ATTEMPTS),
            min_read_ms: u64::try_from(DEFAULT_MIN_READ_DURATION.as_millis()).ok(),
            distinct_person_across_rules: Some(true),
            display: DisplayWire {
                argument_metadata: Vec::new(),
                tree_taint: assessed.tree_taint,
                cumulative_spend: None,
                preview_summary: req.preview_summary,
                auditor_verdict: None,
            },
            exclusions: ExclusionsWire::default(),
        };

        // Atomically verify the assessment against the live Registry and
        // reserve a pending slot BEFORE contacting tokend:8444. The RAII
        // reservation automatically releases on desk failure, cancellation, or
        // a concurrent Registry reload so concurrent opens can never leak
        // notified tickets on exhaustion.
        let reservation = match self.deployment.with_live_registry(|live_registry, now| {
            if assessed.registry_digest != *live_registry {
                return Err(error_reply(StatusCode::CONFLICT, "stale_registry"));
            }
            if expires_at <= now {
                return Err(error_reply(StatusCode::GONE, "approval_expired"));
            }
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|_, slot| slot.is_live(now, live_registry));
            let caller_pending = guard
                .values()
                .filter(|slot| slot.caller() == peer.spiffe_id())
                .count();
            let tree_pending = guard
                .values()
                .filter(|slot| slot.txn() == &assessed.txn)
                .count();
            let per_tree_limit = usize::try_from(tatarus_core::limits::approval::PENDING_PER_TREE)
                .unwrap_or(usize::MAX);
            if guard
                .values()
                .any(|slot| slot.matches_call(&assessed.txn, &assessed.actor, &body_digest))
            {
                return Err(error_reply(
                    StatusCode::CONFLICT,
                    "ceremony_already_pending",
                ));
            }
            if guard.len() >= MAX_PENDING_CEREMONIES || guard.contains_key(&ticket_id) {
                return Err(error_reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ceremony_capacity_exhausted",
                ));
            }
            if caller_pending >= MAX_PENDING_PER_CALLER || tree_pending >= per_tree_limit {
                return Err(error_reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    "caller_ceremony_quota_exceeded",
                ));
            }
            guard.insert(
                ticket_id.clone(),
                CeremonySlot::Reserving {
                    caller: peer.spiffe_id().clone(),
                    txn: assessed.txn.clone(),
                    body_digest,
                    registry_digest: *live_registry,
                    expires_at,
                },
            );
            Ok(PendingReservation {
                api: self,
                ticket_id: Some(ticket_id.clone()),
            })
        }) {
            Some(Ok(reservation)) => reservation,
            Some(Err(reply)) => return reply,
            None => return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable"),
        };

        let receipt = match self.desk_register_ticket(&intake).await {
            Ok(receipt) => receipt,
            Err(response) => return response,
        };
        if !receipt.notified
            || receipt.ticket_id != ticket_id.as_str()
            || receipt.h != expected_h.to_prefixed()
            || receipt.expires_at != expires_at
        {
            tracing::warn!("approval desk returned mismatched or unnotified intake receipt");
            return error_reply(StatusCode::BAD_GATEWAY, "approval_desk_mismatch");
        }

        let pending = PendingCeremony {
            caller: assessed.actor,
            caller_pod: peer_pod.clone(),
            agent_name: assessed.agent_name,
            actor_namespace: assessed.actor_namespace,
            backend_namespace: assessed.backend_namespace,
            registry_digest: assessed.registry_digest,
            subject,
            holds: assessed.holds,
            expected_h,
            preview_digest,
            body_digest,
            subject_token_hash,
            body: mcp_body,
            proof: req.proof,
            required_counts,
            self_user_rules,
            supplemental: assessed.supplemental,
        };
        // Re-validate against the live Registry under the trust read lock
        // before modifying `pending`. A stale pre-reload request releases only
        // its own reservation via Drop and never prunes ceremonies created
        // under the newer Registry.
        match self.deployment.with_live_registry(|live_registry, now| {
            if assessed.registry_digest != *live_registry {
                return Err(error_reply(StatusCode::CONFLICT, "stale_registry"));
            }
            if expires_at <= now {
                return Err(error_reply(StatusCode::GONE, "approval_expired"));
            }
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|_, slot| slot.is_live(now, live_registry));
            match guard.get_mut(&ticket_id) {
                Some(slot @ CeremonySlot::Reserving { .. }) => {
                    *slot = CeremonySlot::Pending(Box::new(pending));
                    Ok(())
                }
                _ => Err(error_reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ceremony_capacity_exhausted",
                )),
            }
        }) {
            Some(Ok(())) => reservation.disarm(),
            Some(Err(reply)) => return reply,
            None => return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable"),
        }

        json_reply(
            StatusCode::CREATED,
            &WriteCeremonyResponse {
                ticket_id: ticket_id.as_str().to_owned(),
                h: expected_h.to_prefixed(),
                code_mode: receipt.code_mode,
                expires_at,
                holding_rules: holding_rules
                    .into_iter()
                    .map(|rule| rule.as_str().to_owned())
                    .collect(),
            },
        )
    }

    async fn handle_commit_ceremony(
        &self,
        raw_id: &str,
        peer: &PeerIdentity,
        peer_pod: &PodUid,
        commit_req: CommitWriteRequest,
    ) -> Response<Full<Bytes>> {
        let Ok(ticket_id) = TicketId::parse(raw_id) else {
            return error_reply(StatusCode::NOT_FOUND, "unknown_ticket");
        };

        // Snapshot without removing yet so polling while still `Pending` (or
        // retrying with a fresh exchange proof after a >60 s approval) keeps
        // the ceremony live. Hide foreign or reserving slots as
        // `unknown_ticket`.
        let snapshot = match self.deployment.with_live_registry(|current_registry, now| {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(CeremonySlot::Pending(entry)) = guard.get(&ticket_id) else {
                return Err(error_reply(StatusCode::NOT_FOUND, "unknown_ticket"));
            };
            if entry.caller != *peer.spiffe_id() || entry.caller_pod != *peer_pod {
                return Err(error_reply(StatusCode::NOT_FOUND, "unknown_ticket"));
            }
            if entry.registry_digest != *current_registry {
                guard.remove(&ticket_id);
                return Err(error_reply(StatusCode::CONFLICT, "stale_registry"));
            }
            if entry.subject.expires_at <= now {
                guard.remove(&ticket_id);
                return Err(error_reply(StatusCode::GONE, "approval_expired"));
            }
            Ok((**entry).clone())
        }) {
            Some(Ok(snapshot)) => snapshot,
            Some(Err(reply)) => return reply,
            None => return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable"),
        };

        let Some(live_policy) = self
            .deployment
            .policy_version_for(&snapshot.actor_namespace, &snapshot.backend_namespace)
        else {
            return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable");
        };
        if live_policy.to_prefixed() != snapshot.subject.policy_version {
            self.drop_pending(&ticket_id);
            return error_reply(StatusCode::CONFLICT, "stale_policy");
        }

        // If the caller supplied an explicit proof in the `/commit` body,
        // validate its cryptographic binding and freshness immediately without
        // consuming the ceremony so a malformed proof fails fast. Fresh
        // commit-time proofs may bind a renewed 60 s delegation token (`ath`)
        // for ceremonies that waited longer than `TOKEN_MAX_TTL`; Gate 7 checks
        // exact live `ath` equality when the MCP call arrives.
        if let Some(fresh) = &commit_req.proof
            && let Err(code) = validate_commit_proof(
                fresh,
                peer,
                &snapshot.subject.target,
                &snapshot.body,
                None,
                self.deployment.now(),
            )
        {
            return error_reply(StatusCode::BAD_REQUEST, code);
        }

        let status = match self.desk_get_status(&ticket_id).await {
            Ok(status) => status,
            Err(DeskStatusError::NotFound) => {
                self.drop_pending(&ticket_id);
                return error_reply(StatusCode::NOT_FOUND, "unknown_ticket");
            }
            Err(DeskStatusError::Unavailable) => {
                return error_reply(StatusCode::SERVICE_UNAVAILABLE, "approval_desk_unavailable");
            }
        };
        if status.ticket_id != ticket_id.as_str() || status.h != snapshot.expected_h.to_prefixed() {
            tracing::warn!("approval desk returned mismatched ticket status");
            return error_reply(StatusCode::BAD_GATEWAY, "approval_desk_mismatch");
        }

        match status.state {
            StateWire::Pending => return error_reply(StatusCode::CONFLICT, "approval_pending"),
            StateWire::Denied => {
                self.drop_pending(&ticket_id);
                return error_reply(StatusCode::FORBIDDEN, "approval_denied");
            }
            StateWire::Expired | StateWire::Void | StateWire::Redeemed => {
                self.drop_pending(&ticket_id);
                return error_reply(StatusCode::GONE, "approval_unavailable");
            }
            StateWire::Approved => {}
        }

        // Cross-check that every required holding rule has the required number
        // of distinct recorded approvers in the desk status AND against the
        // processor's live signed Registry and SoD exclusions.
        if !approvals_satisfy_rules(
            &snapshot.required_counts,
            &snapshot.self_user_rules,
            &status.approvals,
        ) {
            tracing::warn!("approved status from desk missing required rule approvals");
            return error_reply(StatusCode::BAD_GATEWAY, "approval_desk_mismatch");
        }
        match self.deployment.verify_ceremony_approvals(
            &snapshot.registry_digest,
            &snapshot.subject,
            &snapshot.holds,
            &status.approvals,
        ) {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    "approved status from desk failed processor Registry/SoD verification"
                );
                return error_reply(StatusCode::BAD_GATEWAY, "approval_desk_mismatch");
            }
            Err(CeremonyAssessError::InvalidRequest("stale_registry")) => {
                self.drop_pending(&ticket_id);
                return error_reply(StatusCode::CONFLICT, "stale_registry");
            }
            Err(_) => {
                return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable");
            }
        }

        match self.deployment.check_ceremony_not_revoked(
            &crate::deployment::CeremonyRevocationCheck {
                peer,
                sub: &snapshot.subject.sub,
                txn: &snapshot.subject.txn,
                agent_name: &snapshot.agent_name,
                backend: &snapshot.subject.backend,
                backend_namespace: &snapshot.backend_namespace,
                tool: &snapshot.subject.tool,
            },
        ) {
            Ok(()) => {}
            Err(CeremonyAssessError::Revoked) => {
                self.drop_pending(&ticket_id);
                return error_reply(StatusCode::FORBIDDEN, "revoked");
            }
            Err(_) => {
                return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable");
            }
        }

        // Re-check live policy after awaiting the Approval Desk so a policy
        // reload during the network round-trip fails cleanly with `stale_policy`
        // instead of staging a write Gate 5 would later refuse.
        let Some(live_policy_after) = self
            .deployment
            .policy_version_for(&snapshot.actor_namespace, &snapshot.backend_namespace)
        else {
            return error_reply(StatusCode::SERVICE_UNAVAILABLE, "dependency_unavailable");
        };
        if live_policy_after.to_prefixed() != snapshot.subject.policy_version {
            self.drop_pending(&ticket_id);
            return error_reply(StatusCode::CONFLICT, "stale_policy");
        }

        // Select the commit-time proof if provided, otherwise fall back to the
        // proof supplied at ceremony open. Validate pinned SVID signature,
        // leaf-certificate thumbprint, target, canonical body hash, `ath`
        // (exact against open-time token when reusing `snapshot.proof`, or any
        // well-formed 32-byte digest when refreshing for a renewed token), and
        // 60-second validity window BEFORE consuming the pending ceremony so an
        // expired open-time proof can be refreshed on retry without losing the
        // human approval.
        let (effective_proof, expected_token_hash) = match commit_req.proof {
            Some(fresh) => (fresh, None),
            None => (snapshot.proof.clone(), Some(&snapshot.subject_token_hash)),
        };
        let effective_ath = match validate_commit_proof(
            &effective_proof,
            peer,
            &snapshot.subject.target,
            &snapshot.body,
            expected_token_hash,
            self.deployment.now(),
        ) {
            Ok(ath) => ath,
            Err(code) => return error_reply(StatusCode::BAD_REQUEST, code),
        };

        // Atomically transition the pending ceremony to `Committing` so
        // concurrent commits cannot double-stage while transient staging
        // refusals preserve the approved ceremony for retry.
        let consumed = {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.remove(&ticket_id) {
                Some(CeremonySlot::Pending(entry))
                    if entry.caller == *peer.spiffe_id() && entry.caller_pod == *peer_pod =>
                {
                    guard.insert(
                        ticket_id.clone(),
                        CeremonySlot::Committing {
                            caller: entry.caller.clone(),
                            txn: entry.subject.txn.clone(),
                            body_digest: entry.body_digest,
                            registry_digest: entry.registry_digest,
                            expires_at: entry.subject.expires_at,
                        },
                    );
                    Some(*entry)
                }
                Some(other) => {
                    guard.insert(ticket_id.clone(), other);
                    None
                }
                None => None,
            }
        };
        let Some(mut consumed) = consumed else {
            return error_reply(StatusCode::NOT_FOUND, "unknown_ticket");
        };

        let rules = if consumed.supplemental {
            VerifiedApprovals::none()
        } else {
            VerifiedApprovals::from_verified_assertions(consumed.required_counts.keys().cloned())
        };
        let expires_at = consumed.subject.expires_at;
        let h_prefixed = consumed.expected_h.to_prefixed();
        let staged = self.deployment.stage_remote_approved_write(
            consumed.registry_digest,
            consumed.subject.clone(),
            rules,
            consumed.expected_h,
            consumed.preview_digest,
            &consumed.body,
            effective_proof.clone(),
        );
        let restore_live = matches!(staged, Err(StageRemoteWriteError::CapacityOrDuplicate))
            && self
                .deployment
                .with_live_registry(|live_registry, now| {
                    consumed.registry_digest == *live_registry && consumed.subject.expires_at > now
                })
                .unwrap_or(false);
        {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(guard.get(&ticket_id), Some(CeremonySlot::Committing { .. })) {
                if restore_live {
                    consumed.proof = effective_proof;
                    consumed.subject_token_hash = effective_ath;
                    guard.insert(ticket_id.clone(), CeremonySlot::Pending(Box::new(consumed)));
                } else {
                    guard.remove(&ticket_id);
                }
            }
        }
        match staged {
            Ok(()) => {}
            Err(StageRemoteWriteError::StaleOrInvalid) => {
                return error_reply(StatusCode::CONFLICT, "stale_registry");
            }
            Err(StageRemoteWriteError::CapacityOrDuplicate) => {
                return error_reply(StatusCode::CONFLICT, "staging_refused");
            }
        }

        json_reply(
            StatusCode::OK,
            &CommitWriteResponse {
                ticket_id: ticket_id.as_str().to_owned(),
                h: h_prefixed,
                state: "staged".to_owned(),
                expires_at,
            },
        )
    }

    fn drop_pending(&self, ticket_id: &TicketId) {
        let mut guard = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(guard.get(ticket_id), Some(CeremonySlot::Pending(_))) {
            guard.remove(ticket_id);
        }
    }

    async fn desk_register_ticket(
        &self,
        intake: &TicketIntake,
    ) -> Result<IntakeReceipt, Response<Full<Bytes>>> {
        let payload = serde_json::to_vec(intake)
            .map_err(|_| error_reply(StatusCode::INTERNAL_SERVER_ERROR, "unserialisable"))?;
        let deadline = tokio::time::Instant::now()
            .checked_add(self.config.desk_timeout)
            .ok_or_else(|| {
                error_reply(StatusCode::SERVICE_UNAVAILABLE, "approval_desk_unavailable")
            })?;
        let request = Request::builder()
            .method(Method::POST)
            .uri("/v1/tickets")
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(Bytes::from(payload)))
            .map_err(|_| error_reply(StatusCode::INTERNAL_SERVER_ERROR, "request_build_failed"))?;
        let response = self
            .client
            .send_until(&self.desk_destination, request, deadline)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "approval desk intake request failed");
                error_reply(StatusCode::SERVICE_UNAVAILABLE, "approval_desk_unavailable")
            })?;
        let status = response.status();
        let bytes = tokio::time::timeout_at(
            deadline,
            read_limited(response.into_body(), MAX_DESK_RESPONSE_BYTES),
        )
        .await
        .map_err(|_| error_reply(StatusCode::SERVICE_UNAVAILABLE, "approval_desk_unavailable"))?
        .map_err(|_| error_reply(StatusCode::SERVICE_UNAVAILABLE, "approval_desk_unavailable"))?;
        if status == StatusCode::CREATED {
            return serde_json::from_slice(&bytes)
                .map_err(|_| error_reply(StatusCode::BAD_GATEWAY, "approval_desk_mismatch"));
        }
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            return Err(error_reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                "ticket_refused",
            ));
        }
        if status == StatusCode::CONFLICT {
            return Err(error_reply(StatusCode::CONFLICT, "duplicate_ticket"));
        }
        tracing::warn!(
            status = status.as_u16(),
            "approval desk intake returned unexpected status"
        );
        Err(error_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "approval_desk_unavailable",
        ))
    }

    async fn desk_get_status(&self, ticket_id: &TicketId) -> Result<TicketStatus, DeskStatusError> {
        let deadline = tokio::time::Instant::now()
            .checked_add(self.config.desk_timeout)
            .ok_or(DeskStatusError::Unavailable)?;
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/v1/tickets/{}", ticket_id.as_str()))
            .body(Full::new(Bytes::new()))
            .map_err(|_| DeskStatusError::Unavailable)?;
        let response = self
            .client
            .send_until(&self.desk_destination, request, deadline)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "approval desk status request failed");
                DeskStatusError::Unavailable
            })?;
        let status = response.status();
        let bytes = tokio::time::timeout_at(
            deadline,
            read_limited(response.into_body(), MAX_DESK_RESPONSE_BYTES),
        )
        .await
        .map_err(|_| DeskStatusError::Unavailable)?
        .map_err(|_| DeskStatusError::Unavailable)?;
        if status == StatusCode::OK {
            return serde_json::from_slice(&bytes).map_err(|_| DeskStatusError::Unavailable);
        }
        if status == StatusCode::NOT_FOUND {
            return Err(DeskStatusError::NotFound);
        }
        Err(DeskStatusError::Unavailable)
    }
}

enum DeskStatusError {
    NotFound,
    Unavailable,
}

fn object_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectOnly<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectOnly(std::marker::PhantomData))
}

fn parse_json_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ()> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let val = object_only(&mut de).map_err(|_| ())?;
    de.end().map_err(|_| ())?;
    Ok(val)
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProofPublicJwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofHeader {
    typ: String,
    alg: String,
    #[serde(deserialize_with = "object_only")]
    jwk: ProofPublicJwk,
    #[serde(rename = "x5t#S256")]
    leaf: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofClaims {
    htu: String,
    htm: String,
    ath: String,
    body_hash: String,
    iat: i64,
    #[allow(dead_code)]
    jti: Jti,
}

/// Validates the agent's compact request-bound exchange proof before opening or
/// staging an approved write (`QL-1`, ADR 0006).
///
/// Verifies compact JWS framing, signature pinned to the mTLS peer certificate
/// SPKI public key, `dpop+jwt` / `ES256` / exact `jwk` header invariants,
/// leaf-certificate thumbprint, target (`htu`), HTTP method (`htm`), SHA-256
/// body hash, canonical 32-byte `ath` (pinned to `expected_token_hash` when
/// supplied, e.g. at `/open` or when reusing the open-time proof), nonce syntax
/// (`jti`), and freshness against `TOKEN_MAX_TTL` and the peer certificate
/// validity window. The Token Service repeats full forwarded-SVID SPKI pinning,
/// exact live `ath`, and single-use `jti` consumption at Gate 7.
fn validate_commit_proof(
    compact: &str,
    peer: &PeerIdentity,
    target: &ResourceUri,
    body: &[u8],
    expected_token_hash: Option<&Sha256Digest>,
    now: UnixMillis,
) -> Result<Sha256Digest, &'static str> {
    let Some(peer_key) = peer.public_key() else {
        return Err("invalid_proof");
    };
    validate_commit_proof_fields(
        compact,
        peer_key,
        peer.certificate_thumbprint(),
        peer.not_before(),
        peer.not_after(),
        target,
        body,
        expected_token_hash,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_commit_proof_fields(
    compact: &str,
    peer_key: &PublicKey,
    leaf_thumbprint: &Sha256Digest,
    cert_not_before: UnixMillis,
    cert_not_after: UnixMillis,
    target: &ResourceUri,
    body: &[u8],
    expected_token_hash: Option<&Sha256Digest>,
    now: UnixMillis,
) -> Result<Sha256Digest, &'static str> {
    if peer_key.algorithm() != SignatureAlgorithm::Es256 {
        return Err("invalid_proof");
    }
    let expected_jwk: ProofPublicJwk =
        parse_json_object(peer_key.to_jwk().as_bytes()).map_err(|()| "invalid_proof")?;
    let parts = split_compact(compact, MAX_PROOF_BYTES).map_err(|_| "invalid_proof")?;
    let verified = verify_compact_pinned(&parts, peer_key).map_err(|_| "invalid_proof")?;

    let header: ProofHeader = parse_json_object(verified.header()).map_err(|()| "invalid_proof")?;
    let expected_leaf = b64url_encode(leaf_thumbprint.as_bytes());
    if header.typ != "dpop+jwt"
        || header.alg != "ES256"
        || header.jwk != expected_jwk
        || !constant_time_eq(header.leaf.as_bytes(), expected_leaf.as_bytes())
    {
        return Err("invalid_proof");
    }

    let claims: ProofClaims =
        parse_json_object(verified.payload()).map_err(|()| "invalid_proof")?;
    let ath_bytes = b64url_decode_strict(&claims.ath).map_err(|_| "invalid_proof")?;
    let ath_array: [u8; 32] = ath_bytes.try_into().map_err(|_| "invalid_proof")?;
    let parsed_ath = Sha256Digest::from_bytes(ath_array);
    let expected_body_hash = b64url_encode(sha256(body).as_bytes());
    if claims.htu != target.as_str()
        || claims.htm != "POST"
        || !constant_time_eq(claims.body_hash.as_bytes(), expected_body_hash.as_bytes())
    {
        return Err("invalid_proof");
    }
    if let Some(expected_token_hash) = expected_token_hash {
        let expected_ath = b64url_encode(expected_token_hash.as_bytes());
        if !constant_time_eq(claims.ath.as_bytes(), expected_ath.as_bytes()) {
            return Err("invalid_proof");
        }
    }

    if claims.iat < 0 || claims.iat.checked_mul(1000).is_none() {
        return Err("expired_proof");
    }
    let issued = UnixMillis::from_secs(claims.iat);
    if issued > now.plus(MAX_CLOCK_SKEW) {
        return Err("expired_proof");
    }
    let expires_at = issued.plus(TOKEN_MAX_TTL).min(cert_not_after);
    if issued < cert_not_before || now >= expires_at {
        return Err("expired_proof");
    }
    Ok(parsed_ath)
}

fn parse_prefixed_sha256(text: &str) -> Result<Sha256Digest, ()> {
    let hex = text.strip_prefix("sha256:").ok_or(())?;
    Sha256Digest::from_hex(hex).map_err(|_| ())
}

fn approvals_satisfy_rules(
    required: &BTreeMap<RuleId, u8>,
    self_user_rules: &BTreeSet<RuleId>,
    recorded: &[tatarus_approval_verifier::wire::ApprovalWire],
) -> bool {
    if required.is_empty() {
        return false;
    }
    let mut by_rule: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut group_rules_by_person: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let mut any_rule_by_person: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for approval in recorded {
        if PersonId::parse(&approval.person).is_err() {
            return false;
        }
        let person = approval.person.to_ascii_lowercase();
        let rule = approval.rule.as_str();
        if !required.iter().any(|(r, _)| r.as_str() == rule) {
            return false;
        }
        let is_self = self_user_rules.iter().any(|r| r.as_str() == rule);
        // Mirror Ticket::record_assertion_inner: only Group holds compete
        // across rules; a SelfUser person may satisfy multiple SelfUser holds,
        // while a Group hold refuses any person already recorded under another rule.
        if is_self {
            if let Some(rules) = group_rules_by_person.get(&person)
                && rules.iter().any(|&other| other != rule)
            {
                return false;
            }
        } else {
            if let Some(rules) = any_rule_by_person.get(&person)
                && rules.iter().any(|&other| other != rule)
            {
                return false;
            }
            group_rules_by_person
                .entry(person.clone())
                .or_default()
                .insert(rule);
        }
        any_rule_by_person
            .entry(person.clone())
            .or_default()
            .insert(rule);
        by_rule.entry(rule).or_default().insert(person);
    }
    required.iter().all(|(rule, count)| {
        by_rule
            .get(rule.as_str())
            .is_some_and(|people| people.len() >= usize::from(*count))
    })
}

fn json_reply<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(value) {
        Ok(body) => json_response(status, body),
        Err(_) => error_reply(StatusCode::INTERNAL_SERVER_ERROR, "unserialisable"),
    }
}

fn error_reply(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&ErrorResponse {
        error: code.to_owned(),
    })
    .unwrap_or_default();
    let mut response = json_response(status, body);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_approval_verifier::wire::ApprovalWire;
    use tatarus_crypto::{SigningKey, jws::sign_compact};

    fn make_proof(
        key: &SigningKey,
        leaf: &Sha256Digest,
        target: &str,
        method: &str,
        body: &[u8],
        iat_secs: i64,
    ) -> String {
        let jwk: serde_json::Value = serde_json::from_str(&key.public_key().to_jwk()).unwrap();
        let header = serde_json::to_vec(&serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": jwk,
            "x5t#S256": b64url_encode(leaf.as_bytes()),
        }))
        .unwrap();
        let payload = serde_json::to_vec(&serde_json::json!({
            "htu": target,
            "htm": method,
            "ath": b64url_encode(sha256(b"presented-delegation-token").as_bytes()),
            "body_hash": b64url_encode(sha256(body).as_bytes()),
            "iat": iat_secs,
            "jti": Jti::from_random([0x11; 16]),
        }))
        .unwrap();
        sign_compact(&header, &payload, key).unwrap()
    }

    #[test]
    fn write_ceremony_request_debug_redacts_token_and_proof() {
        let req = WriteCeremonyRequest {
            route: "records-v1".to_owned(),
            subject_token: "eyJ-secret-jwt-value".to_owned(),
            body: r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"t"}}"#
                .to_owned(),
            preview_digest:
                "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned(),
            preview_summary: Some("preview".to_owned()),
            proof: "compact-secret-proof-value".to_owned(),
        };
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("eyJ-secret-jwt-value"), "{rendered}");
        assert!(
            !rendered.contains("compact-secret-proof-value"),
            "{rendered}"
        );
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    #[test]
    fn commit_write_request_debug_redacts_proof() {
        let req = CommitWriteRequest {
            proof: Some("commit-secret-proof-value".to_owned()),
        };
        let rendered = format!("{req:?}");
        assert!(
            !rendered.contains("commit-secret-proof-value"),
            "{rendered}"
        );
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    #[test]
    fn validate_commit_proof_enforces_binding_and_freshness() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let peer_pub = key.public_key();
        let other_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let leaf = sha256(b"agent-svid-leaf");
        let target = ResourceUri::parse("https://records.internal/mcp").unwrap();
        let body = br#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{}}"#;
        let token_hash = sha256(b"presented-delegation-token");
        let now = UnixMillis(1_795_478_400_000);
        let cert_nb = UnixMillis(now.0 - 60_000);
        let cert_na = UnixMillis(now.0 + 3_600_000);
        let iat_secs = now.0 / 1_000;

        let valid = make_proof(&key, &leaf, target.as_str(), "POST", body, iat_secs);
        assert_eq!(
            validate_commit_proof_fields(
                &valid,
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &target,
                body,
                Some(&token_hash),
                now,
            ),
            Ok(token_hash)
        );

        // A renewed commit-time proof (expected_token_hash = None) accepts any
        // well-formed 32-byte base64url `ath` so >60s ceremonies can refresh
        // their 60s delegation token before Gate 7 checks live `ath` equality.
        assert_eq!(
            validate_commit_proof_fields(
                &valid, &peer_pub, &leaf, cert_nb, cert_na, &target, body, None, now,
            ),
            Ok(token_hash)
        );

        // Even with expected_token_hash = None, a malformed or short `ath` is rejected.
        let bad_ath_header = serde_json::to_vec(&serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": serde_json::from_str::<serde_json::Value>(&peer_pub.to_jwk()).unwrap(),
            "x5t#S256": b64url_encode(leaf.as_bytes()),
        }))
        .unwrap();
        let bad_ath_payload = serde_json::to_vec(&serde_json::json!({
            "htu": target.as_str(),
            "htm": "POST",
            "ath": b64url_encode(b"too-short"),
            "body_hash": b64url_encode(sha256(body).as_bytes()),
            "iat": iat_secs,
            "jti": Jti::from_random([0x22; 16]),
        }))
        .unwrap();
        let bad_ath = sign_compact(&bad_ath_header, &bad_ath_payload, &key).unwrap();
        assert_eq!(
            validate_commit_proof_fields(
                &bad_ath, &peer_pub, &leaf, cert_nb, cert_na, &target, body, None, now,
            ),
            Err("invalid_proof")
        );

        // Forged JWK signed by a different key is rejected even with matching leaf thumbprint.
        let forged = make_proof(&other_key, &leaf, target.as_str(), "POST", body, iat_secs);
        assert_eq!(
            validate_commit_proof_fields(
                &forged,
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &target,
                body,
                Some(&token_hash),
                now,
            ),
            Err("invalid_proof")
        );

        // Mismatched delegation token hash (`ath`) is rejected when pinned.
        let wrong_token_hash = sha256(b"other-delegation-token");
        assert_eq!(
            validate_commit_proof_fields(
                &valid,
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &target,
                body,
                Some(&wrong_token_hash),
                now,
            ),
            Err("invalid_proof")
        );

        // Expired (>60s TOKEN_MAX_TTL) returns expired_proof so callers can refresh.
        assert_eq!(
            validate_commit_proof_fields(
                &valid,
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &target,
                body,
                Some(&token_hash),
                now.plus(Duration::from_secs(61)),
            ),
            Err("expired_proof")
        );

        // Issued too far in the future returns expired_proof.
        let future = make_proof(&key, &leaf, target.as_str(), "POST", body, iat_secs + 60);
        assert_eq!(
            validate_commit_proof_fields(
                &future,
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &target,
                body,
                Some(&token_hash),
                now,
            ),
            Err("expired_proof")
        );

        // Wrong body hash, target, leaf thumbprint, or empty proof return invalid_proof.
        assert_eq!(
            validate_commit_proof_fields(
                &valid,
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &target,
                b"tampered",
                Some(&token_hash),
                now,
            ),
            Err("invalid_proof")
        );
        let other_target = ResourceUri::parse("https://other.internal/mcp").unwrap();
        assert_eq!(
            validate_commit_proof_fields(
                &valid,
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &other_target,
                body,
                Some(&token_hash),
                now,
            ),
            Err("invalid_proof")
        );
        let other_leaf = sha256(b"other-svid-leaf");
        assert_eq!(
            validate_commit_proof_fields(
                &valid,
                &peer_pub,
                &other_leaf,
                cert_nb,
                cert_na,
                &target,
                body,
                Some(&token_hash),
                now,
            ),
            Err("invalid_proof")
        );
        assert_eq!(
            validate_commit_proof_fields(
                "",
                &peer_pub,
                &leaf,
                cert_nb,
                cert_na,
                &target,
                body,
                Some(&token_hash),
                now,
            ),
            Err("invalid_proof")
        );
    }

    #[test]
    fn approvals_satisfy_rules_requires_distinct_approvers_per_rule() {
        let r1 = RuleId::parse("finance::approve-write").unwrap();
        let r2 = RuleId::parse("finance::dual-control").unwrap();
        let required = BTreeMap::from([(r1.clone(), 1), (r2.clone(), 2)]);

        let entry = |rule: &str, person: &str| ApprovalWire {
            rule: rule.to_owned(),
            person: person.to_owned(),
            credential_id: "cred-1".to_owned(),
            approved_at: UnixMillis(1_000),
            fast_decision: false,
        };

        let empty_self = BTreeSet::new();

        // Same person twice on dual-control does not satisfy 2 distinct approvers.
        let duplicate_person = vec![
            entry(r1.as_str(), "person:a"),
            entry(r2.as_str(), "person:b"),
            entry(r2.as_str(), "person:b"),
        ];
        assert!(!approvals_satisfy_rules(
            &required,
            &empty_self,
            &duplicate_person
        ));

        // ASCII case-variant of the same person does not satisfy 2 distinct approvers.
        let case_variant_duplicate = vec![
            entry(r1.as_str(), "person:a"),
            entry(r2.as_str(), "person:b"),
            entry(r2.as_str(), "PERSON:B"),
        ];
        assert!(!approvals_satisfy_rules(
            &required,
            &empty_self,
            &case_variant_duplicate
        ));

        // Reusing one person across two Group rules does not satisfy independent rules.
        let cross_rule_reuse = vec![
            entry(r1.as_str(), "person:a"),
            entry(r2.as_str(), "person:a"),
            entry(r2.as_str(), "person:b"),
        ];
        assert!(!approvals_satisfy_rules(
            &required,
            &empty_self,
            &cross_rule_reuse
        ));

        let missing_rule = vec![entry(r1.as_str(), "person:a")];
        assert!(!approvals_satisfy_rules(
            &required,
            &empty_self,
            &missing_rule
        ));

        // Malformed person IDs and unexpected rules are rejected fail-closed.
        let invalid_person = vec![
            entry(r1.as_str(), "person:a"),
            entry(r2.as_str(), "person:b"),
            entry(r2.as_str(), "bad person"),
        ];
        assert!(!approvals_satisfy_rules(
            &required,
            &empty_self,
            &invalid_person
        ));
        let unknown_rule = vec![
            entry(r1.as_str(), "person:a"),
            entry(r2.as_str(), "person:b"),
            entry(r2.as_str(), "person:c"),
            entry("finance::unrequested-rule", "person:d"),
        ];
        assert!(!approvals_satisfy_rules(
            &required,
            &empty_self,
            &unknown_rule
        ));

        let satisfied = vec![
            entry(r1.as_str(), "person:a"),
            entry(r2.as_str(), "person:b"),
            entry(r2.as_str(), "person:c"),
        ];
        assert!(approvals_satisfy_rules(&required, &empty_self, &satisfied));

        // Two SelfUser rules may be satisfied by the same user (matching TicketSpec).
        let self_r1 = RuleId::parse("finance::self-one").unwrap();
        let self_r2 = RuleId::parse("finance::self-two").unwrap();
        let self_req = BTreeMap::from([(self_r1.clone(), 1), (self_r2.clone(), 1)]);
        let self_set = BTreeSet::from([self_r1.clone(), self_r2.clone()]);
        let same_self = vec![
            entry(self_r1.as_str(), "user:alice"),
            entry(self_r2.as_str(), "USER:ALICE"),
        ];
        assert!(approvals_satisfy_rules(&self_req, &self_set, &same_self));

        // A SelfUser approver still cannot simultaneously satisfy a Group hold.
        let mixed_req = BTreeMap::from([(self_r1.clone(), 1), (r1.clone(), 1)]);
        let mixed_self = BTreeSet::from([self_r1.clone()]);
        let mixed_reuse = vec![
            entry(self_r1.as_str(), "user:alice"),
            entry(r1.as_str(), "user:alice"),
        ];
        assert!(!approvals_satisfy_rules(
            &mixed_req,
            &mixed_self,
            &mixed_reuse
        ));
    }

    #[test]
    fn parse_prefixed_sha256_requires_prefix_and_64_hex_chars() {
        let ok = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(parse_prefixed_sha256(ok).is_ok());
        assert!(
            parse_prefixed_sha256(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .is_err()
        );
        assert!(parse_prefixed_sha256("sha256:abcd").is_err());
    }
}
