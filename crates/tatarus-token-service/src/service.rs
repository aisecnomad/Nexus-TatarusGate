//! Phase 1 Token Service composed directly over [`tatarus_token`] (`RMP-029`, `RMP-031`,
//! `RMP-033`, `RMP-043`, `RMP-045`, `RMP-047`, `REV-012..023`).
//!
//! Per the Round 13 `V25` composition decision:
//! - Working signing keys are certified ES256 keys (`WorkingKeyClass::TokenSigning` under
//!   `RootKeyClass::Issuer`) verified and wrapped in [`tatarus_token::WorkingKey::certified`].
//! - Token exchange delegates to [`tatarus_token::mint`] over [`TokenService`]'s transactional
//!   CAS store ([`MintPorts`]), enforcing `TreeRecord` call/hop/window limits, `Lineage` scope
//!   narrowing, and single-profile ES256 `at+jwt` signing without duplicating exchange rules.
//! - Forwarded gateway requests bind the child's `cnf` to the gateway's separate egress SVID
//!   thumbprint (`ADR 0006`) while recording the acting workload in `act`, supporting both
//!   endpoint-vouched 15-minute window exchanges and request-bound SVID proof exchanges via
//!   [`tatarus_exchange_proof::verify_and_consume`].
//! - Renewal verifies the compact token via [`tatarus_token::verify`], preserves the bound tool
//!   selector (`target_tool`) and forwarder binding, and enforces the 15-minute [`RENEWAL_WINDOW`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use http::Method;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::{
    CALLS_PER_TREE, HOPS_CEILING, HOPS_DEFAULT, RENEWAL_WINDOW, TOKEN_MAX_TTL, TREE_DEFAULT_TTL,
    TREE_MAX_TTL,
};
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_core::limits::size::LLM_MEDIA_REQUEST_MAX;
use tatarus_core::{
    BackendName, Jti, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, TaintFlags, TaintView, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::random::random_array;
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, RandomError, RootKeyClass, SignatureAlgorithm,
    SigningKey, sha256,
};
use tatarus_exchange_proof::{
    ExchangeRequest as ProofExchangeRequest, ProofError, ReplayStore, verify_and_consume,
};
use tatarus_net::{IdentitySource, PeerIdentity};
use tatarus_registry::StateIsolation;
use tatarus_token::{
    ActorChain, ActorProof, CalleeKind, Caller as CoreCaller, Commit, Committed, Confirmation,
    DelegationClaims, ExchangeError, ExchangeRequest as CoreExchangeRequest, Intent, IntentField,
    Limit, Lineage, MAX_CLOCK_SKEW, MAX_PINNED_KEYS, MAX_TARGETS, MintEntry,
    MintError as CoreMintError, MintInputs, MintPorts, Reservation, Scope, Snapshot, Spend,
    Standing, Stored, Target as CoreTarget, Total, TotalKey, TotalsRead, TreeError, TreeRecord,
    TreeSpec, Unavailable, Version, WorkingKey, mint as core_mint, sign as core_sign,
};
use tatarus_trust::{
    CertificateError, CertificateRequest, TrustRoots, WorkingKeyClass, issue_key_certificate,
    verify_key_certificate,
};
use tatarus_wal::reconcile::Attested;
use tatarus_wal::server::MAX_STATEMENT_SKEW;
use tatarus_wal::statement::{DispatchIntent, MintKind, MintRecord, Scopes};

use crate::claims::{ResourceVerifyError, verify_token_cryptography_and_profile};
use crate::entry_file::{MinimalAgentEntry, SignedEntryCatalog};

const MIN_TOKEN_LIFETIME: Duration = Duration::from_secs(1);

/// The least time that must be left before a call's deadline for a token to be minted for
/// the call. Such a token expires no later than the deadline. A token's expiry is in whole
/// seconds, rounded down, and a token is minted to live at least a second, so two seconds is
/// the least that always leaves one (`MIN_REQUESTED_LIFETIME` in `tatarus-token`).
const MIN_TIME_BEFORE_CALL_DEADLINE: Duration = Duration::from_secs(2);

/// How long a superseded working key's certificate stays published: the longest life of a token
/// it signed, and the clock skew verifiers allow.
pub const SUPERSEDED_KEY_GRACE: Duration = Duration::from_secs(
    TOKEN_MAX_TTL
        .as_secs()
        .saturating_add(MAX_CLOCK_SKEW.as_secs()),
);

/// The longest an intent's call deadline may be after the time the intent was written.
///
/// One hour is the ceiling a dispatch recorder may be configured with
/// (`MAX_CALL_WINDOW_CEILING` in `tatarus-dispatch-record`), so an intent with a longer window
/// is not one an enforcement point writes. If that ceiling is ever raised and this is not,
/// the Token Service refuses the longer intents, and nothing is minted for their calls.
///
/// It is also how long an intent stays on record after its call deadline: see
/// [`TokenService::register_durable_intent`].
pub const MAX_INTENT_CALL_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The most dispatch intents the service keeps on record at once (proposed).
///
/// An intent is on record from the moment it is read until one call window after its call
/// deadline, so at most two hours and one minute, and as long again from the last time
/// another record was offered for its operation. The service refuses a new one at this
/// count, and nothing is minted for its call, until the oldest have aged out. A deployment
/// may keep fewer ([`TokenService::set_intent_capacity`]), never more.
pub const MAX_INTENTS_ON_RECORD: usize = 262_144;

/// The revocation selectors checked at mint and renewal (`REV-012..023`), and the authenticated
/// IdP session cutoff (`RMP-033`, `V23`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationSelector {
    /// `REV-015`: Revoke one delegation tree by `txn`.
    Txn(Txn),
    /// `REV-016`: Revoke every instance of a workload by `SpiffeId`.
    Workload(SpiffeId),
    /// `REV-017`: Revoke one pod replica by `PodUid`.
    PodInstance(PodUid),
    /// `REV-018`: Revoke a user or scheduled subject permanently until two-person lift (`REV-059`).
    Subject(Subject),
    /// `RMP-033` / `V23`: Session-ending IdP event invalidating trees whose `session_started_at <= cutoff`
    /// (and refusing fail-closed if a user tree lacks `session_started_at`).
    SessionCutoff {
        /// Originating user subject.
        sub: Subject,
        /// Authenticated session-end cutoff timestamp.
        cutoff: UnixMillis,
    },
    /// `REV-019`: Revoke an entire backend.
    Backend(BackendName),
    /// `REV-019`: Revoke a single tool on a backend.
    Tool {
        /// Backend name.
        backend: BackendName,
        /// Tool name.
        tool: ToolName,
    },
    /// `REV-020`, `REV-021`: Kill an entire tenant namespace (blocks both actors and audiences in it).
    TenantNamespace(Namespace),
    /// `REV-022`, `REV-023`: Revoke a logical agent label inside a shared runtime (recorded as advisory).
    AdvisoryAgentLabel(String),
}

/// Active in-memory revocation set consulted synchronously before every mint and renewal (`REV-012`, `REV-013`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationSet {
    txns: BTreeSet<Txn>,
    workloads: BTreeSet<SpiffeId>,
    pods: BTreeSet<PodUid>,
    subjects: BTreeSet<Subject>,
    session_cutoffs: BTreeMap<Subject, UnixMillis>,
    backends: BTreeSet<BackendName>,
    tools: BTreeSet<(BackendName, ToolName)>,
    namespaces: BTreeSet<Namespace>,
    advisory_labels: BTreeSet<String>,
}

impl RevocationSet {
    /// Creates an empty [`RevocationSet`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a [`RevocationSelector`] into the active set.
    pub fn insert(&mut self, selector: RevocationSelector) {
        match selector {
            RevocationSelector::Txn(t) => {
                self.txns.insert(t);
            }
            RevocationSelector::Workload(s) => {
                self.workloads.insert(s);
            }
            RevocationSelector::PodInstance(p) => {
                self.pods.insert(p);
            }
            RevocationSelector::Subject(s) => {
                self.subjects.insert(s);
            }
            RevocationSelector::SessionCutoff { sub, cutoff } => {
                self.session_cutoffs
                    .entry(sub)
                    .and_modify(|cur| {
                        if cutoff > *cur {
                            *cur = cutoff;
                        }
                    })
                    .or_insert(cutoff);
            }
            RevocationSelector::Backend(b) => {
                self.backends.insert(b);
            }
            RevocationSelector::Tool { backend, tool } => {
                self.tools.insert((backend, tool));
            }
            RevocationSelector::TenantNamespace(ns) => {
                self.namespaces.insert(ns);
            }
            RevocationSelector::AdvisoryAgentLabel(lbl) => {
                self.advisory_labels.insert(lbl);
            }
        }
    }

    fn check_transport_peer(&self, peer: &PeerIdentity, pod: &PodUid) -> Result<(), MintError> {
        let namespace = peer
            .spiffe_id()
            .namespace()
            .ok_or(MintError::InvalidParameter(
                "authenticated peer has no platform namespace",
            ))?;
        let kind = if self.workloads.contains(peer.spiffe_id()) {
            "spiffe_id"
        } else if self.pods.contains(pod) {
            "pod_uid"
        } else if self.namespaces.contains(&namespace) {
            "tenant_namespace"
        } else {
            return Ok(());
        };
        Err(MintError::Revoked {
            kind,
            advisory: false,
        })
    }

    /// Refuses a workload that is revoked itself or whose tenant namespace is.
    fn check_workload(&self, workload: &SpiffeId) -> Result<(), MintError> {
        let kind = if self.workloads.contains(workload) {
            "spiffe_id"
        } else if workload
            .namespace()
            .is_some_and(|namespace| self.namespaces.contains(&namespace))
        {
            "tenant_namespace"
        } else {
            return Ok(());
        };
        Err(MintError::Revoked {
            kind,
            advisory: false,
        })
    }

    /// Refuses a token whose actor chain names a revoked workload or tenant (`REV-016`,
    /// `REV-020`). A delegation is only as good as every workload that passed it on, so the
    /// earlier actors are checked as well as the caller.
    fn check_actor_chain(&self, chain: Option<&ActorChain>) -> Result<(), MintError> {
        chain
            .into_iter()
            .flat_map(ActorChain::actors)
            .try_for_each(|actor| self.check_workload(actor))
    }

    fn check(&self, q: &RevocationQuery<'_>) -> Result<(), MintError> {
        if self.txns.contains(q.txn) {
            return Err(MintError::Revoked {
                kind: "txn",
                advisory: false,
            });
        }
        if self.subjects.contains(q.sub) {
            return Err(MintError::Revoked {
                kind: "sub",
                advisory: false,
            });
        }
        if let Some(&cutoff) = self.session_cutoffs.get(q.sub) {
            match q.session_started_at {
                Some(started) if started > cutoff => {}
                _ => {
                    return Err(MintError::Revoked {
                        kind: "idp_session_cutoff",
                        advisory: false,
                    });
                }
            }
        }
        if self.workloads.contains(q.actor_spiffe) || self.workloads.contains(q.target_spiffe) {
            return Err(MintError::Revoked {
                kind: "spiffe_id",
                advisory: false,
            });
        }
        if self.pods.contains(q.actor_pod) {
            return Err(MintError::Revoked {
                kind: "pod_uid",
                advisory: false,
            });
        }
        if self.backends.contains(q.target_backend) {
            return Err(MintError::Revoked {
                kind: "backend",
                advisory: false,
            });
        }
        // A token names its backend and scope, not a tool, so one minted without a tool is good
        // for every tool of the backend. While any tool of the backend is revoked, a request
        // that names no tool is refused with the revoked one (`REV-019`).
        let tool_revoked = match q.target_tool {
            Some(tool) => self
                .tools
                .contains(&(q.target_backend.clone(), tool.clone())),
            None => self
                .tools
                .iter()
                .any(|(backend, _)| backend == q.target_backend),
        };
        if tool_revoked {
            return Err(MintError::Revoked {
                kind: "tool",
                advisory: false,
            });
        }
        if self.namespaces.contains(q.actor_ns) || self.namespaces.contains(q.target_ns) {
            return Err(MintError::Revoked {
                kind: "tenant_namespace",
                advisory: false,
            });
        }
        if let Some(lbl) = q.advisory_label
            && self.advisory_labels.contains(lbl)
        {
            return Err(MintError::Revoked {
                kind: "agent_label",
                advisory: true,
            });
        }
        Ok(())
    }
}

struct RevocationQuery<'a> {
    txn: &'a Txn,
    sub: &'a Subject,
    session_started_at: Option<UnixMillis>,
    actor_spiffe: &'a SpiffeId,
    actor_ns: &'a Namespace,
    actor_pod: &'a PodUid,
    target_backend: &'a BackendName,
    target_spiffe: &'a SpiffeId,
    target_ns: &'a Namespace,
    target_tool: Option<&'a ToolName>,
    advisory_label: Option<&'a str>,
}

/// Durable delegation-tree (`txn`) metadata maintained alongside [`tatarus_token::TreeRecord`] (`RMP-031`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnRecord {
    /// Root delegation tree ID (`del-<uuid>`).
    pub txn: Txn,
    /// Originating human handle or scheduled workload SPIFFE ID (`sub`).
    pub sub: Subject,
    /// Originating OAuth `client_id`.
    pub client_id: BackendName,
    /// Optional IdP session start time (`None` for 2-legged scheduled service roots).
    pub session_started_at: Option<UnixMillis>,
    /// Declared [`StateIsolation`] of the root/participating agents (`RMP-031`).
    pub state_isolation: StateIsolation,
    /// Whether High-Assurance Mode is active for this tree (`RMP-031`).
    pub high_assurance: bool,
    /// Optional logical agent label inside a shared runtime (`REV-022`).
    pub advisory_label: Option<String>,
    /// Timestamp when the tree started.
    pub started_at: UnixMillis,
    /// Timestamp when the tree expires (`<= started_at + 8h`).
    pub expires_at: UnixMillis,
    /// Most recent verified direct/SVID actor proof timestamp.
    pub last_actor_pop_at: UnixMillis,
    /// Initial agentic hop budget of the tree.
    pub initial_hops: u8,
    /// Total tokens minted across this delegation tree (`<= CALLS_PER_TREE`).
    pub calls_minted: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IssuedTokenMeta {
    actor_spiffe: SpiffeId,
    target_backend: BackendName,
    target_tool: Option<ToolName>,
    forwarder: Option<(SpiffeId, PodUid)>,
    operation_binding: Option<(OperationId, Sha256Digest)>,
    window_anchor: UnixMillis,
    /// Whether the token was renewed. A renewal replaces its token, so it happens once.
    renewed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PodBindingState {
    PerTxn(Txn),
    SingleUser(Subject),
}

type PodBinding = ((SpiffeId, PodUid), PodBindingState);

/// Request from an edge initiator to start a new delegation tree and mint its first token (`RMP-031`).
#[derive(Debug, Clone)]
pub struct RootMintRequest {
    /// Verified mTLS SPIFFE ID of the edge initiator submitting the request.
    pub edge_caller: SpiffeId,
    /// OAuth `client_id` (`RMP-020`, parsed into a canonical [`BackendName`]).
    pub client_id: String,
    /// Originating `sub` (opaque `usr_...` handle from [`TokenService::derive_user_handle`] or scheduled `SpiffeId`).
    pub sub: Subject,
    /// Originating IdP session start timestamp (required for interactive user flows under `V23`).
    pub session_started_at: Option<UnixMillis>,
    /// When the session the edge verified ends: the earliest of the edge access token's expiry,
    /// the federation ceiling and the identity provider's session end. Required for a user's
    /// tree, which never outlives it (`RMP-033`); a scheduled service's tree may leave it out.
    pub session_ends_at: Option<UnixMillis>,
    /// First agent workload receiving the root delegation.
    pub entry_agent: BackendName,
    /// Verified pod UID of the first agent instance (`RMP-029`).
    pub agent_pod_uid: PodUid,
    /// Sender-constrained confirmation thumbprint for the first agent (`RMP-029`).
    pub agent_cnf: Confirmation,
    /// Target backend or A2A agent for the initial token.
    pub target_backend: BackendName,
    /// Optional target tool (checked against tool-level revocations and preserved across renewals).
    pub target_tool: Option<ToolName>,
    /// Requested scopes for `target_backend`.
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Requested hop budget (`None` -> `HOPS_DEFAULT`, checked against `HOPS_CEILING` and agent `max_hops`).
    pub requested_hops: Option<u8>,
    /// Requested tree lifetime (`None` -> `TREE_DEFAULT_TTL`, `<= TREE_MAX_TTL`).
    pub requested_tree_ttl: Option<Duration>,
    /// Enable High-Assurance Mode on this tree (`RMP-031`).
    pub high_assurance: bool,
    /// Optional logical agent label (`REV-022`).
    pub advisory_label: Option<String>,
    /// Leave `None`. A root mint that names the operation of a high-impact call is refused
    /// with [`CoreMintError::NoIntent`]: a dispatch intent names its tree, and this mint is
    /// what opens the tree, so no intent can be on record for the call. The token of a
    /// high-impact call comes from [`TokenService::exchange`], which is held to the call's
    /// intent.
    pub operation_binding: Option<(OperationId, Sha256Digest)>,
}

/// Request-bound SVID proof bundle verified via [`tatarus_exchange_proof::verify_and_consume`] (`ADR 0006`).
#[derive(Debug, Clone)]
pub struct ForwardedProof {
    /// DER X.509-SVID chain of the upstream acting agent.
    pub chain: Vec<CertificateDer<'static>>,
    /// Compact `dpop+jwt` proof signed by the acting agent's P-256 SVID key.
    pub compact_proof: String,
    /// Outbound HTTP method bound in the proof (`htm`).
    pub method: Method,
    /// The body the gateway sends, hashed in the proof (`body_hash`). The acting agent signs
    /// these bytes, so it must know them before the gateway sends them. For an MCP target
    /// they are the canonical bytes of the request as the gateway rebuilds it (`tatarus-mcp`
    /// `forward_tools_call`), and the agent must sign one `tools/call`. The tool it calls, not
    /// the gateway, is the exchange's tool. An operation's request digest is the SHA-256 of
    /// these bytes (`T-015`).
    pub body: Vec<u8>,
}

/// Authentication context delivered by the service's trusted TLS adapter.
#[derive(Debug, Clone)]
pub enum ExchangeCaller {
    /// The actor is the verified peer on the request connection (`ActorProof::AgentProven`).
    Direct(PeerIdentity),
    /// A registered forwarding gateway vouches for the actor within the 15-minute window
    /// while binding the child `cnf` to its own egress certificate (`ActorProof::EndpointVouched`, `ADR 0006`).
    Gateway {
        /// Current mTLS peer of the forwarding gateway whose egress certificate binds the child.
        peer: PeerIdentity,
        /// Upstream actor identity verified by the gateway.
        actor: PeerIdentity,
    },
    /// A registered forwarding gateway presents a request-bound, replay-protected actor SVID proof
    /// while binding the child `cnf` to its own egress certificate (`ActorProof::AgentProven`, `ADR 0006`).
    /// The exchange is held to the request the actor signed (`T-015`). It names the tool of a
    /// signed MCP `tools/call`. For any other request it names no tool, or, for an operation,
    /// the tool of the operation's attested intent. It asks for one scope, and an operation's
    /// digest is the digest of the signed bytes. See [`TokenService::exchange_with_proof`].
    GatewayWithProof {
        /// Current mTLS peer of the forwarding gateway whose egress certificate binds the child.
        peer: PeerIdentity,
        /// Upstream actor workload & pod identity proved by `proof`.
        actor: PeerIdentity,
        /// Request-bound SVID proof verified against [`tatarus_exchange_proof`].
        proof: ForwardedProof,
    },
}

fn peer_pod(peer: &PeerIdentity, now: UnixMillis) -> Result<&PodUid, MintError> {
    if now < peer.not_before() || peer.is_expired_at(now) {
        return Err(MintError::InvalidParameter(
            "peer certificate is outside its validity period",
        ));
    }
    peer.pod_uid().ok_or(MintError::InvalidParameter(
        "peer certificate must identify its pod",
    ))
}

/// RFC 8693 Token Exchange request from an acting agent to call a downstream backend or agent (`RMP-031`, `RMP-045`).
#[derive(Debug, Clone)]
pub struct ExchangeRequest {
    /// Subject token (`urn:ietf:params:oauth:token-type:access_token`) held by the calling agent.
    pub subject_token: String,
    /// Identity established on the exchange request connection.
    pub caller: ExchangeCaller,
    /// Target downstream backend or A2A agent (`resource` / `audience`).
    pub target_backend: BackendName,
    /// Optional target tool name (preserved across renewals for tool-level revocation checks).
    /// An exchange that names an operation names the tool of the operation's dispatch intent.
    /// A forwarded high-assurance exchange ([`ExchangeCaller::GatewayWithProof`]) names the
    /// tool of the MCP `tools/call` the actor signed. When the actor signed any other request,
    /// it names a tool only together with an operation, and then the tool of the operation's
    /// intent: the enforcement point's word, recorded in its attested intent, and not
    /// something the agent signed (`T-015`).
    pub target_tool: Option<ToolName>,
    /// Requested attenuated scopes (`<=` approved agent grant for `target_backend`). A
    /// forwarded high-assurance exchange asks for exactly one (`T-015`).
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Optional `(OperationId, request_digest)` for high-impact calls. The exchange is then
    /// held to the dispatch intent on record for the operation, and mints its one token
    /// ([`TokenService::register_durable_intent`]). On a forwarded high-assurance exchange
    /// the digest must be the SHA-256 of the signed body, [`ForwardedProof::body`] (`T-015`).
    pub operation_binding: Option<(OperationId, Sha256Digest)>,
}

/// Token renewal request within a tree's 15-minute [`RENEWAL_WINDOW`] (`RMP-031`).
#[derive(Debug, Clone)]
pub struct RenewalRequest {
    /// Original compact access token. Its signature, issuer, and lifetime are verified on every renewal.
    pub current_token: String,
    /// Target backend name corresponding to the signed token audience.
    pub target_backend: BackendName,
    /// Verified mTLS peer on the renewal request connection.
    pub caller: PeerIdentity,
}

/// Output of a successful mint, exchange, or renewal: the compact JWS plus its [`MintRecord`] for the Receipt WAL.
#[derive(Debug, Clone)]
pub struct MintedToken {
    /// Compact JWS (`typ: "at+jwt"`, `alg: "ES256"`).
    pub compact_jws: String,
    /// Parsed claims inside `compact_jws` ([`tatarus_token::DelegationClaims`]).
    pub claims: DelegationClaims,
    /// Ready-to-persist [`MintRecord`] for the Receipt WAL (`OBS-007`, `OBS-048`, `OBS-076`).
    pub mint_record: MintRecord,
}

/// Errors returned by [`TokenService`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// Caller is not an authorized edge initiator for `mint_root`.
    #[error("caller `{0}` is not an authorized edge initiator")]
    UnauthorizedEdgeInitiator(SpiffeId),
    /// Unknown or unregistered agent or backend (`RMP-045` registration-spoofing).
    #[error("unregistered workload or target `{0}`")]
    UnregisteredEntry(String),
    /// Subject token failed cryptographic or OAuth 2.1 validation (`RMP-030`, `RMP-045`).
    #[error("subject token verification failed: {0}")]
    InvalidSubjectToken(#[from] ResourceVerifyError),
    /// Confused-deputy / audience-substitution blocked (`RMP-045`).
    #[error(
        "confused-deputy blocked: caller `{caller}` may not exchange token addressed to `{token_aud}`"
    )]
    ConfusedDeputy {
        /// Calling workload.
        caller: SpiffeId,
        /// `aud` inside the presented subject token.
        token_aud: ResourceUri,
    },
    /// Non-agentic backend attempted to initiate a downstream delegation (`DEL-080`).
    #[error("non-agentic workload `{0}` is forbidden from exchanging downstream tokens")]
    NonAgenticCaller(SpiffeId),
    /// Requested scopes are empty, exceed `MAX_SCOPE_NAMES`, or are not granted to the agent for `target_backend`.
    #[error("requested scopes are not granted to `{agent}` for target `{target}`")]
    UnauthorizedScopes {
        /// Requesting agent.
        agent: BackendName,
        /// Target backend.
        target: BackendName,
    },
    /// Hop budget exhausted (`hops_left == 0` when calling an agentic target) or requested hops exceed ceiling (`RMP-031`, `RMP-045`).
    #[error("delegation hop budget exhausted or exceeds ceiling")]
    HopBudgetExhausted,
    /// The tree has ended or would end within a second, its call budget
    /// (`CALLS_PER_TREE = 200`) is used up, or the token presented has less than a second left.
    #[error("delegation tree or presented token expired, or call budget exhausted")]
    TreeExpiredOrExhausted,
    /// Renewal requested outside the 15-minute [`RENEWAL_WINDOW`] without fresh actor PoP (`RMP-031`).
    #[error("15-minute renewal window expired; fresh actor proof-of-possession required")]
    RenewalWindowExpired,
    /// The presented token was already renewed. Its successor is the token to renew (`RMP-031`).
    #[error("token was already renewed; renew its successor")]
    TokenAlreadyRenewed,
    /// A token minted for one operation, or carrying an approval, is not renewed: one operation
    /// has one token. The caller exchanges again under a new operation.
    #[error("a token bound to one operation or approval is not renewed")]
    OperationBoundTokenNotRenewable,
    /// The entry agent's grants reach more targets than one tree may name ([`MAX_TARGETS`]).
    #[error("entry agent `{0}` reaches more targets than one delegation tree may name")]
    TooManyReachableTargets(BackendName),
    /// High-Assurance Mode (`high_assurance = true`) requires fresh actor proof-of-possession on every hop and renewal (`RMP-031`).
    #[error("high-assurance mode requires fresh cryptographic actor proof-of-possession")]
    HighAssuranceRequiresFreshPop,
    /// Forwarded SVID exchange proof failed verification or replay check (`ADR 0006`).
    #[error("forwarded actor SVID exchange proof failed: {0}")]
    InvalidActorProof(String),
    /// The acting agent signed an MCP request for a forwarded high-assurance exchange, but not
    /// one `tools/call` in the canonical form the gateway sends (`ADR 0006`, `T-015`). A token
    /// names no method, so a token minted on another MCP method, such as `tools/list`, would
    /// serve every `tools/call` its scope covers. Nothing is minted on one.
    #[error(
        "the MCP request the acting agent signed is not one tools/call in the form the gateway sends"
    )]
    SignedRequestNotToolCall,
    /// A forwarded high-assurance exchange names no tool, or another tool than the one in the
    /// `tools/call` the acting agent signed (`ADR 0006`, `T-015`). The gateway does not choose it.
    #[error("the exchange must name `{signed}`, the tool the acting agent signed")]
    ToolNotSigned {
        /// The tool the agent signed.
        signed: ToolName,
    },
    /// A forwarded high-assurance exchange names a tool but no operation, and the request the
    /// acting agent signed is not an MCP request, so it names none (`ADR 0006`, `T-015`). The
    /// gateway does not choose one. With an operation, the tool is the one the operation's
    /// attested dispatch intent names.
    #[error(
        "the exchange names a tool but no operation, and the request the acting agent signed names none"
    )]
    SignedRequestNamesNoTool,
    /// A forwarded high-assurance exchange asks for more than one scope. The agent signed one
    /// request, and one request is granted at most one scope (`T-015`). An MCP tool is in
    /// exactly one scope of its backend.
    #[error("the exchange asks for more than the one scope a signed request needs")]
    ScopesBeyondSignedCall,
    /// A forwarded high-assurance exchange names an operation with a request digest that is not
    /// the SHA-256 of the request the acting agent signed (`ADR 0006`, `T-015`).
    #[error(
        "the request digest for operation `{0}` is not the digest of the request the acting agent signed"
    )]
    RequestDigestNotSigned(OperationId),
    /// State isolation violation (`PerTxnPod` pod reused across `txn`s, or `SingleUser` pod reused across `sub`s — `RMP-031`, `RMP-045`).
    #[error("state isolation `{isolation:?}` violated on pod `{pod_uid}`")]
    StateIsolationViolation {
        /// Declared state isolation of the workload.
        isolation: StateIsolation,
        /// Pod instance UID where cross-tree or cross-user reuse was attempted.
        pod_uid: PodUid,
    },
    /// Target, actor, pod, tree, user, session, or tenant is on the active [`RevocationSet`] (`REV-012..023`, `RMP-033`).
    #[error("mint/renewal refused by active revocation ({kind}, advisory={advisory})")]
    Revoked {
        /// Revocation selector class that matched.
        kind: &'static str,
        /// `true` iff matched an advisory logical agent label (`REV-023`).
        advisory: bool,
    },
    /// Transactional [`tatarus_token::mint`] core refusal or dependency outage.
    #[error("transactional mint core error: {0}")]
    CoreMint(CoreMintError),
    /// Two dispatch intent records were read for an operation. An enforcement point writes
    /// one intent for a call, so from the second on every record offered for the operation
    /// is refused, the first too, and none is given to a mint for it.
    #[error("two dispatch intent records were read for operation `{0}`")]
    ConflictingIntent(OperationId),
    /// A dispatch intent's call deadline is not after its own time or is more than
    /// [`MAX_INTENT_CALL_WINDOW`] after it, or its time is further ahead of this service's
    /// clock than a Receipt WAL replica allows. No enforcement point writes such an intent.
    /// When a record is already held for the operation, the answer is
    /// [`MintError::ConflictingIntent`] instead.
    #[error(
        "the dispatch intent for operation `{0}` has a call window no enforcement point writes"
    )]
    IntentOutsideCallWindow(OperationId),
    /// The service has as many dispatch intents on record as it keeps
    /// ([`TokenService::set_intent_capacity`]) and takes no more until the oldest have aged
    /// out. The intent was not taken and is not remembered: its reader offers it again, and
    /// nothing is minted for its call until it is taken.
    #[error("the dispatch intent for operation `{0}` was not taken: too many are on record")]
    TooManyIntents(OperationId),
    /// A token was already minted for the operation. One operation has one token, whether
    /// or not the first reached its caller: a new attempt at the call is a new operation,
    /// with a dispatch intent of its own.
    #[error("a token was already minted for operation `{0}`")]
    OperationAlreadyMinted(OperationId),
    /// Invalid `client_id` or tree TTL parameter.
    #[error("invalid mint request parameter: {0}")]
    InvalidParameter(&'static str),
    /// Key Manager or certificate error.
    #[error("key manager / working certificate error: {0}")]
    KeyManagement(String),
    /// CSPRNG failure.
    #[error("CSPRNG failure: {0}")]
    Random(#[from] RandomError),
}

/// A dispatch intent as it is offered to the store: what a mint is held to, and what decides
/// whether the store takes it.
struct OfferedIntent {
    intent: Intent,
    /// The Registry entry the call is for.
    backend: BackendName,
    /// The tool the call is for.
    tool: ToolName,
    /// The digest of the record that carried the intent. Two intents are the same intent
    /// when they are the same record, as they are for a Receipt WAL replica.
    record: Sha256Digest,
    /// When the record says it was written.
    written_at: UnixMillis,
}

/// The first dispatch intent the service read for an operation.
struct HeldIntent {
    /// What a mint for the operation is checked against.
    intent: Intent,
    /// The Registry entry the call is for. The exchange names the same one.
    backend: BackendName,
    /// The tool the call is for. The exchange names the same one, so the tool checked
    /// against the revocation list is the tool the enforcement point decided on.
    tool: ToolName,
    /// The digest of the record that carried it.
    record: Sha256Digest,
    /// Whether another record was read for the operation. An enforcement point writes one
    /// intent for a call, so once two have been read neither is given to a mint.
    contradicted: bool,
    /// Whether a token was minted for the operation. One operation has one token.
    minted: bool,
    /// When the intent goes off the record.
    forgotten_at: UnixMillis,
}

/// Until when an operation is kept on record once a second record has been read for it at
/// `now`: the allowed clock skew and two call windows.
///
/// A record an enforcement point could have written by `now` carries a time no later than
/// `now` plus [`MAX_STATEMENT_SKEW`] and a call deadline at most [`MAX_INTENT_CALL_WINDOW`]
/// after that, and would itself stay on record one call window past its deadline.
fn contradiction_kept_until(now: UnixMillis) -> UnixMillis {
    now.plus(MAX_STATEMENT_SKEW)
        .plus(MAX_INTENT_CALL_WINDOW)
        .plus(MAX_INTENT_CALL_WINDOW)
}

#[derive(Default)]
struct TransactionalStore {
    trees: BTreeMap<Txn, (TreeRecord, Version, TxnRecord)>,
    lineages: BTreeMap<Jti, (Lineage, IssuedTokenMeta)>,
    /// The tokens of each tree, so that their lineage records go when the tree does.
    tokens: BTreeMap<Txn, Vec<Jti>>,
    /// The trees by the time they end, so that the ended ones are found without reading every
    /// tree.
    ends: BTreeSet<(UnixMillis, Txn)>,
    intents: BTreeMap<OperationId, HeldIntent>,
    /// The intents by the time they go off the record, so that those are found without
    /// reading every intent.
    intents_forgotten_at: BTreeSet<(UnixMillis, OperationId)>,
    totals: BTreeMap<TotalKey, (Vec<Reservation>, Version)>,
    reserved_ops: BTreeSet<OperationId>,
}

impl TransactionalStore {
    /// Stores a new tree with the lineage record of its root token.
    fn open_tree(
        &mut self,
        tree: TreeRecord,
        record: TxnRecord,
        root: Jti,
        lineage: Lineage,
        meta: IssuedTokenMeta,
    ) {
        let txn = record.txn.clone();
        self.ends.insert((record.expires_at, txn.clone()));
        self.tokens.insert(txn.clone(), vec![root.clone()]);
        self.trees.insert(txn, (tree, Version(1), record));
        self.lineages.insert(root, (lineage, meta));
    }

    /// Stores the lineage record of a token minted in `txn`.
    fn add_token(&mut self, txn: &Txn, jti: Jti, lineage: Lineage, meta: IssuedTokenMeta) {
        self.tokens
            .entry(txn.clone())
            .or_default()
            .push(jti.clone());
        self.lineages.insert(jti, (lineage, meta));
    }

    /// Takes `offered` for its operation, after dropping every intent that is due to go off
    /// the record. At most `capacity` are on record.
    ///
    /// The questions are asked in this order, and the first that applies is the answer:
    ///
    /// 1. **Is a record held for the operation?** Another record contradicts it, whatever
    ///    the other record says and whether or not it could have been taken alone: the
    ///    operation is marked, and from then on every record offered for it is refused, the
    ///    first one too.
    /// 2. **Could an enforcement point have written it?** A call deadline that is not after
    ///    the record's own time, or more than [`MAX_INTENT_CALL_WINDOW`] after it, or a time
    ///    further ahead of `now` than a Receipt WAL replica allows, is refused.
    /// 3. **Is there still something to keep it for?** An intent is on record until one call
    ///    window past its call deadline. One first read later than that is not kept.
    /// 4. **Is there room?**
    ///
    /// **Why an intent is kept past its deadline.** So that another intent for the operation
    /// written before that deadline is refused whenever it is read: such an intent's own
    /// deadline is at most one call window later, so by the time the first is dropped the
    /// other has expired. A mint is refused once its intent's deadline has passed, so nothing
    /// can be minted against an intent that is on record only for this.
    ///
    /// **Why a contradicted operation is kept longer.** A record that was refused once must
    /// not be taken later. One that an enforcement point could have written by now has a
    /// deadline at most a call window and the allowed skew ahead, and would itself stay on
    /// record a call window past that. The operation is kept that long from the moment the
    /// other record is read ([`contradiction_kept_until`]), so the refused record has aged
    /// out before the operation has.
    fn hold_intent(
        &mut self,
        offered: OfferedIntent,
        now: UnixMillis,
        capacity: usize,
    ) -> Result<IntentRegistration, IntentRefused> {
        while self
            .intents_forgotten_at
            .first()
            .is_some_and(|(forgotten_at, _)| *forgotten_at <= now)
        {
            if let Some((_, operation)) = self.intents_forgotten_at.pop_first() {
                self.intents.remove(&operation);
            }
        }
        let OfferedIntent {
            intent,
            backend,
            tool,
            record,
            written_at,
        } = offered;
        let expired = intent.call_deadline <= now;
        if let Some(held) = self.intents.get_mut(&intent.operation) {
            if held.record != record {
                held.contradicted = true;
                let keep_until = contradiction_kept_until(now);
                if keep_until > held.forgotten_at {
                    self.intents_forgotten_at
                        .remove(&(held.forgotten_at, intent.operation.clone()));
                    self.intents_forgotten_at
                        .insert((keep_until, intent.operation.clone()));
                    held.forgotten_at = keep_until;
                }
            }
            return if held.contradicted {
                Err(IntentRefused::Conflicting)
            } else if expired {
                Ok(IntentRegistration::Expired)
            } else {
                Ok(IntentRegistration::AlreadyHeld)
            };
        }
        let no_such_window = intent.call_deadline <= written_at
            || intent.call_deadline > written_at.plus(MAX_INTENT_CALL_WINDOW)
            || written_at > now.plus(MAX_STATEMENT_SKEW);
        if no_such_window {
            return Err(IntentRefused::OutsideCallWindow);
        }
        let forgotten_at = intent.call_deadline.plus(MAX_INTENT_CALL_WINDOW);
        if forgotten_at <= now {
            return Ok(IntentRegistration::Expired);
        }
        if self.intents.len() >= capacity {
            return Err(IntentRefused::Full);
        }
        self.intents_forgotten_at
            .insert((forgotten_at, intent.operation.clone()));
        self.intents.insert(
            intent.operation.clone(),
            HeldIntent {
                intent,
                backend,
                tool,
                record,
                contradicted: false,
                minted: false,
                forgotten_at,
            },
        );
        Ok(if expired {
            IntentRegistration::Expired
        } else {
            IntentRegistration::Stored
        })
    }

    /// The intent a mint for `operation` is checked against: the one on record, unless a
    /// second record was read for the operation. "When two different ones are written for
    /// `operation`, the reader gives neither" ([`MintPorts::read_intent`]).
    fn intent_for(&self, operation: &OperationId) -> Option<&HeldIntent> {
        self.intents
            .get(operation)
            .filter(|held| !held.contradicted)
    }

    /// Drops every tree that has ended by `now`, with the lineage records of its tokens, and
    /// says how many trees went.
    ///
    /// A tree's end is fixed when it is opened and no token outlives it, so nothing can be
    /// minted from what is dropped: a parent whose tree is gone is refused as one whose tree
    /// has ended is. Each tree mints at most [`CALLS_PER_TREE`] tokens, so the records held are
    /// bounded by the trees that are live.
    ///
    /// Reservations against cumulative limits are kept, with the operations that made them:
    /// their windows outlast a tree, and an operation that reserved once must not reserve again.
    fn drop_ended_trees(&mut self, now: UnixMillis) -> usize {
        let mut dropped = 0_usize;
        while self
            .ends
            .first()
            .is_some_and(|(ends_at, _)| *ends_at <= now)
        {
            let Some((_, txn)) = self.ends.pop_first() else {
                break;
            };
            self.trees.remove(&txn);
            for jti in self.tokens.remove(&txn).unwrap_or_default() {
                self.lineages.remove(&jti);
            }
            dropped = dropped.saturating_add(1);
        }
        dropped
    }
}

struct ActiveMintSession<'a> {
    store: &'a mut TransactionalStore,
    service_spiffe: &'a SpiffeId,
    pending_meta: IssuedTokenMeta,
    merged_isolation: StateIsolation,
    direct_actor_pop_at: Option<UnixMillis>,
    recorded: Option<MintRecord>,
}

impl MintPorts for ActiveMintSession<'_> {
    fn read_intent(&mut self, operation: &OperationId) -> Result<Option<Intent>, Unavailable> {
        Ok(self
            .store
            .intent_for(operation)
            .map(|held| held.intent.clone()))
    }

    fn read(&mut self, txn: &Txn, parent: &Jti) -> Result<Stored, Unavailable> {
        let Some((tree, version, _)) = self.store.trees.get(txn) else {
            return Ok(Stored::NoTree);
        };
        let Some((lineage, _)) = self.store.lineages.get(parent) else {
            return Ok(Stored::NoLineage);
        };
        Ok(Stored::Found(Snapshot {
            tree: tree.clone(),
            version: *version,
            lineage: lineage.clone(),
        }))
    }

    fn read_totals(
        &mut self,
        keys: &[TotalKey],
        since: UnixMillis,
    ) -> Result<TotalsRead, Unavailable> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let (reservations, version) = self
                .store
                .totals
                .get(key)
                .cloned()
                .unwrap_or_else(|| (Vec::new(), Version(1)));
            let live: Vec<Reservation> = reservations
                .into_iter()
                .filter(|r| r.standing != Standing::Released && r.at >= since)
                .collect();
            out.push(Total {
                key: key.clone(),
                version,
                reservations: live,
            });
        }
        Ok(TotalsRead::Serving(out))
    }

    fn fresh_jti(&mut self) -> Result<Jti, Unavailable> {
        let bytes = random_array::<16>().map_err(|_| Unavailable)?;
        Ok(Jti::from_random(bytes))
    }

    fn commit(&mut self, commit: &Commit<'_>) -> Result<Committed, Unavailable> {
        let child_jti = commit.lineage.jti().clone();
        if self.store.lineages.contains_key(&child_jti) {
            return Ok(Committed::JtiTaken);
        }
        if let Some(res) = &commit.reserve {
            if self.store.reserved_ops.contains(res.operation) {
                return Ok(Committed::OperationTaken);
            }
            for (key, expected_ver) in res.totals {
                let current_ver = self.store.totals.get(key).map_or(Version(1), |(_, v)| *v);
                if current_ver != *expected_ver {
                    return Ok(Committed::Conflict);
                }
            }
        }

        // One operation has one token. It is asked here, where the token's records are
        // stored, so that the answer and the mark below are one step.
        if let Some((operation, _)) = &self.pending_meta.operation_binding {
            match self.store.intent_for(operation) {
                Some(held) if held.minted => return Ok(Committed::OperationTaken),
                Some(_) => {}
                None => return Err(Unavailable),
            }
        }

        let txn = commit.tree.txn().clone();
        let Some((stored_tree, stored_ver, txn_rec)) = self.store.trees.get_mut(&txn) else {
            return Err(Unavailable);
        };
        if *stored_ver != commit.read {
            return Ok(Committed::Conflict);
        }

        *stored_tree = commit.tree.clone();
        *stored_ver = Version(stored_ver.0.saturating_add(1));
        txn_rec.calls_minted = txn_rec.calls_minted.saturating_add(1);
        txn_rec.state_isolation = txn_rec.state_isolation.max(self.merged_isolation);
        if let Some(pop_at) = self.direct_actor_pop_at {
            txn_rec.last_actor_pop_at = txn_rec.last_actor_pop_at.max(pop_at);
        }

        if let Some(res) = &commit.reserve {
            self.store.reserved_ops.insert(res.operation.clone());
            for (key, _) in res.totals {
                let entry = self
                    .store
                    .totals
                    .entry(key.clone())
                    .or_insert_with(|| (Vec::new(), Version(1)));
                entry.0.push(Reservation {
                    operation: res.operation.clone(),
                    amount: res.amount,
                    at: res.at,
                    standing: Standing::Reserved,
                });
                entry.1 = Version(entry.1.0.saturating_add(1));
            }
        }

        if let Some((operation, _)) = &self.pending_meta.operation_binding
            && let Some(held) = self.store.intents.get_mut(operation)
        {
            held.minted = true;
        }
        self.store.add_token(
            &txn,
            child_jti,
            commit.lineage.clone(),
            self.pending_meta.clone(),
        );
        Ok(Committed::Stored)
    }

    fn record(&mut self, entry: &MintEntry<'_>) -> Result<(), Unavailable> {
        let scope_set: BTreeSet<ScopeName> = entry.claims.scope.names().cloned().collect();
        let scopes_wal = Scopes::new(scope_set).map_err(|_| Unavailable)?;
        let (op_id, req_digest) = match &self.pending_meta.operation_binding {
            Some((op, dig)) => (Some(op.clone()), Some(*dig)),
            None => match entry.spend {
                Some(s) => (Some(s.operation.clone()), Some(s.request)),
                None => (None, None),
            },
        };
        let actor = entry.claims.act.as_ref().map_or_else(
            || self.pending_meta.actor_spiffe.clone(),
            |c| c.current().clone(),
        );
        let rec = MintRecord {
            operation_id: op_id,
            jti: entry.claims.jti.clone(),
            txn: entry.claims.txn.clone(),
            node: self.service_spiffe.clone(),
            time: entry.at,
            kind: MintKind::Exchange,
            sub: entry.claims.sub.clone(),
            actor,
            audience: entry.claims.aud.clone(),
            scope: scopes_wal,
            hops_left: entry.claims.hops_left,
            approval_h: entry.claims.approval,
            request_digest: req_digest,
        };
        self.recorded = Some(rec);
        Ok(())
    }
}

/// What became of a dispatch intent offered to [`TokenService::register_durable_intent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentRegistration {
    /// The intent is held, and a mint for its operation is checked against it.
    Stored,
    /// The same record was already held, and no other was read for its operation. A reader
    /// that reads a record twice changes nothing.
    AlreadyHeld,
    /// The call's deadline has passed, so nothing may be minted for it. A reader that starts
    /// from the beginning of the log meets these. The intent is on record until one call
    /// window past its deadline, so that a second intent for its operation is refused; one
    /// first read later than that is not kept.
    Expired,
}

/// Why [`TransactionalStore::hold_intent`] did not take an intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntentRefused {
    /// Two records were read for the operation: this one and another.
    Conflicting,
    /// The record's call window is one no enforcement point writes.
    OutsideCallWindow,
    /// As many intents are on record as the service keeps.
    Full,
}

/// How much the service holds in memory: for an operator's gauge, and to show what is dropped.
///
/// A mint record is not held: each mint hands its record to the caller in
/// [`MintedToken::mint_record`], and the Receipt WAL is where it is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreSize {
    /// Delegation trees: the live ones, and the ended ones not dropped yet.
    pub trees: usize,
    /// Lineage records, one for each token of those trees.
    pub lineages: usize,
    /// Dispatch intents on record: those of calls whose deadline has not passed, those kept
    /// for one call window after it so that a second intent for their operation is refused,
    /// and those of operations that two records were read for, which are kept longer. At
    /// most [`MAX_INTENTS_ON_RECORD`].
    pub intents: usize,
    /// Pods bound to a tree or to a user. A binding is kept for the life of the process:
    /// dropping one would let a pod that held one tree's state serve another.
    pub pod_bindings: usize,
}

/// Phase 1 Token Service (`RMP-029`, `RMP-031`, `RMP-043`, `RMP-045`, `RMP-047`).
pub struct TokenService {
    service_spiffe: SpiffeId,
    issuer_uri: ResourceUri,
    working_key: SigningKey,
    working_cert: Envelope,
    /// Certificates verifiers accept: the superseded ones still in their grace, then the active.
    published_certs: Vec<Envelope>,
    /// When each superseded certificate in `published_certs` stops being published, in order.
    superseded_until: Vec<UnixMillis>,
    catalog: SignedEntryCatalog,
    store: TransactionalStore,
    /// How many dispatch intents are kept on record at once.
    intent_capacity: usize,
    pod_isolation: BTreeMap<(SpiffeId, PodUid), PodBindingState>,
}

impl TokenService {
    /// Bootstraps a [`TokenService`] with a fresh ES256 `WorkingKeyClass::TokenSigning` key certified
    /// by `key_manager` (`RootKeyClass::Issuer`, `RMP-031`) and a verified [`SignedEntryCatalog`] (`RMP-043`).
    ///
    /// Note: [`tatarus_token`] pins `SignatureAlgorithm::Es256` for all `at+jwt` delegation tokens;
    /// passing `SignatureAlgorithm::Ed25519` returns [`MintError::KeyManagement`].
    ///
    /// # Errors
    /// Returns [`MintError`] if key generation or Key-Manager certification fails.
    pub fn new(
        service_spiffe: SpiffeId,
        issuer_uri: ResourceUri,
        alg: SignatureAlgorithm,
        key_manager: &dyn KeyManager,
        catalog: SignedEntryCatalog,
        now: UnixMillis,
    ) -> Result<Self, MintError> {
        if alg != SignatureAlgorithm::Es256 {
            return Err(MintError::KeyManagement(
                "tatarus-token pins ES256 for WorkingKeyClass::TokenSigning".to_owned(),
            ));
        }
        let working_key =
            SigningKey::generate(alg).map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let working_cert = issue_key_certificate(
            key_manager,
            RootKeyClass::Issuer,
            &service_spiffe,
            CertificateRequest {
                class: WorkingKeyClass::TokenSigning,
                key: working_key.public_key(),
                subject: service_spiffe.clone(),
                pod_uid: None,
                issued_at: now,
                not_before: now,
                not_after: now.plus(WORKING_KEY_TTL),
            },
        )
        .map_err(|e: CertificateError| MintError::KeyManagement(e.to_string()))?;

        Ok(Self {
            service_spiffe,
            issuer_uri,
            working_key,
            published_certs: vec![working_cert.clone()],
            superseded_until: Vec::new(),
            working_cert,
            catalog,
            store: TransactionalStore::default(),
            intent_capacity: MAX_INTENTS_ON_RECORD,
            pod_isolation: BTreeMap::new(),
        })
    }

    /// Rotates the active ES256 `TokenSigning` working key via `key_manager`.
    ///
    /// The superseded certificate stays published for [`SUPERSEDED_KEY_GRACE`], long enough for
    /// the tokens it signed to expire, and no longer: a rotation is also how a suspect key is
    /// replaced, and a key that verifies for the rest of its certificate's lifetime has not been
    /// replaced. [`TokenService::retire_superseded_working_keys`] ends the grace at once.
    ///
    /// # Errors
    /// Returns [`MintError`] if `alg != Es256`, if key generation or Key-Manager certification
    /// fails, or if verifiers would be handed more certificates than they pin
    /// ([`MAX_PINNED_KEYS`]). A refused rotation changes nothing.
    pub fn rotate_working_key(
        &mut self,
        alg: SignatureAlgorithm,
        key_manager: &dyn KeyManager,
        now: UnixMillis,
    ) -> Result<Envelope, MintError> {
        if alg != SignatureAlgorithm::Es256 {
            return Err(MintError::KeyManagement(
                "tatarus-token pins ES256 for WorkingKeyClass::TokenSigning".to_owned(),
            ));
        }
        self.prune_working_certificates(now);
        if self.published_certs.len() >= MAX_PINNED_KEYS {
            return Err(MintError::KeyManagement(
                "too many superseded working keys are still in their grace".to_owned(),
            ));
        }
        let next_key =
            SigningKey::generate(alg).map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let next_cert = issue_key_certificate(
            key_manager,
            RootKeyClass::Issuer,
            &self.service_spiffe,
            CertificateRequest {
                class: WorkingKeyClass::TokenSigning,
                key: next_key.public_key(),
                subject: self.service_spiffe.clone(),
                pod_uid: None,
                issued_at: now,
                not_before: now,
                not_after: now.plus(WORKING_KEY_TTL),
            },
        )
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        self.working_key = next_key;
        self.working_cert = next_cert.clone();
        self.superseded_until.push(now.plus(SUPERSEDED_KEY_GRACE));
        self.published_certs.push(next_cert.clone());
        Ok(next_cert)
    }

    /// Stops publishing superseded certificates whose grace has ended at `now`. Every exchange
    /// and renewal does this first, so a superseded key verifies nothing here after its grace.
    pub fn prune_working_certificates(&mut self, now: UnixMillis) {
        let ended = self
            .superseded_until
            .iter()
            .take_while(|until| **until <= now)
            .count();
        self.superseded_until.drain(..ended);
        self.published_certs.drain(..ended);
    }

    /// Stops publishing every superseded certificate at once, leaving only the active one.
    ///
    /// For a working key that is known or suspected to have leaked: rotate, then call this.
    /// Tokens the superseded keys signed stop verifying immediately; their holders exchange or
    /// renew again.
    pub fn retire_superseded_working_keys(&mut self) {
        let superseded = self.superseded_until.len();
        self.superseded_until.clear();
        self.published_certs.drain(..superseded);
    }

    /// Returns the currently active `WorkingKeyClass::TokenSigning` certificate envelope.
    #[must_use]
    pub const fn active_working_certificate(&self) -> &Envelope {
        &self.working_cert
    }

    /// Returns the working-key certificates verifiers accept: superseded ones still in their
    /// grace as of the last [`TokenService::prune_working_certificates`], then the active one.
    #[must_use]
    pub fn published_working_certificates(&self) -> &[Envelope] {
        &self.published_certs
    }

    /// Returns the verified [`SignedEntryCatalog`] currently loaded.
    #[must_use]
    pub const fn catalog(&self) -> &SignedEntryCatalog {
        &self.catalog
    }

    /// Atomically replaces the loaded [`SignedEntryCatalog`] only when the new catalog has a
    /// strictly higher `version` (`RMP-043` anti-rollback).
    ///
    /// # Errors
    /// Returns [`MintError::InvalidParameter`] if `next.version() <= self.catalog.version()`.
    pub fn update_catalog(&mut self, next: SignedEntryCatalog) -> Result<(), MintError> {
        if next.version() <= self.catalog.version() {
            return Err(MintError::InvalidParameter(
                "entry catalog version must strictly increase",
            ));
        }
        self.catalog = next;
        Ok(())
    }

    /// Drops every delegation tree that has ended by `now`, with the lineage records of its
    /// tokens, and says how many trees went.
    ///
    /// [`mint_root`](Self::mint_root) does this before it opens a tree, so the trees and
    /// lineage records held do not grow with the trees that have ever been opened. A pod's
    /// binding is kept ([`StoreSize::pod_bindings`]). A host with long quiet periods may also
    /// call it on a timer. Nothing can be minted from what is dropped: a tree's end is fixed
    /// when it is opened, no token outlives its tree, and a parent whose tree is gone is refused
    /// as one whose tree has ended is.
    ///
    /// `now` is taken as given. A time ahead of the real one drops trees that are still live,
    /// and their tokens are refused from then on: pass the clock the mints are given.
    pub fn drop_ended_trees(&mut self, now: UnixMillis) -> usize {
        self.store.drop_ended_trees(now)
    }

    /// Sets how many dispatch intents the service keeps on record at once, and says the
    /// count now in force: `capacity`, held to at least one and at most
    /// [`MAX_INTENTS_ON_RECORD`], which is what a new service keeps.
    ///
    /// For a deployment that gives the service less memory than the most intents would
    /// take. Nothing on record is dropped: under a lower count, new intents are refused
    /// with [`MintError::TooManyIntents`] until enough of the held ones have aged out.
    pub fn set_intent_capacity(&mut self, capacity: usize) -> usize {
        self.intent_capacity = capacity.clamp(1, MAX_INTENTS_ON_RECORD);
        self.intent_capacity
    }

    /// How much the service holds in memory.
    #[must_use]
    pub fn store_size(&self) -> StoreSize {
        StoreSize {
            trees: self.store.trees.len(),
            lineages: self.store.lineages.len(),
            intents: self.store.intents.len(),
            pod_bindings: self.pod_isolation.len(),
        }
    }

    /// Looks up a [`TxnRecord`] by [`Txn`] (`RMP-031`). A tree that ended and was dropped is not
    /// found.
    #[must_use]
    pub fn txn_record(&self, txn: &Txn) -> Option<&TxnRecord> {
        self.store.trees.get(txn).map(|(_, _, r)| r)
    }

    /// Holds a dispatch intent read from the Receipt WAL, so that a mint for its operation is
    /// checked against it.
    ///
    /// Only an [`Attested`] statement is taken. One exists only as the result of
    /// [`VerifiedRecords::from_verified`](tatarus_wal::reconcile::VerifiedRecords::from_verified):
    /// its record verified under a certified node audit key, and the workload that signed it
    /// holds a grant to write dispatch intents. So a caller cannot pass an intent that nobody
    /// signed, or a struct it filled in itself. What the value proves is what its reader
    /// proved: the reader pins the trust roots and passes the grants, and this function
    /// trusts both. Build the reader once, from the deployment's configuration, with the
    /// grants the Receipt WAL replicas hold.
    ///
    /// **What reads the intent.** An exchange that names an operation
    /// ([`ExchangeRequest::operation_binding`]) reads it before anything is minted. The
    /// exchange is refused with [`CoreMintError::NoIntent`] when none is held, and with
    /// [`CoreMintError::IntentMismatch`] when the one held is for another tree, user, caller,
    /// target or request, was not written as high-impact, or has less than two seconds left
    /// to its call deadline (`F118-1`). The target is the resource, the Registry entry and
    /// the tool: the exchange names all three as the intent does, so the tool the revocation
    /// list is asked about is the tool the enforcement point decided on. The token expires
    /// no later than the call deadline. One token is minted for an operation: a second
    /// exchange that names it is refused with [`MintError::OperationAlreadyMinted`].
    ///
    /// **What does not.** An exchange that names no operation reads no intent, and neither
    /// does `renew`, which refuses a token minted for an operation. The intent's approval
    /// digest is not read: no token minted through [`TokenService`] carries an approval. No
    /// mint through [`TokenService`] is under cumulative limits yet: its entry catalog
    /// carries none, so no running total is reserved against the intent.
    ///
    /// **Which intent is held.** The first record read for an operation. The same record
    /// again changes nothing. Any other record for the operation is refused, also one that
    /// says the same under another key, and one whose call window no enforcement point
    /// writes: an operation has one intent record, as it does on a Receipt WAL replica.
    /// Once a second record has been read, no intent is given to a mint for the operation,
    /// and every record offered for it is refused, the first too: two records were written
    /// for one call, and the service cannot tell which of them is the call's. So a workload
    /// that may write intents can stop the mint for any operation it can name. A token
    /// minted before the second record was read is not taken back. It expires within sixty
    /// seconds, and by the call deadline.
    ///
    /// **How long it is held.** For [`MAX_INTENT_CALL_WINDOW`] after its call deadline, and
    /// one first read after its deadline is put on record for the rest of that time. So an
    /// intent for the operation that was written before the first one's deadline is never
    /// held, whenever it is read. An operation that two records were read for is kept for
    /// two call windows and [`MAX_STATEMENT_SKEW`] from the last time another record was
    /// offered for it, so a record that was refused is not taken later. The one exception
    /// is a record whose own time is further ahead of `now` than a Receipt WAL replica
    /// allows: once the operation has gone off the record and that time has come, it is
    /// taken. No replica stores such a record, so no reader offers it. An intent written
    /// after the first one's deadline, and first read after the first has gone off the
    /// record, is taken as a new intent: the service does not keep every operation for
    /// ever. A Receipt WAL replica does, and refuses it, and a reader reports two intents
    /// for one operation.
    ///
    /// **When the record is full.** An intent refused with [`MintError::TooManyIntents`]
    /// leaves no trace: it was not taken and is not remembered. Its reader stops there and
    /// offers the same record again, in order, once room has returned. A reader that went
    /// on to later records would let a second record for the operation be taken as the
    /// first. The count is for the whole service, not for each writer.
    ///
    /// `now` is this service's clock, taken as given. It decides when intents age out and
    /// which are too far ahead to take. A time ahead of the real one drops intents early, and
    /// with one dropped a second intent for its operation is taken as new; a time behind it
    /// refuses intents written since, and keeps a call's intent good for a mint after the
    /// call's deadline. Pass the clock the mints are given.
    ///
    /// # Errors
    /// - [`MintError::ConflictingIntent`] when another record is on record for the operation,
    ///   or two were read for it before. The one on record stays, so that a later intent
    ///   cannot take its place, and from then on none is given to a mint.
    /// - [`MintError::IntentOutsideCallWindow`] when no record is on record for the
    ///   operation and the intent's call deadline is not after its time or is more than
    ///   [`MAX_INTENT_CALL_WINDOW`] after it, or its time is more than
    ///   [`MAX_STATEMENT_SKEW`] ahead of `now`.
    /// - [`MintError::TooManyIntents`] when as many are on record as the service keeps
    ///   ([`TokenService::set_intent_capacity`]).
    pub fn register_durable_intent(
        &mut self,
        intent: &Attested<DispatchIntent>,
        now: UnixMillis,
    ) -> Result<IntentRegistration, MintError> {
        let statement = intent.statement();
        let operation = || statement.operation_id.clone();
        let offered = OfferedIntent {
            intent: Intent {
                operation: operation(),
                txn: statement.txn.clone(),
                sub: statement.sub.clone(),
                actor: statement.actor.clone(),
                target: statement.target.clone(),
                request: statement.request_digest,
                high_impact: statement.high_impact,
                call_deadline: statement.call_deadline,
            },
            backend: statement.backend.clone(),
            tool: statement.tool.clone(),
            record: intent.digest(),
            written_at: statement.time,
        };
        self.store
            .hold_intent(offered, now, self.intent_capacity)
            .map_err(|refused| match refused {
                IntentRefused::Conflicting => MintError::ConflictingIntent(operation()),
                IntentRefused::OutsideCallWindow => MintError::IntentOutsideCallWindow(operation()),
                IntentRefused::Full => MintError::TooManyIntents(operation()),
            })
    }

    /// Derives an opaque, pseudonymous [`UserHandle`] (`usr_<16hex>`) via [`KeyManager::derive`]
    /// under [`DerivationMaster::SubjectMap`] (`RMP-020`).
    ///
    /// # Errors
    /// Returns [`MintError::KeyManagement`] if `key_manager` refuses or fails derivation.
    pub fn derive_user_handle(
        &self,
        key_manager: &dyn KeyManager,
        tenant: &Namespace,
        idp_issuer: &str,
        idp_subject: &str,
    ) -> Result<UserHandle, MintError> {
        if idp_issuer.is_empty() || idp_subject.is_empty() {
            return Err(MintError::InvalidParameter(
                "idp_issuer and idp_subject must be non-empty",
            ));
        }
        let derived = key_manager
            .derive(
                DerivationMaster::SubjectMap,
                &self.service_spiffe,
                &[
                    tenant.as_str().as_bytes(),
                    idp_issuer.as_bytes(),
                    idp_subject.as_bytes(),
                ],
            )
            .map_err(|e: KeyManagerError| MintError::KeyManagement(e.to_string()))?;
        let mut eight = [0u8; 8];
        for (dst, src) in eight.iter_mut().zip(derived.expose_secret().iter()) {
            *dst = *src;
        }
        Ok(UserHandle::from_bytes(eight))
    }

    /// Checks `pod_uid` against the state isolation `agent_spiffe` declares, changing nothing.
    ///
    /// Returns the binding to record once the mint this check belongs to has succeeded, or
    /// `None` when the pod is already bound to this tree or user, or the isolation binds nothing.
    fn pod_binding(
        &self,
        agent_spiffe: &SpiffeId,
        pod_uid: &PodUid,
        isolation: StateIsolation,
        txn: &Txn,
        sub: &Subject,
    ) -> Result<Option<PodBinding>, MintError> {
        let violation = || MintError::StateIsolationViolation {
            isolation,
            pod_uid: pod_uid.clone(),
        };
        let key = (agent_spiffe.clone(), pod_uid.clone());
        let wanted = match isolation {
            StateIsolation::PerTxnPod => PodBindingState::PerTxn(txn.clone()),
            StateIsolation::SingleUser => PodBindingState::SingleUser(sub.clone()),
            StateIsolation::PerRequest | StateIsolation::SharedMutable => return Ok(None),
        };
        match self.pod_isolation.get(&key) {
            None => Ok(Some((key, wanted))),
            Some(held) if *held == wanted => Ok(None),
            Some(_) => Err(violation()),
        }
    }

    fn enforce_pod_state_isolation(
        &mut self,
        agent_spiffe: &SpiffeId,
        pod_uid: &PodUid,
        isolation: StateIsolation,
        txn: &Txn,
        sub: &Subject,
    ) -> Result<(), MintError> {
        if let Some((key, state)) = self.pod_binding(agent_spiffe, pod_uid, isolation, txn, sub)? {
            self.pod_isolation.insert(key, state);
        }
        Ok(())
    }

    fn active_working_key<'a>(
        &'a self,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<WorkingKey<'a>, MintError> {
        let certified = verify_key_certificate(
            &self.working_cert,
            roots,
            WorkingKeyClass::TokenSigning,
            now,
        )
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        WorkingKey::certified(&self.working_key, &certified, &self.service_spiffe)
            .map_err(|e| MintError::KeyManagement(e.to_string()))
    }

    /// The targets a tree entered at `entry` may reach, with the most scope at each.
    ///
    /// A tree is opened with what its entry agent's grants lead to, not with every entry of the
    /// catalog: the agent's own targets, and those of every agent it can reach through them.
    /// A tree's ceiling is then no wider than its lineage can use, and a catalog larger than
    /// [`MAX_TARGETS`] does not stop every root mint. The hop budget is not applied here: the
    /// exchange rules spend it, and refuse with their own reason when it runs out.
    fn tree_ceilings(
        &self,
        entry: &MinimalAgentEntry,
    ) -> Result<BTreeMap<ResourceUri, Scope>, MintError> {
        let mut granted: BTreeMap<ResourceUri, BTreeSet<ScopeName>> = BTreeMap::new();
        let mut visited: BTreeSet<&BackendName> = BTreeSet::from([&entry.name]);
        let mut callers = vec![entry];
        while let Some(caller) = callers.pop() {
            for (target, scopes) in &caller.allowed_targets {
                let Some((_, _, uri, _)) = self.catalog.resolve_target(target) else {
                    continue;
                };
                // A grant of no scope reaches nothing: every request names at least one.
                if scopes.is_empty() {
                    continue;
                }
                granted
                    .entry(uri)
                    .or_default()
                    .extend(scopes.iter().cloned());
                if let Some(callee) = self.catalog.agent_by_name(target)
                    && visited.insert(&callee.name)
                {
                    callers.push(callee);
                }
            }
        }
        granted
            .into_iter()
            .map(|(uri, names)| Ok((uri, scope_from_set(&names)?)))
            .collect()
    }

    /// Mints the root token of a new delegation tree (`RMP-029`, `RMP-031`, `RMP-033`, `RMP-045`).
    ///
    /// Opens a [`tatarus_token::TreeRecord`] and stores its [`Lineage`] in the transactional store
    /// so every subsequent [`TokenService::exchange`] executes directly through [`tatarus_token::mint`].
    ///
    /// The root is signed with the working key only after its certificate verifies against
    /// `roots`, as every exchange and renewal is. Nothing is stored and no pod is bound unless
    /// the token was signed, so a refused mint leaves the service as it found it, less the
    /// trees that had ended ([`drop_ended_trees`](Self::drop_ended_trees)).
    ///
    /// # Errors
    /// Returns [`MintError`] on unauthorized or revoked edge caller, unregistered agent/backend,
    /// ungranted scopes, invalid `client_id`/TTL/hops, a missing or ended session, a working
    /// certificate the roots do not vouch for, active revocation, or state-isolation conflict.
    /// A request that names an operation is refused with [`CoreMintError::NoIntent`]: see
    /// [`RootMintRequest::operation_binding`].
    pub fn mint_root(
        &mut self,
        req: RootMintRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        if !self.catalog.is_edge_initiator(&req.edge_caller) {
            return Err(MintError::UnauthorizedEdgeInitiator(req.edge_caller));
        }
        // Every tree that is opened makes room first, so the store holds the live trees and not
        // every tree there has been. An ended tree mints nothing, so this refuses nobody.
        self.store.drop_ended_trees(now);
        // A revoked edge workload, or one in a revoked tenant, starts no tree (`REV-016`, `REV-020`).
        revocations.check_workload(&req.edge_caller)?;
        // A token for one operation is the token of a high-impact call, and is minted only
        // against that call's dispatch intent. An intent names its tree, and this tree has no
        // name until it is opened below, so none can be on record. The exchange checks one.
        if req.operation_binding.is_some() {
            return Err(MintError::CoreMint(CoreMintError::NoIntent));
        }
        let client_id = BackendName::parse(&req.client_id)
            .map_err(|_| MintError::InvalidParameter("invalid client_id"))?;
        if req.requested_scopes.is_empty() {
            return Err(MintError::InvalidParameter(
                "requested_scopes must be non-empty",
            ));
        }
        let scope = scope_from_set(&req.requested_scopes)?;

        if matches!(req.sub, Subject::User(_)) && req.session_started_at.is_none() {
            return Err(MintError::InvalidParameter(
                "user delegation trees must record session_started_at",
            ));
        }
        if let Some(started) = req.session_started_at
            && started > now
        {
            return Err(MintError::InvalidParameter(
                "session_started_at cannot be in the future",
            ));
        }

        // A user's tree ends with the session the edge verified, never eight hours after the
        // mint whatever the session's length (`RMP-033`).
        let session_ends_at = match (&req.sub, req.session_ends_at) {
            (Subject::User(_), None) => {
                return Err(MintError::InvalidParameter(
                    "user delegation trees must record session_ends_at",
                ));
            }
            (_, Some(end)) if end <= now => return Err(MintError::TreeExpiredOrExhausted),
            (_, end) => end,
        };

        let tree_ttl = req.requested_tree_ttl.unwrap_or(TREE_DEFAULT_TTL);
        if tree_ttl.is_zero() || tree_ttl > TREE_MAX_TTL {
            return Err(MintError::InvalidParameter(
                "tree TTL must be in (0, 8 hours]",
            ));
        }

        let agent = self
            .catalog
            .agent_by_name(&req.entry_agent)
            .ok_or_else(|| MintError::UnregisteredEntry(req.entry_agent.as_str().to_owned()))?
            .clone();

        let (target_ns, target_spiffe, target_uri, target_is_agentic) = self
            .catalog
            .resolve_target(&req.target_backend)
            .ok_or_else(|| MintError::UnregisteredEntry(req.target_backend.as_str().to_owned()))?;

        let allowed_for_target =
            agent
                .allowed_targets
                .get(&req.target_backend)
                .ok_or_else(|| MintError::UnauthorizedScopes {
                    agent: agent.name.clone(),
                    target: req.target_backend.clone(),
                })?;
        if !req
            .requested_scopes
            .iter()
            .all(|s| allowed_for_target.contains(s))
        {
            return Err(MintError::UnauthorizedScopes {
                agent: agent.name,
                target: req.target_backend,
            });
        }

        let agent_max_hops = agent.max_hops.unwrap_or(HOPS_DEFAULT);
        if agent_max_hops > HOPS_CEILING {
            return Err(MintError::HopBudgetExhausted);
        }
        let initial_hops = req
            .requested_hops
            .unwrap_or(HOPS_DEFAULT.min(agent_max_hops));
        if initial_hops > HOPS_CEILING || initial_hops > agent_max_hops {
            return Err(MintError::HopBudgetExhausted);
        }

        let is_self_entry = req.target_backend == req.entry_agent;
        let token_hops_left = if is_self_entry {
            initial_hops
        } else if target_is_agentic {
            initial_hops
                .checked_sub(1)
                .ok_or(MintError::HopBudgetExhausted)?
        } else {
            initial_hops
        };

        let txn = Txn::from_random(random_array::<16>()?);
        let jti = Jti::from_random(random_array::<16>()?);
        revocations.check(&RevocationQuery {
            txn: &txn,
            sub: &req.sub,
            session_started_at: req.session_started_at,
            actor_spiffe: &agent.spiffe_id,
            actor_ns: &agent.namespace,
            actor_pod: &req.agent_pod_uid,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: req.target_tool.as_ref(),
            advisory_label: req.advisory_label.as_deref(),
        })?;

        // Checked here and recorded only once the token is signed.
        let isolation = agent.effective_isolation();
        let pod_binding = self.pod_binding(
            &agent.spiffe_id,
            &req.agent_pod_uid,
            isolation,
            &txn,
            &req.sub,
        )?;

        let mut targets = self.tree_ceilings(&agent)?;
        targets
            .entry(target_uri.clone())
            .or_insert_with(|| scope.clone());
        if targets.len() > MAX_TARGETS {
            return Err(MintError::TooManyReachableTargets(agent.name));
        }
        let tree = TreeRecord::open(
            TreeSpec {
                txn: txn.clone(),
                sub: req.sub.clone(),
                session_ends_at,
                lifetime: Some(tree_ttl),
                targets,
                hop_budget: Some(initial_hops),
                call_budget: None,
            },
            now,
        )
        .map_err(map_tree_error)?;

        let iat = now.as_secs();
        let exp = now.plus(TOKEN_MAX_TTL).min(tree.ends_at()).as_secs();
        if UnixMillis::from_secs(exp).since(now) < MIN_TOKEN_LIFETIME {
            return Err(MintError::TreeExpiredOrExhausted);
        }

        let act = if is_self_entry {
            None
        } else {
            Some(ActorChain::new(agent.spiffe_id.clone()))
        };

        let claims = DelegationClaims {
            iss: self.issuer_uri.clone(),
            sub: req.sub.clone(),
            client_id: client_id.clone(),
            aud: target_uri.clone(),
            iat,
            exp,
            jti: jti.clone(),
            txn: txn.clone(),
            scope: scope.clone(),
            hops_left: token_hops_left,
            pod_uid: req.agent_pod_uid,
            cnf: req.agent_cnf,
            act,
            approval: None,
        };

        let key = self.active_working_key(roots, now)?;
        let compact_jws = core_sign(&claims, &self.issuer_uri, &key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let scopes_wal = Scopes::new(req.requested_scopes)
            .map_err(|_| MintError::InvalidParameter("too many scopes"))?;

        let record = TxnRecord {
            txn: txn.clone(),
            sub: req.sub.clone(),
            client_id,
            session_started_at: req.session_started_at,
            state_isolation: isolation,
            high_assurance: req.high_assurance,
            advisory_label: req.advisory_label,
            started_at: now,
            expires_at: tree.ends_at(),
            last_actor_pop_at: now,
            initial_hops,
            calls_minted: 1,
        };
        let lineage = Lineage::new(jti.clone(), [(target_uri.clone(), scope)])
            .map_err(|_| MintError::InvalidParameter("invalid initial lineage"))?;
        let meta = IssuedTokenMeta {
            actor_spiffe: agent.spiffe_id.clone(),
            target_backend: req.target_backend,
            target_tool: req.target_tool,
            forwarder: None,
            operation_binding: None,
            window_anchor: now,
            renewed: false,
        };

        let mint_record = MintRecord {
            operation_id: None,
            jti: jti.clone(),
            txn: txn.clone(),
            node: self.service_spiffe.clone(),
            time: now,
            kind: MintKind::Exchange,
            sub: req.sub,
            actor: agent.spiffe_id,
            audience: target_uri,
            scope: scopes_wal,
            hops_left: token_hops_left,
            approval_h: None,
            request_digest: None,
        };

        if let Some((pod, state)) = pod_binding {
            self.pod_isolation.insert(pod, state);
        }
        self.store.open_tree(tree, record, jti, lineage, meta);

        Ok(MintedToken {
            compact_jws,
            claims,
            mint_record,
        })
    }

    /// Performs an RFC 8693 on-behalf-of Token Exchange by delegating directly to
    /// [`tatarus_token::mint`] (`RMP-031`, `RMP-045`).
    ///
    /// For [`ExchangeCaller::GatewayWithProof`], call [`TokenService::exchange_with_proof`] so
    /// [`tatarus_exchange_proof::verify_and_consume`] authenticates and consumes the single-use
    /// SVID nonce; passing `GatewayWithProof` to `exchange` without a replay authority fails closed.
    ///
    /// # Errors
    /// Returns [`MintError`] on any authorization, isolation, hop, proof, or revocation violation.
    pub fn exchange(
        &mut self,
        req: ExchangeRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        self.exchange_inner(req, roots, revocations, None, now)
    }

    /// Performs an RFC 8693 Token Exchange with [`tatarus_exchange_proof`] verification & single-use
    /// nonce consumption for forwarded high-assurance or multi-hop gateway calls (`ADR 0006`, `RMP-031`).
    ///
    /// For [`ExchangeCaller::GatewayWithProof`], the agent-signed body decides what is minted
    /// (`T-015`). Once the proof verifies and its nonce is spent, the body chooses the rule:
    /// - A request the service reads as MCP must be one `tools/call` in the canonical form the
    ///   gateway sends, and the exchange must name the tool it calls. Every other method read
    ///   as MCP is refused: `initialize`, `ping`, and every method in an MCP namespace, of
    ///   which `tasks/` is not one (known limit TS9). A token names no method, so a token
    ///   minted on a signed `tools/list` would serve every `tools/call` its scope covers.
    ///   `tatarus-mcp` mediates only the session methods, `tools/list` and `tools/call`. It
    ///   rebuilds `initialize` with the gateway's own client info and no capabilities, and
    ///   leaves the credential a request is sent with to the broker (`tatarus-mcp`
    ///   `src/forward.rs` module doc).
    /// - Any other request, such as an A2A `message/send` or a body that is not JSON-RPC,
    ///   names no tool. The exchange names none either, unless it names an operation: it then
    ///   names the tool of the operation's dispatch intent, as the intent check requires. That
    ///   tool is the enforcement point's word, recorded in its attested intent, and not
    ///   something the agent signed.
    ///
    /// Either way the exchange asks for one scope, and an operation's request digest must be
    /// the SHA-256 of the signed bytes, so the operation's dispatch intent is held to the
    /// signed request and its target. This assumes that an agent signs only a body that
    /// conforms to the protocol of its target. The gateway still chooses which of the agent's
    /// scopes at the signed target the token carries (known limit TS6).
    ///
    /// Where a gateway may not vouch for the actor ([`ExchangeCaller::Gateway`]), that is in a
    /// high-assurance tree, for a delegated token, or past the 15-minute window, this path
    /// mints nothing for `tools/list`, `initialize`, `ping` or a notification. That is
    /// deliberate, for the reason above. Nothing says how a gateway forwards those methods
    /// there, and no crate outside this one calls this exchange yet (known limit TS10).
    ///
    /// # Errors
    /// Returns [`MintError`] on proof failure, replay, or any exchange/revocation refusal. On
    /// the forwarded path, the signed request can also refuse the exchange once the proof's
    /// nonce is spent, and the nonce stays spent. It is checked in this order, so that the
    /// checks that need no reading of the body come first:
    /// - [`MintError::ScopesBeyondSignedCall`] when the exchange asks for more than one scope;
    /// - [`MintError::RequestDigestNotSigned`] when an operation's digest is not that of the
    ///   signed bytes;
    /// - [`MintError::SignedRequestNotToolCall`] when the signed body is read as an MCP
    ///   request but is not one `tools/call` in the form the gateway sends, whatever the
    ///   exchange names;
    /// - [`MintError::ToolNotSigned`] when the exchange names no tool or another tool than the
    ///   signed `tools/call`;
    /// - [`MintError::SignedRequestNamesNoTool`] when the exchange names a tool but no
    ///   operation, and the signed body is not read as an MCP request.
    ///
    /// For an operation, [`MintError::CoreMint`] with an intent mismatch follows when the
    /// operation's intent is not for the signed request, its target, or the tool the exchange
    /// names.
    pub fn exchange_with_proof(
        &mut self,
        req: ExchangeRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        identity_source: &IdentitySource,
        replay_store: &impl ReplayStore,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        let proof_ctx: Option<(&IdentitySource, &dyn ReplayStoreAdapter)> =
            Some((identity_source, &replay_store));
        self.exchange_inner(req, roots, revocations, proof_ctx, now)
    }

    fn exchange_inner(
        &mut self,
        req: ExchangeRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        proof_ctx: Option<(&IdentitySource, &dyn ReplayStoreAdapter)>,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        if req.requested_scopes.is_empty() {
            return Err(MintError::InvalidParameter(
                "requested_scopes must be non-empty",
            ));
        }
        self.prune_working_certificates(now);
        let requested_scope = scope_from_set(&req.requested_scopes)?;

        let verified_parent = verify_token_cryptography_and_profile(
            Some(&req.subject_token),
            &self.issuer_uri,
            &self.service_spiffe,
            &self.published_certs,
            roots,
            now,
        )?;
        let parent = verified_parent.claims();

        let (egress_peer, actor_peer, forwarder, mut actor_proof) = match &req.caller {
            ExchangeCaller::Direct(peer) => (peer, peer, None, ActorProof::AgentProven),
            ExchangeCaller::Gateway { peer, actor } => {
                let gateway_pod = peer_pod(peer, now)?;
                revocations.check_transport_peer(peer, gateway_pod)?;
                if !self.catalog.is_forwarding_gateway(peer.spiffe_id()) {
                    return Err(MintError::UnregisteredEntry(
                        peer.spiffe_id().as_str().to_owned(),
                    ));
                }
                (
                    peer,
                    actor,
                    Some((peer.spiffe_id().clone(), gateway_pod.clone())),
                    ActorProof::EndpointVouched,
                )
            }
            ExchangeCaller::GatewayWithProof { peer, actor, proof } => {
                let gateway_pod = peer_pod(peer, now)?;
                revocations.check_transport_peer(peer, gateway_pod)?;
                if !self.catalog.is_forwarding_gateway(peer.spiffe_id()) {
                    return Err(MintError::UnregisteredEntry(
                        peer.spiffe_id().as_str().to_owned(),
                    ));
                }
                let Some((source, store)) = proof_ctx else {
                    return Err(MintError::HighAssuranceRequiresFreshPop);
                };
                let actor_pod = peer_pod(actor, now)?;
                let (_, _, target_uri_for_proof, _) = self
                    .catalog
                    .resolve_target(&req.target_backend)
                    .ok_or_else(|| {
                        MintError::UnregisteredEntry(req.target_backend.as_str().to_owned())
                    })?;
                let proof_req = ProofExchangeRequest::new(
                    &target_uri_for_proof,
                    &proof.method,
                    &proof.body,
                    &req.subject_token,
                )
                .map_err(|e: ProofError| MintError::InvalidActorProof(e.to_string()))?;
                store
                    .verify(
                        source,
                        actor.spiffe_id(),
                        actor_pod,
                        &proof.chain,
                        &proof.compact_proof,
                        &proof_req,
                    )
                    .map_err(|e| MintError::InvalidActorProof(e.to_string()))?;
                // The body is now known to be the agent's. It, not the gateway, decides the rule
                // that holds the tool, the scope count and an operation's digest (`T-015`).
                hold_to_signed_request(&req, &proof.body)?;
                (
                    peer,
                    actor,
                    Some((peer.spiffe_id().clone(), gateway_pod.clone())),
                    ActorProof::AgentProven,
                )
            }
        };

        let actor_spiffe = actor_peer.spiffe_id();
        let actor_pod = peer_pod(actor_peer, now)?;
        let _egress_pod = peer_pod(egress_peer, now)?;

        // Non-agentic backends and edge initiators may NEVER exchange downstream tokens (`DEL-080`).
        let Some(caller_agent) = self.catalog.agent_by_spiffe(actor_spiffe).cloned() else {
            if self
                .catalog
                .backends()
                .any(|b| &b.spiffe_id == actor_spiffe)
                || self.catalog.is_edge_initiator(actor_spiffe)
            {
                return Err(MintError::NonAgenticCaller(actor_spiffe.clone()));
            }
            return Err(MintError::UnregisteredEntry(
                actor_spiffe.as_str().to_owned(),
            ));
        };

        let audience_spiffe = self.catalog.spiffe_by_uri(&parent.aud).cloned();
        if audience_spiffe.as_ref() != Some(actor_spiffe) {
            return Err(MintError::ConfusedDeputy {
                caller: actor_spiffe.clone(),
                token_aud: parent.aud.clone(),
            });
        }

        let parent_meta = self
            .store
            .lineages
            .get(&parent.jti)
            .map(|(_, m)| m.clone())
            .ok_or(MintError::TreeExpiredOrExhausted)?;

        // A token is exchanged by its audience (rule 2), which is not its holder: `cnf` names the
        // upstream workload that presented it. The exception is a token the caller holds itself,
        // a root addressed to its own entry agent or a child it minted for its own audience.
        // That one is exchanged only by the pod and certificate it is bound to (`RMP-029`),
        // whether the actor is on this connection or a gateway forwards for it: the gateway's
        // word for the actor carries the actor's pod and certificate. A token minted through a
        // gateway is bound to the gateway's certificate, which no actor presents, so it is left
        // to rule 2.
        if parent_meta.forwarder.is_none()
            && &parent_meta.actor_spiffe == actor_spiffe
            && (actor_pod != &parent.pod_uid
                || Confirmation::SvidThumbprint(*actor_peer.certificate_thumbprint()) != parent.cnf)
        {
            return Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::SenderConstraintMismatch,
            ));
        }

        let (_, _, txn_snapshot) = self
            .store
            .trees
            .get(&parent.txn)
            .cloned()
            .ok_or(MintError::TreeExpiredOrExhausted)?;
        if txn_snapshot.calls_minted >= CALLS_PER_TREE || now >= txn_snapshot.expires_at {
            return Err(MintError::TreeExpiredOrExhausted);
        }

        let effective_high_assurance =
            txn_snapshot.high_assurance || req.operation_binding.is_some();
        if actor_proof == ActorProof::EndpointVouched && effective_high_assurance {
            return Err(MintError::HighAssuranceRequiresFreshPop);
        }
        // Derive proof freshness from the actor's SVID validity window: an expired or future-skewed
        // SVID was already rejected by `peer_pod`, and an EndpointVouched gateway call beyond the
        // branch's 15-minute `window_anchor` is refused.
        if actor_proof == ActorProof::EndpointVouched
            && now.since(parent_meta.window_anchor) > RENEWAL_WINDOW
        {
            return Err(MintError::RenewalWindowExpired);
        }

        let (target_ns, target_spiffe, target_uri, target_is_agentic) = self
            .catalog
            .resolve_target(&req.target_backend)
            .ok_or_else(|| MintError::UnregisteredEntry(req.target_backend.as_str().to_owned()))?;

        let allowed_scopes = caller_agent
            .allowed_targets
            .get(&req.target_backend)
            .ok_or_else(|| MintError::UnauthorizedScopes {
                agent: caller_agent.name.clone(),
                target: req.target_backend.clone(),
            })?;
        if !req
            .requested_scopes
            .iter()
            .all(|s| allowed_scopes.contains(s))
        {
            return Err(MintError::UnauthorizedScopes {
                agent: caller_agent.name,
                target: req.target_backend,
            });
        }
        let policy_max = scope_from_set(allowed_scopes)?;

        revocations.check(&RevocationQuery {
            txn: &parent.txn,
            sub: &parent.sub,
            session_started_at: txn_snapshot.session_started_at,
            actor_spiffe,
            actor_ns: &caller_agent.namespace,
            actor_pod,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: req.target_tool.as_ref(),
            advisory_label: txn_snapshot.advisory_label.as_deref(),
        })?;
        revocations.check_actor_chain(parent.act.as_ref())?;

        let caller_isolation = caller_agent.effective_isolation();
        self.enforce_pod_state_isolation(
            actor_spiffe,
            actor_pod,
            caller_isolation,
            &parent.txn,
            &parent.sub,
        )?;
        let merged_isolation = txn_snapshot.state_isolation.max(caller_isolation);

        // If `parent` already had `act.is_some()` (e.g., `mint_root` minted `planner -> specialist`),
        // `tatarus_token::exchange` requires `ActorProof::AgentProven` on multi-hop delegations; keep
        // `actor_proof` exact so `tatarus_token::mint` enforces that invariant natively.
        let _ = &mut actor_proof;

        let callee_kind = if self.catalog.agent_by_name(&req.target_backend).is_some() {
            CalleeKind::Agent
        } else {
            CalleeKind::tool_server(Some(target_is_agentic))
        };

        let core_caller = CoreCaller {
            spiffe_id: actor_spiffe.clone(),
            entry: Some(caller_agent.name),
            pod_uid: actor_pod.clone(),
            key: Some(Confirmation::SvidThumbprint(
                *egress_peer.certificate_thumbprint(),
            )),
            proof: actor_proof,
        };
        let core_target = CoreTarget {
            resource: target_uri.clone(),
            kind: callee_kind,
            policy_max,
            destructive: BTreeSet::new(),
            high_assurance: effective_high_assurance,
            external_sink: false,
        };
        // F118-1: an exchange that names an operation is for a high-impact call, so it is
        // held to the dispatch intent on record for that operation: field by field as
        // `Plan::bind` (`tatarus-token/src/mint.rs`) holds a mint under cumulative limits,
        // and to the Registry entry and the tool the intent names. The core mint below
        // cannot do it: it reads an intent only for a call under limits, and `MintInputs`
        // carries none, because the request carries no canonical bytes to read an amount
        // from and the catalog carries no cumulative limit. An operation with no intent,
        // with two, or with one for another call mints nothing. Whether the operation
        // already has its token is asked where the token is stored (`commit`).
        let lifetime = match &req.operation_binding {
            Some((operation, request_digest)) => {
                let held = self
                    .store
                    .intent_for(operation)
                    .ok_or(MintError::CoreMint(CoreMintError::NoIntent))?;
                let intent = &held.intent;
                let time_left = intent.call_deadline.since(now);
                // The tool is the one the revocation check above was asked about. On a forwarded
                // high-assurance exchange, the target URI and the request digest are the ones
                // the agent signed, and so is the tool of a signed MCP `tools/call`
                // (`hold_to_signed_request`, `T-015`). So the intent must be for the agent's own
                // request. On a signed request that is not MCP, the tool is the one this intent
                // names: the enforcement point's word, not the agent's.
                let same_target = intent.target == target_uri
                    && held.backend == req.target_backend
                    && req.target_tool.as_ref() == Some(&held.tool);
                let holds = [
                    (intent.txn == parent.txn, IntentField::Txn),
                    (intent.sub == parent.sub, IntentField::Sub),
                    (intent.actor == *actor_spiffe, IntentField::Actor),
                    (same_target, IntentField::Target),
                    (intent.request == *request_digest, IntentField::Request),
                    (intent.high_impact, IntentField::HighImpact),
                    (
                        time_left >= MIN_TIME_BEFORE_CALL_DEADLINE,
                        IntentField::Deadline,
                    ),
                ];
                if let Some((_, field)) = holds.into_iter().find(|(holds, _)| !holds) {
                    return Err(MintError::CoreMint(CoreMintError::IntentMismatch(field)));
                }
                // The token is for that one call, so it expires no later than the call must
                // have ended.
                Some(time_left.min(TOKEN_MAX_TTL))
            }
            None => None,
        };
        let bound_operation = req
            .operation_binding
            .as_ref()
            .map(|(operation, _)| operation.clone());
        let core_req = CoreExchangeRequest {
            resources: vec![target_uri.as_str().to_owned()],
            scope: Some(requested_scope.to_claim()),
            lifetime,
        };
        let limits: [Limit; 0] = [];
        let inputs = MintInputs {
            issuer: &self.issuer_uri,
            caller: &core_caller,
            audience_identity: audience_spiffe.as_ref(),
            target: Some(&core_target),
            taint: TaintView::Known(TaintFlags::default()),
            revoked: false,
            limits: &limits,
            spend: None::<Spend<'_>>,
        };

        let certified_working = verify_key_certificate(
            &self.working_cert,
            roots,
            WorkingKeyClass::TokenSigning,
            now,
        )
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let working_key =
            WorkingKey::certified(&self.working_key, &certified_working, &self.service_spiffe)
                .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let next_window_anchor = if actor_proof == ActorProof::AgentProven {
            now
        } else {
            parent_meta.window_anchor
        };
        let pending_meta = IssuedTokenMeta {
            actor_spiffe: actor_spiffe.clone(),
            target_backend: req.target_backend,
            target_tool: req.target_tool,
            forwarder,
            operation_binding: req.operation_binding,
            window_anchor: next_window_anchor,
            renewed: false,
        };
        let direct_pop = (actor_proof == ActorProof::AgentProven).then_some(now);

        let mut session = ActiveMintSession {
            store: &mut self.store,
            service_spiffe: &self.service_spiffe,
            pending_meta,
            merged_isolation,
            direct_actor_pop_at: direct_pop,
            recorded: None,
        };

        let issued = core_mint(
            &verified_parent,
            &core_req,
            &inputs,
            &working_key,
            &mut session,
            now,
        )
        .map_err(|refused| match bound_operation {
            Some(operation) if refused == CoreMintError::OperationReused => {
                MintError::OperationAlreadyMinted(operation)
            }
            Some(_) | None => map_core_mint_error(refused),
        })?;

        let mint_record = session
            .recorded
            .ok_or(MintError::InvalidParameter("missing recorded mint entry"))?;

        Ok(MintedToken {
            compact_jws: issued.token,
            claims: issued.claims,
            mint_record,
        })
    }

    /// Renews a live compact token within its delegation tree's 15-minute [`RENEWAL_WINDOW`]
    /// (`RMP-031`, `REV-013`).
    ///
    /// - Cryptographically verifies `req.current_token` via [`tatarus_token::verify`].
    /// - Preserves the bound `target_tool` selector and forwarding-gateway binding (`ADR 0006`).
    /// - Requires direct actor mTLS authentication when `high_assurance == true` or after the
    ///   15-minute [`RENEWAL_WINDOW`] has elapsed.
    ///
    /// # Errors
    /// Returns [`MintError`] on invalid/expired compact token, expired tree/call budget, elapsed
    /// 15-minute renewal window, missing PoP in high-assurance mode, or active revocation.
    pub fn renew(
        &mut self,
        req: RenewalRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        self.prune_working_certificates(now);
        let verified = verify_token_cryptography_and_profile(
            Some(&req.current_token),
            &self.issuer_uri,
            &self.service_spiffe,
            &self.published_certs,
            roots,
            now,
        )?;
        let prev = verified.claims().clone();

        let (prev_lineage, prev_meta) = self
            .store
            .lineages
            .get(&prev.jti)
            .cloned()
            .ok_or(MintError::TreeExpiredOrExhausted)?;

        let actor_agent = self
            .catalog
            .agent_by_spiffe(&prev_meta.actor_spiffe)
            .ok_or_else(|| {
                MintError::UnregisteredEntry(prev_meta.actor_spiffe.as_str().to_owned())
            })?
            .clone();

        let caller = &req.caller;
        let pod = peer_pod(caller, now)?;
        revocations.check_transport_peer(caller, pod)?;

        let is_actor_itself =
            caller.spiffe_id() == &prev_meta.actor_spiffe && prev_meta.forwarder.is_none();
        let is_edge = self.catalog.is_edge_initiator(caller.spiffe_id());
        let is_forwarder =
            prev_meta.forwarder.is_some() && self.catalog.is_forwarding_gateway(caller.spiffe_id());

        if is_actor_itself
            && (pod != &prev.pod_uid
                || Confirmation::SvidThumbprint(*caller.certificate_thumbprint()) != prev.cnf)
        {
            return Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::SenderConstraintMismatch,
            ));
        }
        if let Some((fwd_spiffe, fwd_pod)) = &prev_meta.forwarder
            && (!is_forwarder
                || caller.spiffe_id() != fwd_spiffe
                || pod != fwd_pod
                || Confirmation::SvidThumbprint(*caller.certificate_thumbprint()) != prev.cnf)
        {
            return Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::SenderConstraintMismatch,
            ));
        }
        if !is_actor_itself && !is_edge && !is_forwarder {
            return Err(MintError::ConfusedDeputy {
                caller: caller.spiffe_id().clone(),
                token_aud: prev.aud,
            });
        }

        let (target_ns, target_spiffe, target_uri, _) = self
            .catalog
            .resolve_target(&req.target_backend)
            .ok_or_else(|| MintError::UnregisteredEntry(req.target_backend.as_str().to_owned()))?;
        if target_uri != prev.aud || req.target_backend != prev_meta.target_backend {
            return Err(MintError::InvalidParameter(
                "target_backend mismatch on renewal",
            ));
        }

        let is_self_entry = prev.act.is_none() && req.target_backend == actor_agent.name;
        if !is_self_entry {
            let allowed_scopes = actor_agent
                .allowed_targets
                .get(&req.target_backend)
                .ok_or_else(|| MintError::UnauthorizedScopes {
                    agent: actor_agent.name.clone(),
                    target: req.target_backend.clone(),
                })?;
            if !prev.scope.names().all(|s| allowed_scopes.contains(s)) {
                return Err(MintError::UnauthorizedScopes {
                    agent: actor_agent.name,
                    target: req.target_backend,
                });
            }
        }

        let (tree_snapshot, _, txn_rec) = self
            .store
            .trees
            .get(&prev.txn)
            .cloned()
            .ok_or(MintError::TreeExpiredOrExhausted)?;
        if !tree_snapshot.is_live(now) || txn_rec.calls_minted >= CALLS_PER_TREE {
            return Err(MintError::TreeExpiredOrExhausted);
        }
        // The tree's ceiling at the audience is fixed when the tree opens and only shrinks. A
        // renewal re-issues the token's scope, so it is held to the ceiling as it stands now and
        // not to the catalog alone, which may have changed since.
        if !tree_snapshot
            .ceiling(&prev.aud)
            .is_some_and(|ceiling| prev.scope.is_within(ceiling))
        {
            return Err(MintError::UnauthorizedScopes {
                agent: actor_agent.name,
                target: req.target_backend,
            });
        }

        let actor_isolation = actor_agent.effective_isolation();
        self.enforce_pod_state_isolation(
            &prev_meta.actor_spiffe,
            &prev.pod_uid,
            actor_isolation,
            &prev.txn,
            &prev.sub,
        )?;

        if txn_rec.high_assurance && !is_actor_itself {
            return Err(MintError::HighAssuranceRequiresFreshPop);
        }
        if !is_actor_itself && now.since(prev_meta.window_anchor) > RENEWAL_WINDOW {
            return Err(MintError::RenewalWindowExpired);
        }

        // Preserve `prev_meta.target_tool` so tool-level revocations apply on every renewal!
        revocations.check(&RevocationQuery {
            txn: &prev.txn,
            sub: &prev.sub,
            session_started_at: txn_rec.session_started_at,
            actor_spiffe: &prev_meta.actor_spiffe,
            actor_ns: &actor_agent.namespace,
            actor_pod: &prev.pod_uid,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: prev_meta.target_tool.as_ref(),
            advisory_label: txn_rec.advisory_label.as_deref(),
        })?;
        revocations.check_actor_chain(prev.act.as_ref())?;

        // A token minted for one operation, or carrying an approval, stands for that one call.
        // Renewing it would put a second token behind the same operation and approval.
        if prev_meta.operation_binding.is_some() || prev.approval.is_some() {
            return Err(MintError::OperationBoundTokenNotRenewable);
        }
        // A renewal replaces its token: the chain of successors never branches. The renewed
        // token stays exchangeable until it expires, since its audience may still be acting on a
        // request that carried it.
        if prev_meta.renewed {
            return Err(MintError::TokenAlreadyRenewed);
        }

        let iat = now.as_secs();
        let exp = now
            .plus(TOKEN_MAX_TTL)
            .min(tree_snapshot.ends_at())
            .as_secs();
        if UnixMillis::from_secs(exp).since(now) < MIN_TOKEN_LIFETIME {
            return Err(MintError::TreeExpiredOrExhausted);
        }

        let jti = Jti::from_random(random_array::<16>()?);
        let claims = DelegationClaims {
            iss: self.issuer_uri.clone(),
            sub: prev.sub.clone(),
            client_id: prev.client_id,
            aud: prev.aud.clone(),
            iat,
            exp,
            jti: jti.clone(),
            txn: prev.txn.clone(),
            scope: prev.scope.clone(),
            hops_left: prev.hops_left,
            pod_uid: prev.pod_uid,
            cnf: prev.cnf,
            act: prev.act,
            approval: prev.approval,
        };

        let working_key = self.active_working_key(roots, now)?;
        let compact_jws = core_sign(&claims, &self.issuer_uri, &working_key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let scope_set: BTreeSet<ScopeName> = claims.scope.names().cloned().collect();
        let scopes_wal =
            Scopes::new(scope_set).map_err(|_| MintError::InvalidParameter("too many scopes"))?;
        let mut next_entries: BTreeMap<ResourceUri, Scope> = prev_lineage
            .entries()
            .map(|(u, s)| (u.clone(), s.clone()))
            .collect();
        next_entries.insert(claims.aud.clone(), claims.scope.clone());
        let next_lineage = Lineage::new(jti.clone(), next_entries)
            .map_err(|_| MintError::InvalidParameter("lineage capacity exceeded"))?;

        // Every refusal is above this line: from here the renewal is recorded whole.
        if let Some((_, ver, rec)) = self.store.trees.get_mut(&prev.txn) {
            *ver = Version(ver.0.saturating_add(1));
            rec.calls_minted = rec.calls_minted.saturating_add(1);
            rec.state_isolation = rec.state_isolation.max(actor_isolation);
            if is_actor_itself {
                rec.last_actor_pop_at = rec.last_actor_pop_at.max(now);
            }
        }

        if let Some((_, meta)) = self.store.lineages.get_mut(&prev.jti) {
            meta.renewed = true;
        }
        let next_meta = IssuedTokenMeta {
            window_anchor: if is_actor_itself {
                now
            } else {
                prev_meta.window_anchor
            },
            ..prev_meta
        };
        self.store
            .add_token(&prev.txn, jti.clone(), next_lineage, next_meta);

        let mint_record = MintRecord {
            // A token minted for an operation was refused above: a renewal is for none.
            operation_id: None,
            jti,
            txn: prev.txn,
            node: self.service_spiffe.clone(),
            time: now,
            kind: MintKind::Renewal,
            sub: prev.sub,
            actor: actor_agent.spiffe_id,
            audience: prev.aud,
            scope: scopes_wal,
            hops_left: prev.hops_left,
            approval_h: prev.approval,
            request_digest: None,
        };

        Ok(MintedToken {
            compact_jws,
            claims,
            mint_record,
        })
    }
}

trait ReplayStoreAdapter {
    fn verify(
        &self,
        source: &IdentitySource,
        actor: &SpiffeId,
        pod: &PodUid,
        chain: &[CertificateDer<'_>],
        compact: &str,
        request: &ProofExchangeRequest<'_>,
    ) -> Result<(), ProofError>;
}

impl<S: ReplayStore> ReplayStoreAdapter for &S {
    fn verify(
        &self,
        source: &IdentitySource,
        actor: &SpiffeId,
        pod: &PodUid,
        chain: &[CertificateDer<'_>],
        compact: &str,
        request: &ProofExchangeRequest<'_>,
    ) -> Result<(), ProofError> {
        verify_and_consume(source, actor, pod, chain, compact, request, *self)
    }
}

/// The limits under which the service reads the request the acting agent signed, to choose
/// the rule that holds a forwarded exchange to it (`T-015`).
///
/// The size is [`LLM_MEDIA_REQUEST_MAX`], the largest body an exchange proof binds:
/// `tatarus-exchange-proof` refuses a larger one (`ExchangeRequest::new`, `src/lib.rs:54`).
/// So no signed request is too large to read, and a `tools/call` whose canonical form grew
/// past the 1 MiB of an MCP request is still held to its signed tool. RFC 8785 can make a
/// number longer: it writes `1E21` as `1e+21`, and `1e15` in 16 digits.
///
/// The size, not the depth or the count of values, bounds the work that reading one body can
/// cause: a body within those can still take the whole size. A body is read only once its
/// proof has verified and its nonce is spent, and after the checks that need no reading
/// ([`hold_to_signed_request`]).
///
/// The depth and the count of values stay those of an MCP request
/// ([`tatarus_canon::Limits::DEFAULT`]: 64 levels, 200,000 values). The gateway reads the
/// inbound request under them (`tatarus-mcp` `src/jsonrpc.rs:123-129`), and canonical form
/// changes neither. The request it rebuilds can hold a few values more than the inbound one:
/// an empty `arguments`, and its own `_meta`. A body past either limit is not read as MCP.
const SIGNED_REQUEST_LIMITS: tatarus_canon::Limits = tatarus_canon::Limits {
    max_bytes: LLM_MEDIA_REQUEST_MAX,
    ..tatarus_canon::Limits::DEFAULT
};

/// The longest string `id` a signed MCP request may carry: `MAX_REQUEST_ID_BYTES` of
/// `tatarus-mcp` (`src/limits.rs:12`), which `RequestId::text` holds (`src/jsonrpc.rs:79-86`).
const MAX_SIGNED_REQUEST_ID_BYTES: usize = 256;

/// The MCP methods that are in no namespace: `initialize` and `ping`, the legacy session
/// methods `tatarus-mcp` mediates (`src/method.rs:20-63`).
const MCP_METHODS: [&str; 2] = ["initialize", "ping"];

/// The namespaces of MCP methods (`T-015`). They are the namespaces of the methods
/// `tatarus-mcp` mediates (`notifications/`, `server/`, `tools/`; `src/method.rs:20-63`), and
/// those of the MCP methods it names in order to refuse them (`src/method.rs:109-132`,
/// `tests/conformance.rs:996`).
///
/// `tasks/` is left out, though MCP names methods there (`tasks/get`, `tasks/list`,
/// `tasks/cancel`, `tasks/result`). `tatarus-mcp` refuses every one of them (`src/method.rs`,
/// test `nothing_outside_the_tools_surface_is_listed`; `tests/conformance.rs:996`), so no MCP
/// server receives one through the gateway. A2A 0.3 names its task methods there too
/// (`tasks/get`, `tasks/cancel`), and such a request is held to the rule for other requests.
const MCP_NAMESPACES: [&str; 12] = [
    "completion/",
    "elicitation/",
    "events/",
    "logging/",
    "notifications/",
    "prompts/",
    "resources/",
    "roots/",
    "sampling/",
    "server/",
    "subscriptions/",
    "tools/",
];

/// What the request the acting agent signed for a forwarded high-assurance exchange asks
/// for (`T-015`).
enum SignedRequest {
    /// One MCP `tools/call` of the tool, in the form the gateway sends it.
    ToolCall(ToolName),
    /// An MCP request that is not such a call: another method, or a `tools/call` in another
    /// form.
    OtherMcp,
    /// A request that is not MCP, so it names no tool. This covers an A2A or other JSON-RPC
    /// request, a body in another protocol, and a body the service does not read as MCP.
    NotMcp,
}

/// Holds a forwarded high-assurance exchange to the request the acting agent signed
/// (`T-015`, `ADR 0006`: a compromised gateway cannot change the target or the signed request,
/// nor the tool of a signed MCP call, nor ask for more than one scope; known limits TS6 and TS9
/// say what it still chooses).
///
/// Invariant: on the [`ExchangeCaller::GatewayWithProof`] path, the gateway chooses nothing
/// that the agent's signed request decides. The proof, verified before this is called, binds
/// the method, the target URI and the SHA-256 of `signed`, the outbound body. A resource URI
/// names one catalog entry, so the URI fixes the backend. The rest is checked in this order,
/// the two checks that need no reading of the body first, so that a body they refuse is not
/// read:
///
/// - The exchange asks for at most one scope, otherwise [`MintError::ScopesBeyondSignedCall`].
///   The agent signed one request, and an MCP tool is in exactly one scope of its backend
///   (`ToolEntry::scope` in `tatarus-registry`).
/// - An operation's request digest must be [`sha256`] of `signed`, otherwise
///   [`MintError::RequestDigestNotSigned`]. `tatarus-exchange-proof` hashes the body as well
///   but does not expose the hash, so the service hashes it once more, for an operation only.
/// - The catalog records no protocol, so the signed body decides which rule holds the rest of
///   the exchange ([`read_signed_request`]). A request read as MCP must be one `tools/call` as
///   the gateway sends it, otherwise [`MintError::SignedRequestNotToolCall`], whatever the
///   exchange names. A token names no method, so no other MCP request justifies one: a token
///   minted on a signed `tools/list` would serve every `tools/call` its scope covers.
/// - The exchange must name that call's tool, otherwise [`MintError::ToolNotSigned`]. Tool
///   revocation (`REV-019`), renewal and an operation's intent are then checked against the
///   tool the agent signed. Against a compromised gateway, a tool revocation binds only that
///   tool. The gateway can still mint the scope that covers a revoked tool on a signed call to
///   another tool of the same backend (known limit TS6).
/// - Any other request names no tool. The exchange names none either, otherwise
///   [`MintError::SignedRequestNamesNoTool`], unless it names an operation. Every dispatch
///   intent names a tool, and the intent check after this requires the exchange to name the
///   intent's. So on this rule the tool is the enforcement point's word, recorded in its
///   attested intent, and not something the agent signed. Tool revocation is checked against
///   it, which binds only an honest gateway: a compromised one can attest its intent for
///   another tool, or name no operation and so no tool. A token minted without a tool is
///   checked against no tool revocation.
///
/// The dispatch recorder takes the intent's digest the same way, of the payload it forwards
/// (`tatarus-dispatch-record`, `recorder.rs:180`). The two agree only when the agent signed
/// the bytes that are sent. Nothing in this crate can check that it did. If it did not, the
/// intent is for other bytes and the exchange is refused. The intent check after this then
/// holds the intent's request and target to the signed request, and its tool to the one the
/// exchange names, which on MCP is the signed tool.
///
/// Assumption: an agent signs only a body that conforms to the target's protocol. For an MCP
/// target that is the request as the gateway sends it. A body that names an MCP method but is
/// not strict JSON, or is past the depth or the count of values of an MCP request
/// ([`SIGNED_REQUEST_LIMITS`]), is not read as MCP. It is held to the rule for other
/// requests, so it gets no tool, or for an operation the intent's, which can name another
/// tool than a lenient reader takes from the body. Its size alone never does this: every size
/// a proof binds is read.
///
/// Known limit: the catalog maps no tool to its scope, so the one scope asked for is not
/// checked against the request. It is one the agent is granted at the signed backend
/// ([`MintError::UnauthorizedScopes`] otherwise). The token names no method or tool, so it
/// serves any request in that scope at that backend until it expires.
fn hold_to_signed_request(req: &ExchangeRequest, signed: &[u8]) -> Result<(), MintError> {
    // First the checks that need no reading of the body. An empty set of scopes was refused
    // before the proof was verified.
    if req.requested_scopes.len() > 1 {
        return Err(MintError::ScopesBeyondSignedCall);
    }
    if let Some((operation, digest)) = &req.operation_binding
        && *digest != sha256(signed)
    {
        return Err(MintError::RequestDigestNotSigned(operation.clone()));
    }
    match read_signed_request(signed) {
        SignedRequest::ToolCall(tool) => {
            if req.target_tool.as_ref() != Some(&tool) {
                return Err(MintError::ToolNotSigned { signed: tool });
            }
        }
        SignedRequest::OtherMcp => return Err(MintError::SignedRequestNotToolCall),
        SignedRequest::NotMcp => {
            // With an operation, the intent check requires the tool to be the intent's.
            if req.target_tool.is_some() && req.operation_binding.is_none() {
                return Err(MintError::SignedRequestNamesNoTool);
            }
        }
    }
    Ok(())
}

/// Reads the request the acting agent signed, to choose the rule that holds a forwarded
/// high-assurance exchange to it (`T-015`).
///
/// [`tatarus_canon::parse`] reads the body as strict JSON (`ADR 0013`) under
/// [`SIGNED_REQUEST_LIMITS`]: any size a proof binds, and the depth and count of values of an
/// MCP request. The outcomes are:
/// - A body that does not parse under those limits is not an MCP request the gateway would
///   send: [`SignedRequest::NotMcp`].
/// - A body that parses is read as MCP when a member read as `method` names an MCP method,
///   as [`names_mcp_method`] reads them.
/// - A body read as MCP is [`SignedRequest::ToolCall`] only when it is one `tools/call`
///   exactly as the gateway sends it ([`tool_call_as_sent`]).
fn read_signed_request(body: &[u8]) -> SignedRequest {
    let Ok(value) = tatarus_canon::parse(body, &SIGNED_REQUEST_LIMITS) else {
        return SignedRequest::NotMcp;
    };
    if !names_mcp_method(&value) {
        return SignedRequest::NotMcp;
    }
    tool_call_as_sent(body, &value).map_or(SignedRequest::OtherMcp, SignedRequest::ToolCall)
}

/// Whether the service reads `value` as an MCP request, or as a batch that holds one
/// (`T-015`): an object with a member read as `method` whose value reads as an MCP method.
///
/// The reading is wider than the gateway's, which matches methods exactly. It covers exactly
/// this:
/// - a member name read up to its first NUL, as a reader of C strings reads it, and compared
///   without regard to ASCII case;
/// - a value read up to its first NUL, trimmed of Unicode `White_Space`, which takes in ASCII
///   white space, and compared without regard to ASCII case ([`in_mcp_namespace`]);
/// - the request itself, or each item of a batch at the top level;
/// - with or without `jsonrpc` and `id`.
///
/// A body read as MCP is held to the MCP rule, which refuses everything but the exact form.
/// A reader that folds Unicode case, as Go's `strings.EqualFold` and Python's `casefold` take
/// `toolſ/call` (U+017F) for `tools/call`, that strips other characters, as JavaScript's
/// `trim` strips U+FEFF, or that looks into a batch within a batch, can take more bodies for
/// MCP than the service does. Those are held to the rule for other requests (known limit
/// TS9): `tatarus-mcp` and the MCP SDKs match methods exactly, and an agent is assumed to sign
/// only a body that conforms to its target's protocol.
fn names_mcp_method(value: &tatarus_canon::Value) -> bool {
    use tatarus_canon::Value;

    let request_names_mcp_method = |request: &tatarus_canon::Object| {
        request.iter().any(|(member, method)| {
            before_nul(member).eq_ignore_ascii_case("method")
                && method.as_str().is_some_and(in_mcp_namespace)
        })
    };
    match value {
        Value::Object(request) => request_names_mcp_method(request),
        Value::Array(batch) => batch
            .iter()
            .filter_map(Value::as_object)
            .any(request_names_mcp_method),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// Whether `method` reads as an MCP method (`T-015`): `initialize` or `ping`
/// ([`MCP_METHODS`]), or a method in an MCP namespace ([`MCP_NAMESPACES`]). The method is
/// read up to its first NUL and trimmed of Unicode `White_Space` ([`str::trim`]), and is
/// compared without regard to ASCII case.
fn in_mcp_namespace(method: &str) -> bool {
    let method = before_nul(method).trim();
    MCP_METHODS
        .iter()
        .any(|name| method.eq_ignore_ascii_case(name))
        || MCP_NAMESPACES.iter().any(|namespace| {
            method
                .get(..namespace.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(namespace))
        })
}

/// `text` up to its first NUL, as a reader of C strings reads it.
fn before_nul(text: &str) -> &str {
    text.split_once('\0').map_or(text, |(head, _)| head)
}

/// Returns the tool that `body` calls when `body` is one MCP `tools/call` in the form the
/// gateway sends it. `value` is `body` as [`tatarus_canon::parse`] read it (`T-015`).
///
/// Invariant: `Some(tool)` only for a canonical `tools/call` to `tool` in the shape the
/// gateway writes: its envelope, and in `params` only `name`, an object `arguments` and, if
/// there, an object `_meta`. What `arguments` and `_meta` hold is not checked, and `_meta` is
/// accepted in either era, though the gateway writes it in the modern era only and with its
/// own members. Neither names a tool. The members that do decide the call are held as
/// `tatarus-mcp` holds them, so no reader can take the bytes for a call to another tool:
///
/// - The envelope has exactly the members the gateway writes (`src/forward.rs:202-208`):
///   - `jsonrpc`, which is `"2.0"`;
///   - an `id` that is a safe integer or a string of at most 256 bytes (`RequestId`,
///     `src/jsonrpc.rs:79-104`);
///   - `method`, which is `tools/call`;
///   - an object `params`.
/// - `params` has only the members the gateway writes (`forward_tools_call`,
///   `src/forward.rs:348-379`), which `parse_tools_call` reads as well
///   (`src/request.rs:898-951`):
///   - `name`, which is a [`ToolName`];
///   - `arguments`, which is an object and is always there: the gateway writes it with the
///     name (`src/forward.rs:354-357`), empty when the client sent none;
///   - `_meta`, which is an object if it is there.
///
///   Every other member is refused, so no member that a case-blind or C-string reader could
///   take for `name` is passed over. So is `inputResponses`, which `parse_tools_call` reads
///   (`src/request.rs:874-896`): it is the client's answer to the gateway's own approval
///   prompt, and the gateway never sends it (`src/forward.rs:15`).
/// - The body is canonical: [`tatarus_canon::to_canonical_bytes`] of its value gives the body
///   back. The gateway sends the canonical bytes of the request it rebuilt (`tatarus-mcp`
///   `src/forward.rs:183-187`), and the agent signs those. Every other spelling is refused, so
///   one request has one digest, and no spelling on which readers could differ is accepted.
///   Such spellings include escapes, member order, number forms and white space. This is
///   checked last, because it writes the whole body again.
fn tool_call_as_sent(body: &[u8], value: &tatarus_canon::Value) -> Option<ToolName> {
    use tatarus_canon::Value;

    let Value::Object(request) = value else {
        return None;
    };
    let envelope_only = request
        .iter()
        .all(|(member, _)| matches!(member, "jsonrpc" | "id" | "method" | "params"));
    if !envelope_only
        || !request.get("id").is_some_and(is_request_id)
        || request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || request.get("method").and_then(Value::as_str) != Some("tools/call")
    {
        return None;
    }
    let params = request.get("params").and_then(Value::as_object)?;
    let call_members_only = params.iter().all(|(member, content)| match member {
        "name" => true,
        "arguments" | "_meta" => content.as_object().is_some(),
        _ => false,
    });
    if !call_members_only || params.get("arguments").is_none() {
        return None;
    }
    let tool = ToolName::parse(params.get("name").and_then(Value::as_str)?).ok()?;
    (tatarus_canon::to_canonical_bytes(value) == body).then_some(tool)
}

/// Whether `id` is an identifier `RequestId::from_value` of `tatarus-mcp` accepts
/// (`src/jsonrpc.rs:79-104`): a safe integer, or a string of at most 256 bytes.
fn is_request_id(id: &tatarus_canon::Value) -> bool {
    id.as_str()
        .is_some_and(|text| text.len() <= MAX_SIGNED_REQUEST_ID_BYTES)
        || id.as_i64().is_some()
}

fn scope_from_set(scopes: &BTreeSet<ScopeName>) -> Result<Scope, MintError> {
    Scope::from_names(scopes.iter().cloned())
        .map_err(|_| MintError::InvalidParameter("invalid scope set"))
}

fn map_tree_error(err: TreeError) -> MintError {
    match err {
        TreeError::HopBudgetTooHigh => MintError::HopBudgetExhausted,
        TreeError::LifetimeOutOfRange
        | TreeError::CallBudgetOutOfRange
        | TreeError::SessionEnded => MintError::TreeExpiredOrExhausted,
        TreeError::NoTargets
        | TreeError::TooManyTargets
        | TreeError::SessionRequired
        | TreeError::WouldWiden => {
            MintError::InvalidParameter("invalid delegation tree specification")
        }
    }
}

fn map_core_mint_error(err: CoreMintError) -> MintError {
    match err {
        CoreMintError::Refused(ExchangeError::HopBudgetExhausted) => MintError::HopBudgetExhausted,
        CoreMintError::Refused(ExchangeError::AgentProofRequired) => {
            MintError::HighAssuranceRequiresFreshPop
        }
        CoreMintError::Refused(
            ExchangeError::TreeEnded
            | ExchangeError::CallBudgetExhausted
            | ExchangeError::ParentExpired,
        ) => MintError::TreeExpiredOrExhausted,
        other @ (CoreMintError::Refused(_)
        | CoreMintError::OverLimit(_)
        | CoreMintError::Unreservable
        | CoreMintError::OperationReused
        | CoreMintError::NoIntent
        | CoreMintError::IntentMismatch(_)
        | CoreMintError::TotalsNotServing
        | CoreMintError::Unavailable(_)
        | CoreMintError::TreeMissing
        | CoreMintError::LineageMissing
        | CoreMintError::Contended
        | CoreMintError::JtiTaken
        | CoreMintError::KeyUnavailable(_)
        | CoreMintError::Unsignable(_)) => MintError::CoreMint(other),
    }
}

/// Measured timing sample comparing Standard Mode vs High-Assurance Mode (`RMP-047`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighAssuranceCostSample {
    /// Iterations measured per mode.
    pub iterations: u32,
    /// Asymmetric signature/verify operations per hop in Standard Mode (verify parent + sign child = 2).
    pub standard_crypto_ops_per_hop: u8,
    /// Asymmetric signature/verify operations per hop in High-Assurance Mode (actor PoP sign/verify + verify parent + sign child = 4).
    pub high_assurance_crypto_ops_per_hop: u8,
    /// Median nanoseconds per renewal in Standard Mode (edge-vouched within 15m window).
    pub standard_median_ns: u64,
    /// 99th-percentile nanoseconds per renewal in Standard Mode.
    pub standard_p99_ns: u64,
    /// Median nanoseconds per renewal in High-Assurance Mode (fresh ES256 actor challenge + WAL record serialization).
    pub high_assurance_median_ns: u64,
    /// 99th-percentile nanoseconds per renewal in High-Assurance Mode.
    pub high_assurance_p99_ns: u64,
}

/// Executes an in-process cryptographic microbenchmark comparing `iterations` renewals in
/// Standard Mode vs High-Assurance Mode (`RMP-047`).
///
/// # Errors
/// Returns [`MintError`] if benchmark fixture setup or renewal fails.
pub fn measure_assurance_cost(
    svc: &mut TokenService,
    base_request: RootMintRequest,
    roots: &TrustRoots,
    peers: (&PeerIdentity, &PeerIdentity),
    revocations: &RevocationSet,
    now: UnixMillis,
    iterations: u32,
) -> Result<HighAssuranceCostSample, MintError> {
    let (edge_peer, actor_peer) = peers;
    let count = iterations.clamp(1, CALLS_PER_TREE.saturating_sub(2));
    let target_backend = base_request.target_backend.clone();

    let mut std_req = base_request.clone();
    std_req.high_assurance = false;
    let std_root = svc.mint_root(std_req, roots, revocations, now)?;

    let mut std_samples = Vec::with_capacity(count as usize);
    let mut current_std = std_root.compact_jws;
    for _ in 0..count {
        let t0 = Instant::now();
        let renewed = svc.renew(
            RenewalRequest {
                current_token: current_std,
                target_backend: target_backend.clone(),
                caller: edge_peer.clone(),
            },
            roots,
            revocations,
            now,
        )?;
        std_samples.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        current_std = renewed.compact_jws;
    }

    let mut ha_req = base_request;
    ha_req.high_assurance = true;
    ha_req.agent_pod_uid = peer_pod(actor_peer, now)?.clone();
    ha_req.agent_cnf = Confirmation::SvidThumbprint(*actor_peer.certificate_thumbprint());
    let ha_root = svc.mint_root(ha_req, roots, revocations, now)?;

    let ephemeral_actor_key = SigningKey::generate(SignatureAlgorithm::Es256)
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
    let ephemeral_actor_pub = ephemeral_actor_key.public_key();

    let mut ha_samples = Vec::with_capacity(count as usize);
    let mut current_ha = ha_root.compact_jws;
    for i in 0..count {
        let t0 = Instant::now();
        let challenge = i.to_be_bytes();
        let sig = tatarus_crypto::Signer::sign(&ephemeral_actor_key, &challenge)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        ephemeral_actor_pub
            .verify(&challenge, &sig)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let renewed = svc.renew(
            RenewalRequest {
                current_token: current_ha,
                target_backend: target_backend.clone(),
                caller: actor_peer.clone(),
            },
            roots,
            revocations,
            now,
        )?;
        let _wal_bytes = tatarus_canon::canonical_bytes_of(&renewed.mint_record)
            .map_err(|_| MintError::InvalidParameter("mint record encoding failed"))?;
        ha_samples.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        current_ha = renewed.compact_jws;
    }

    std_samples.sort_unstable();
    ha_samples.sort_unstable();
    Ok(HighAssuranceCostSample {
        iterations: count,
        standard_crypto_ops_per_hop: 2,
        high_assurance_crypto_ops_per_hop: 4,
        standard_median_ns: percentile(&std_samples, 50),
        standard_p99_ns: percentile(&std_samples, 99),
        high_assurance_median_ns: percentile(&ha_samples, 50),
        high_assurance_p99_ns: percentile(&ha_samples, 99),
    })
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = sorted
        .len()
        .saturating_mul(pct)
        .div_ceil(100)
        .saturating_sub(1)
        .min(sorted.len().saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0)
}

#[cfg(test)]
mod intent_store_tests {
    use super::*;

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
    const MINUTE: Duration = Duration::from_secs(60);
    const MILLISECOND: Duration = Duration::from_millis(1);

    fn operation(n: u8) -> OperationId {
        OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}"))
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// An intent for operation `n`, written at `written_at`, whose call must end at
    /// `deadline`, as the record with digest `[record; 32]` carries it.
    fn offered(n: u8, record: u8, written_at: UnixMillis, deadline: UnixMillis) -> OfferedIntent {
        let parse = |error: &dyn std::fmt::Display| -> ! { panic!("{error}") };
        OfferedIntent {
            intent: Intent {
                operation: operation(n),
                txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001")
                    .unwrap_or_else(|error| parse(&error)),
                sub: Subject::parse("usr_0123456789abcdef").unwrap_or_else(|error| parse(&error)),
                actor: SpiffeId::parse("spiffe://dev.example/ns/finance/sa/agent")
                    .unwrap_or_else(|error| parse(&error)),
                target: ResourceUri::parse("https://payments.internal/mcp")
                    .unwrap_or_else(|error| parse(&error)),
                request: Sha256Digest::from_bytes([n; 32]),
                high_impact: true,
                call_deadline: deadline,
            },
            backend: BackendName::parse("payments-mcp").unwrap_or_else(|error| parse(&error)),
            tool: ToolName::parse("refund.create").unwrap_or_else(|error| parse(&error)),
            record: Sha256Digest::from_bytes([record; 32]),
            written_at,
        }
    }

    /// The first record for operation `n`, written at `NOW` for a call that ends a minute
    /// later.
    fn first(n: u8) -> OfferedIntent {
        offered(n, n, NOW, NOW.plus(MINUTE))
    }

    /// The two indexes of the intents name the same entries at the same times.
    fn assert_indexes_agree(store: &TransactionalStore) {
        let by_operation: BTreeSet<(UnixMillis, OperationId)> = store
            .intents
            .iter()
            .map(|(operation, held)| (held.forgotten_at, operation.clone()))
            .collect();
        assert_eq!(by_operation, store.intents_forgotten_at);
    }

    #[test]
    fn no_more_intents_are_taken_than_the_store_keeps_and_room_returns_as_they_age_out() {
        let mut store = TransactionalStore::default();
        for n in 0..3 {
            assert_eq!(
                store.hold_intent(first(n), NOW, 3),
                Ok(IntentRegistration::Stored)
            );
        }
        // A fourth is refused, and is not on record. One that is on record is still answered.
        assert_eq!(
            store.hold_intent(first(3), NOW, 3),
            Err(IntentRefused::Full)
        );
        assert!(store.intent_for(&operation(3)).is_none());
        assert_eq!(
            store.hold_intent(first(0), NOW, 3),
            Ok(IntentRegistration::AlreadyHeld)
        );

        // One call window after their deadline the three go, and there is room again.
        let later = NOW.plus(MINUTE).plus(MAX_INTENT_CALL_WINDOW);
        assert_eq!(
            store.hold_intent(offered(3, 3, later, later.plus(MINUTE)), later, 3),
            Ok(IntentRegistration::Stored)
        );
        assert_eq!(store.intents.len(), 1);
        assert_indexes_agree(&store);
    }

    #[test]
    fn once_two_records_were_read_for_an_operation_every_record_for_it_is_refused() {
        let mut store = TransactionalStore::default();
        assert_eq!(
            store.hold_intent(first(1), NOW, 8),
            Ok(IntentRegistration::Stored)
        );
        assert_eq!(
            store.intent_for(&operation(1)).map(|held| &held.intent),
            Some(&first(1).intent)
        );

        // Another record for the operation: the same words under another digest are enough.
        let other_record = offered(1, 200, NOW, NOW.plus(MINUTE));
        assert_eq!(
            store.hold_intent(other_record, NOW, 8),
            Err(IntentRefused::Conflicting)
        );
        assert!(store.intent_for(&operation(1)).is_none());
        // The first record read again does not undo it, and is not answered as held: nothing
        // is held for a mint.
        assert_eq!(
            store.hold_intent(first(1), NOW, 8),
            Err(IntentRefused::Conflicting)
        );
        assert!(store.intent_for(&operation(1)).is_none());
        // Another operation is untouched.
        assert_eq!(
            store.hold_intent(first(2), NOW, 8),
            Ok(IntentRegistration::Stored)
        );
        assert!(store.intent_for(&operation(2)).is_some());
        assert_indexes_agree(&store);
    }

    /// The first intent's call ends a minute from `NOW`, so it would go off the record an hour
    /// after that. A second intent written half an hour in, with the longest window, is still
    /// live then. It was refused once, so it is never taken.
    #[test]
    fn a_record_refused_as_a_second_intent_is_not_taken_once_the_first_has_aged_out() {
        let mut store = TransactionalStore::default();
        assert_eq!(
            store.hold_intent(first(1), NOW, 8),
            Ok(IntentRegistration::Stored)
        );
        let half_past = NOW.plus(MINUTE.saturating_mul(30));
        let rival = || offered(1, 200, half_past, half_past.plus(MAX_INTENT_CALL_WINDOW));
        assert_eq!(
            store.hold_intent(rival(), half_past, 8),
            Err(IntentRefused::Conflicting)
        );
        assert_indexes_agree(&store);

        // When the first alone would have gone, the rival's call could still run.
        let first_alone_gone = NOW.plus(MINUTE).plus(MAX_INTENT_CALL_WINDOW);
        assert!(rival().intent.call_deadline > first_alone_gone);
        assert_eq!(
            store.hold_intent(rival(), first_alone_gone, 8),
            Err(IntentRefused::Conflicting)
        );
        assert!(store.intent_for(&operation(1)).is_none());

        // The operation stays until the rival has aged out too. That offer above was the
        // last, so the operation goes two call windows and the skew after it, and by then
        // the rival is past the time it would have been kept for.
        let gone = contradiction_kept_until(first_alone_gone);
        assert_eq!(
            store.hold_intent(first(2), gone.minus(MILLISECOND), 8),
            Ok(IntentRegistration::Expired)
        );
        assert!(store.intents.contains_key(&operation(1)));
        assert_eq!(
            store.hold_intent(rival(), gone, 8),
            Ok(IntentRegistration::Expired)
        );
        assert!(store.intents.is_empty());
        assert_indexes_agree(&store);
    }

    /// A second record is a second record whatever it says. One with a call window no
    /// enforcement point writes used to be refused for its window, and left the first good
    /// for a mint.
    #[test]
    fn a_second_record_with_a_window_nobody_writes_still_contradicts_the_first() {
        let too_long = NOW.plus(MAX_INTENT_CALL_WINDOW).plus(MILLISECOND);
        let from_the_future = NOW.plus(MAX_STATEMENT_SKEW).plus(MILLISECOND);
        let rivals = [
            offered(1, 200, NOW, too_long),
            offered(1, 201, NOW, NOW),
            offered(1, 202, from_the_future, from_the_future.plus(MINUTE)),
        ];
        for rival in rivals {
            let mut store = TransactionalStore::default();
            // Alone, it is refused for its window and leaves nothing on record.
            let alone = offered(
                2,
                rival.record.as_bytes()[0],
                rival.written_at,
                rival.intent.call_deadline,
            );
            assert_eq!(
                store.hold_intent(alone, NOW, 8),
                Err(IntentRefused::OutsideCallWindow)
            );
            assert!(store.intents.is_empty());

            assert_eq!(
                store.hold_intent(first(1), NOW, 8),
                Ok(IntentRegistration::Stored)
            );
            assert_eq!(
                store.hold_intent(rival, NOW, 8),
                Err(IntentRefused::Conflicting)
            );
            assert!(store.intent_for(&operation(1)).is_none());
            assert_indexes_agree(&store);
        }
    }

    #[test]
    fn an_intent_on_record_past_its_deadline_is_one_a_mint_refuses() {
        // The record is kept so that a second intent is refused. What stops a mint is the
        // deadline the mint itself checks, which this pins the store does not hide.
        let mut store = TransactionalStore::default();
        let deadline = NOW.plus(MINUTE);
        assert_eq!(
            store.hold_intent(first(1), NOW, 8),
            Ok(IntentRegistration::Stored)
        );
        assert_eq!(
            store.hold_intent(first(1), deadline, 8),
            Ok(IntentRegistration::Expired)
        );
        let on_record = store.intent_for(&operation(1));
        assert_eq!(
            on_record.map(|held| held.intent.call_deadline),
            Some(deadline)
        );
    }
}
