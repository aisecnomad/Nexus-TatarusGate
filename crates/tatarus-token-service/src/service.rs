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
//!   selector (`target_tool`) and forwarder binding, and enforces the 15-minute
//!   [`RENEWAL_WINDOW`](tatarus_core::limits::delegation::RENEWAL_WINDOW).

//! # Implementation boundaries
//!
//! Public request and result types, shared transaction state and service assembly
//! remain here. Private modules own key rotation, session lifecycle, root minting,
//! federation, delegated exchange and renewal. They share this service's state;
//! moving between those modules does not introduce another store or authority.

pub mod session_worker;
pub use tatarus_idp_events::Unavailable as SessionSinkUnavailable;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::Method;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tatarus_approval::{ExclusionContext, Ticket, payment::PaymentRoute};
use tatarus_core::limits::delegation::{CALLS_PER_TREE, TOKEN_MAX_TTL, TREE_MAX_TTL};
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_core::limits::size::MCP_REQUEST_MAX;
use tatarus_core::{
    BackendName, Jti, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::random::random_array;
use tatarus_crypto::{
    KeyManager, RandomError, RootKeyClass, SignatureAlgorithm, SigningKey, frame_fields, sha256,
};
use tatarus_exchange_proof::{
    ExchangeRequest as ProofExchangeRequest, ProofError, ReplayStore, verify_and_consume,
};
use tatarus_federation::{
    AuthFlow, FederatedIdentity, FederationError, FederationRouter, ProviderKind,
};
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::{
    Expectation, Refusal as SessionRefusal, Session, SessionKey, SessionPolicy,
};
use tatarus_net::{ForwardedActor, IdentitySource, PeerIdentity};
use tatarus_registry::{Registry, StateIsolation};
use tatarus_token::{
    ActorChain, ActorProof, Commit, Committed, Confirmation, DelegationClaims, ExchangeError,
    Intent, Limit, Lineage, MAX_CLOCK_SKEW, MintEntry, MintError as CoreMintError, MintPorts,
    Reservation, Scope, Snapshot, Spend, SpendError, Standing, Stored, Total, TotalKey, TotalsRead,
    TreeError, TreeRecord, Unavailable, Version,
};
use tatarus_trust::{
    CertificateError, CertificateRequest, TrustRoots, WorkingKeyClass, issue_key_certificate,
};
use tatarus_wal::reconcile::Attested;
use tatarus_wal::server::MAX_STATEMENT_SKEW;
use tatarus_wal::statement::{
    ApprovalUse, DispatchIntent, DispatchOutcome, MintKind, MintRecord, Scopes,
};

use crate::approvals::{ApprovalDesk, ApprovalEvidence, ApprovalRefusal};
use crate::claims::ResourceVerifyError;
use crate::entry_file::{MinimalAgentEntry, MinimalBackendEntry, SignedEntryCatalog};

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

    /// Refuses an edge initiator that is revoked as a workload, as a tenant, or as the one pod
    /// instance its certificate names (`REV-017`). A kill of a compromised edge replica has to
    /// stop that replica opening trees while its healthy siblings go on.
    ///
    /// `pod` is `None` when the certificate names no pod instance. A pod-instance kill does not
    /// match that edge: there is no instance id to compare, and the kill is not applied to every
    /// replica of the workload. A workload kill and a tenant kill still match, so an edge that
    /// cannot be named as an instance is stopped by those. See TS6.
    fn check_edge(&self, edge: &SpiffeId, pod: Option<&PodUid>) -> Result<(), MintError> {
        self.check_workload(edge)?;
        if pod.is_some_and(|pod| self.pods.contains(pod)) {
            return Err(MintError::Revoked {
                kind: "pod_uid",
                advisory: false,
            });
        }
        Ok(())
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

/// What a pod is held for under its agent's state isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PodHeldFor {
    /// One delegation tree (`PerTxnPod`).
    Tree(Txn),
    /// One originating subject (`SingleUser`).
    User(Subject),
}

/// One pod of one agent, and what it is held for.
///
/// The service refuses a mint that would have a pod serve a second tree or a second user,
/// because the pod may still hold the first one's state. That refusal is only as lasting as
/// the service's memory of the binding, so a host that restarts keeps these records on disk
/// ([`TokenService::keep_pod_binding_changes`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodBindingRecord {
    /// The agent workload the pod runs.
    pub agent: SpiffeId,
    /// The pod instance.
    pub pod: PodUid,
    /// The tree or user it is held for.
    pub held_for: PodHeldFor,
}

impl PodBindingRecord {
    fn of(key: &(SpiffeId, PodUid), state: &PodBindingState) -> Self {
        Self {
            agent: key.0.clone(),
            pod: key.1.clone(),
            held_for: match state {
                PodBindingState::PerTxn(txn) => PodHeldFor::Tree(txn.clone()),
                PodBindingState::SingleUser(sub) => PodHeldFor::User(sub.clone()),
            },
        }
    }

    fn into_parts(self) -> PodBinding {
        let state = match self.held_for {
            PodHeldFor::Tree(txn) => PodBindingState::PerTxn(txn),
            PodHeldFor::User(sub) => PodBindingState::SingleUser(sub),
        };
        ((self.agent, self.pod), state)
    }
}

/// A change to the pod bindings, in the order the service made it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PodBindingChange {
    /// The pod was bound.
    Bound(PodBindingRecord),
    /// The binding was dropped: the root it was made for was withdrawn before its token left
    /// the service ([`TokenService::withdraw`]).
    Released(PodBindingRecord),
}

/// A stored pod binding change does not follow from the ones before it: the pod is already
/// held for something else, or the binding to release is not the one held. The record of
/// bindings is damaged or is not this service's, and the host must not serve from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a stored pod binding conflicts with the bindings before it")]
pub struct PodBindingConflict;

/// Request from an edge initiator to start a new delegation tree and mint its first token (`RMP-031`).
#[derive(Debug, Clone)]
pub struct RootMintRequest {
    /// Verified mTLS SPIFFE ID of the edge initiator submitting the request.
    pub edge_caller: SpiffeId,
    /// The pod instance the edge initiator's certificate names, when it names one. A
    /// revoked pod opens no tree (`REV-017`), whatever its workload is allowed.
    pub edge_pod: Option<PodUid>,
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
    /// The identity-provider session the edge verified for a user's tree (`RMP-033`,
    /// ADR 0024). The service keeps the session, bounds the tree's tokens by its
    /// [`Ceiling`](tatarus_idp_session::Ceiling), polls its provider while it has a live tree
    /// ([`TokenService::check_due_sessions`]) and ends its trees when the provider ends
    /// it. `None` for a scheduled service's tree, and, until
    /// [`TokenService::require_edge_sessions`] is set, for a user's tree whose edge
    /// records no session: the tree is then bounded by `session_ends_at` alone.
    pub session: Option<EdgeSession>,
}

/// The identity-provider session an edge verified for a root mint, as the edge saw it.
#[derive(Clone)]
pub struct EdgeSession {
    /// The Token Service's key for the session, opaque here: the edge derives it from the
    /// session (`sid`) or, failing one, the token it verified.
    pub key: SessionKey,
    /// The identity provider, by the name its [`SessionPolicy`] is configured under
    /// ([`TokenService::set_session_policy`]).
    pub issuer: IssuerName,
    /// What an `active` introspection answer about the session must agree with: the
    /// provider's issuer, the person's subject at the provider, this service's client id,
    /// and the `sid` and `jti` of the edge token when it carries them.
    pub expect: Expectation,
}

impl std::fmt::Debug for EdgeSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeSession")
            .field("key", &self.key)
            .field("issuer", &self.issuer)
            .field("expect", &self.expect)
            .finish()
    }
}

/// What one sweep of the sessions did ([`TokenService::check_due_sessions`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionSweep {
    /// Sessions whose check was due and was made.
    pub checked: usize,
    /// Sessions the provider ended in this sweep.
    pub sessions_ended: usize,
    /// Trees of those sessions ended here: no token of theirs is minted or renewed from now.
    pub trees_ended: usize,
    /// Ended sessions whose trees the revocation list has not yet taken. The next sweep
    /// writes them again; the sessions refuse every mint meanwhile.
    pub endings_pending: usize,
    /// Sessions dropped from memory: those with no live tree, and ended ones kept
    /// [`ENDED_SESSION_RETENTION`] past their end.
    pub sessions_dropped: usize,
}

/// How long an ended session is remembered after the provider ended it, so that an edge
/// token of the ended session presented again in that time opens no tree. As long as a
/// tree may live: the longest an edge token this service accepts is expected to outlive
/// its session.
pub const ENDED_SESSION_RETENTION: Duration = TREE_MAX_TTL;

/// A root mint from a federated credential (`RMP-032`, `RMP-034`): the edge presents the
/// credential a person or workload got from a configured identity provider or cloud STS, the
/// service verifies it through its [`FederationRouter`] and opens the tree for the subject it
/// names, under the session it names.
#[derive(Clone)]
pub struct FederatedRootMintRequest {
    /// Verified mTLS SPIFFE ID of the edge initiator submitting the request.
    pub edge_caller: SpiffeId,
    /// The pod instance the edge initiator's certificate names, when it names one. A
    /// revoked pod opens no tree (`REV-017`), whatever its workload is allowed.
    pub edge_pod: Option<PodUid>,
    /// OAuth `client_id` of the edge application (`RMP-020`).
    pub client_id: String,
    /// The provider the credential is from, as the edge says. The adapter configured for the
    /// provider and `tenant` verifies it; a credential from another provider fails there.
    pub provider: ProviderKind,
    /// Whether the credential is a person's (three-legged) or a workload's (two-legged).
    pub flow: AuthFlow,
    /// The tenant the tree runs in: the entry agent's namespace, and the namespace the
    /// provider's adapter is configured for.
    pub tenant: Namespace,
    /// The federated credential, compact. Verified, never stored: receipts carry
    /// [`FederatedIdentity::credential_digest`].
    pub credential: String,
    /// When the person's session at the provider started, if the edge knows (`auth_time`).
    /// The tree records the earlier of this and the credential's issue time.
    pub session_started_at: Option<UnixMillis>,
    /// The configured name of the provider's session policy
    /// ([`TokenService::set_session_policy`]), when the service is to keep the person's
    /// session and poll the provider for it (ADR 0024). `None` opens the tree bounded by the
    /// credential's expiry alone, which [`TokenService::require_edge_sessions`] refuses.
    pub session_issuer: Option<IssuerName>,
    /// First agent workload receiving the root delegation.
    pub entry_agent: BackendName,
    /// Verified pod UID of the first agent instance (`RMP-029`).
    pub agent_pod_uid: PodUid,
    /// Sender-constrained confirmation thumbprint for the first agent (`RMP-029`).
    pub agent_cnf: Confirmation,
    /// Target backend or A2A agent for the initial token.
    pub target_backend: BackendName,
    /// Optional target tool.
    pub target_tool: Option<ToolName>,
    /// Requested scopes for `target_backend`, held to the entry agent's grants in the entry
    /// file as every root's are. Signed OIDC routes also require each scope in the
    /// verified provider identity. No signed workload route means no workload mint.
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Requested hop budget.
    pub requested_hops: Option<u8>,
    /// Requested tree lifetime.
    pub requested_tree_ttl: Option<Duration>,
    /// Enable High-Assurance Mode on this tree (`RMP-031`).
    pub high_assurance: bool,
    /// Optional logical agent label (`REV-022`).
    pub advisory_label: Option<String>,
}

impl std::fmt::Debug for FederatedRootMintRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederatedRootMintRequest")
            .field("edge_caller", &self.edge_caller)
            .field("edge_pod", &self.edge_pod)
            .field("client_id", &self.client_id)
            .field("provider", &self.provider)
            .field("flow", &self.flow)
            .field("tenant", &self.tenant)
            .field("credential_len", &self.credential.len())
            .field("session_started_at", &self.session_started_at)
            .field("session_issuer", &self.session_issuer)
            .field("entry_agent", &self.entry_agent)
            .field("agent_pod_uid", &self.agent_pod_uid)
            .field("target_backend", &self.target_backend)
            .field("target_tool", &self.target_tool)
            .field("requested_scopes", &self.requested_scopes)
            .field("requested_hops", &self.requested_hops)
            .field("requested_tree_ttl", &self.requested_tree_ttl)
            .field("high_assurance", &self.high_assurance)
            .field("advisory_label", &self.advisory_label)
            .finish()
    }
}

/// What a federated root mint produced.
#[derive(Debug, Clone)]
pub struct FederatedMint {
    /// The root token and its mint record.
    pub token: MintedToken,
    /// The verified identity the tree was opened for, for the receipt: the provider, the
    /// pinned key that verified the credential and the credential's digest, never the
    /// credential.
    pub identity: FederatedIdentity,
}

/// A verified, single-use request waiting for replay admission. No token has
/// been signed. Only the issuing service with the same catalog may finish it.
/// It carries no compact provider credential and cannot be cloned or decoded.
pub struct PendingFederatedRoot {
    service: Arc<()>,
    catalog: Sha256Digest,
    checked_at: UnixMillis,
    root: RootMintRequest,
    identity: FederatedIdentity,
}

impl PendingFederatedRoot {
    /// Use the provider expiry, even when the tree has a shorter life.
    #[must_use]
    pub const fn replay_slot(&self) -> (Sha256Digest, UnixMillis) {
        (self.identity.replay_key, self.identity.expires_at)
    }
}

/// Request-bound SVID proof bundle verified via [`tatarus_exchange_proof::verify_and_consume`] (`ADR 0006`).
///
/// `Debug` redacts the proof, which was signed for one request, and shows the request body by its
/// length, since a body may carry what its backend holds in confidence. An
/// [`ExchangeRequest`] prints this too, so what it hides is hidden there.
#[derive(Clone)]
pub struct ForwardedProof {
    /// DER X.509-SVID chain of the upstream acting agent.
    pub chain: Vec<CertificateDer<'static>>,
    /// Compact `dpop+jwt` proof signed by the acting agent's P-256 SVID key.
    pub compact_proof: String,
    /// Outbound HTTP method bound in the proof (`htm`).
    pub method: Method,
    /// Outbound canonical body bytes hashed in the proof (`body_hash`).
    pub body: Vec<u8>,
}

impl std::fmt::Debug for ForwardedProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedProof")
            .field("chain_len", &self.chain.len())
            .field("compact_proof", &"<redacted>")
            .field("method", &self.method)
            .field("body_len", &self.body.len())
            .finish()
    }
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
        /// The upstream actor: a chain the adapter checked against the service's own trust
        /// anchors for the identity and pod the gateway named. It did not connect and signed no
        /// handshake, so it is a [`ForwardedActor`] and cannot be passed as [`ExchangeCaller::Direct`].
        actor: ForwardedActor,
    },
    /// A registered forwarding gateway presents a request-bound, replay-protected actor SVID proof
    /// while binding the child `cnf` to its own egress certificate (`ActorProof::AgentProven`, `ADR 0006`).
    GatewayWithProof {
        /// Current mTLS peer of the forwarding gateway whose egress certificate binds the child.
        peer: PeerIdentity,
        /// Upstream actor workload and pod, checked as for [`ExchangeCaller::Gateway`]; `proof`
        /// shows that it holds the key.
        actor: ForwardedActor,
        /// Request-bound SVID proof verified against [`tatarus_exchange_proof`].
        proof: ForwardedProof,
    },
}

/// What an exchange reads of the certificate of a workload it acts through or for: its name, its
/// pod, its thumbprint and its validity period.
///
/// The connection's peer and a forwarded actor are both read through this and only through this.
/// They stay different types wherever the caller is described ([`ExchangeCaller`]), so nothing
/// here can turn the one into the other.
#[derive(Clone, Copy)]
struct Certificate<'a> {
    spiffe_id: &'a SpiffeId,
    pod_uid: Option<&'a PodUid>,
    thumbprint: &'a Sha256Digest,
    not_before: UnixMillis,
    not_after: UnixMillis,
}

impl<'a> From<&'a PeerIdentity> for Certificate<'a> {
    fn from(peer: &'a PeerIdentity) -> Self {
        Self {
            spiffe_id: peer.spiffe_id(),
            pod_uid: peer.pod_uid(),
            thumbprint: peer.certificate_thumbprint(),
            not_before: peer.not_before(),
            not_after: peer.not_after(),
        }
    }
}

impl<'a> From<&'a ForwardedActor> for Certificate<'a> {
    fn from(actor: &'a ForwardedActor) -> Self {
        Self {
            spiffe_id: actor.spiffe_id(),
            pod_uid: Some(actor.pod_uid()),
            thumbprint: actor.certificate_thumbprint(),
            not_before: actor.not_before(),
            not_after: actor.not_after(),
        }
    }
}

fn peer_pod<'a>(who: impl Into<Certificate<'a>>, now: UnixMillis) -> Result<&'a PodUid, MintError> {
    let who = who.into();
    if now < who.not_before || now > who.not_after {
        return Err(MintError::InvalidParameter(
            "peer certificate is outside its validity period",
        ));
    }
    who.pod_uid.ok_or(MintError::InvalidParameter(
        "peer certificate must identify its pod",
    ))
}

/// RFC 8693 Token Exchange request from an acting agent to call a downstream backend or agent (`RMP-031`, `RMP-045`).
///
/// `Debug` redacts the subject token, which is a credential, and shows the canonical request
/// by its length, since a request body may carry what its backend holds in confidence.
#[derive(Clone)]
pub struct ExchangeRequest {
    /// Subject token (`urn:ietf:params:oauth:token-type:access_token`) held by the calling agent.
    pub subject_token: String,
    /// Identity established on the exchange request connection.
    pub caller: ExchangeCaller,
    /// Target downstream backend or A2A agent (`resource` / `audience`).
    pub target_backend: BackendName,
    /// Optional target tool name (preserved across renewals for tool-level revocation checks).
    /// An exchange that names an operation names the tool of the operation's dispatch intent.
    pub target_tool: Option<ToolName>,
    /// Requested attenuated scopes (`<=` approved agent grant for `target_backend`).
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Optional `(OperationId, request_digest)` for a terminal dispatch. The exchange is then
    /// held to the dispatch intent on record for the operation, and mints its one token
    /// ([`TokenService::register_durable_intent`]). Required for a tool the entry file marks
    /// as high-impact or puts under a cumulative limit ([`MintError::OperationRequired`]).
    pub operation_binding: Option<(OperationId, Sha256Digest)>,
    /// Optional explicit ticket selector and subject for an in-process exchange.
    /// For a wire exchange the service resolves the verified intent's approval
    /// digest to a single ticket in its custody. Both paths require the final
    /// bytes and recompute H against the ticket before committing redemption
    /// ([`TokenService::hold_approval_ticket`]).
    pub approval: Option<ApprovalEvidence>,
    /// The canonical bytes of the call's `tools/call` request: the bytes that will be
    /// forwarded, whose digest is the one in `operation_binding`. Required for
    /// an approved call and for a tool under a cumulative limit (`RMP-037`): the amount the call spends is read from them by
    /// [`tatarus_token::ToolLimit::spend`], and from nothing the caller says. Bytes that do
    /// not hash to the bound digest are refused ([`MintError::RequestDigestMismatch`]), and
    /// bytes with no operation binding are refused as a malformed request.
    pub canonical_request: Option<Vec<u8>>,
}

impl std::fmt::Debug for ExchangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeRequest")
            .field("subject_token", &"<redacted>")
            .field("caller", &self.caller)
            .field("target_backend", &self.target_backend)
            .field("target_tool", &self.target_tool)
            .field("requested_scopes", &self.requested_scopes)
            .field("operation_binding", &self.operation_binding)
            .field(
                "canonical_request",
                &self.canonical_request.as_ref().map(Vec::len),
            )
            .finish()
    }
}

/// Token renewal request within a tree's 15-minute
/// [`RENEWAL_WINDOW`](tatarus_core::limits::delegation::RENEWAL_WINDOW) (`RMP-031`).
///
/// `Debug` redacts the token, which is a credential.
#[derive(Clone)]
pub struct RenewalRequest {
    /// Original compact access token. Its signature, issuer, and lifetime are verified on every renewal.
    pub current_token: String,
    /// Target backend name corresponding to the signed token audience.
    pub target_backend: BackendName,
    /// Verified mTLS peer on the renewal request connection.
    pub caller: PeerIdentity,
}

impl std::fmt::Debug for RenewalRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewalRequest")
            .field("current_token", &"<redacted>")
            .field("target_backend", &self.target_backend)
            .field("caller", &self.caller)
            .finish()
    }
}

/// Output of a successful mint, exchange, or renewal: the compact JWS plus its [`MintRecord`] for the Receipt WAL.
///
/// `Debug` redacts the compact JWS, which is a bearer credential: whoever reads a log line that
/// held it could present it until it expires. The claims it carries are shown.
#[derive(Clone)]
pub struct MintedToken {
    /// Compact JWS (`typ: "at+jwt"`, `alg: "ES256"`).
    pub compact_jws: String,
    /// Parsed claims inside `compact_jws` ([`tatarus_token::DelegationClaims`]).
    pub claims: DelegationClaims,
    /// Ready-to-persist [`MintRecord`] for the Receipt WAL (`OBS-007`, `OBS-048`, `OBS-076`).
    pub mint_record: MintRecord,
    /// The use of the approval the token was minted under, for the Receipt WAL beside the
    /// mint record, when the exchange redeemed one (`ADR 0012`).
    pub approval_use: Option<ApprovalUse>,
    /// What it would take to take the mint back ([`TokenService::withdraw`]).
    takeback: Takeback,
    charge: Option<Box<CumulativeCharge>>,
}

/// A tool's two running totals for this exact exchange. The signed catalog
/// supplies the limit and the canonical request supplies the spend. No
/// counter key or amount comes from an independent caller assertion.
#[derive(Clone)]
pub struct CumulativeCharge {
    // Local correlation only. Neither the wire request nor a mutable copy
    // of the public mint record chooses which reservation can be removed.
    operation_id: OperationId,
    /// Operation identity, independent of token re-signing.
    pub operation: Sha256Digest,
    /// Namespace, backend, tool and originating subject.
    pub user: Sha256Digest,
    /// Namespace, backend, tool and authenticated agent entry.
    pub agent: Sha256Digest,
    /// Minor units bound to the request digest in the intent.
    pub amount: u64,
    /// Maximum per holder.
    pub ceiling: u64,
    /// Sliding interval for both holders.
    pub window: Duration,
}

impl CumulativeCharge {
    fn from_exchange(
        limit: &Limit,
        spend: Spend<'_>,
        subject: &Subject,
        agent: &BackendName,
    ) -> Self {
        let key = |kind: &[u8], holder: &str| {
            sha256(&frame_fields(&[
                b"tatarus.mint.total.v1",
                limit.id().as_str().as_bytes(),
                kind,
                holder.as_bytes(),
            ]))
        };
        Self {
            operation_id: spend.operation.clone(),
            operation: sha256(&frame_fields(&[
                b"tatarus.mint.operation.v1",
                spend.operation.as_str().as_bytes(),
            ])),
            user: key(b"user", subject.as_str()),
            agent: key(b"agent", agent.as_str()),
            amount: spend.amount,
            ceiling: limit.ceiling(),
            window: limit.window(),
        }
    }
}

impl MintedToken {
    /// A network host must durably reserve this charge before releasing the
    /// token. Roots, renewals and exchanges outside cumulative policy have none.
    #[must_use]
    pub fn cumulative_charge(&self) -> Option<&CumulativeCharge> {
        self.charge.as_deref()
    }
}

/// What it takes to take a mint back, noted when the mint is made.
#[derive(Clone)]
enum Takeback {
    /// An exchange charged its tree, and may have reserved against cumulative limits and marked
    /// its operation as minted. Other mints of the tree may have been admitted against that
    /// state since, so it is not taken back.
    Exchange,
    /// A root opened its tree. `pod` is the pod it bound to that tree and no other, if it did.
    Root { pod: Option<(SpiffeId, PodUid)> },
    /// A renewal replaced `replaced`.
    Renewal { replaced: Jti },
}

/// What [`TokenService::withdraw`] took back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawn {
    /// A root: its tree and the lineage record of its token are gone, and so is the binding of
    /// a pod to that tree, so the pod may open another.
    Root,
    /// A renewal: its token's lineage record is gone, and the token it replaced may be renewed
    /// again.
    Renewal,
    /// Nothing: an exchange has charged its tree, and may have reserved against a cumulative
    /// limit and marked its operation as minted, and other mints may have been admitted
    /// against that state since. It stands until its tree ends.
    Charged,
    /// Nothing: the service holds no such mint any more. Its tree ended and was dropped, it was
    /// withdrawn already, or the tree holds more than the mint made.
    NotHeld,
}

impl Withdrawn {
    /// What was taken back, as fixed text for a log line.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Root => "the root and its tree were withdrawn",
            Self::Renewal => "the renewal was withdrawn",
            Self::Charged => "the exchange stays charged to its tree",
            Self::NotHeld => "the service holds no such mint",
        }
    }
}

impl std::fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedToken")
            .field("compact_jws", &"<redacted>")
            .field("claims", &self.claims)
            .field("mint_record", &self.mint_record)
            .finish()
    }
}

/// Errors returned by [`TokenService`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// The approval an exchange carried was not redeemed, or a ticket was not held
    /// ([`ApprovalRefusal`]). A decision; the ticket is as it was unless it says otherwise.
    #[error("approval refused: {0}")]
    Approval(#[from] ApprovalRefusal),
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
    /// Renewal requested outside the 15-minute
    /// [`RENEWAL_WINDOW`](tatarus_core::limits::delegation::RENEWAL_WINDOW)
    /// without fresh actor PoP (`RMP-031`).
    #[error("15-minute renewal window expired; fresh actor proof-of-possession required")]
    RenewalWindowExpired,
    /// The presented token was already renewed. Its successor is the token to renew (`RMP-031`).
    #[error("token was already renewed; renew its successor")]
    TokenAlreadyRenewed,
    /// A token minted for one operation, or carrying an approval, is not renewed: one operation
    /// has one token. The caller exchanges again under a new operation.
    #[error("a token bound to one operation or approval is not renewed")]
    OperationBoundTokenNotRenewable,
    /// The entry agent's grants reach more targets than one tree may name
    /// ([`MAX_TARGETS`](tatarus_token::MAX_TARGETS)).
    #[error("entry agent `{0}` reaches more targets than one delegation tree may name")]
    TooManyReachableTargets(BackendName),
    /// High-Assurance Mode (`high_assurance = true`) requires fresh actor proof-of-possession on every hop and renewal (`RMP-031`).
    #[error("high-assurance mode requires fresh cryptographic actor proof-of-possession")]
    HighAssuranceRequiresFreshPop,
    /// Forwarded SVID exchange proof failed verification or replay check (`ADR 0006`).
    #[error("forwarded actor SVID exchange proof failed: {0}")]
    InvalidActorProof(String),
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
    /// Only an exchange under a dispatch intent can issue a token for a high-impact
    /// or limited tool ([`ExchangeRequest::operation_binding`]).
    #[error("a token for high-impact tool `{tool}` of `{backend}` requires an operation")]
    OperationRequired {
        /// The backend entry.
        backend: BackendName,
        /// The high-impact tool.
        tool: ToolName,
    },
    /// A token for every tool of the backend would reach high-impact or limited
    /// tools without an intent. The mint must name the tool.
    #[error("a token for `{0}`, which has high-impact tools, must name the tool it is for")]
    ToolSelectorRequired(BackendName),
    /// The tool is under a cumulative limit and the exchange carries no canonical request to
    /// read the amount from ([`ExchangeRequest::canonical_request`], `RMP-037`).
    #[error(
        "a call of `{tool}` of `{backend}` is under a cumulative limit and the exchange carries no canonical request"
    )]
    RequestBytesRequired {
        /// The backend entry.
        backend: BackendName,
        /// The tool under the limit.
        tool: ToolName,
    },
    /// The canonical request the exchange carries does not hash to the request digest its
    /// operation binding names. The amount would be read from bytes other than the ones the
    /// enforcement point decided on, so nothing is read.
    #[error("the canonical request of operation `{0}` is not the one its binding names")]
    RequestDigestMismatch(OperationId),
    /// The amount a call under a cumulative limit spends could not be read from its canonical
    /// request (`RMP-037`). A call whose spend is unknown is never minted for.
    #[error("the amount the call spends could not be read: {0}")]
    Spend(#[from] SpendError),
    /// A user's root mint names an identity provider no [`SessionPolicy`] is configured for
    /// ([`TokenService::set_session_policy`]). Without one the service would not know whether
    /// to poll the provider, so no session of it is taken.
    #[error("no session policy is configured for identity provider `{0}`")]
    UnknownSessionIssuer(IssuerName),
    /// The session key the root mint names is on record for another person, tenant, provider
    /// or expectation. One session belongs to one person; a mint that says otherwise is
    /// refused rather than merged.
    #[error("the session key is on record for another person, tenant or identity provider")]
    SessionIdentityMismatch,
    /// The service requires a user's root mint to name the session the edge verified
    /// ([`TokenService::require_edge_sessions`]) and this one names none.
    #[error("a user's root mint must name the identity-provider session the edge verified")]
    SessionRequired,
    /// The identity-provider session allows no tree now: the provider ended it, its last edge
    /// token has expired with no check proving it alive, or it holds as many live trees as it
    /// may (`RMP-033`, ADR 0024). The refusal names the failed check for the receipt.
    #[error("the identity-provider session allows no token: {0}")]
    SessionRefused(#[from] SessionRefusal),
    /// A federated root mint reached a service with no [`FederationRouter`]
    /// ([`TokenService::set_federation_router`]).
    #[error("no federation router is configured")]
    FederationNotConfigured,
    /// The federated credential was refused by the provider's adapter, or no adapter is
    /// configured for the provider and tenant (`RMP-032`, `RMP-034`).
    #[error("federated credential refused: {0}")]
    Federation(#[from] FederationError),
    /// A verified workload has no signed mapping to a registered service.
    #[error("federated workload requires a signed workload binding")]
    FederatedWorkloadUnsupported,
    /// The entry agent is not in the tenant the federated credential is for, or the
    /// credential's adapter is configured for another tenant. A tenant's credential opens
    /// trees in that tenant alone.
    #[error(
        "federated credential for tenant `{credential}` cannot open a tree for an agent in `{agent}`"
    )]
    FederatedTenantMismatch {
        /// The tenant the credential and its adapter are for.
        credential: Namespace,
        /// The entry agent's namespace.
        agent: Namespace,
    },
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

/// The decision facts that cannot be supplied by a caller at exchange time.
struct IntentDecision {
    tool_pin: Sha256Digest,
    idempotency_key_digest: Option<Sha256Digest>,
    registry_version: u64,
    policy_bundle_versions: BTreeMap<Namespace, u64>,
}

/// A dispatch intent as it is offered to the store: what a mint is held to, and what decides
/// whether the store takes it.
struct OfferedIntent {
    intent: Intent,
    decision: IntentDecision,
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
    decision: IntentDecision,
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
    /// The operations that reserved, each with the totals it reserved under, so that an
    /// outcome finds its reservations without reading every total. An operation stays here
    /// once it has reserved, released or not: one operation reserves once.
    reserved_ops: BTreeMap<OperationId, Vec<TotalKey>>,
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

    /// Drops one tree with the lineage records of its tokens. Reservations and the operations
    /// that made them are not the tree's and stay, as they do when a tree ends.
    fn drop_tree(&mut self, txn: &Txn) {
        if let Some((_, _, record)) = self.trees.remove(txn) {
            self.ends.remove(&(record.expires_at, txn.clone()));
        }
        for jti in self.tokens.remove(txn).unwrap_or_default() {
            self.lineages.remove(&jti);
        }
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
            decision,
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
                decision,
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
    fn drop_ended_trees(&mut self, now: UnixMillis) -> Vec<Txn> {
        let mut dropped = Vec::new();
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
            dropped.push(txn);
        }
        dropped
    }

    /// The identity provider ended the session of these trees at `at`: each ends then, or
    /// at its own end if that is earlier, and nothing more is minted for it. A tree not on
    /// record is already gone.
    fn end_session_trees(&mut self, txns: &[Txn], at: UnixMillis) -> usize {
        let mut ended = 0_usize;
        for txn in txns {
            let Some((tree, version, record)) = self.trees.get_mut(txn) else {
                continue;
            };
            if tree.ends_at() <= at {
                continue;
            }
            self.ends.remove(&(record.expires_at, txn.clone()));
            tree.end_session(at);
            record.expires_at = tree.ends_at();
            *version = Version(version.0.saturating_add(1));
            self.ends.insert((record.expires_at, txn.clone()));
            ended = ended.saturating_add(1);
        }
        ended
    }
}

struct ActiveMintSession<'a> {
    store: &'a mut TransactionalStore,
    service_spiffe: &'a SpiffeId,
    pending_meta: IssuedTokenMeta,
    merged_isolation: StateIsolation,
    direct_actor_pop_at: Option<UnixMillis>,
    recorded: Option<MintRecord>,
    approvals: &'a mut ApprovalDesk,
    approval: Option<&'a ApprovalEvidence>,
    approval_use: Option<ApprovalUse>,
    now: UnixMillis,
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
            if self.store.reserved_ops.contains_key(res.operation) {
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

        // All fallible store checks passed. Redeem under the same exclusive
        // service borrow as the operation, reservations and mint counters.
        // A rejected exchange, signing failure or CAS conflict leaves the
        // approval available for the original call.
        if let Some(evidence) = self.approval {
            let (operation, _) = self
                .pending_meta
                .operation_binding
                .as_ref()
                .ok_or(Unavailable)?;
            let redemption = self
                .approvals
                .redeem(
                    &evidence.ticket_id,
                    &evidence.subject,
                    operation.clone(),
                    self.now,
                )
                .map_err(|_| Unavailable)?;
            self.approval_use = Some(redemption.approval_use);
        }
        *stored_tree = commit.tree.clone();
        *stored_ver = Version(stored_ver.0.saturating_add(1));
        txn_rec.calls_minted = txn_rec.calls_minted.saturating_add(1);
        txn_rec.state_isolation = txn_rec.state_isolation.max(self.merged_isolation);
        if let Some(pop_at) = self.direct_actor_pop_at {
            txn_rec.last_actor_pop_at = txn_rec.last_actor_pop_at.max(pop_at);
        }

        if let Some(res) = &commit.reserve {
            self.store.reserved_ops.insert(
                res.operation.clone(),
                res.totals.iter().map(|(key, _)| key.clone()).collect(),
            );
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

/// What became of a dispatch outcome offered to [`TokenService::register_durable_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeRegistration {
    /// The operation's reservations now stand as the outcome says. `counts` is whether they
    /// still count toward their running totals: a committed or unknown call counts, a
    /// rejected or unsent one is released.
    Applied {
        /// Whether the reservations still count.
        counts: bool,
    },
    /// The operation reserved nothing: its call was under no cumulative limit, or no token
    /// was minted for it.
    NoReservation,
    /// The outcome contradicts what is recorded for the operation. Nothing changed: the
    /// reservations count where either record says the call spent.
    Contradicted,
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
    /// dropping one would let a pod that held one tree's state serve another. The one
    /// exception is a pod bound to a tree whose root was withdrawn
    /// ([`TokenService::withdraw`]) before its token left the service, which held no state.
    pub pod_bindings: usize,
    /// Approval tickets held for redemption, redeemed ones included until room is needed
    /// ([`MAX_TICKETS_HELD`](crate::MAX_TICKETS_HELD)).
    pub approval_tickets: usize,
    /// Reservations against running totals that still count: each call under a cumulative
    /// limit reserves once under its user's total and once under its agent's, and a
    /// reservation is dropped when the call's outcome releases it
    /// ([`TokenService::register_durable_outcome`]). One that is never released is kept for
    /// the life of the process.
    pub reservations: usize,
    /// Identity-provider sessions on record: those with a live tree, and ended ones kept
    /// [`ENDED_SESSION_RETENTION`] past their end.
    pub sessions: usize,
}

/// The longest advisory agent label a tree may carry.
pub const ADVISORY_LABEL_MAX: usize = 256;

/// Whether `label` may be recorded as the advisory label of a tree: 1 to [`ADVISORY_LABEL_MAX`]
/// bytes of ASCII letters, digits and `._:/-`.
///
/// This is the rule a revocation entry's selector follows, so a label a tree carries is one a
/// kill can name, and a request cannot make the service keep a string of the size and spelling
/// the caller chose.
#[must_use]
pub fn valid_advisory_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= ADVISORY_LABEL_MAX
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

fn check_advisory_label(label: Option<&str>) -> Result<(), MintError> {
    match label {
        Some(label) if !valid_advisory_label(label) => {
            Err(MintError::InvalidParameter("invalid advisory_label"))
        }
        Some(_) | None => Ok(()),
    }
}

/// Check every way to issue a token against the current signed catalog (RMP-037).
/// Only an exchange can bind an operation. It must then verify the held intent.
fn check_tool_binding(
    backend: Option<&MinimalBackendEntry>,
    tool: Option<&ToolName>,
    operation: Option<&(OperationId, Sha256Digest)>,
) -> Result<(), MintError> {
    let Some(backend) = backend else {
        return Ok(()); // The resolved target is an agent.
    };
    match tool {
        Some(tool) if operation.is_none() && backend.is_high_impact(tool) => {
            Err(MintError::OperationRequired {
                backend: backend.name.clone(),
                tool: tool.clone(),
            })
        }
        None if backend.has_high_impact_tools() => {
            Err(MintError::ToolSelectorRequired(backend.name.clone()))
        }
        _ => Ok(()),
    }
}

/// The exchange proof identifies the actor. The egress peer supplies the key
/// binding, which can be different when a gateway forwards the request.
struct ExchangePeer<'a> {
    egress_peer: &'a PeerIdentity,
    actor_cert: Certificate<'a>,
    actor_pod: &'a PodUid,
    forwarder: Option<(SpiffeId, PodUid)>,
    actor_proof: ActorProof,
}

/// The parent and its caller as checked against the same tree and session.
struct ExchangeTree {
    caller_agent: MinimalAgentEntry,
    audience_spiffe: Option<SpiffeId>,
    snapshot: TxnRecord,
    session_bound: Option<UnixMillis>,
    window_anchor: UnixMillis,
    high_assurance: bool,
}

/// The core mint and the network host must account for the same spend.
struct ExchangeBudget<'a> {
    limits: Vec<Limit>,
    spend: Option<Spend<'a>>,
    charge: Option<Box<CumulativeCharge>>,
}

/// Check the binding and size before hashing. A caller can omit the bytes
/// when the tool does not require a cumulative spend.
fn bound_request_bytes<'a>(
    bytes: Option<&'a [u8]>,
    binding: Option<&(OperationId, Sha256Digest)>,
) -> Result<Option<&'a [u8]>, MintError> {
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let Some((operation, request_digest)) = binding else {
        return Err(MintError::InvalidParameter(
            "a canonical request is carried only with an operation binding",
        ));
    };
    if bytes.len() > MCP_REQUEST_MAX {
        return Err(MintError::InvalidParameter(
            "the canonical request is larger than an MCP request may be",
        ));
    }
    if sha256(bytes) != *request_digest {
        return Err(MintError::RequestDigestMismatch(operation.clone()));
    }
    Ok(Some(bytes))
}

/// Preserve an unbounded session's existing lifetime selection, including
/// the core's default, and never extend a shorter dispatch deadline.
fn session_limited_lifetime(
    lifetime: Option<Duration>,
    session_bound: Option<UnixMillis>,
    now: UnixMillis,
) -> Result<Option<Duration>, MintError> {
    let Some(at) = session_bound else {
        return Ok(lifetime);
    };
    let left = at.since(now);
    if left < MIN_TOKEN_LIFETIME {
        return Err(MintError::TreeExpiredOrExhausted);
    }
    Ok(Some(lifetime.unwrap_or(TOKEN_MAX_TTL).min(left)))
}

struct RequiredPayment {
    route: PaymentRoute,
    scope: ScopeName,
    workload: SpiffeId,
}

impl RequiredPayment {
    fn matches_catalog(&self, catalog: &SignedEntryCatalog) -> bool {
        catalog
            .backend_by_name(&self.route.backend)
            .is_some_and(|entry| {
                entry.namespace == self.route.tenant
                    && entry.resource_uri == self.route.target
                    && entry.spiffe_id == self.workload
                    && entry.destructive_scopes.contains(&self.scope)
            })
    }
}

mod ceremony;
mod exchange;
mod federated_mint;
mod keys;
mod renewal;
mod root_mint;
mod sessions;

/// Phase 1 Token Service (`RMP-029`, `RMP-031`, `RMP-043`, `RMP-045`, `RMP-047`).
pub struct TokenService {
    service_spiffe: SpiffeId,
    issuer_uri: ResourceUri,
    working_key: SigningKey,
    working_cert: Envelope,
    /// The span `working_cert` covers.
    working_window: (UnixMillis, UnixMillis),
    /// Certificates verifiers accept: the superseded ones still in their grace, then the active.
    published_certs: Vec<Envelope>,
    /// When each superseded certificate in `published_certs` stops being published, in order.
    superseded_until: Vec<UnixMillis>,
    catalog: SignedEntryCatalog,
    store: TransactionalStore,
    /// How many dispatch intents are kept on record at once.
    intent_capacity: usize,
    pod_isolation: BTreeMap<(SpiffeId, PodUid), PodBindingState>,
    /// The changes to `pod_isolation` the host has not taken yet, when it keeps them.
    pod_binding_changes: Option<Vec<PodBindingChange>>,
    /// The session rules of each identity provider, by configured name.
    session_policies: BTreeMap<IssuerName, SessionPolicy>,
    /// The identity-provider sessions with a live tree, and the ended ones still remembered.
    /// The stored key's allocation identifies one continuous session to in-flight probes.
    sessions: BTreeMap<Arc<SessionKey>, Session>,
    /// The session each user tree opened under one belongs to.
    tree_sessions: BTreeMap<Txn, SessionKey>,
    /// Whether a user's root mint without a session is refused.
    edge_sessions_required: bool,
    /// The adapters that verify federated credentials, by tenant and provider.
    federation: Option<FederationRouter>,
    /// The signed catalog takes precedence over any programmatic router.
    signed_routes: Option<crate::oidc::Routes>,
    federation_instance: Arc<()>,
    /// The approval tickets held for redemption at the mint, and the Registry their approvers
    /// are checked against.
    approvals: ApprovalDesk,
    required_payments: BTreeMap<BackendName, RequiredPayment>,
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

        let signed_routes = crate::oidc::Routes::compile(&catalog)
            .map_err(|_| MintError::InvalidParameter("invalid signed federation routes"))?;
        let session_policies = signed_routes
            .as_ref()
            .map(crate::oidc::Routes::policies)
            .unwrap_or_default();
        Ok(Self {
            signed_routes,
            federation_instance: Arc::new(()),
            service_spiffe,
            issuer_uri,
            working_key,
            published_certs: vec![working_cert.clone()],
            superseded_until: Vec::new(),
            working_cert,
            working_window: (now, now.plus(WORKING_KEY_TTL)),
            catalog,
            store: TransactionalStore::default(),
            intent_capacity: MAX_INTENTS_ON_RECORD,
            pod_isolation: BTreeMap::new(),
            pod_binding_changes: None,
            session_policies,
            sessions: BTreeMap::new(),
            tree_sessions: BTreeMap::new(),
            edge_sessions_required: false,
            federation: None,
            approvals: ApprovalDesk::new(),
            required_payments: BTreeMap::new(),
        })
    }

    /// Returns the verified [`SignedEntryCatalog`] currently loaded.
    #[must_use]
    pub const fn catalog(&self) -> &SignedEntryCatalog {
        &self.catalog
    }

    /// Require the pinned native payment ceremony for a dedicated payment backend.
    /// Install from trusted policy before serving traffic. A protected backend
    /// admits one tool and one destructive scope, only by approved exchange.
    ///
    /// # Errors
    /// Consumes the service on duplicate or incompatible policy so an invalid
    /// configuration cannot leave a usable service with a weaker requirement.
    pub fn with_required_payment(
        mut self,
        route: PaymentRoute,
        scope: ScopeName,
    ) -> Result<Self, MintError> {
        let backend = self
            .catalog
            .backend_by_name(&route.backend)
            .ok_or(ApprovalRefusal::PaymentRequired)?;
        let required = RequiredPayment {
            route,
            scope,
            workload: backend.spiffe_id.clone(),
        };
        if !required.matches_catalog(&self.catalog)
            || self.required_payments.contains_key(&required.route.backend)
        {
            return Err(ApprovalRefusal::PaymentRequired.into());
        }
        self.required_payments
            .insert(required.route.backend.clone(), required);
        Ok(self)
    }

    /// Atomically replaces the loaded [`SignedEntryCatalog`] only when the new catalog has a
    /// strictly higher `version` (`RMP-043` anti-rollback).
    ///
    /// # Errors
    /// Returns [`MintError::InvalidParameter`] if the version does not increase
    /// or the federation bindings change. Restart to change a binding, after
    /// draining credentials as described in the federation runbook.
    /// Rejects a replacement that detaches a protected payment backend from its policy.
    pub fn update_catalog(&mut self, next: SignedEntryCatalog) -> Result<(), MintError> {
        if next.version() <= self.catalog.version() {
            return Err(MintError::InvalidParameter(
                "entry catalog version must strictly increase",
            ));
        }
        // Rebuilding the router here would clear its replay cache.
        if self.catalog.federation != next.federation {
            return Err(MintError::InvalidParameter(
                "changing federation bindings requires restart",
            ));
        }
        if self
            .required_payments
            .values()
            .any(|p| !p.matches_catalog(&next))
        {
            return Err(ApprovalRefusal::PaymentRequired.into());
        }
        self.catalog = next;
        Ok(())
    }

    /// Gives the service the Registry it checks approvers against at redemption: whose
    /// credential signed, whether the person is revoked or still in the group, who owns each
    /// agent in the actor chain. Until one is given, no approval is redeemed and every exchange
    /// that carries one is refused ([`ApprovalRefusal::NoRegistry`]). A later Registry
    /// replaces the earlier one for the tickets still held.
    pub fn set_approver_registry(&mut self, registry: Registry) {
        self.approvals.set_registry(registry);
    }

    /// The exclusions and live standing read at redemption beside the Registry: the users and
    /// actors of linked trees, people revoked since the Registry was signed, a live group
    /// snapshot. Empty until set.
    pub fn set_approval_exclusions(&mut self, exclusions: ExclusionContext) {
        self.approvals.set_exclusions(exclusions);
    }

    /// Holds an approval ticket for redemption at the mint of the approved call's token
    /// (`ADR 0012`). This compatibility path for pre-collected tickets is disabled
    /// by [`Self::with_approval_origin`].
    ///
    /// # Errors
    /// [`MintError::Approval`] with [`ApprovalRefusal::CeremonyMode`],
    /// [`ApprovalRefusal::DuplicateTicket`] or
    /// [`ApprovalRefusal::TooManyTickets`].
    pub fn hold_approval_ticket(&mut self, ticket: Ticket) -> Result<(), MintError> {
        self.approvals.hold(ticket).map_err(MintError::Approval)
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
        let dropped = self.expire_trees(now);
        self.prune_sessions(now);
        dropped
    }

    // A mint only visits the sessions of trees whose deadline passed. The
    // full sweep also collects ended sessions past their retention period.
    fn expire_trees(&mut self, now: UnixMillis) -> usize {
        let dropped = self.store.drop_ended_trees(now);
        for txn in &dropped {
            if let Some(key) = self.tree_sessions.remove(txn)
                && let Some(session) = self.sessions.get_mut(&key)
            {
                session.end_tree(txn);
                if !session.is_ended()
                    && session.live_trees().is_empty()
                    && session.trees_to_end().is_empty()
                {
                    self.sessions.remove(&key);
                }
            }
        }
        dropped.len()
    }

    /// Check the original operation again after asynchronous storage work.
    /// A conflicting record invalidates the intent even if its mint started
    /// before the conflicting page arrived.
    #[must_use]
    pub fn cumulative_intent_current(&self, minted: &MintedToken, now: UnixMillis) -> bool {
        minted.cumulative_charge().is_some_and(|charge| {
            self.store
                .intent_for(&charge.operation_id)
                .is_some_and(|held| held.minted && held.intent.call_deadline > now)
        })
    }

    /// Discard a provisional local debit only after the shared writer has
    /// definitively declined this unpublished mint. Keep the operation spent
    /// and the tree charged. Never call this for timeouts, lost acknowledgements
    /// or Receipt WAL failures, where the shared debit might have committed.
    pub fn discard_declined_charge(&mut self, minted: &MintedToken) {
        let Some(charge) = minted.cumulative_charge() else {
            return;
        };
        let id = &charge.operation_id;
        let Some(keys) = self.store.reserved_ops.get(id) else {
            return;
        };
        // Both reservations must still be provisional. An attested outcome
        // received during the database wait takes precedence over cleanup.
        if keys.len() != 2
            || !keys.iter().all(|key| {
                self.store.totals.get(key).is_some_and(|(rows, _)| {
                    rows.iter()
                        .any(|r| r.operation == *id && r.standing == Standing::Reserved)
                })
            })
        {
            return;
        }
        for key in keys {
            if let Some((rows, version)) = self.store.totals.get_mut(key) {
                rows.retain(|r| r.operation != *id);
                *version = Version(version.0.saturating_add(1));
            }
        }
    }

    /// Takes back a mint whose record could not be made durable, so that a token that was never
    /// handed out leaves nothing behind that would refuse the next honest request.
    ///
    /// A token goes out only after its record is on the Receipt WAL. When the record cannot be
    /// written the host refuses the request and drops the token, and the state the mint
    /// committed stays unless it is taken back: a root's tree, with the pod it bound to it,
    /// would refuse that pod's next root for the life of the process
    /// ([`MintError::StateIsolationViolation`]), and a renewal would refuse the next renewal of
    /// the token it replaced ([`MintError::TokenAlreadyRenewed`]).
    ///
    /// Only what can be taken back exactly is. A root and a renewal were secret until now, so no
    /// other mint can have been built on them, and they are taken back whole. An exchange is not
    /// ([`Withdrawn::Charged`]): it charged its tree, and may have reserved against a cumulative
    /// limit and marked its operation as minted, and other mints may have been admitted against
    /// that state since. That stands until the tree ends (`TD8`).
    ///
    /// `now` is the time of the call, for dropping a session left with no tree.
    ///
    /// The token must not have been handed to anyone. Withdrawing one that was removes its tree
    /// from under its holder and frees a pod that has held the tree's state.
    pub fn withdraw(&mut self, minted: &MintedToken, now: UnixMillis) -> Withdrawn {
        let txn = &minted.claims.txn;
        let jti = &minted.claims.jti;
        match &minted.takeback {
            Takeback::Exchange => Withdrawn::Charged,
            Takeback::Root { pod } => {
                // The tree of this root holds this token and no other: nothing was built on it.
                // A tree that holds more is not what the mint made.
                let only_this = self.store.tokens.get(txn).map(Vec::as_slice)
                    == Some(std::slice::from_ref(jti));
                if !only_this {
                    return Withdrawn::NotHeld;
                }
                self.store.drop_tree(txn);
                if let Some(key) = self.tree_sessions.remove(txn)
                    && let Some(session) = self.sessions.get_mut(&key)
                {
                    session.end_tree(txn);
                }
                // Checked again here, so that this rule does not rest on the mint alone: only a
                // pod bound to this tree is freed, and a pod bound to a user never is.
                if let Some(key) = pod
                    && self.pod_isolation.get(key) == Some(&PodBindingState::PerTxn(txn.clone()))
                    && let Some(state) = self.pod_isolation.remove(key)
                {
                    self.note_pod_binding(PodBindingChange::Released(PodBindingRecord::of(
                        key, &state,
                    )));
                }
                self.prune_sessions(now);
                Withdrawn::Root
            }
            Takeback::Renewal { replaced } => {
                let was_held = self.store.tokens.get_mut(txn).is_some_and(|tokens| {
                    let before = tokens.len();
                    tokens.retain(|token| token != jti);
                    tokens.len() != before
                });
                if !was_held {
                    return Withdrawn::NotHeld;
                }
                self.store.lineages.remove(jti);
                if let Some((_, meta)) = self.store.lineages.get_mut(replaced) {
                    meta.renewed = false;
                }
                // The tree's version stays where the renewal moved it: a version only moves
                // forward, and a mint that read the tree meanwhile reads again.
                if let Some((_, _, record)) = self.store.trees.get_mut(txn) {
                    record.calls_minted = record.calls_minted.saturating_sub(1);
                }
                Withdrawn::Renewal
            }
        }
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
            reservations: self
                .store
                .totals
                .values()
                .map(|(reservations, _)| reservations.len())
                .sum(),
            sessions: self.sessions.len(),
            approval_tickets: self.approvals.held(),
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
    /// target or request, was written as low impact without the exact signed internal read
    /// declaration, or has less than two seconds left to its call deadline (`F118-1`). The target is the resource, the Registry entry and
    /// the tool: the exchange names all three as the intent does, so the tool the revocation
    /// list is asked about is the tool the enforcement point decided on. The token expires
    /// no later than the call deadline. One token is minted for an operation: a second
    /// exchange that names it is refused with [`MintError::OperationAlreadyMinted`].
    ///
    /// **What does not.** An exchange that names no operation reads no intent, and neither
    /// does `renew`, which refuses a token minted for an operation. The intent's approval
    /// digest must be the `H` of the approval the exchange redeems, and absent when it
    /// redeems none: an intent written under an approval the exchange does not carry is
    /// refused with [`CoreMintError::IntentMismatch`] rather than minted for without it.
    ///
    /// **What is reserved against it.** Where the entry file puts the tool under a cumulative
    /// limit ([`MinimalBackendEntry::cumulative_limits`], `RMP-037`), the mint reads the
    /// amount from the canonical request the exchange carries, checks that the intent names
    /// those bytes, and reserves the amount under the user's and the agent's running totals
    /// in the commit that charges the tree, or refuses with [`CoreMintError::OverLimit`]. The
    /// outcome that closes the intent moves the reservation
    /// ([`TokenService::register_durable_outcome`]).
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
            decision: IntentDecision {
                tool_pin: statement.tool_pin,
                idempotency_key_digest: statement.idempotency_key_digest,
                registry_version: statement.registry_version,
                policy_bundle_versions: statement.policy_bundle_versions.as_map().clone(),
            },
            intent: Intent {
                operation: operation(),
                txn: statement.txn.clone(),
                sub: statement.sub.clone(),
                actor: statement.actor.clone(),
                target: statement.target.clone(),
                request: statement.request_digest,
                high_impact: statement.high_impact,
                call_deadline: statement.call_deadline,
                approval: statement.approval_h,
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

    /// Whether the verified feed has delivered this exact WAL record without
    /// a conflicting intent. The exchange still checks all fields, time and
    /// single use under the service lock before issuing a token.
    #[must_use]
    pub fn holds_intent(&self, operation: &OperationId, digest: Sha256Digest) -> bool {
        self.store
            .intent_for(operation)
            .is_some_and(|held| held.record == digest)
    }

    /// Records what became of a call under cumulative limits: the outcome that closed its
    /// dispatch intent moves the standing of the reservations its mint made
    /// ([`Standing::after`]), so that a call that was rejected or never sent stops counting
    /// toward its running totals, and one the backend confirmed counts for good (`RMP-037`).
    ///
    /// Only an [`Attested`] statement is taken, for the reason [`register_durable_intent`]
    /// gives: its reader verified the record and the writer's grant, which for an outcome is
    /// the enforcement point that dispatched the call or, for a person's decision, a
    /// resolver. A caller cannot release a reservation with a statement nobody signed.
    ///
    /// An outcome that contradicts what is recorded (a committed call reported rejected, a
    /// released one reported committed) changes nothing: the reservations stand as they
    /// were, and count where either record says the call spent. An outcome for an operation
    /// that reserved nothing changes nothing either. Repeating an outcome is idempotent.
    ///
    /// [`register_durable_intent`]: TokenService::register_durable_intent
    pub fn register_durable_outcome(
        &mut self,
        outcome: &Attested<DispatchOutcome>,
    ) -> OutcomeRegistration {
        let statement = outcome.statement();
        let operation = &statement.operation_id;
        let Some(keys) = self.store.reserved_ops.get(operation) else {
            return OutcomeRegistration::NoReservation;
        };
        // Every reservation an operation made stands the same way: they are made together,
        // in one commit, and moved together here. The first found says where they stand; a
        // released one was dropped, so none found means the call spent nothing.
        let standing = keys
            .iter()
            .filter_map(|key| self.store.totals.get(key))
            .flat_map(|(reservations, _)| reservations.iter())
            .find(|reservation| reservation.operation == *operation)
            .map(|reservation| reservation.standing)
            .unwrap_or(Standing::Released);
        let Some(next) = standing.after(statement.outcome) else {
            return OutcomeRegistration::Contradicted;
        };
        for key in keys {
            if let Some((reservations, _)) = self.store.totals.get_mut(key) {
                if next.counts() {
                    for reservation in reservations
                        .iter_mut()
                        .filter(|reservation| reservation.operation == *operation)
                    {
                        reservation.standing = next;
                    }
                } else {
                    reservations.retain(|reservation| reservation.operation != *operation);
                }
            }
        }
        OutcomeRegistration::Applied {
            counts: next.counts(),
        }
    }

    /// Derives an opaque, pseudonymous [`UserHandle`] (`usr_<16hex>`) via [`KeyManager::derive`]
    /// under [`tatarus_crypto::DerivationMaster::SubjectMap`] (`RMP-020`).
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
        tatarus_crypto::keymanager::derive_user_handle(
            key_manager,
            &self.service_spiffe,
            tenant,
            idp_issuer,
            idp_subject,
        )
        .map_err(|error| MintError::KeyManagement(error.to_string()))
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
            self.bind_pod(key, state);
        }
        Ok(())
    }

    fn bind_pod(&mut self, key: (SpiffeId, PodUid), state: PodBindingState) {
        self.note_pod_binding(PodBindingChange::Bound(PodBindingRecord::of(&key, &state)));
        self.pod_isolation.insert(key, state);
    }

    fn note_pod_binding(&mut self, change: PodBindingChange) {
        if let Some(changes) = self.pod_binding_changes.as_mut() {
            changes.push(change);
        }
    }

    /// Starts keeping every change to the pod bindings for the host to take
    /// ([`TokenService::take_pod_binding_changes`]).
    ///
    /// A host that outlives a restart calls this once, before it serves, and after each call
    /// that can mint or withdraw takes the changes and makes them durable before the token
    /// leaves: a binding that is forgotten lets a pod that holds one user's state serve
    /// another. A host that never takes them must not call this, since they would only grow.
    pub fn keep_pod_binding_changes(&mut self) {
        self.pod_binding_changes.get_or_insert_with(Vec::new);
    }

    /// The bindings held now, one record each, in the map's order.
    ///
    /// A host compacts its journal to this set. The records are the live state, not the
    /// append-only history.
    #[must_use]
    pub fn pod_binding_snapshot(&self) -> Vec<PodBindingRecord> {
        self.pod_isolation
            .iter()
            .map(|(key, state)| PodBindingRecord::of(key, state))
            .collect()
    }

    /// Whether [`TokenService::take_pod_binding_changes`] would return anything.
    ///
    /// A host that writes the changes under a lock of its own asks this with the service
    /// locked, and takes them only once it holds that lock too: changes taken first and
    /// written later can be overtaken by a later change to the same pod, and a journal that
    /// holds the two out of order contradicts itself.
    #[must_use]
    pub fn has_pod_binding_changes(&self) -> bool {
        self.pod_binding_changes
            .as_ref()
            .is_some_and(|changes| !changes.is_empty())
    }

    /// The changes to the pod bindings since the last call, oldest first. Empty unless
    /// [`TokenService::keep_pod_binding_changes`] was called.
    pub fn take_pod_binding_changes(&mut self) -> Vec<PodBindingChange> {
        self.pod_binding_changes
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Applies one stored change, as a host does for each record it kept, in order, before it
    /// serves. The change is not reported again by [`TokenService::take_pod_binding_changes`].
    ///
    /// A binding that is already held as stored, and a release of a binding that is not held
    /// at all, are accepted: a host may have written a change and stopped before it knew.
    ///
    /// # Errors
    /// Returns [`PodBindingConflict`] when the pod is held for something else than the change
    /// says. Nothing is changed, and the host must stop: bindings it cannot read are bindings
    /// it cannot enforce.
    pub fn restore_pod_binding(
        &mut self,
        change: PodBindingChange,
    ) -> Result<(), PodBindingConflict> {
        match change {
            PodBindingChange::Bound(record) => {
                let (key, state) = record.into_parts();
                match self.pod_isolation.get(&key) {
                    None => {
                        self.pod_isolation.insert(key, state);
                        Ok(())
                    }
                    Some(held) if *held == state => Ok(()),
                    Some(_) => Err(PodBindingConflict),
                }
            }
            PodBindingChange::Released(record) => {
                let (key, state) = record.into_parts();
                match self.pod_isolation.get(&key) {
                    None => Ok(()),
                    Some(held) if *held == state => {
                        self.pod_isolation.remove(&key);
                        Ok(())
                    }
                    Some(_) => Err(PodBindingConflict),
                }
            }
        }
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
mod exchange_plan_tests {
    use super::*;

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    #[test]
    fn binding_accepts_optional_bytes_and_the_inclusive_size_limit() {
        let operation = OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001").unwrap();
        let bytes = vec![0; MCP_REQUEST_MAX];
        let binding = (operation, sha256(&bytes));

        assert_eq!(bound_request_bytes(None, None), Ok(None));
        assert_eq!(bound_request_bytes(None, Some(&binding)), Ok(None));
        assert_eq!(
            bound_request_bytes(Some(&bytes), Some(&binding)),
            Ok(Some(bytes.as_slice()))
        );
    }

    #[test]
    fn byte_checks_report_missing_binding_then_size_then_digest() {
        let operation = OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001").unwrap();
        let binding = (operation, sha256(b"{}"));
        let mut bytes = vec![0; MCP_REQUEST_MAX];
        bytes.push(0);

        assert_eq!(
            bound_request_bytes(Some(&bytes), None),
            Err(MintError::InvalidParameter(
                "a canonical request is carried only with an operation binding",
            ))
        );
        assert_eq!(
            bound_request_bytes(Some(&bytes), Some(&binding)),
            Err(MintError::InvalidParameter(
                "the canonical request is larger than an MCP request may be",
            ))
        );
        assert_eq!(
            bound_request_bytes(Some(b"[]"), Some(&binding)),
            Err(MintError::RequestDigestMismatch(binding.0))
        );
    }

    #[test]
    fn session_deadline_preserves_the_default_and_only_shortens_a_call() {
        let short = Some(Duration::from_secs(5));
        let long = Some(Duration::from_secs(15));
        let beyond_max = Some(Duration::from_secs(120));
        for (call, session, expected) in [
            (None, None, None),
            (short, None, short),
            (None, beyond_max, Some(TOKEN_MAX_TTL)),
            (None, short, short),
            (short, long, short),
            (long, short, short),
        ] {
            let bound = session.map(|left| NOW.plus(left));
            assert_eq!(session_limited_lifetime(call, bound, NOW), Ok(expected));
        }
    }

    #[test]
    fn exactly_one_second_left_in_the_session_is_sufficient() {
        let expiry = NOW.plus(Duration::from_secs(1));
        assert_eq!(
            session_limited_lifetime(None, Some(expiry), NOW),
            Ok(Some(Duration::from_secs(1)))
        );
        let later = NOW.plus(Duration::from_millis(1));
        assert_eq!(
            session_limited_lifetime(None, Some(expiry), later),
            Err(MintError::TreeExpiredOrExhausted)
        );
    }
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
            decision: IntentDecision {
                tool_pin: Sha256Digest::from_bytes([n; 32]),
                idempotency_key_digest: None,
                registry_version: 1,
                policy_bundle_versions: BTreeMap::from([(
                    Namespace::parse("platform").unwrap_or_else(|err| parse(&err)),
                    1,
                )]),
            },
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
                approval: None,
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

#[cfg(test)]
mod certificate_tests {
    use super::*;

    const FIRST: UnixMillis = UnixMillis(1_800_000_000_000);
    const LAST: UnixMillis = UnixMillis(1_800_000_030_000);
    const MILLISECOND: Duration = Duration::from_millis(1);

    const OUTSIDE: MintError =
        MintError::InvalidParameter("peer certificate is outside its validity period");

    fn spiffe() -> SpiffeId {
        SpiffeId::parse("spiffe://dev.example/ns/finance/sa/agent")
            .unwrap_or_else(|error| panic!("{error}"))
    }

    fn pod() -> PodUid {
        PodUid::parse("pod-00000000-0000-4000-8000-000000000017")
            .unwrap_or_else(|error| panic!("{error}"))
    }

    fn certificate<'a>(
        spiffe_id: &'a SpiffeId,
        pod_uid: Option<&'a PodUid>,
        thumbprint: &'a Sha256Digest,
    ) -> Certificate<'a> {
        Certificate {
            spiffe_id,
            pod_uid,
            thumbprint,
            not_before: FIRST,
            not_after: LAST,
        }
    }

    #[test]
    fn a_certificate_serves_from_its_first_instant_to_its_last_and_not_outside() {
        let (id, pod, thumbprint) = (spiffe(), pod(), Sha256Digest::from_bytes([7; 32]));
        let cert = certificate(&id, Some(&pod), &thumbprint);
        assert_eq!(peer_pod(cert, FIRST.minus(MILLISECOND)), Err(OUTSIDE));
        assert_eq!(peer_pod(cert, FIRST), Ok(&pod));
        assert_eq!(peer_pod(cert, LAST), Ok(&pod));
        assert_eq!(peer_pod(cert, LAST.plus(MILLISECOND)), Err(OUTSIDE));
    }

    #[test]
    fn a_pod_instance_kill_does_not_match_an_edge_that_names_no_pod() {
        let edge = SpiffeId::parse("spiffe://dev.example/ns/edge/sa/portal")
            .unwrap_or_else(|error| panic!("{error}"));
        let killed = PodUid::parse("pod-00000000-0000-4000-8000-000000000108")
            .unwrap_or_else(|error| panic!("{error}"));
        let mut set = RevocationSet::new();
        set.insert(RevocationSelector::PodInstance(killed.clone()));
        // No instance on the certificate: this kill has nothing to match, and it does not
        // become a kill of the whole workload.
        assert!(set.check_edge(&edge, None).is_ok());
        assert!(matches!(
            set.check_edge(&edge, Some(&killed)),
            Err(MintError::Revoked {
                kind: "pod_uid",
                advisory: false,
            })
        ));
        // A different instance of the same workload is not the killed one.
        let sibling = PodUid::parse("pod-00000000-0000-4000-8000-000000000109")
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(set.check_edge(&edge, Some(&sibling)).is_ok());
        // The same edge, still with no pod, is reached by a kill of its workload or tenant.
        set.insert(RevocationSelector::Workload(edge.clone()));
        assert!(matches!(
            set.check_edge(&edge, None),
            Err(MintError::Revoked {
                kind: "spiffe_id",
                advisory: false,
            })
        ));
        let mut tenant = RevocationSet::new();
        let namespace = edge
            .namespace()
            .unwrap_or_else(|| panic!("the edge id has a namespace"));
        tenant.insert(RevocationSelector::TenantNamespace(namespace));
        assert!(matches!(
            tenant.check_edge(&edge, None),
            Err(MintError::Revoked {
                kind: "tenant_namespace",
                advisory: false,
            })
        ));
    }

    #[test]
    fn a_certificate_that_names_no_pod_is_refused_inside_its_period() {
        let (id, thumbprint) = (spiffe(), Sha256Digest::from_bytes([7; 32]));
        let cert = certificate(&id, None, &thumbprint);
        assert_eq!(
            peer_pod(cert, FIRST),
            Err(MintError::InvalidParameter(
                "peer certificate must identify its pod"
            ))
        );
    }
}
