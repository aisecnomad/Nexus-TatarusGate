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
use tatarus_core::{
    BackendName, Jti, KeyId, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, TaintFlags, TaintView, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::random::random_array;
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, RandomError, RootKeyClass, SignatureAlgorithm,
    SigningKey,
};
use tatarus_exchange_proof::{
    ExchangeRequest as ProofExchangeRequest, ProofError, ReplayStore, verify_and_consume,
};
use tatarus_net::{IdentitySource, PeerIdentity};
use tatarus_registry::StateIsolation;
use tatarus_token::{
    ActorChain, ActorProof, CalleeKind, Caller as CoreCaller, Commit, Committed, Confirmation,
    DelegationClaims, ExchangeError, ExchangeRequest as CoreExchangeRequest, Intent, Limit,
    Lineage, MAX_CLOCK_SKEW, MAX_PINNED_KEYS, MintEntry, MintError as CoreMintError, MintInputs,
    MintPorts, Reservation, Scope, Snapshot, Spend, Standing, Stored, Target as CoreTarget, Total,
    TotalKey, TotalsRead, TreeError, TreeRecord, TreeSpec, Unavailable, Version, WorkingKey,
    mint as core_mint, sign as core_sign,
};
use tatarus_trust::{
    CertificateError, CertificateRequest, KeyCertificate, TrustRoots, WorkingKeyClass,
    issue_key_certificate, verify_key_certificate,
};
use tatarus_wal::statement::{MintKind, MintRecord, Scopes, Statement};
use tatarus_wal::{WalAccess, WalRecord};

use crate::claims::{ResourceVerifyError, verify_token_cryptography_and_profile};
use crate::entry_file::{PRODUCTION_MIN_REVIEWERS, SignedEntryCatalog};

const MIN_TOKEN_LIFETIME: Duration = Duration::from_secs(1);

/// The seven revocation selectors checked at mint and renewal (`REV-012..023`) plus authenticated
/// IdP session cutoffs (`RMP-033`, `V23`).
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

    fn check_workload_and_namespace(&self, id: &SpiffeId) -> Result<(), MintError> {
        let namespace = id.namespace().ok_or(MintError::InvalidParameter(
            "workload SPIFFE ID has no platform namespace",
        ))?;
        let kind = if self.workloads.contains(id) {
            "spiffe_id"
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
        // `CC-SWARM-011`: Because minted tokens carry backend `aud` + `scope` without a
        // per-tool claim, omitting `target_tool` when ANY tool on `target_backend` is
        // revoked must fail closed rather than issuing a backend-wide token.
        match q.target_tool {
            Some(tool) => {
                if self
                    .tools
                    .contains(&(q.target_backend.clone(), tool.clone()))
                {
                    return Err(MintError::Revoked {
                        kind: "tool",
                        advisory: false,
                    });
                }
            }
            None => {
                if self
                    .tools
                    .iter()
                    .any(|(backend, _)| backend == q.target_backend)
                {
                    return Err(MintError::Revoked {
                        kind: "tool",
                        advisory: false,
                    });
                }
            }
        }
        if self.namespaces.contains(q.actor_ns)
            || self.namespaces.contains(q.target_ns)
            || q.actor_spiffe
                .namespace()
                .is_some_and(|ns| self.namespaces.contains(&ns))
            || q.target_spiffe
                .namespace()
                .is_some_and(|ns| self.namespaces.contains(&ns))
        {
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PodBindingState {
    PerTxn(Txn),
    SingleUser(Subject),
}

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
    /// Optional `OperationId` + canonical request digest when minting for a high-impact call.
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
    /// Outbound canonical body bytes hashed in the proof (`body_hash`).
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
    pub target_tool: Option<ToolName>,
    /// Requested attenuated scopes (`<=` approved agent grant for `target_backend`).
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Optional `(OperationId, request_digest)` for high-impact calls.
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
    /// Tree call budget (`CALLS_PER_TREE = 200`) or tree lifetime (`TREE_MAX_TTL = 8h`) exceeded.
    #[error("delegation tree lifetime expired or call budget exhausted")]
    TreeExpiredOrExhausted,
    /// Renewal requested outside the 15-minute [`RENEWAL_WINDOW`] without fresh actor PoP (`RMP-031`).
    #[error("15-minute renewal window expired; fresh actor proof-of-possession required")]
    RenewalWindowExpired,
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

#[derive(Default)]
struct TransactionalStore {
    trees: BTreeMap<Txn, (TreeRecord, Version, TxnRecord)>,
    lineages: BTreeMap<Jti, (Lineage, IssuedTokenMeta)>,
    intents: BTreeMap<OperationId, Intent>,
    totals: BTreeMap<TotalKey, (Vec<Reservation>, Version)>,
    reserved_ops: BTreeSet<OperationId>,
    mint_log: Vec<MintRecord>,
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
        Ok(self.store.intents.get(operation).cloned())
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

        self.store.lineages.insert(
            child_jti,
            (commit.lineage.clone(), self.pending_meta.clone()),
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
        self.store.mint_log.push(rec.clone());
        self.recorded = Some(rec);
        Ok(())
    }
}

/// Phase 1 Token Service (`RMP-029`, `RMP-031`, `RMP-043`, `RMP-045`, `RMP-047`).
pub struct TokenService {
    service_spiffe: SpiffeId,
    issuer_uri: ResourceUri,
    working_key: SigningKey,
    working_cert: Envelope,
    published_certs: Vec<Envelope>,
    /// Per-cert retention deadline in lockstep with `published_certs`.
    /// The active cert (last entry) is retained until its `not_after`;
    /// superseded certs are clamped to `rotation_time + TOKEN_MAX_TTL + MAX_CLOCK_SKEW`
    /// (`CC-SWARM-012`).
    published_cert_retain_until: Vec<UnixMillis>,
    catalog: SignedEntryCatalog,
    store: TransactionalStore,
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
        let not_after = now.plus(WORKING_KEY_TTL);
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
                not_after,
            },
        )
        .map_err(|e: CertificateError| MintError::KeyManagement(e.to_string()))?;

        Ok(Self {
            service_spiffe,
            issuer_uri,
            working_key,
            published_certs: vec![working_cert.clone()],
            published_cert_retain_until: vec![not_after],
            working_cert,
            catalog,
            store: TransactionalStore::default(),
            pod_isolation: BTreeMap::new(),
        })
    }

    /// Rotates the active ES256 `TokenSigning` working key via `key_manager`.
    ///
    /// Superseded certificates are retained only for the in-flight token grace window
    /// (`TOKEN_MAX_TTL + MAX_CLOCK_SKEW` = 61 s, bounded by `not_after`), and the published set
    /// is bounded to [`MAX_PINNED_KEYS`] (evicting the oldest superseded certificates and never
    /// the newly active certificate) so rapid rotations never brick verification (`CC-SWARM-012`).
    ///
    /// # Errors
    /// Returns [`MintError`] if `alg != Es256`, key generation, or Key-Manager certification fails.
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
        let next_key =
            SigningKey::generate(alg).map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let next_not_after = now.plus(WORKING_KEY_TTL);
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
                not_after: next_not_after,
            },
        )
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        // Clamp the previously active cert's retention to the in-flight token grace window
        // (`TOKEN_MAX_TTL + MAX_CLOCK_SKEW`) instead of leaving it published for 12 hours.
        let grace_until = now.plus(TOKEN_MAX_TTL).plus(MAX_CLOCK_SKEW);
        if let Some(prev_deadline) = self.published_cert_retain_until.last_mut() {
            *prev_deadline = (*prev_deadline).min(grace_until);
        }

        // Retain only superseded certs whose grace window and certificate `not_after` remain live.
        let mut kept_certs = Vec::with_capacity(self.published_certs.len().min(MAX_PINNED_KEYS));
        let mut kept_deadlines =
            Vec::with_capacity(self.published_cert_retain_until.len().min(MAX_PINNED_KEYS));
        for (env, deadline) in self
            .published_certs
            .drain(..)
            .zip(self.published_cert_retain_until.drain(..))
        {
            let cert_live = serde_json::from_slice::<KeyCertificate>(&env.payload)
                .is_ok_and(|kc| kc.not_after > now);
            if deadline > now && cert_live {
                kept_certs.push(env);
                kept_deadlines.push(deadline);
            }
        }

        // Enforce `MAX_PINNED_KEYS` by evicting the oldest superseded certs while leaving room
        // for the newly minted active key.
        while kept_certs.len() >= MAX_PINNED_KEYS {
            kept_certs.remove(0);
            kept_deadlines.remove(0);
        }

        kept_certs.push(next_cert.clone());
        kept_deadlines.push(next_not_after);

        self.working_key = next_key;
        self.working_cert = next_cert.clone();
        self.published_certs = kept_certs;
        self.published_cert_retain_until = kept_deadlines;
        Ok(next_cert)
    }

    /// Emergency working-key rotation for key compromise (`CC-SWARM-012`): certifies a fresh ES256
    /// working key and immediately evicts *all* prior certificates from the published verifier set
    /// so tokens forged with a compromised prior key stop verifying immediately.
    ///
    /// # Errors
    /// Returns [`MintError`] if `alg != Es256`, key generation, or Key-Manager certification fails.
    pub fn emergency_rotate_working_key(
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
        let next_key =
            SigningKey::generate(alg).map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let next_not_after = now.plus(WORKING_KEY_TTL);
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
                not_after: next_not_after,
            },
        )
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        self.working_key = next_key;
        self.working_cert = next_cert.clone();
        self.published_certs = vec![next_cert.clone()];
        self.published_cert_retain_until = vec![next_not_after];
        Ok(next_cert)
    }

    /// Immediately retires a superseded working key by [`KeyId`] from the published verifier set
    /// (`CC-SWARM-012`).
    ///
    /// Refuses retiring the currently active working key; callers must invoke
    /// [`Self::emergency_rotate_working_key`] or [`Self::rotate_working_key`] first.
    ///
    /// # Errors
    /// Returns [`MintError::KeyManagement`] if `kid` matches the currently active working key.
    pub fn retire_working_key(&mut self, kid: &KeyId) -> Result<bool, MintError> {
        if &self.working_key.public_key().key_id() == kid {
            return Err(MintError::KeyManagement(
                "cannot retire the currently active working key; rotate first".to_owned(),
            ));
        }
        let mut removed = false;
        let mut kept_certs = Vec::with_capacity(self.published_certs.len());
        let mut kept_deadlines = Vec::with_capacity(self.published_cert_retain_until.len());
        for (env, deadline) in self
            .published_certs
            .drain(..)
            .zip(self.published_cert_retain_until.drain(..))
        {
            let matches_kid = serde_json::from_slice::<KeyCertificate>(&env.payload)
                .is_ok_and(|kc| &kc.key.key_id() == kid);
            if matches_kid {
                removed = true;
            } else {
                kept_certs.push(env);
                kept_deadlines.push(deadline);
            }
        }
        self.published_certs = kept_certs;
        self.published_cert_retain_until = kept_deadlines;
        Ok(removed)
    }

    /// Prunes superseded working certificates whose grace window (`TOKEN_MAX_TTL + MAX_CLOCK_SKEW`)
    /// or certificate `not_after` has elapsed at `now`, never dropping the active certificate.
    pub fn prune_superseded_working_keys(&mut self, now: UnixMillis) -> usize {
        let active_kid = self.working_key.public_key().key_id();
        let before = self.published_certs.len();
        let mut kept_certs = Vec::with_capacity(before);
        let mut kept_deadlines = Vec::with_capacity(before);
        for (env, deadline) in self
            .published_certs
            .drain(..)
            .zip(self.published_cert_retain_until.drain(..))
        {
            let kc_info = serde_json::from_slice::<KeyCertificate>(&env.payload)
                .ok()
                .map(|kc| (kc.key.key_id(), kc.not_after));
            let is_active = kc_info.as_ref().is_some_and(|(kid, _)| *kid == active_kid);
            let is_live = deadline > now && kc_info.is_some_and(|(_, exp)| exp > now);
            if is_active || is_live {
                kept_certs.push(env);
                kept_deadlines.push(deadline);
            }
        }
        let removed = before.saturating_sub(kept_certs.len());
        self.published_certs = kept_certs;
        self.published_cert_retain_until = kept_deadlines;
        removed
    }

    /// Returns the currently active `WorkingKeyClass::TokenSigning` certificate envelope.
    #[must_use]
    pub const fn active_working_certificate(&self) -> &Envelope {
        &self.working_cert
    }

    /// Returns all currently published working-key certificate envelopes for verifiers.
    #[must_use]
    pub fn published_working_certificates(&self) -> &[Envelope] {
        &self.published_certs
    }

    /// Returns the published working-key certificate envelopes still within their grace/validity
    /// window at `now` (`CC-SWARM-012`), always including the active certificate while valid.
    #[must_use]
    pub fn published_working_certificates_at(&self, now: UnixMillis) -> Vec<Envelope> {
        let active_kid = self.working_key.public_key().key_id();
        self.published_certs
            .iter()
            .zip(self.published_cert_retain_until.iter())
            .filter_map(|(env, &deadline)| {
                let is_active = serde_json::from_slice::<KeyCertificate>(&env.payload)
                    .is_ok_and(|kc| kc.key.key_id() == active_kid);
                if is_active || deadline > now {
                    Some(env.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Returns the verified [`SignedEntryCatalog`] currently loaded.
    #[must_use]
    pub const fn catalog(&self) -> &SignedEntryCatalog {
        &self.catalog
    }

    /// Atomically replaces the loaded [`SignedEntryCatalog`] only when the new catalog has a
    /// strictly higher `version` (`RMP-043` anti-rollback) and at least as many verified
    /// `Role::RegistryReviewer` signers (and at least [`PRODUCTION_MIN_REVIEWERS`], `CCA-026`).
    ///
    /// # Errors
    /// Returns [`MintError::InvalidParameter`] if `next.version() <= self.catalog.version()`
    /// or `next.verified_signers()` drops below the active catalog's signer quorum.
    pub fn update_catalog(&mut self, next: SignedEntryCatalog) -> Result<(), MintError> {
        if next.version() <= self.catalog.version() {
            return Err(MintError::InvalidParameter(
                "entry catalog version must strictly increase",
            ));
        }
        let min_signers = self
            .catalog
            .verified_signers()
            .max(PRODUCTION_MIN_REVIEWERS);
        if next.verified_signers() < min_signers {
            return Err(MintError::InvalidParameter(
                "entry catalog update must not weaken verified reviewer quorum",
            ));
        }
        self.catalog = next;
        Ok(())
    }

    /// Looks up a [`TxnRecord`] by [`Txn`] (`RMP-031`).
    #[must_use]
    pub fn txn_record(&self, txn: &Txn) -> Option<&TxnRecord> {
        self.store.trees.get(txn).map(|(_, _, r)| r)
    }

    /// Verifies a signed Receipt WAL [`DispatchIntent`](tatarus_wal::statement::DispatchIntent)
    /// record under `roots` and `access` and registers it so cumulative-limit mints can bind to it
    /// (`CC-SWARM-036`, `LIFE-136`).
    ///
    /// # Errors
    /// Returns [`MintError::InvalidParameter`] if the record fails signature, certified-chain, or
    /// writer-policy verification, carries a statement kind other than `DispatchIntent`, or
    /// conflicts with an already-registered intent for the same `operation_id`.
    pub fn register_verified_durable_intent(
        &mut self,
        record: &WalRecord,
        roots: &TrustRoots,
        access: &WalAccess,
        now: UnixMillis,
    ) -> Result<(), MintError> {
        let chain = record.chain().ok_or(MintError::InvalidParameter(
            "WAL dispatch intent is missing its certified node chain",
        ))?;
        let verified = record
            .verify_with_chain_and_policy(chain, roots, now, access)
            .map_err(|_| {
                MintError::InvalidParameter(
                    "WAL dispatch intent failed signature, chain, or writer policy verification",
                )
            })?;
        let Statement::Intent(di) = verified.statement() else {
            return Err(MintError::InvalidParameter(
                "WAL record is not a DispatchIntent",
            ));
        };
        let intent = Intent {
            operation: di.operation_id.clone(),
            txn: di.txn.clone(),
            sub: di.sub.clone(),
            actor: di.actor.clone(),
            target: di.target.clone(),
            request: di.request_digest,
            high_impact: di.high_impact,
            call_deadline: di.call_deadline,
        };
        if let Some(existing) = self.store.intents.get(&intent.operation) {
            if existing != &intent {
                return Err(MintError::InvalidParameter(
                    "conflicting durable DispatchIntent already registered for operation",
                ));
            }
            return Ok(());
        }
        self.store.intents.insert(intent.operation.clone(), intent);
        Ok(())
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

    fn enforce_pod_state_isolation(
        &mut self,
        agent_spiffe: &SpiffeId,
        pod_uid: &PodUid,
        isolation: StateIsolation,
        txn: &Txn,
        sub: &Subject,
    ) -> Result<(), MintError> {
        let key = (agent_spiffe.clone(), pod_uid.clone());
        match isolation {
            StateIsolation::PerTxnPod => match self.pod_isolation.get(&key) {
                Some(PodBindingState::PerTxn(existing)) if existing != txn => {
                    return Err(MintError::StateIsolationViolation {
                        isolation,
                        pod_uid: pod_uid.clone(),
                    });
                }
                Some(PodBindingState::SingleUser(_)) => {
                    return Err(MintError::StateIsolationViolation {
                        isolation,
                        pod_uid: pod_uid.clone(),
                    });
                }
                Some(PodBindingState::PerTxn(_)) => {}
                None => {
                    self.pod_isolation
                        .insert(key, PodBindingState::PerTxn(txn.clone()));
                }
            },
            StateIsolation::SingleUser => match self.pod_isolation.get(&key) {
                Some(PodBindingState::SingleUser(existing)) if existing != sub => {
                    return Err(MintError::StateIsolationViolation {
                        isolation,
                        pod_uid: pod_uid.clone(),
                    });
                }
                Some(PodBindingState::PerTxn(_)) => {
                    return Err(MintError::StateIsolationViolation {
                        isolation,
                        pod_uid: pod_uid.clone(),
                    });
                }
                Some(PodBindingState::SingleUser(_)) => {}
                None => {
                    self.pod_isolation
                        .insert(key, PodBindingState::SingleUser(sub.clone()));
                }
            },
            StateIsolation::PerRequest | StateIsolation::SharedMutable => {}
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

    fn uncertified_working_key(&self) -> Result<WorkingKey<'_>, MintError> {
        WorkingKey::uncertified(&self.working_key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))
    }

    fn catalog_tree_ceilings(&self) -> Result<BTreeMap<ResourceUri, Scope>, MintError> {
        let mut ceilings: BTreeMap<ResourceUri, BTreeSet<ScopeName>> = BTreeMap::new();
        for b in self.catalog.backends() {
            if !b.supported_scopes.is_empty() {
                ceilings
                    .entry(b.resource_uri.clone())
                    .or_default()
                    .extend(b.supported_scopes.iter().cloned());
            }
        }
        for a in self.catalog.agents() {
            for (target_name, scopes) in &a.allowed_targets {
                if let Some((_, _, uri, _)) = self.catalog.resolve_target(target_name) {
                    ceilings
                        .entry(uri)
                        .or_default()
                        .extend(scopes.iter().cloned());
                }
            }
        }
        let mut parsed = BTreeMap::new();
        for (uri, names) in ceilings {
            if let Ok(scope) = scope_from_set(&names) {
                parsed.insert(uri, scope);
            }
        }
        Ok(parsed)
    }

    /// Mints the root token of a new delegation tree authenticated by a verified mTLS
    /// [`PeerIdentity`] for the edge initiator (`CC-SWARM-010`, `RMP-029`, `RMP-031`).
    ///
    /// Runs `Workload`, `PodInstance`, and `TenantNamespace` revocation checks against `edge_peer`
    /// as the very first step (before any state mutation) and derives the edge identity solely from
    /// `edge_peer.spiffe_id()`, ignoring any caller-supplied `req.edge_caller`.
    ///
    /// # Errors
    /// Returns [`MintError`] if the edge peer is expired/revoked, unauthorized, or fails any root
    /// mint check.
    pub fn mint_root_with_peer(
        &mut self,
        edge_peer: &PeerIdentity,
        mut req: RootMintRequest,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        let edge_pod = peer_pod(edge_peer, now)?;
        revocations.check_transport_peer(edge_peer, edge_pod)?;
        req.edge_caller = edge_peer.spiffe_id().clone();
        self.mint_root(req, revocations, now)
    }

    /// Mints the root token of a new delegation tree (`RMP-029`, `RMP-031`, `RMP-033`, `RMP-045`).
    ///
    /// Checks `req.edge_caller` against both `Workload` and `TenantNamespace` revocations before
    /// any state mutation (`CC-SWARM-010`), opens a [`tatarus_token::TreeRecord`], and stores its
    /// [`Lineage`] in the transactional store so every subsequent [`TokenService::exchange`]
    /// executes directly through [`tatarus_token::mint`].
    ///
    /// Production callers with a live mTLS connection should prefer [`Self::mint_root_with_peer`]
    /// so `PodInstance` revocations and transport-authenticated SPIFFE identity are also enforced.
    ///
    /// # Errors
    /// Returns [`MintError`] on revoked or unauthorized edge caller, unregistered agent/backend,
    /// ungranted scopes, invalid `client_id`/TTL/hops, active revocation, or state-isolation conflict.
    pub fn mint_root(
        &mut self,
        req: RootMintRequest,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        // `CC-SWARM-010`: Check edge-caller revocation (Workload + TenantNamespace) before
        // any authorization or state mutation.
        revocations.check_workload_and_namespace(&req.edge_caller)?;
        if !self.catalog.is_edge_initiator(&req.edge_caller) {
            return Err(MintError::UnauthorizedEdgeInitiator(req.edge_caller));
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
        if let Some(started) = req.session_started_at {
            if started.as_secs() <= 0 {
                return Err(MintError::InvalidParameter(
                    "session_started_at must be a positive Unix timestamp",
                ));
            }
            if started > now {
                return Err(MintError::InvalidParameter(
                    "session_started_at cannot be in the future",
                ));
            }
        }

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

        revocations.check(&RevocationQuery {
            txn: &Txn::from_random([0u8; 16]),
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

        let txn = Txn::from_random(random_array::<16>()?);
        let jti = Jti::from_random(random_array::<16>()?);
        if revocations.txns.contains(&txn) {
            return Err(MintError::Revoked {
                kind: "txn",
                advisory: false,
            });
        }

        let isolation = agent.effective_isolation();
        self.enforce_pod_state_isolation(
            &agent.spiffe_id,
            &req.agent_pod_uid,
            isolation,
            &txn,
            &req.sub,
        )?;

        let mut targets = self.catalog_tree_ceilings()?;
        targets
            .entry(target_uri.clone())
            .or_insert_with(|| scope.clone());
        let session_ends_at = match req.sub {
            Subject::User(_) => Some(now.plus(TREE_MAX_TTL)),
            Subject::Service(_) => None,
        };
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
            session_started_at: req.session_started_at.map(UnixMillis::as_secs),
        };

        let working_kc: KeyCertificate = serde_json::from_slice(&self.working_cert.payload)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        if claims.iat < working_kc.not_before.as_secs()
            || claims.exp.saturating_mul(1000) > working_kc.not_after.as_millis()
        {
            return Err(MintError::KeyManagement(
                "the signing key's certificate does not cover the token".to_owned(),
            ));
        }
        let key = self.uncertified_working_key()?;
        let compact_jws = core_sign(&claims, &self.issuer_uri, &key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let scopes_wal = Scopes::new(req.requested_scopes)
            .map_err(|_| MintError::InvalidParameter("too many scopes"))?;
        let (op_id, req_digest) = match &req.operation_binding {
            Some((o, d)) => (Some(o.clone()), Some(*d)),
            None => (None, None),
        };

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
            operation_binding: req.operation_binding,
            window_anchor: now,
        };

        let mint_record = MintRecord {
            operation_id: op_id,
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
            request_digest: req_digest,
        };

        self.store.trees.insert(txn, (tree, Version(1), record));
        self.store.lineages.insert(jti, (lineage, meta));
        self.store.mint_log.push(mint_record.clone());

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
    /// # Errors
    /// Returns [`MintError`] on proof failure, replay, or any exchange/revocation refusal.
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
        let requested_scope = scope_from_set(&req.requested_scopes)?;

        let active_certs = self.published_working_certificates_at(now);
        let verified_parent = verify_token_cryptography_and_profile(
            Some(&req.subject_token),
            &self.issuer_uri,
            &self.service_spiffe,
            &active_certs,
            roots,
            now,
        )?;
        let parent = verified_parent.claims();

        let (egress_peer, actor_peer, forwarder, mut actor_proof) = match &req.caller {
            ExchangeCaller::Direct(peer) => {
                // `CC-SWARM-029`: Enforce transport-peer revocation (Workload, PodInstance, and
                // SVID TenantNamespace) directly on the authenticated mTLS peer.
                let direct_pod = peer_pod(peer, now)?;
                revocations.check_transport_peer(peer, direct_pod)?;
                (peer, peer, None, ActorProof::AgentProven)
            }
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

        // When an entry/self-delegated actor exchanges a token already bound to itself, its live
        // mTLS pod and certificate must match the sender-constraint bound in `parent` (`RMP-029`).
        if forwarder.is_none()
            && parent_meta.forwarder.is_none()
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
        let core_req = CoreExchangeRequest {
            resources: vec![target_uri.as_str().to_owned()],
            scope: Some(requested_scope.to_claim()),
            lifetime: None,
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
        .map_err(map_core_mint_error)?;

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
        let active_certs = self.published_working_certificates_at(now);
        let verified = verify_token_cryptography_and_profile(
            Some(&req.current_token),
            &self.issuer_uri,
            &self.service_spiffe,
            &active_certs,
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
            session_started_at: prev
                .session_started_at
                .or_else(|| txn_rec.session_started_at.map(UnixMillis::as_secs)),
        };

        let working_key = self.active_working_key(roots, now)?;
        let compact_jws = core_sign(&claims, &self.issuer_uri, &working_key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let scope_set: BTreeSet<ScopeName> = claims.scope.names().cloned().collect();
        let scopes_wal =
            Scopes::new(scope_set).map_err(|_| MintError::InvalidParameter("too many scopes"))?;
        let (op_id, req_digest) = match &prev_meta.operation_binding {
            Some((o, d)) => (Some(o.clone()), Some(*d)),
            None => (None, None),
        };

        if let Some((_, ver, rec)) = self.store.trees.get_mut(&prev.txn) {
            *ver = Version(ver.0.saturating_add(1));
            rec.calls_minted = rec.calls_minted.saturating_add(1);
            rec.state_isolation = rec.state_isolation.max(actor_isolation);
            if is_actor_itself {
                rec.last_actor_pop_at = rec.last_actor_pop_at.max(now);
            }
        }

        let next_meta = IssuedTokenMeta {
            window_anchor: if is_actor_itself {
                now
            } else {
                prev_meta.window_anchor
            },
            ..prev_meta
        };
        let mut next_entries: BTreeMap<ResourceUri, Scope> = prev_lineage
            .entries()
            .map(|(u, s)| (u.clone(), s.clone()))
            .collect();
        next_entries.insert(claims.aud.clone(), claims.scope.clone());
        let next_lineage = Lineage::new(jti.clone(), next_entries)
            .map_err(|_| MintError::InvalidParameter("lineage capacity exceeded"))?;
        self.store
            .lineages
            .insert(jti.clone(), (next_lineage, next_meta));

        let mint_record = MintRecord {
            operation_id: op_id,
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
            request_digest: req_digest,
        };
        self.store.mint_log.push(mint_record.clone());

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
    let std_root = svc.mint_root(std_req, revocations, now)?;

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
    let ha_root = svc.mint_root(ha_req, revocations, now)?;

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
