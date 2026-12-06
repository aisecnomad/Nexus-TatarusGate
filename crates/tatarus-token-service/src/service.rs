//! Phase 1 Token Service (`RMP-029`, `RMP-031`, `RMP-033`, `RMP-045`, `RMP-047`, `REV-012..023`).
//!
//! Delivers:
//! - Working signing keys certified by [`KeyManager`] (`RootKeyClass::Issuer` -> `WorkingKeyClass::TokenSigning`).
//! - Pseudonymous [`UserHandle`] derivation via [`DerivationMaster::SubjectMap`].
//! - `TxnRecord`s tracking [`StateIsolation`], `hops_remaining`, `calls_spent`, the 15-minute
//!   [`RENEWAL_WINDOW`], and `high_assurance` mode.
//! - RFC 8693 Token Exchange spending hops strictly by target `agentic` kind and enforcing strict
//!   caller/audience/grant/pod/state-isolation invariants (defeating confused-deputy,
//!   audience-replay, registration-spoofing, IdP session termination, state-isolation, and
//!   hop-exhaustion attacks — `RMP-045`).
//! - Mint-time and renewal-time revocation checks across all seven target classes (`REV-012..023`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::{
    CALLS_PER_TREE, HOPS_CEILING, HOPS_DEFAULT, RENEWAL_WINDOW, TOKEN_MAX_TTL, TREE_DEFAULT_TTL,
    TREE_MAX_TTL,
};
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_core::{
    BackendName, Jti, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::random::random_array;
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, RandomError, RootKeyClass, SignatureAlgorithm,
    SigningKey,
};
use tatarus_net::PeerIdentity;
use tatarus_registry::StateIsolation;
use tatarus_trust::{
    CertificateError, CertificateRequest, KeyCertificate, TrustRoots, WorkingKeyClass,
    issue_key_certificate,
};
use tatarus_wal::statement::{MintKind, MintRecord, Scopes};

use crate::claims::{
    DelegationClaims, Forwarder, ResourceVerifyError, SenderConfirmation, sign_delegation_jws,
    verify_token_cryptography_and_profile,
};
use crate::entry_file::SignedEntryCatalog;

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
            // `V23`: Fail closed if session issuance timestamp is absent or `<= cutoff`!
            let ended = match q.session_started_at {
                Some(started) => started <= cutoff,
                None => true,
            };
            if ended {
                return Err(MintError::Revoked {
                    kind: "idp_session_cutoff",
                    advisory: false,
                });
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
        if self.namespaces.contains(q.actor_ns) || self.namespaces.contains(q.target_ns) {
            return Err(MintError::Revoked {
                kind: "tenant_namespace",
                advisory: false,
            });
        }
        if self.backends.contains(q.target_backend) {
            return Err(MintError::Revoked {
                kind: "backend",
                advisory: false,
            });
        }
        if let Some(tool) = q.target_tool
            && self
                .tools
                .contains(&(q.target_backend.clone(), tool.clone()))
        {
            return Err(MintError::Revoked {
                kind: "tool",
                advisory: false,
            });
        }
        if let Some(lbl) = q.advisory_label
            && self.advisory_labels.contains(lbl)
        {
            // `REV-022`, `REV-023`: Stops trees carrying the label and records `advisory: true`.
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

/// Durable delegation-tree (`txn`) record maintained by the Token Service (`RMP-031`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnRecord {
    /// Root delegation tree ID (`del-<uuid>`).
    pub txn: Txn,
    /// Originating human handle or scheduled workload SPIFFE ID (`sub`).
    pub sub: Subject,
    /// Originating OAuth `client_id`.
    pub client_id: String,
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
    /// Most recent direct actor proof anywhere in the tree. Each signed token carries its own renewal deadline.
    pub last_actor_pop_at: UnixMillis,
    /// Remaining agentic hops on the root budget.
    pub initial_hops: u8,
    /// Total calls minted across this delegation tree (`<= CALLS_PER_TREE`).
    pub calls_minted: u32,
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
    /// OAuth `client_id` (`RMP-020`).
    pub client_id: String,
    /// Originating `sub` (opaque `usr_...` handle from [`TokenService::derive_user_handle`] or scheduled `SpiffeId`).
    pub sub: Subject,
    /// Originating IdP session start timestamp (required for interactive user flows under `V23`).
    pub session_started_at: Option<UnixMillis>,
    /// First agent workload receiving the root delegation.
    pub entry_agent: BackendName,
    /// Verified pod UID of the first agent instance (`RMP-029`).
    pub agent_pod_uid: PodUid,
    /// Sender-constrained confirmation thumbprints for the first agent (`RMP-029`).
    pub agent_cnf: SenderConfirmation,
    /// Target backend or A2A agent for the initial token.
    pub target_backend: BackendName,
    /// Optional target tool (checked against tool-level revocations and high-impact intent bindings).
    pub target_tool: Option<ToolName>,
    /// Requested scopes for `target_backend`.
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Requested hop budget (`None` -> `HOPS_DEFAULT`, clamped/checked against `HOPS_CEILING` and agent `max_hops`).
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

/// Authentication context delivered by the service's trusted TLS adapter.
#[derive(Debug, Clone)]
pub enum ExchangeCaller {
    /// The actor is the verified peer on the request connection.
    Direct(PeerIdentity),
    /// A trusted adapter has authenticated the upstream actor and the gateway egress separately.
    Gateway {
        /// Current mTLS peer whose certificate binds the forwarded child.
        peer: PeerIdentity,
        /// Actor on the separate verified upstream mTLS connection.
        actor: PeerIdentity,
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
    /// Optional target tool name.
    pub target_tool: Option<ToolName>,
    /// Requested attenuated scopes (`<=` approved agent grant for `target_backend`).
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Optional `(OperationId, request_digest)` for high-impact calls.
    pub operation_binding: Option<(OperationId, Sha256Digest)>,
}

/// Token renewal request within a tree's 15-minute [`RENEWAL_WINDOW`] (`RMP-031`).
#[derive(Debug, Clone)]
pub struct RenewalRequest {
    /// Original compact access token. Its signature, issuer and lifetime are verified on every renewal.
    pub current_token: String,
    /// Target backend name corresponding to the signed token audience.
    pub target_backend: BackendName,
    /// Verified mTLS peer on the renewal request connection.
    pub caller: PeerIdentity,
}

/// Output of a successful mint, exchange, or renewal: the compact JWS plus its [`MintRecord`] for the Receipt WAL.
#[derive(Debug, Clone)]
pub struct MintedToken {
    /// Compact JWS (`typ: "at+jwt"`).
    pub compact_jws: String,
    /// Parsed claims inside `compact_jws`.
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
    /// Confused-deputy / audience-substitution blocked (`RMP-045`): caller attempted to exchange a
    /// token that was not addressed to the caller or belonged to another workload/pod!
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
    /// Requested scopes are empty, exceed `MAX_SCOPES`, or are not granted to the agent for `target_backend`.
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

/// Phase 1 Token Service (`RMP-029`, `RMP-031`, `RMP-043`, `RMP-045`, `RMP-047`).
pub struct TokenService {
    service_spiffe: SpiffeId,
    issuer_uri: ResourceUri,
    working_key: SigningKey,
    working_cert: Envelope,
    published_certs: Vec<Envelope>,
    catalog: SignedEntryCatalog,
    txns: BTreeMap<Txn, TxnRecord>,
    pod_isolation: BTreeMap<(SpiffeId, PodUid), PodBindingState>,
}

impl TokenService {
    /// Bootstraps a [`TokenService`] with a fresh `WorkingKeyClass::TokenSigning` key certified by
    /// `key_manager` (`RootKeyClass::Issuer`, `RMP-031`) and a verified [`SignedEntryCatalog`] (`RMP-043`).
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
            working_cert,
            catalog,
            txns: BTreeMap::new(),
            pod_isolation: BTreeMap::new(),
        })
    }

    /// Rotates the active `TokenSigning` working key via `key_manager`, retaining the previous
    /// certificate in `published_working_certs` so in-flight 60s tokens continue to verify cleanly.
    ///
    /// # Errors
    /// Returns [`MintError`] if key generation or Key-Manager certification fails.
    pub fn rotate_working_key(
        &mut self,
        alg: SignatureAlgorithm,
        key_manager: &dyn KeyManager,
        now: UnixMillis,
    ) -> Result<Envelope, MintError> {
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
        self.published_certs.retain(|env| {
            serde_json::from_slice::<KeyCertificate>(&env.payload)
                .is_ok_and(|kc| kc.not_after > now)
        });
        self.published_certs.push(next_cert.clone());
        Ok(next_cert)
    }

    /// Active working-key certificate signed by `RootKeyClass::Issuer` (`RMP-031`).
    #[must_use]
    pub const fn active_working_certificate(&self) -> &Envelope {
        &self.working_cert
    }

    /// All currently published working-key certificates.
    #[must_use]
    pub fn published_working_certificates(&self) -> &[Envelope] {
        &self.published_certs
    }

    /// Canonical Token Service `iss` URI.
    #[must_use]
    pub const fn issuer_uri(&self) -> &ResourceUri {
        &self.issuer_uri
    }

    /// Verified [`SignedEntryCatalog`] currently loaded.
    #[must_use]
    pub const fn catalog(&self) -> &SignedEntryCatalog {
        &self.catalog
    }

    /// Hot-reloads a newer [`SignedEntryCatalog`] (`version > current`).
    ///
    /// # Errors
    /// Returns [`MintError::InvalidParameter`] on version rollback.
    pub fn update_catalog(&mut self, next: SignedEntryCatalog) -> Result<(), MintError> {
        if next.version() <= self.catalog.version() {
            return Err(MintError::InvalidParameter(
                "entry catalog version must strictly increase",
            ));
        }
        self.catalog = next;
        Ok(())
    }

    /// Looks up a stored [`TxnRecord`] (`RMP-031`).
    #[must_use]
    pub fn txn_record(&self, txn: &Txn) -> Option<&TxnRecord> {
        self.txns.get(txn)
    }

    /// Derives a stable, opaque [`UserHandle`] (`usr_<16hex>`) from `(idp_issuer, idp_subject)`
    /// using [`DerivationMaster::SubjectMap`] inside `key_manager` (`RMP-020`).
    ///
    /// # Errors
    /// Returns [`MintError::KeyManagement`] if `key_manager` denies or fails derivation.
    pub fn derive_user_handle(
        &self,
        key_manager: &dyn KeyManager,
        tenant: &Namespace,
        idp_issuer: &str,
        idp_subject: &str,
    ) -> Result<UserHandle, MintError> {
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
                Some(PodBindingState::PerTxn(bound_txn)) if bound_txn != txn => {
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
                Some(PodBindingState::SingleUser(bound_sub)) if bound_sub != sub => {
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

    /// Starts a new delegation tree (`txn`), records its [`TxnRecord`] with `stateIsolation`, and
    /// mints the initial pod-bound, sender-constrained token (`RMP-029`, `RMP-031`).
    ///
    /// # Errors
    /// Returns [`MintError`] if the caller is unauthorized, any entity is unregistered/revoked,
    /// scopes or hops exceed grants, or pod state-isolation is violated.
    pub fn mint_root(
        &mut self,
        req: RootMintRequest,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        if !self.catalog.is_edge_initiator(&req.edge_caller) {
            return Err(MintError::UnauthorizedEdgeInitiator(req.edge_caller));
        }
        if req.client_id.trim().is_empty() || req.requested_scopes.is_empty() {
            return Err(MintError::InvalidParameter(
                "client_id and requested_scopes must be non-empty",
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

        // Check approved outbound grant `(entry_agent -> target_backend)`.
        let allowed_scopes = agent
            .allowed_targets
            .get(&req.target_backend)
            .ok_or_else(|| MintError::UnauthorizedScopes {
                agent: agent.name.clone(),
                target: req.target_backend.clone(),
            })?;
        if !req
            .requested_scopes
            .iter()
            .all(|s| allowed_scopes.contains(s))
        {
            return Err(MintError::UnauthorizedScopes {
                agent: agent.name,
                target: req.target_backend,
            });
        }

        let initial_hops = req.requested_hops.unwrap_or(HOPS_DEFAULT);
        let agent_hop_cap = agent.max_hops.unwrap_or(HOPS_CEILING).min(HOPS_CEILING);
        if initial_hops > agent_hop_cap {
            return Err(MintError::HopBudgetExhausted);
        }

        // Spend 1 hop if `target_backend` is itself an agentic A2A target; 0 hops for a tool server!
        let token_hops_left = if target_is_agentic {
            initial_hops
                .checked_sub(1)
                .ok_or(MintError::HopBudgetExhausted)?
        } else {
            0
        };

        let tree_ttl = req.requested_tree_ttl.unwrap_or(TREE_DEFAULT_TTL);
        if tree_ttl.is_zero() || tree_ttl > TREE_MAX_TTL {
            return Err(MintError::InvalidParameter("invalid tree TTL"));
        }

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

        let isolation = agent.effective_isolation();
        self.enforce_pod_state_isolation(
            &agent.spiffe_id,
            &req.agent_pod_uid,
            isolation,
            &txn,
            &req.sub,
        )?;

        let scopes_wal = Scopes::new(req.requested_scopes.clone())
            .map_err(|_| MintError::InvalidParameter("too many scopes"))?;
        let (op_id, req_digest) = match req.operation_binding {
            Some((o, d)) => (Some(o), Some(d)),
            None => (None, None),
        };

        let record = TxnRecord {
            txn: txn.clone(),
            sub: req.sub.clone(),
            client_id: req.client_id.clone(),
            session_started_at: req.session_started_at,
            state_isolation: isolation,
            high_assurance: req.high_assurance,
            advisory_label: req.advisory_label.clone(),
            started_at: now,
            expires_at: now.plus(tree_ttl),
            last_actor_pop_at: now,
            initial_hops,
            calls_minted: 1,
        };
        self.txns.insert(txn.clone(), record);

        let exp = now.plus(TOKEN_MAX_TTL).min(now.plus(tree_ttl));
        let claims = DelegationClaims {
            iss: self.issuer_uri.clone(),
            sub: req.sub.clone(),
            aud: target_uri.clone(),
            target_tool: req.target_tool,
            client_id: req.client_id,
            act: agent.spiffe_id.clone(),
            pod_uid: req.agent_pod_uid,
            cnf: req.agent_cnf,
            forwarder: None,
            txn: txn.clone(),
            jti: jti.clone(),
            iat: now,
            nbf: now,
            exp,
            scope: req.requested_scopes,
            hops_left: token_hops_left,
            state_isolation: isolation,
            high_assurance: req.high_assurance,
            renewal_window_started_at: Some(now),
            advisory_label: req.advisory_label,
            operation_id: op_id.clone(),
            request_digest: req_digest,
            session_started_at: req.session_started_at,
        };

        let compact_jws = sign_delegation_jws(&claims, &self.working_key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let mint_record = MintRecord {
            operation_id: op_id,
            jti,
            txn,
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

        Ok(MintedToken {
            compact_jws,
            claims,
            mint_record,
        })
    }

    /// Performs an RFC 8693 on-behalf-of Token Exchange (`RMP-031`, `RMP-045`).
    ///
    /// Enforces:
    /// 1. Subject token cryptographic signature + pinned `alg` + expiry (`verify_token_cryptography_and_profile`).
    /// 2. **Confused-deputy defense (`RMP-045`):** The authenticated calling workload must
    ///    be a registered **agent** whose own `resource_uri` equals `subject_claims.aud`! A token
    ///    addressed to Backend X or Agent B can NEVER be exchanged by Agent A.
    /// 3. **High-Assurance Mode (`RMP-031`):** A high-assurance exchange requires the direct actor on mTLS. An asserted gateway actor cannot satisfy this check.
    /// 4. **Hop spending by Registry kind (`RMP-031`, `RMP-045`):** Calling an agentic target
    ///    decrements `subject_claims.hops_left` by `1` (refusing when `0`); calling a non-agentic
    ///    tool server spends `0` hops from the tree and emits `hops_left = 0` on the tool token.
    /// 5. **State isolation (`RMP-045`)** and **Revocation (`REV-012..023`, `RMP-033`)**.
    ///
    /// # Errors
    /// Returns [`MintError`] on any authorization, isolation, hop, or revocation violation.
    pub fn exchange(
        &mut self,
        req: ExchangeRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        if req.requested_scopes.is_empty() {
            return Err(MintError::InvalidParameter(
                "requested_scopes must be non-empty",
            ));
        }

        let verified_subject = verify_token_cryptography_and_profile(
            Some(&req.subject_token),
            &self.issuer_uri,
            &self.published_certs,
            roots,
            now,
        )?;
        let parent = verified_subject.claims();

        let (peer, actor_peer, forwarder) = match &req.caller {
            ExchangeCaller::Direct(peer) => (peer, peer, None),
            ExchangeCaller::Gateway { peer, actor } => {
                let gateway_pod = peer_pod(peer, now)?;
                revocations.check_transport_peer(peer, gateway_pod)?;
                if !self.catalog.is_forwarding_gateway(peer.spiffe_id()) {
                    return Err(MintError::UnregisteredEntry(
                        peer.spiffe_id().as_str().to_owned(),
                    ));
                }
                let forwarder = Forwarder {
                    spiffe_id: peer.spiffe_id().clone(),
                    pod_uid: gateway_pod.clone(),
                };
                (peer, actor, Some(forwarder))
            }
        };
        let actor = actor_peer.spiffe_id();
        let actor_pod = peer_pod(actor_peer, now)?;
        let direct_actor = forwarder.is_none();
        // Caller MUST be a registered agent (non-agentic backends may NEVER delegate downstream!).
        let Some(caller_agent) = self.catalog.agent_by_spiffe(actor).cloned() else {
            if self.catalog.backend_by_name(&req.target_backend).is_some()
                || self.catalog.is_edge_initiator(actor)
            {
                return Err(MintError::NonAgenticCaller(actor.clone()));
            }
            return Err(MintError::UnregisteredEntry(actor.as_str().to_owned()));
        };

        // Confused-deputy defense: `parent.aud` MUST equal `caller_agent.resource_uri`!
        let Some(caller_uri) = &caller_agent.resource_uri else {
            return Err(MintError::ConfusedDeputy {
                caller: actor.clone(),
                token_aud: parent.aud.clone(),
            });
        };
        if &parent.aud != caller_uri {
            return Err(MintError::ConfusedDeputy {
                caller: actor.clone(),
                token_aud: parent.aud.clone(),
            });
        }

        // When exchanging a self-addressed actor credential, this same actor was also the sender.
        if &parent.act == actor
            && parent.forwarder.is_none()
            && (actor_pod != &parent.pod_uid
                || *actor_peer.certificate_thumbprint() != parent.cnf.x5t_s256)
        {
            return Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::SenderConstraintMismatch,
            ));
        }

        // Look up live `TxnRecord` (`RMP-031`).
        let txn_snapshot = self
            .txns
            .get(&parent.txn)
            .ok_or(MintError::TreeExpiredOrExhausted)?
            .clone();
        if now >= txn_snapshot.expires_at || txn_snapshot.calls_minted >= CALLS_PER_TREE {
            return Err(MintError::TreeExpiredOrExhausted);
        }
        if parent.sub != txn_snapshot.sub
            || parent.client_id != txn_snapshot.client_id
            || parent.session_started_at != txn_snapshot.session_started_at
            || parent.advisory_label != txn_snapshot.advisory_label
        {
            return Err(MintError::InvalidParameter(
                "subject token metadata conflicts with delegation tree record",
            ));
        }

        let effective_high_assurance = parent.high_assurance || txn_snapshot.high_assurance;
        if !direct_actor
            && (effective_high_assurance || req.operation_binding.is_some() || &parent.act != actor)
        {
            return Err(MintError::HighAssuranceRequiresFreshPop);
        }

        // Resolve target and check caller's explicit outbound grant!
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

        // Hop spending by Registry kind (`RMP-031`, `RMP-045`):
        let child_hops_left = if target_is_agentic {
            parent
                .hops_left
                .checked_sub(1)
                .ok_or(MintError::HopBudgetExhausted)?
        } else {
            // Non-agentic tool server: allowed even when `parent.hops_left == 0`, and child gets `0`!
            0
        };

        let merged_isolation = parent
            .state_isolation
            .max(caller_agent.effective_isolation());

        revocations.check(&RevocationQuery {
            txn: &parent.txn,
            sub: &parent.sub,
            session_started_at: parent.session_started_at,
            actor_spiffe: actor,
            actor_ns: &caller_agent.namespace,
            actor_pod,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: req.target_tool.as_ref(),
            advisory_label: parent.advisory_label.as_deref(),
        })?;

        self.enforce_pod_state_isolation(
            actor,
            actor_pod,
            caller_agent.effective_isolation(),
            &parent.txn,
            &parent.sub,
        )?;

        let scopes_wal = Scopes::new(req.requested_scopes.clone())
            .map_err(|_| MintError::InvalidParameter("too many scopes"))?;
        let jti = Jti::from_random(random_array::<16>()?);
        let (op_id, req_digest) = match req.operation_binding {
            Some((o, d)) => (Some(o), Some(d)),
            None => (None, None),
        };

        // Update `TxnRecord`.
        if let Some(rec) = self.txns.get_mut(&parent.txn) {
            rec.calls_minted = rec.calls_minted.saturating_add(1);
            rec.state_isolation = rec.state_isolation.max(merged_isolation);
            if direct_actor {
                rec.last_actor_pop_at = now;
            }
        }

        let exp = now.plus(TOKEN_MAX_TTL).min(txn_snapshot.expires_at);
        let claims = DelegationClaims {
            iss: self.issuer_uri.clone(),
            sub: parent.sub.clone(),
            aud: target_uri.clone(),
            target_tool: req.target_tool,
            client_id: parent.client_id.clone(),
            act: actor.clone(),
            pod_uid: actor_pod.clone(),
            cnf: SenderConfirmation {
                x5t_s256: *peer.certificate_thumbprint(),
                jkt: None,
            },
            forwarder,
            txn: parent.txn.clone(),
            jti: jti.clone(),
            iat: now,
            nbf: now,
            exp,
            scope: req.requested_scopes,
            hops_left: child_hops_left,
            state_isolation: merged_isolation,
            high_assurance: effective_high_assurance,
            renewal_window_started_at: Some(if direct_actor {
                now
            } else {
                parent
                    .renewal_window_started_at
                    .unwrap_or(txn_snapshot.started_at)
            }),
            advisory_label: parent.advisory_label.clone(),
            operation_id: op_id.clone(),
            request_digest: req_digest,
            session_started_at: parent.session_started_at,
        };

        let compact_jws = sign_delegation_jws(&claims, &self.working_key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let mint_record = MintRecord {
            operation_id: op_id,
            jti,
            txn: parent.txn.clone(),
            node: self.service_spiffe.clone(),
            time: now,
            kind: MintKind::Exchange,
            sub: parent.sub.clone(),
            actor: actor.clone(),
            audience: target_uri,
            scope: scopes_wal,
            hops_left: child_hops_left,
            approval_h: None,
            request_digest: req_digest,
        };

        Ok(MintedToken {
            compact_jws,
            claims,
            mint_record,
        })
    }

    /// Renews a token inside its delegation tree's 15-minute [`RENEWAL_WINDOW`] (`RMP-031`, `REV-013`).
    ///
    /// - In High-Assurance Mode (`high_assurance == true`), a direct actor with the signed pod and certificate binding is required.
    /// - In Standard Mode, an authorized edge/PEP (`is_edge_initiator`) may renew while
    ///   `now.since(token.renewal_window_started_at) <= RENEWAL_WINDOW` (`15 min`); past 15 minutes without
    ///   direct actor authentication, renewal is refused with [`MintError::RenewalWindowExpired`]!
    ///
    /// # Errors
    /// Returns [`MintError`] if the tree expired, the 15-minute renewal window elapsed, `high_assurance`
    /// lacks fresh PoP, or any selector in `revocations` matches (`REV-013`).
    pub fn renew(
        &mut self,
        req: RenewalRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        let verified = verify_token_cryptography_and_profile(
            Some(&req.current_token),
            &self.issuer_uri,
            &self.published_certs,
            roots,
            now,
        )?;
        let prev = verified.claims().clone();
        let actor_agent = self
            .catalog
            .agent_by_spiffe(&prev.act)
            .ok_or_else(|| MintError::UnregisteredEntry(prev.act.as_str().to_owned()))?
            .clone();

        let caller = &req.caller;
        let pod = peer_pod(caller, now)?;
        revocations.check_transport_peer(caller, pod)?;
        let is_actor_itself = caller.spiffe_id() == &prev.act && prev.forwarder.is_none();
        let is_edge = self.catalog.is_edge_initiator(caller.spiffe_id());
        let is_forwarder =
            prev.forwarder.is_some() && self.catalog.is_forwarding_gateway(caller.spiffe_id());
        if is_actor_itself
            && (pod != &prev.pod_uid || *caller.certificate_thumbprint() != prev.cnf.x5t_s256)
        {
            return Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::SenderConstraintMismatch,
            ));
        }
        if let Some(forwarder) = &prev.forwarder
            && (!is_forwarder
                || caller.spiffe_id() != &forwarder.spiffe_id
                || pod != &forwarder.pod_uid
                || *caller.certificate_thumbprint() != prev.cnf.x5t_s256)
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

        let (target_ns, target_spiffe, target_uri, target_is_agentic) = self
            .catalog
            .resolve_target(&req.target_backend)
            .ok_or_else(|| MintError::UnregisteredEntry(req.target_backend.as_str().to_owned()))?;
        if target_uri != prev.aud {
            return Err(MintError::InvalidParameter(
                "target_backend URI mismatch on renewal",
            ));
        }
        let allowed_scopes = actor_agent
            .allowed_targets
            .get(&req.target_backend)
            .ok_or_else(|| MintError::UnauthorizedScopes {
                agent: actor_agent.name.clone(),
                target: req.target_backend.clone(),
            })?;
        if prev.scope.is_empty() || !prev.scope.iter().all(|s| allowed_scopes.contains(s)) {
            return Err(MintError::UnauthorizedScopes {
                agent: actor_agent.name.clone(),
                target: req.target_backend.clone(),
            });
        }

        let txn_rec = self
            .txns
            .get(&prev.txn)
            .ok_or(MintError::TreeExpiredOrExhausted)?
            .clone();
        if now >= txn_rec.expires_at || txn_rec.calls_minted >= CALLS_PER_TREE {
            return Err(MintError::TreeExpiredOrExhausted);
        }
        if prev.sub != txn_rec.sub
            || prev.client_id != txn_rec.client_id
            || prev.session_started_at != txn_rec.session_started_at
            || prev.advisory_label != txn_rec.advisory_label
        {
            return Err(MintError::InvalidParameter(
                "renewal claims conflict with delegation tree record",
            ));
        }
        if prev.hops_left > txn_rec.initial_hops.min(HOPS_CEILING)
            || (!target_is_agentic && prev.hops_left != 0)
        {
            return Err(MintError::HopBudgetExhausted);
        }
        let actor_isolation = actor_agent.effective_isolation();
        if prev.state_isolation < actor_isolation || prev.state_isolation > txn_rec.state_isolation
        {
            return Err(MintError::StateIsolationViolation {
                isolation: actor_isolation.max(txn_rec.state_isolation),
                pod_uid: prev.pod_uid,
            });
        }
        self.enforce_pod_state_isolation(
            &prev.act,
            &prev.pod_uid,
            actor_isolation,
            &prev.txn,
            &prev.sub,
        )?;

        let high_assurance = prev.high_assurance || txn_rec.high_assurance;
        if high_assurance && !is_actor_itself {
            return Err(MintError::HighAssuranceRequiresFreshPop);
        }

        // An actor proving its identity on a sibling branch must not extend this token's window.
        // Older credentials carry no window anchor, so only the original tree window is available.
        let window_start = prev.renewal_window_started_at.unwrap_or(txn_rec.started_at);
        if !is_actor_itself && now.since(window_start) > RENEWAL_WINDOW {
            return Err(MintError::RenewalWindowExpired);
        }

        revocations.check(&RevocationQuery {
            txn: &prev.txn,
            sub: &prev.sub,
            session_started_at: prev.session_started_at,
            actor_spiffe: &prev.act,
            actor_ns: &actor_agent.namespace,
            actor_pod: &prev.pod_uid,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: prev.target_tool.as_ref(),
            advisory_label: prev.advisory_label.as_deref(),
        })?;

        let scopes_wal = Scopes::new(prev.scope.clone())
            .map_err(|_| MintError::InvalidParameter("too many scopes"))?;
        let jti = Jti::from_random(random_array::<16>()?);

        if let Some(rec) = self.txns.get_mut(&prev.txn) {
            rec.calls_minted = rec.calls_minted.saturating_add(1);
            if is_actor_itself {
                rec.last_actor_pop_at = now;
            }
        }

        let exp = now.plus(TOKEN_MAX_TTL).min(txn_rec.expires_at);
        let claims = DelegationClaims {
            iss: self.issuer_uri.clone(),
            sub: prev.sub.clone(),
            aud: prev.aud.clone(),
            target_tool: prev.target_tool,
            client_id: prev.client_id,
            act: prev.act.clone(),
            pod_uid: prev.pod_uid,
            cnf: prev.cnf,
            forwarder: prev.forwarder,
            txn: prev.txn.clone(),
            jti: jti.clone(),
            iat: now,
            nbf: now,
            exp,
            scope: prev.scope,
            hops_left: prev.hops_left,
            state_isolation: prev.state_isolation.max(txn_rec.state_isolation),
            high_assurance,
            renewal_window_started_at: Some(if is_actor_itself { now } else { window_start }),
            advisory_label: prev.advisory_label,
            operation_id: prev.operation_id.clone(),
            request_digest: prev.request_digest,
            session_started_at: prev.session_started_at,
        };

        let compact_jws = sign_delegation_jws(&claims, &self.working_key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let mint_record = MintRecord {
            operation_id: prev.operation_id,
            jti,
            txn: prev.txn,
            node: self.service_spiffe.clone(),
            time: now,
            kind: MintKind::Renewal,
            sub: prev.sub,
            actor: prev.act,
            audience: prev.aud,
            scope: scopes_wal,
            hops_left: prev.hops_left,
            approval_h: None,
            request_digest: prev.request_digest,
        };

        Ok(MintedToken {
            compact_jws,
            claims,
            mint_record,
        })
    }
}

/// Measured latency and cryptographic-operation comparison between Standard Mode and
/// High-Assurance Mode (`RMP-047`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighAssuranceCostSample {
    /// Number of iterations measured per mode.
    pub iterations: u32,
    /// Mean wall-clock microseconds per renewal/hop in Standard Mode (PEP-cached renewal inside 15m window).
    pub standard_mean_micros: u64,
    /// Mean wall-clock microseconds per renewal/hop in High-Assurance Mode (fresh Ed25519 actor PoP + JWS verification + MintRecord canonicalization).
    pub high_assurance_mean_micros: u64,
    /// Token JWS operations per standard renewal (verify the input and sign the output).
    /// Certificate validation is common to both modes and counted separately from token operations.
    pub standard_crypto_ops_per_hop: u8,
    /// Token JWS operations plus the synthetic actor signature and verification per benchmark renewal.
    pub high_assurance_crypto_ops_per_hop: u8,
}

/// The `peers` argument supplies the edge and actor authenticated for the standard and direct renewals.
/// Runs a reproducible local benchmark comparing `iterations` renewals in Standard Mode vs
/// High-Assurance Mode (including fresh Ed25519 actor proof-of-possession signature verification
/// and canonical [`MintRecord`] serialization) to back `RMP-047`.
///
/// # Errors
/// Returns [`MintError`] if setup or renewal fails.
pub fn measure_assurance_cost(
    service: &mut TokenService,
    seed_root_req: RootMintRequest,
    roots: &TrustRoots,
    peers: (&PeerIdentity, &PeerIdentity),
    revocations: &RevocationSet,
    now: UnixMillis,
    iterations: u32,
) -> Result<HighAssuranceCostSample, MintError> {
    let rounds = iterations.clamp(1, 150);
    let (edge, actor) = peers;
    let target_backend = seed_root_req.target_backend.clone();

    let mut std_req = seed_root_req.clone();
    std_req.high_assurance = false;
    let std_root = service.mint_root(std_req, revocations, now)?;

    let start_std = Instant::now();
    for _ in 0..rounds {
        let _ = service.renew(
            RenewalRequest {
                current_token: std_root.compact_jws.clone(),
                target_backend: target_backend.clone(),
                caller: edge.clone(),
            },
            roots,
            revocations,
            now.plus(Duration::from_secs(30)),
        )?;
    }
    let std_elapsed_us = u64::try_from(start_std.elapsed().as_micros()).unwrap_or(u64::MAX);

    let mut ha_req = seed_root_req;
    ha_req.high_assurance = true;
    let ha_root = service.mint_root(ha_req, revocations, now)?;
    let actor_pop_key = SigningKey::generate(SignatureAlgorithm::Ed25519)
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
    let actor_pub = actor_pop_key.public_key();

    let start_ha = Instant::now();
    for i in 0..rounds {
        let challenge = format!("ha-pop-{i}");
        let sig = actor_pop_key
            .sign(challenge.as_bytes())
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        actor_pub
            .verify(challenge.as_bytes(), &sig)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let renewed = service.renew(
            RenewalRequest {
                current_token: ha_root.compact_jws.clone(),
                target_backend: target_backend.clone(),
                caller: actor.clone(),
            },
            roots,
            revocations,
            now.plus(Duration::from_secs(30)),
        )?;
        let _ = tatarus_canon::canonical_bytes_of(&renewed.mint_record)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
    }
    let ha_elapsed_us = u64::try_from(start_ha.elapsed().as_micros()).unwrap_or(u64::MAX);

    let denom = u64::from(rounds);
    Ok(HighAssuranceCostSample {
        iterations: rounds,
        standard_mean_micros: std_elapsed_us.checked_div(denom).unwrap_or(0),
        high_assurance_mean_micros: ha_elapsed_us.checked_div(denom).unwrap_or(0),
        standard_crypto_ops_per_hop: 2,
        high_assurance_crypto_ops_per_hop: 4,
    })
}
