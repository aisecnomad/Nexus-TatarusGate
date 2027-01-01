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

mod assurance;
mod ceremony;
mod error;
mod exchange;
mod federation;
mod keys;
mod outcome_quorum;
mod renewal;
mod revocation;
mod root;
pub mod session_worker;
mod sessions;
mod store;

#[cfg(test)]
mod certificate_tests;
#[cfg(test)]
mod exchange_plan_tests;
#[cfg(test)]
mod intent_store_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_approval::{ExclusionContext, Ticket, payment::PaymentRoute};
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_core::{
    BackendName, Jti, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, ToolName, Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    KeyManager, RootKeyClass, SignatureAlgorithm, SigningKey, frame_fields, sha256,
};
use tatarus_federation::FederationRouter;
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::{Session, SessionKey, SessionPolicy};
use tatarus_net::{ForwardedActor, PeerIdentity};
use tatarus_registry::{Registry, StateIsolation};
use tatarus_token::{
    DelegationClaims, Intent, Limit, Lineage, Reservation, Scope, Spend, TotalKey, TreeRecord,
    Version,
};
use tatarus_trust::{CertificateError, CertificateRequest, WorkingKeyClass, issue_key_certificate};
use tatarus_wal::statement::{ApprovalUse, MintRecord};

use crate::approvals::{ApprovalDesk, ApprovalRefusal};
use crate::entry_file::{MinimalBackendEntry, SignedEntryCatalog};

pub use assurance::{HighAssuranceCostSample, measure_assurance_cost};
pub use error::MintError;
pub use exchange::{ExchangeCaller, ExchangeRequest, ForwardedProof};
pub use federation::{FederatedMint, FederatedRootMintRequest, PendingFederatedRoot};
pub use keys::SUPERSEDED_KEY_GRACE;
pub use renewal::RenewalRequest;
pub use revocation::{RevocationSelector, RevocationSet};
pub use root::RootMintRequest;
pub use sessions::{ENDED_SESSION_RETENTION, EdgeSession, SessionSweep};
pub(crate) use store::contradiction_kept_until;
pub use store::{
    IntentRegistration, MAX_INTENT_CALL_WINDOW, MAX_INTENTS_ON_RECORD, OutcomeRegistration,
    StoreSize, TxnRecord,
};
pub use tatarus_idp_events::Unavailable as SessionSinkUnavailable;

#[cfg(doc)]
use tatarus_core::limits::delegation::RENEWAL_WINDOW;
#[cfg(doc)]
use tatarus_token::MintPorts;

const MIN_TOKEN_LIFETIME: Duration = Duration::from_secs(1);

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
    /// The certified enforcement-point instance that signed the intent record.
    writer: Option<tatarus_wal::record::Writer>,
    /// When the record says it was written.
    written_at: UnixMillis,
}

/// A quorum reader can have at most one vote per authenticated WAL identity.
/// Keep the votes in the operation's existing bounded, expiring slot.
struct IntentWitnesses {
    quorum: usize,
    /// Drop the identities once confirmed. Only the threshold still matters.
    pending: Option<Vec<SpiffeId>>,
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
    /// The certified enforcement-point instance that signed the intent record.
    writer: Option<tatarus_wal::record::Writer>,
    /// None for the single-reader API. A provisional record is invisible to mints.
    witnesses: Option<IntentWitnesses>,
    /// Whether another record was read for the operation. An enforcement point writes one
    /// intent for a call, so once two have been read neither is given to a mint.
    contradicted: bool,
    /// Whether a token was minted for the operation. One operation has one token.
    minted: bool,
    /// When the intent goes off the record.
    forgotten_at: UnixMillis,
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
    reserved_ops: BTreeMap<OperationId, outcome_quorum::ReservedOperation>,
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
    /// Authoritative live-taint read source for external-sink exchanges (`DEL-068`).
    /// Defaults to [`tatarus_state_store::UnknownTaintSource`] (fail-closed).
    taint_source: Arc<dyn tatarus_state_store::TaintSource>,
    /// One-shot diagnostics for a commissioned evaluation deployment.
    issuance_check: Option<fn(&str)>,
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
            taint_source: Arc::new(tatarus_state_store::UnknownTaintSource),
            issuance_check: None,
        })
    }

    /// Configures a fail-closed live [`tatarus_state_store::TaintSource`] for
    /// external-sink token exchanges (`DEL-068`).
    ///
    /// Without one, the service uses [`tatarus_state_store::UnknownTaintSource`]
    /// and evaluates every tree as fully tainted toward an external sink.
    #[must_use]
    pub fn with_taint_source(mut self, source: Arc<dyn tatarus_state_store::TaintSource>) -> Self {
        self.taint_source = source;
        self
    }

    /// Replaces the live [`tatarus_state_store::TaintSource`] consulted during
    /// external-sink token exchanges (`DEL-068`).
    pub fn set_taint_source(&mut self, source: Arc<dyn tatarus_state_store::TaintSource>) {
        self.taint_source = source;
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
    /// by [`Self::with_approval_origin`]. Hosts with a trusted clock should use
    /// [`Self::hold_approval_ticket_at`] to reclaim expired, unredeemed tickets.
    ///
    /// # Errors
    /// [`MintError::Approval`] with [`ApprovalRefusal::CeremonyMode`],
    /// [`ApprovalRefusal::DuplicateTicket`] or
    /// [`ApprovalRefusal::TooManyTickets`].
    pub fn hold_approval_ticket(&mut self, ticket: Ticket) -> Result<(), MintError> {
        self.approvals
            .hold(ticket, None)
            .map_err(MintError::Approval)
    }

    /// Holds a ticket using the service host's current time to enforce expiry
    /// and recover capacity from abandoned tickets. Read `now` from the trusted
    /// clock while holding the service lock, never from an incoming request.
    /// Redemption still verifies approval, standing and single-use status.
    ///
    /// # Errors
    /// The same as [`Self::hold_approval_ticket`], plus an approval refusal if
    /// the incoming ticket has reached its exclusive expiry.
    pub fn hold_approval_ticket_at(
        &mut self,
        ticket: Ticket,
        now: UnixMillis,
    ) -> Result<(), MintError> {
        self.approvals
            .hold(ticket, Some(now))
            .map_err(MintError::Approval)
    }

    /// Reports the current [`tatarus_approval::TicketState`] of a held approval
    /// ticket, if still retained in memory.
    #[must_use]
    pub fn approval_ticket_state(
        &self,
        ticket_id: &tatarus_core::TicketId,
    ) -> Option<tatarus_approval::TicketState> {
        self.approvals.ticket_state(ticket_id).cloned()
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
        let violation = |isolation| MintError::StateIsolationViolation {
            isolation,
            pod_uid: pod_uid.clone(),
        };
        let key = (agent_spiffe.clone(), pod_uid.clone());
        let wanted = match isolation {
            StateIsolation::PerTxnPod => PodBindingState::PerTxn(txn.clone()),
            StateIsolation::SingleUser => PodBindingState::SingleUser(sub.clone()),
            StateIsolation::PerRequest | StateIsolation::SharedMutable => {
                // A new catalog changes how an unbound pod can serve. It cannot
                // clear state that this pod kept under its earlier declaration.
                return match self.pod_isolation.get(&key) {
                    Some(PodBindingState::PerTxn(held)) if held != txn => {
                        Err(violation(StateIsolation::PerTxnPod))
                    }
                    Some(PodBindingState::SingleUser(held)) if held != sub => {
                        Err(violation(StateIsolation::SingleUser))
                    }
                    _ => Ok(None),
                };
            }
        };
        match self.pod_isolation.get(&key) {
            None => Ok(Some((key, wanted))),
            Some(held) if *held == wanted => Ok(None),
            Some(_) => Err(violation(isolation)),
        }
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

fn scope_from_set(scopes: &BTreeSet<ScopeName>) -> Result<Scope, MintError> {
    Scope::from_names(scopes.iter().cloned())
        .map_err(|_| MintError::InvalidParameter("invalid scope set"))
}
