//! Exchange requests, caller proofs, intent checks and delegation to the core mint.

use std::collections::BTreeSet;
use std::time::Duration;

use http::Method;
use rustls_pki_types::CertificateDer;
use tatarus_approval::RetryCaller;
use tatarus_core::limits::delegation::{CALLS_PER_TREE, RENEWAL_WINDOW, TOKEN_MAX_TTL};
use tatarus_core::limits::size::MCP_REQUEST_MAX;
use tatarus_core::{
    BackendName, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject,
    TaintView, ToolName, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_exchange_proof::{
    ExchangeRequest as ProofExchangeRequest, ProofError, ReplayStore, verify_and_consume,
};
use tatarus_net::{ForwardedActor, IdentitySource, PeerIdentity};
use tatarus_registry::StateIsolation;
use tatarus_token::{
    ActorChain, ActorProof, CalleeKind, Caller as CoreCaller, Confirmation, DelegationClaims,
    ExchangeError, ExchangeRequest as CoreExchangeRequest, IntentField, Limit,
    MintError as CoreMintError, MintInputs, OperationEnvelope, Scope, Spend, Target as CoreTarget,
    WorkingKey, mint as core_mint,
};
use tatarus_trust::{TrustRoots, WorkingKeyClass, verify_key_certificate};
use tatarus_wal::statement::{ApprovalUse, MintRecord};

use super::{
    Certificate, CumulativeCharge, IssuedTokenMeta, MIN_TOKEN_LIFETIME, MintError, MintedToken,
    RevocationQuery, RevocationSet, Takeback, TokenService, TransactionalStore, TxnRecord,
    check_tool_binding, peer_pod, scope_from_set,
};
use crate::approvals::{ApprovalDesk, ApprovalEvidence, ApprovalRefusal};
use crate::claims::{ResourceVerifyError, verify_token_cryptography_and_profile};
use crate::entry_file::MinimalAgentEntry;

mod issuance;
mod transaction;

/// The least time that must be left before a call's deadline for a token to be minted for
/// the call. Such a token expires no later than the deadline. A token's expiry is in whole
/// seconds, rounded down, and a token is minted to live at least a second, so two seconds is
/// the least that always leaves one (`MIN_REQUESTED_LIFETIME` in `tatarus-token`).
const MIN_TIME_BEFORE_CALL_DEADLINE: Duration = Duration::from_secs(2);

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
    /// A registered processing gateway authenticates with its own distinct workload SVID and
    /// binds the child `cnf` to a separately attested egress gateway's public X.509-SVID
    /// (`ActorProof::EndpointVouched`), avoiding cross-pod private key sharing.
    GatewayForEgress {
        /// Current mTLS peer of the processing gateway requesting the exchange.
        peer: PeerIdentity,
        /// Attested egress forwarding gateway certificate chain verified against this service's
        /// trust bundle; its thumbprint becomes the child token's `cnf` (`x5t#S256`).
        egress: ForwardedActor,
        /// Upstream acting agent verified against this service's trust bundle.
        actor: ForwardedActor,
    },
    /// As [`ExchangeCaller::GatewayForEgress`], paired with a request-bound, replay-protected
    /// actor SVID proof (`ActorProof::AgentProven`).
    GatewayForEgressWithProof {
        /// Current mTLS peer of the processing gateway requesting the exchange.
        peer: PeerIdentity,
        /// Attested egress forwarding gateway certificate chain verified against this service's
        /// trust bundle; its thumbprint becomes the child token's `cnf` (`x5t#S256`).
        egress: ForwardedActor,
        /// Upstream acting agent verified against this service's trust bundle.
        actor: ForwardedActor,
        /// Request-bound SVID proof verified against [`tatarus_exchange_proof`].
        proof: ForwardedProof,
    },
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

/// The exchange proof identifies the actor. The egress certificate supplies
/// the key binding, which can be a separately attested egress gateway when a
/// processing gateway authenticates under its own distinct SVID.
struct ExchangePeer<'a> {
    egress_cert: Certificate<'a>,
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
pub(super) fn bound_request_bytes<'a>(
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
pub(super) fn session_limited_lifetime(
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

impl TokenService {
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

    /// Authenticate the parent and forwarding peer before an asynchronous
    /// nonce admission. The returned URI is routing data only. The mint still
    /// requires the complete proof and repeats all checks after the wait.
    ///
    /// # Errors
    /// Refuses an invalid parent, gateway, operation binding or target.
    pub fn proof_target(
        &mut self,
        request: &ExchangeRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<ResourceUri, MintError> {
        self.prune_working_certificates(now);
        verify_token_cryptography_and_profile(
            Some(&request.subject_token),
            &self.issuer_uri,
            &self.service_spiffe,
            &self.published_certs,
            roots,
            now,
        )?;
        self.forwarded_target(request, revocations, now)
    }

    fn forwarded_target(
        &self,
        request: &ExchangeRequest,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<ResourceUri, MintError> {
        let (peer, egress, actor, proof) = match &request.caller {
            ExchangeCaller::GatewayWithProof { peer, actor, proof } => (peer, None, actor, proof),
            ExchangeCaller::GatewayForEgressWithProof {
                peer,
                egress,
                actor,
                proof,
            } => (peer, Some(egress), actor, proof),
            ExchangeCaller::Direct(_)
            | ExchangeCaller::Gateway { .. }
            | ExchangeCaller::GatewayForEgress { .. } => {
                return Err(MintError::HighAssuranceRequiresFreshPop);
            }
        };
        revocations.check_transport_peer(peer, peer_pod(peer, now)?)?;
        if !self.catalog.is_forwarding_gateway(peer.spiffe_id()) {
            return Err(MintError::UnregisteredEntry(
                peer.spiffe_id().as_str().to_owned(),
            ));
        }
        if let Some(egress) = egress {
            let egress_pod = peer_pod(egress, now)?;
            revocations.check_transport_identity(egress.spiffe_id(), egress_pod)?;
            if !self.catalog.is_forwarding_gateway(egress.spiffe_id()) {
                return Err(MintError::UnregisteredEntry(
                    egress.spiffe_id().as_str().to_owned(),
                ));
            }
        }
        peer_pod(actor, now)?;
        // A gateway cannot pair a signed body with another operation's bytes.
        if let Some((operation, digest)) = &request.operation_binding
            && sha256(&proof.body) != *digest
        {
            return Err(MintError::RequestDigestMismatch(operation.clone()));
        }
        self.catalog
            .resolve_target(&request.target_backend)
            .map(|(_, _, uri, _)| uri)
            .ok_or_else(|| MintError::UnregisteredEntry(request.target_backend.as_str().to_owned()))
    }

    /// Resolve the exchange peer after verifying the parent. A forwarded proof
    /// consumes its nonce here, before the tree and target grant checks.
    fn exchange_peer<'a>(
        &self,
        req: &'a ExchangeRequest,
        revocations: &RevocationSet,
        proof_ctx: Option<(&IdentitySource, &dyn ReplayStoreAdapter)>,
        now: UnixMillis,
    ) -> Result<ExchangePeer<'a>, MintError> {
        let (egress_cert, actor_cert, forwarder, actor_proof) = match &req.caller {
            ExchangeCaller::Direct(peer) => (
                Certificate::from(peer),
                Certificate::from(peer),
                None,
                ActorProof::AgentProven,
            ),
            ExchangeCaller::Gateway { peer, actor } => {
                let gateway_pod = peer_pod(peer, now)?;
                revocations.check_transport_peer(peer, gateway_pod)?;
                if !self.catalog.is_forwarding_gateway(peer.spiffe_id()) {
                    return Err(MintError::UnregisteredEntry(
                        peer.spiffe_id().as_str().to_owned(),
                    ));
                }
                (
                    Certificate::from(peer),
                    Certificate::from(actor),
                    Some((peer.spiffe_id().clone(), gateway_pod.clone())),
                    ActorProof::EndpointVouched,
                )
            }
            ExchangeCaller::GatewayForEgress {
                peer,
                egress,
                actor,
            } => {
                let processor_pod = peer_pod(peer, now)?;
                revocations.check_transport_peer(peer, processor_pod)?;
                if !self.catalog.is_forwarding_gateway(peer.spiffe_id()) {
                    return Err(MintError::UnregisteredEntry(
                        peer.spiffe_id().as_str().to_owned(),
                    ));
                }
                let egress_pod = peer_pod(egress, now)?;
                revocations.check_transport_identity(egress.spiffe_id(), egress_pod)?;
                if !self.catalog.is_forwarding_gateway(egress.spiffe_id()) {
                    return Err(MintError::UnregisteredEntry(
                        egress.spiffe_id().as_str().to_owned(),
                    ));
                }
                (
                    Certificate::from(egress),
                    Certificate::from(actor),
                    Some((egress.spiffe_id().clone(), egress_pod.clone())),
                    ActorProof::EndpointVouched,
                )
            }
            ExchangeCaller::GatewayWithProof { peer, actor, proof } => {
                let target_uri_for_proof = self.forwarded_target(req, revocations, now)?;
                let gateway_pod = peer_pod(peer, now)?;
                let Some((source, store)) = proof_ctx else {
                    return Err(MintError::HighAssuranceRequiresFreshPop);
                };
                let actor_pod = peer_pod(actor, now)?;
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
                    Certificate::from(peer),
                    Certificate::from(actor),
                    Some((peer.spiffe_id().clone(), gateway_pod.clone())),
                    ActorProof::AgentProven,
                )
            }
            ExchangeCaller::GatewayForEgressWithProof {
                peer,
                egress,
                actor,
                proof,
            } => {
                let target_uri_for_proof = self.forwarded_target(req, revocations, now)?;
                let _processor_pod = peer_pod(peer, now)?;
                let egress_pod = peer_pod(egress, now)?;
                let Some((source, store)) = proof_ctx else {
                    return Err(MintError::HighAssuranceRequiresFreshPop);
                };
                let actor_pod = peer_pod(actor, now)?;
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
                    Certificate::from(egress),
                    Certificate::from(actor),
                    Some((egress.spiffe_id().clone(), egress_pod.clone())),
                    ActorProof::AgentProven,
                )
            }
        };

        let actor_pod = peer_pod(actor_cert, now)?;
        let _egress_pod = peer_pod(egress_cert, now)?;
        Ok(ExchangePeer {
            egress_cert,
            actor_cert,
            actor_pod,
            forwarder,
            actor_proof,
        })
    }

    fn internal_read(&self, req: &ExchangeRequest) -> bool {
        // The caller cannot downgrade an exchange by choosing a flag. Both
        // the independently read WAL intent and the signed catalog must name
        // the same internal read. A high-assurance tree always needs proof.
        req.operation_binding
            .as_ref()
            .is_some_and(|(operation, digest)| {
                let Some(held) = self.store.intent_for(operation) else {
                    return false;
                };
                let read_scope = self
                    .catalog
                    .backend_by_name(&held.backend)
                    .and_then(|entry| entry.read_only_tools.get(&held.tool));
                !held.intent.high_impact
                    && held.intent.approval.is_none()
                    && req.approval.is_none()
                    && held.backend == req.target_backend
                    && Some(&held.tool) == req.target_tool.as_ref()
                    && held.intent.request == *digest
                    && req.requested_scopes.len() == 1
                    && read_scope.is_some_and(|scope| req.requested_scopes.contains(scope))
            })
    }

    /// Check the audience, parent binding, tree, session and proof window.
    fn exchange_tree(
        &self,
        req: &ExchangeRequest,
        parent: &DelegationClaims,
        peer: &ExchangePeer<'_>,
        now: UnixMillis,
    ) -> Result<ExchangeTree, MintError> {
        let actor_cert = peer.actor_cert;
        let actor_spiffe = actor_cert.spiffe_id;
        let actor_pod = peer.actor_pod;
        let actor_proof = peer.actor_proof;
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
                || Confirmation::SvidThumbprint(*actor_cert.thumbprint) != parent.cnf)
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
        // The identity-provider session of a user's tree bounds every token of it (ADR 0024).
        // Checked first, so that a tree the provider ended is refused by that name.
        let session_bound = self.session_bound(&parent.txn, now)?;
        if txn_snapshot.calls_minted >= CALLS_PER_TREE || now >= txn_snapshot.expires_at {
            return Err(MintError::TreeExpiredOrExhausted);
        }

        let effective_high_assurance = txn_snapshot.high_assurance
            || (req.operation_binding.is_some() && !self.internal_read(req));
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

        Ok(ExchangeTree {
            caller_agent,
            audience_spiffe,
            snapshot: txn_snapshot,
            session_bound,
            window_anchor: parent_meta.window_anchor,
            high_assurance: effective_high_assurance,
        })
    }

    /// Resolve the target and check the caller's grant before consulting revocations.
    fn exchange_target(
        &self,
        req: &ExchangeRequest,
        parent: &DelegationClaims,
        peer: &ExchangePeer<'_>,
        tree: &ExchangeTree,
        revocations: &RevocationSet,
    ) -> Result<(ResourceUri, bool, Scope), MintError> {
        let caller_agent = &tree.caller_agent;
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
                agent: caller_agent.name.clone(),
                target: req.target_backend.clone(),
            });
        }
        let policy_max = scope_from_set(allowed_scopes)?;

        revocations.check(&RevocationQuery {
            txn: &parent.txn,
            sub: &parent.sub,
            session_started_at: tree.snapshot.session_started_at,
            actor_spiffe: peer.actor_cert.spiffe_id,
            actor_ns: &caller_agent.namespace,
            actor_pod: peer.actor_pod,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: req.target_tool.as_ref(),
            advisory_label: tree.snapshot.advisory_label.as_deref(),
        })?;
        revocations.check_actor_chain(parent.act.as_ref())?;

        Ok((target_uri, target_is_agentic, policy_max))
    }

    /// Prepare the cumulative limits, spend and corresponding host charge together.
    fn exchange_budget<'a>(
        &self,
        req: &'a ExchangeRequest,
        subject: &Subject,
        agent: &BackendName,
    ) -> Result<ExchangeBudget<'a>, MintError> {
        // `RMP-037`, `TS2`: a tool the entry file marks as high-impact, or puts under a
        // cumulative limit, is called under a dispatch intent, so an exchange toward it names
        // its operation. An exchange toward a backend with such tools names the tool it is
        // for, else its token would reach them under no intent. A call under a limit also
        // carries the canonical bytes of its request: the amount is read from them here, and
        // from nothing the caller says, and they must be the bytes the binding names, which
        // the intent on record names too.
        let backend_entry = self.catalog.backend_by_name(&req.target_backend);
        check_tool_binding(
            backend_entry,
            req.target_tool.as_ref(),
            req.operation_binding.as_ref(),
        )?;
        let canonical_request = bound_request_bytes(
            req.canonical_request.as_deref(),
            req.operation_binding.as_ref(),
        )?;
        let tool_limit = req
            .target_tool
            .as_ref()
            .zip(backend_entry)
            .and_then(|(tool, entry)| entry.tool_limit(tool));
        let (limits, spend): (Vec<Limit>, Option<Spend<'_>>) = match (tool_limit, &req.target_tool)
        {
            (Some(tool_limit), Some(tool)) => {
                // A limited tool is high-impact, so the binding was required above.
                let Some((operation, _)) = &req.operation_binding else {
                    return Err(MintError::OperationRequired {
                        backend: req.target_backend.clone(),
                        tool: tool.clone(),
                    });
                };
                let Some(bytes) = canonical_request else {
                    return Err(MintError::RequestBytesRequired {
                        backend: req.target_backend.clone(),
                        tool: tool.clone(),
                    });
                };
                // The file was checked when it was loaded, so this does not fail; if it did,
                // the call would be refused rather than minted for under no limit.
                let limits = tool_limit.limits().map_err(|_| {
                    MintError::InvalidParameter("the entry file's cumulative limit cannot be kept")
                })?;
                let spend = tool_limit.spend(operation, bytes)?;
                (limits.to_vec(), Some(spend))
            }
            (Some(_), None) | (None, _) => (Vec::new(), None),
        };

        // Use the same pair and spend that core_mint checks and commits. A
        // future change to the policy shape must not silently omit a counter.
        let charge = match (limits.as_slice(), spend) {
            ([], None) => None,
            ([user, agent_limit], Some(spend))
                if user.counter() == tatarus_token::Counter::User
                    && agent_limit.counter() == tatarus_token::Counter::Agent
                    && user.id() == agent_limit.id()
                    && user.ceiling() == agent_limit.ceiling()
                    && user.window() == agent_limit.window() =>
            {
                let charge = CumulativeCharge::from_exchange(user, spend, subject, agent);
                Some(Box::new(charge))
            }
            _ => {
                return Err(MintError::InvalidParameter(
                    "unsupported cumulative limit shape",
                ));
            }
        };

        Ok(ExchangeBudget {
            limits,
            spend,
            charge,
        })
    }

    /// Check the required payment route and the approval subject before
    /// looking up the dispatch intent. Redemption stays with the mint.
    fn exchange_approval_digest(
        &self,
        req: &ExchangeRequest,
        parent: &DelegationClaims,
        actor_spiffe: &SpiffeId,
        target_uri: &ResourceUri,
        now: UnixMillis,
    ) -> Result<Option<Sha256Digest>, MintError> {
        // An exchange that carries an approval is for the one call the approvers signed for
        // (`ADR 0012`): the subject must name this tree, this user, this caller, this target
        // and this tool, and the call's dispatch intent, checked below, must have been written
        // under the same digest. `H` is computed here from the subject; no digest is taken from
        // the request, and the ticket itself recomputes and compares at redemption.
        if let Some(required) = self.required_payments.get(&req.target_backend) {
            if req.target_tool.as_ref() != Some(&required.route.tool)
                || req.requested_scopes.len() != 1
                || !req.requested_scopes.contains(&required.scope)
            {
                return Err(ApprovalRefusal::PaymentRequired.into());
            }
            self.approvals.check_payment(
                &required.route,
                &required.scope,
                &required.workload,
                req.approval.as_ref(),
                now,
            )?;
        }
        let approval_h = match &req.approval {
            Some(evidence) => {
                if req.operation_binding.is_none() {
                    return Err(MintError::Approval(ApprovalRefusal::NoOperation));
                }
                let subject = &evidence.subject;
                let names_this_call = subject.sub == parent.sub
                    && subject.txn == parent.txn
                    && subject.target == *target_uri
                    && subject.backend == req.target_backend
                    && req.target_tool.as_ref() == Some(&subject.tool)
                    // Approval subjects list the root first. The verified parent
                    // lists its current actor first and excludes this new hop.
                    && subject.actor_chain.iter().rev().eq(std::iter::once(actor_spiffe)
                        .chain(parent.act.iter().flat_map(ActorChain::actors)));
                if !names_this_call {
                    return Err(MintError::Approval(ApprovalRefusal::OtherCall));
                }
                Some(ApprovalDesk::digest(subject)?)
            }
            None => None,
        };
        Ok(approval_h)
    }

    /// Validate the intent in field order and cap the token at the call deadline.
    fn intent_authority(
        &self,
        req: &ExchangeRequest,
        parent: &DelegationClaims,
        actor_spiffe: &SpiffeId,
        target_uri: &ResourceUri,
        approval_h: Option<Sha256Digest>,
        now: UnixMillis,
    ) -> Result<(Option<Duration>, Option<OperationEnvelope>), MintError> {
        // F118-1: an exchange that names an operation, including a low-impact read, is
        // held to the dispatch intent on record for that operation: field by field as
        // `Plan::bind` (`tatarus-token/src/mint.rs`) holds a mint under cumulative limits,
        // and to the Registry entry and the tool the intent names. The core mint below reads
        // the intent only for a call under limits, and checks the resource and not the entry
        // and the tool, so the check is made here for every bound exchange. An operation with
        // no intent, with two, or with one for another call mints nothing. Whether the
        // operation already has its token is asked where the token is stored (`commit`).
        let (lifetime, envelope) = match &req.operation_binding {
            Some((operation, request_digest)) => {
                let held = self
                    .store
                    .intent_for(operation)
                    .ok_or(MintError::CoreMint(CoreMintError::NoIntent))?;
                let intent = &held.intent;
                let time_left = intent.call_deadline.since(now);
                // The tool is the one the revocation check above was asked about.
                let same_target = intent.target == *target_uri
                    && held.backend == req.target_backend
                    && req.target_tool.as_ref() == Some(&held.tool);
                let holds = [
                    (intent.txn == parent.txn, IntentField::Txn),
                    (intent.sub == parent.sub, IntentField::Sub),
                    (intent.actor == *actor_spiffe, IntentField::Actor),
                    (same_target, IntentField::Target),
                    (intent.request == *request_digest, IntentField::Request),
                    (
                        intent.high_impact || self.internal_read(req),
                        IntentField::HighImpact,
                    ),
                    (
                        time_left >= MIN_TIME_BEFORE_CALL_DEADLINE,
                        IntentField::Deadline,
                    ),
                    // The intent must name the approval this exchange redeems, and none when
                    // it redeems none: an intent written under an approval the token would
                    // not carry, or under another, is not minted for.
                    (intent.approval == approval_h, IntentField::Approval),
                ];
                if let Some((_, field)) = holds.into_iter().find(|(holds, _)| !holds) {
                    return Err(MintError::CoreMint(CoreMintError::IntentMismatch(field)));
                }
                // The WAL supplies all decision facts. The sole additional
                // precondition comes from the ticket we independently verify.
                let envelope = OperationEnvelope {
                    operation_id: intent.operation.clone(),
                    request_digest: intent.request,
                    intent_digest: held.record,
                    backend: held.backend.clone(),
                    tool: held.tool.clone(),
                    tool_pin: held.decision.tool_pin,
                    registry_version: held.decision.registry_version,
                    policy_bundle_versions: held.decision.policy_bundle_versions.clone(),
                    expected_preview: req
                        .approval
                        .as_ref()
                        .and_then(|evidence| evidence.subject.preview.digest().copied()),
                };
                let mut lifetime = time_left.min(TOKEN_MAX_TTL);
                if let Some(evidence) = &req.approval {
                    let bytes = req.canonical_request.as_deref().ok_or_else(|| {
                        MintError::RequestBytesRequired {
                            backend: held.backend.clone(),
                            tool: held.tool.clone(),
                        }
                    })?;
                    self.approvals.check_request(
                        &evidence.subject,
                        &envelope,
                        held.decision.idempotency_key_digest,
                        &req.requested_scopes,
                        bytes,
                        now,
                    )?;
                    lifetime = lifetime.min(evidence.subject.expires_at.since(now));
                }
                (Some(lifetime), Some(envelope))
            }
            None => (None, None),
        };
        Ok((lifetime, envelope))
    }

    /// The one exchange, with or without a proof.
    fn exchange_inner(
        &mut self,
        mut req: ExchangeRequest,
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

        // The service may resolve the digest to a ticket already in its
        // custody. It still verifies both the subject and the request below.
        if req.approval.is_none()
            && req.canonical_request.is_some()
            && let Some((operation, _)) = req.operation_binding.as_ref()
            && let Some(h) = self
                .store
                .intent_for(operation)
                .and_then(|held| held.intent.approval)
        {
            req.approval = self.approvals.evidence_for(h);
        }
        let peer = self.exchange_peer(&req, revocations, proof_ctx, now)?;
        let tree = self.exchange_tree(&req, parent, &peer, now)?;
        let (target_uri, target_is_agentic, policy_max) =
            self.exchange_target(&req, parent, &peer, &tree, revocations)?;
        let budget = self.exchange_budget(&req, &parent.sub, &tree.caller_agent.name)?;

        let actor_spiffe = peer.actor_cert.spiffe_id;
        let actor_pod = peer.actor_pod;
        let actor_proof = peer.actor_proof;
        let caller_isolation = tree.caller_agent.effective_isolation();
        let pod_binding = self.pod_binding(
            actor_spiffe,
            actor_pod,
            caller_isolation,
            &parent.txn,
            &parent.sub,
        )?;
        let merged_isolation = tree.snapshot.state_isolation.max(caller_isolation);

        let callee_kind = if self.catalog.agent_by_name(&req.target_backend).is_some() {
            CalleeKind::Agent
        } else {
            CalleeKind::tool_server(Some(target_is_agentic))
        };

        let core_caller = CoreCaller {
            spiffe_id: actor_spiffe.clone(),
            entry: Some(tree.caller_agent.name),
            pod_uid: actor_pod.clone(),
            key: Some(Confirmation::SvidThumbprint(*peer.egress_cert.thumbprint)),
            // Pass the proof through unchanged for the core mint's multi-hop rule.
            proof: actor_proof,
        };
        // Rule 11 is the exchange's: a scope in this set is minted only to a token that carries
        // an approval (`DEL-069`), and so is any scope toward an external sink while the tree's
        // taint is not known (`DEL-068`). Both are what the entry file marks at the backend; an
        // agent target marks neither.
        let target_backend = self.catalog.backend_by_name(&req.target_backend);
        let destructive = target_backend
            .map(|backend| backend.destructive_scopes.clone())
            .unwrap_or_default();
        let external_sink = target_backend.is_some_and(|backend| backend.external_sink);
        let core_target = CoreTarget {
            resource: target_uri.clone(),
            kind: callee_kind,
            policy_max,
            destructive,
            high_assurance: tree.high_assurance,
            external_sink,
        };

        let approval_h =
            self.exchange_approval_digest(&req, parent, actor_spiffe, &target_uri, now)?;
        let (lifetime, envelope) =
            self.intent_authority(&req, parent, actor_spiffe, &target_uri, approval_h, now)?;
        let lifetime = session_limited_lifetime(lifetime, tree.session_bound, now)?;
        let bound_operation = req
            .operation_binding
            .as_ref()
            .map(|(operation, _)| operation.clone());
        let core_req = CoreExchangeRequest {
            resources: vec![target_uri.as_str().to_owned()],
            scope: Some(requested_scope.to_claim()),
            lifetime,
        };
        // Verify under the service's own Registry before signing. The
        // signature remains private until commit redeems this exact ticket.
        let approved = req
            .approval
            .as_ref()
            .map(|evidence| {
                self.approvals.prepare(
                    evidence,
                    RetryCaller {
                        sub: &parent.sub,
                        txn: &parent.txn,
                        actor: actor_spiffe,
                    },
                    now,
                )
            })
            .transpose()?;
        if approved != approval_h {
            return Err(ApprovalRefusal::OtherCall.into());
        }
        // Consult the configured fail-closed taint source across EVERY
        // cryptographically verified namespace in the delegation chain
        // (`{actor_spiffe} U parent.act`, `DEL-068`). Checking only the leaf
        // actor's namespace would allow cross-namespace delegation to launder
        // taint acquired in an upstream namespace. Missing namespace on any
        // actor, default `UnknownTaintSource`, stale observations, or
        // unresolved reads all yield `TaintView::Unknown` (fully tainted).
        let taint = {
            let mut seen_namespaces = std::collections::BTreeSet::new();
            let mut combined = TaintView::Known(tatarus_core::TaintFlags::CLEAN);
            for identity in
                std::iter::once(actor_spiffe).chain(parent.act.iter().flat_map(ActorChain::actors))
            {
                let Some(tenant) = identity.namespace() else {
                    combined = TaintView::Unknown;
                    break;
                };
                if !seen_namespaces.insert(tenant.clone()) {
                    continue;
                }
                match (
                    combined,
                    self.taint_source.taint_view(&tenant, &parent.txn, now),
                ) {
                    (TaintView::Known(acc), TaintView::Known(next)) => {
                        combined = TaintView::Known(acc.join(next));
                    }
                    _ => {
                        combined = TaintView::Unknown;
                        break;
                    }
                }
            }
            combined
        };
        let inputs = MintInputs {
            operation: envelope.as_ref(),
            issuer: &self.issuer_uri,
            caller: &core_caller,
            audience_identity: tree.audience_spiffe.as_ref(),
            target: Some(&core_target),
            taint,
            revoked: false,
            // The verified ticket's H, never a digest copied from the node.
            approval: approved,
            limits: &budget.limits,
            spend: budget.spend,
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
            tree.window_anchor
        };
        let pending_meta = IssuedTokenMeta {
            actor_spiffe: actor_spiffe.clone(),
            target_backend: req.target_backend.clone(),
            target_tool: req.target_tool.clone(),
            forwarder: peer.forwarder,
            operation_binding: req.operation_binding.clone(),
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
            approvals: &mut self.approvals,
            approval: req.approval.as_ref(),
            approval_use: None,
            now,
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
        let approval_use = session.approval_use;
        if let Some((pod, state)) = pod_binding {
            self.bind_pod(pod, state);
        }
        if let Some(publish) = self.issuance_check.take()
            && roots.custody() == tatarus_core::KeyCustody::Evaluation
            && let Some(report) = issuance::observe(parent, &issued.claims, &core_target)
        {
            publish(&report);
        }

        Ok(MintedToken {
            compact_jws: issued.token,
            claims: issued.claims,
            mint_record,
            charge: budget.charge,
            takeback: Takeback::Exchange,
            approval_use,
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
