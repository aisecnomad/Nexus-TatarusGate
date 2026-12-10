//! Gate 2 token verification and gate 7 token exchange through an
//! in-process `tatarus-token-service`.
//!
//! **Verification.** The presented token is checked with
//! [`verify_token_cryptography_and_profile`] against the working-key
//! certificates the in-process Token Service publishes and the pinned trust
//! roots: signature, issuer, profile and lifetime. Its `cnf` must name the
//! SHA-256 thumbprint of the client certificate Envoy forwarded for the
//! caller (`include_peer_certificate`), so a token lifted from one workload
//! does not verify for another.
//!
//! **Exchange.** The exchange asks the Token Service for a child token
//! addressed to the route's backend, on behalf of the caller, forwarded by
//! the gateway ([`ExchangeCaller::Gateway`]), with the tree-state lookup
//! backed by the gateway's revocation copy. `ExchangeCaller` names both
//! parties by `tatarus_net::PeerIdentity`, which only a TLS handshake that
//! `tatarus-net` performed itself can produce; the caller's handshake was
//! Envoy's. The adapter therefore takes the caller's identity from an
//! [`ActorIdentities`] source, and refuses the exchange (fail closed) when
//! that source has none. See `docs/kernel/known-limits.md`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use tatarus_core::{ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject};
use tatarus_crypto::dsse::Envelope;
use tatarus_envoy::ExchangedCredential;
use tatarus_net::PeerIdentity;
use tatarus_pep::{Caller, Port, PortFailure, TokenAnswer, TokenFacts};
use tatarus_token_service::{
    Confirmation, ExchangeCaller, ExchangeRequest, RevocationSet, TokenService,
    verify_token_cryptography_and_profile,
};
use tatarus_trust::TrustRoots;

use crate::ports::{CredentialExchange, ExchangeContext, TokenCheck, TokenVerifier, VerifiedToken};

/// The caller's `tatarus-net` identity, for the exchange.
pub trait ActorIdentities: Send + Sync {
    /// The verified identity of `caller`, if this source has one.
    fn actor(&self, caller: &Caller) -> Option<PeerIdentity>;
}

/// A source that has no caller identities: every exchange is refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoActorIdentities;

impl ActorIdentities for NoActorIdentities {
    fn actor(&self, _caller: &Caller) -> Option<PeerIdentity> {
        None
    }
}

/// Identities registered by SPIFFE ID, for tests and for deployments that
/// terminate the caller's TLS in `tatarus-net`.
#[derive(Debug, Default)]
pub struct ActorDirectory {
    peers: Mutex<BTreeMap<SpiffeId, PeerIdentity>>,
}

impl ActorDirectory {
    /// Registers `peer` under its SPIFFE ID.
    pub fn insert(&self, peer: PeerIdentity) {
        self.peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer.spiffe_id().clone(), peer);
    }
}

impl ActorIdentities for ActorDirectory {
    fn actor(&self, caller: &Caller) -> Option<PeerIdentity> {
        let Caller::Workload { id, .. } = caller else {
            return None;
        };
        self.peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }
}

/// The in-process Token Service and what verifying its tokens needs.
pub struct TokenServiceAdapter {
    service: Mutex<TokenService>,
    roots: TrustRoots,
    issuer: ResourceUri,
    service_spiffe: SpiffeId,
    gateway: PeerIdentity,
    actors: Arc<dyn ActorIdentities>,
    clock: Arc<dyn tatarus_core::Clock>,
}

impl std::fmt::Debug for TokenServiceAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenServiceAdapter")
            .field("issuer", &self.issuer)
            .field("service_spiffe", &self.service_spiffe)
            .finish_non_exhaustive()
    }
}

impl TokenServiceAdapter {
    /// An adapter over `service`. `gateway` is the gateway's own verified
    /// identity, the forwarder the Token Service binds into child tokens.
    #[must_use]
    pub fn new(
        service: TokenService,
        roots: TrustRoots,
        issuer: ResourceUri,
        service_spiffe: SpiffeId,
        gateway: PeerIdentity,
        actors: Arc<dyn ActorIdentities>,
        clock: Arc<dyn tatarus_core::Clock>,
    ) -> Self {
        Self {
            service: Mutex::new(service),
            roots,
            issuer,
            service_spiffe,
            gateway,
            actors,
            clock,
        }
    }

    fn published(&self) -> Vec<Envelope> {
        self.service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .published_working_certificates()
            .to_vec()
    }
}

impl TokenVerifier for TokenServiceAdapter {
    fn verify(
        &self,
        presented: &str,
        caller: Option<&Caller>,
        certificate: Option<&Sha256Digest>,
    ) -> Port<TokenCheck> {
        if caller.is_none() {
            return Ok(TokenCheck::Refused(TokenAnswer::Invalid));
        }
        let published = self.published();
        let Ok(verified) = verify_token_cryptography_and_profile(
            Some(presented),
            &self.issuer,
            &self.service_spiffe,
            &published,
            &self.roots,
            self.clock.now(),
        ) else {
            return Ok(TokenCheck::Refused(TokenAnswer::Invalid));
        };
        let claims = verified.claims();
        // Sender constraint: the token is bound to the certificate the
        // caller presented to Envoy.
        let bound = certificate.is_some_and(|t| claims.cnf == Confirmation::SvidThumbprint(*t));
        if !bound {
            return Ok(TokenCheck::Refused(TokenAnswer::ProofRequired));
        }
        let subject: Subject = claims.sub.clone();
        Ok(TokenCheck::Valid(VerifiedToken {
            facts: TokenFacts::new(claims.txn.clone(), subject),
            hops_left: claims.hops_left,
            scope: claims.scope.names().cloned().collect(),
        }))
    }
}

impl CredentialExchange for TokenServiceAdapter {
    fn exchange(&self, context: &ExchangeContext<'_>) -> Port<ExchangedCredential> {
        let request = context.request;
        let (Some(subject_token), Some(caller)) = (request.subject_token, request.caller) else {
            return Err(PortFailure::Malformed);
        };
        let Some(actor) = self.actors.actor(caller) else {
            return Err(PortFailure::Unavailable);
        };
        let exchange = ExchangeRequest {
            subject_token: subject_token.expose().to_owned(),
            caller: ExchangeCaller::Gateway {
                peer: self.gateway.clone(),
                actor,
            },
            target_backend: context.route.backend.clone(),
            target_tool: Some(context.tool.name.clone()),
            requested_scopes: [context.tool.scope.clone()]
                .into_iter()
                .collect::<std::collections::BTreeSet<ScopeName>>(),
            operation_binding: None,
        };
        let minted = self
            .service
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .exchange(
                exchange,
                &self.roots,
                &RevocationSet::new(),
                self.clock.now(),
            )
            .map_err(|_| PortFailure::Unavailable)?;
        let token = zeroize::Zeroizing::new(minted.compact_jws);
        ExchangedCredential::bound(
            &token,
            minted.claims.aud.clone(),
            Some(minted.claims.txn.clone()),
            *request.sender_cnf_thumbprint,
        )
        .map_err(|_| PortFailure::Malformed)
    }
}
