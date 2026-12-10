//! Gate 2 token verification and gate 7 token exchange through an
//! in-process `tatarus-token-service`.
//!
//! **Verification.** The presented token is checked with
//! [`verify_token_cryptography_and_profile`] against the working-key
//! certificates the in-process Token Service publishes and the pinned trust
//! roots: signature, issuer, profile and lifetime. Its `cnf` must name the
//! SHA-256 thumbprint of the caller's leaf certificate, the one the gateway
//! verified from what Envoy forwarded ([`crate::ports::CallerVerifier`]),
//! so a token lifted from one workload does not verify for another.
//!
//! **Exchange.** The exchange asks the Token Service for a child token
//! addressed to the route's backend, on behalf of the caller, forwarded by
//! the gateway ([`ExchangeCaller::Gateway`]), with the tree-state lookup
//! backed by the gateway's revocation copy. `ExchangeCaller` names both
//! parties by `tatarus_net::PeerIdentity`: the forwarder is the gateway's
//! own identity, from a handshake with itself at start-up, and the actor is
//! the caller's, from the chain gate 1 verified ([`ExchangeContext::actor`]).
//! The exchange is refused unless that actor is the caller the gates
//! decided on, SPIFFE ID and pod instance both. The Token Service then
//! holds the actor to the token: for a token the caller holds itself, the
//! pod and the certificate it is bound to.
//!
//! The credential is labelled with the `cnf` the Token Service bound it to,
//! the forwarder's certificate, so `tatarus-envoy`'s check that it is bound
//! to the egress certificate Envoy presents upstream compares what was
//! minted, not what was asked for.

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

/// The in-process Token Service and what verifying its tokens needs.
pub struct TokenServiceAdapter {
    service: Mutex<TokenService>,
    roots: TrustRoots,
    issuer: ResourceUri,
    service_spiffe: SpiffeId,
    gateway: PeerIdentity,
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
    /// identity, the forwarder the Token Service binds child tokens to: its
    /// certificate is the one Envoy must present to backends.
    #[must_use]
    pub fn new(
        service: TokenService,
        roots: TrustRoots,
        issuer: ResourceUri,
        service_spiffe: SpiffeId,
        gateway: PeerIdentity,
        clock: Arc<dyn tatarus_core::Clock>,
    ) -> Self {
        Self {
            service: Mutex::new(service),
            roots,
            issuer,
            service_spiffe,
            gateway,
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
        // Sender constraint: the token is bound to the caller's verified
        // leaf, the certificate the caller presented to Envoy.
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
        let (Some(subject_token), Some(caller), Some(actor)) =
            (request.subject_token, request.caller, context.actor)
        else {
            return Err(PortFailure::Malformed);
        };
        // One verified chain named both: the caller the gates decided on is
        // the actor the Token Service is told of, pod instance included.
        let same = matches!(
            caller,
            Caller::Workload { id, instance }
                if id == actor.spiffe_id() && instance.as_ref() == actor.pod_uid()
        );
        if !same {
            return Err(PortFailure::Malformed);
        }
        let exchange = ExchangeRequest {
            subject_token: subject_token.expose().to_owned(),
            caller: ExchangeCaller::Gateway {
                peer: self.gateway.clone(),
                actor: actor.clone(),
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
        // The label is what the credential is bound to. `tatarus-envoy`
        // refuses it unless that is the egress certificate it asked for.
        let Confirmation::SvidThumbprint(bound) = minted.claims.cnf else {
            return Err(PortFailure::Malformed);
        };
        ExchangedCredential::bound(
            &token,
            minted.claims.aud.clone(),
            Some(minted.claims.txn.clone()),
            bound,
        )
        .map_err(|_| PortFailure::Malformed)
    }
}
