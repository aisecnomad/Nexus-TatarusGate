//! Token exchange (RFC 8693): a parent token is exchanged for a narrower child.

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Clock, Jti, KeyId, ResourceUri, Subject};
use tatarus_crypto::jws;
use tatarus_crypto::Signer;

use crate::claims::DelegationClaims;
use crate::error::TokenError;
use crate::record::ExchangeRecord;
use crate::verify::VerifiedToken;

/// The result of a successful exchange.
#[derive(Debug)]
pub struct ExchangedToken {
    /// The JWS compact serialisation of the child token.
    pub compact: String,
    /// The child claims.
    pub claims: DelegationClaims,
    /// An audit record of the exchange.
    pub record: ExchangeRecord,
}

/// Exchanges a verified parent token for a narrower child.
///
/// An agentic exchange spends one hop. The child cannot outlive the parent,
/// cannot widen the audience, and must carry a new presenter key.
pub struct TokenExchange<'a> {
    signer: &'a dyn Signer,
    clock: &'a dyn Clock,
}

impl<'a> TokenExchange<'a> {
    /// Builds an exchanger.
    #[must_use]
    pub fn new(signer: &'a dyn Signer, clock: &'a dyn Clock) -> Self {
        Self { signer, clock }
    }

    /// Exchanges a parent for a child with the same or narrower audience.
    ///
    /// `requester` is the identity performing the exchange (recorded in the
    /// audit trail as `act.sub`).
    /// `child_aud` must equal the parent's audience (narrowing to a
    /// different resource within the same origin is a future extension).
    /// `child_key` is the JWK thumbprint of the new presenter.
    /// `child_lifetime_secs` is capped at the parent's remaining lifetime.
    ///
    /// # Errors
    /// Returns [`TokenError::NoHopsRemaining`] when the parent has no hops
    /// left, [`TokenError::AudienceMismatch`] when the child audience does
    /// not match, or [`TokenError`] on serialisation or signing failures.
    pub fn exchange(
        &self,
        parent: &VerifiedToken,
        requester: Subject,
        child_aud: &ResourceUri,
        child_key: &KeyId,
        child_lifetime_secs: u16,
    ) -> Result<ExchangedToken, TokenError> {
        let pc = parent.claims();

        if pc.hops_remaining == 0 {
            return Err(TokenError::NoHopsRemaining);
        }

        if pc.aud != *child_aud {
            return Err(TokenError::AudienceMismatch);
        }

        let now = self.clock.now();
        let now_secs = now.0.checked_div(1000).ok_or(TokenError::InvalidClaims(
            "clock returned an invalid time",
        ))?;

        let parent_remaining = pc.exp.saturating_sub(now_secs);
        if parent_remaining <= 0 {
            return Err(TokenError::Expired);
        }

        let requested = i64::from(child_lifetime_secs);
        let child_lifetime = requested.min(parent_remaining);
        if child_lifetime <= 0 {
            return Err(TokenError::InvalidClaims(
                "child lifetime must be positive",
            ));
        }

        let exp = now_secs.checked_add(child_lifetime).ok_or(
            TokenError::InvalidClaims("expiry overflow"),
        )?;

        let mut jti_bytes = [0u8; 16];
        tatarus_crypto::random::fill(&mut jti_bytes)?;
        let child_jti = Jti::from_random(jti_bytes);

        let child_hops = pc.hops_remaining.saturating_sub(1);

        let claims = DelegationClaims {
            jti: child_jti.clone(),
            iss: pc.iss.clone(),
            sub: pc.sub.clone(),
            aud: child_aud.clone(),
            iat: now_secs,
            exp,
            txn: pc.txn.clone(),
            ns: pc.ns.clone(),
            hops_remaining: child_hops,
            cnf_jkt: child_key.clone(),
            state_isolation: pc.state_isolation,
        };

        let payload = canonical_bytes_of(&claims)?;
        let header = jws_header(self.signer);
        let compact = jws::sign_compact(&header, &payload, self.signer)?;

        let record = ExchangeRecord {
            at: now,
            txn: pc.txn.clone(),
            parent_jti: pc.jti.clone(),
            child_jti: child_jti.clone(),
            requester,
            child_aud: child_aud.clone(),
            child_cnf_jkt: child_key.clone(),
            agentic: true,
            child_hop_remaining: child_hops,
            child_state_isolation: pc.state_isolation,
        };

        Ok(ExchangedToken {
            compact,
            claims,
            record,
        })
    }
}

fn jws_header(signer: &dyn Signer) -> Vec<u8> {
    let alg = signer.algorithm().as_str();
    let kid = signer.key_id();
    format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"at+jwt"}}"#).into_bytes()
}
