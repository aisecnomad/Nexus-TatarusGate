//! Token exchange (RFC 8693): a parent token is exchanged for a narrower child.

use tatarus_canon::canonical_bytes_of;
use tatarus_core::limits::delegation::TOKEN_MAX_TTL;
use tatarus_core::{Clock, Jti, KeyId, ResourceUri, StateIsolation, Subject};
use tatarus_crypto::Signer;

use crate::claims::{ActClaim, CnfClaim, DelegationClaims, token_header};
use crate::error::TokenError;
use crate::record::ExchangeRecord;
use crate::verify::VerifiedToken;

/// The result of a successful exchange.
#[derive(Debug)]
pub struct ExchangedToken {
    compact: String,
    claims: DelegationClaims,
    record: ExchangeRecord,
}

impl ExchangedToken {
    /// The JWS compact serialisation of the child token.
    #[must_use]
    pub fn compact(&self) -> &str { &self.compact }

    /// The child claims.
    #[must_use]
    pub fn claims(&self) -> &DelegationClaims { &self.claims }

    /// The audit record.
    #[must_use]
    pub fn record(&self) -> &ExchangeRecord { &self.record }

    /// Consumes the wrapper and returns the compact token.
    #[must_use]
    pub fn into_compact(self) -> String { self.compact }
}

/// Exchanges a verified parent token for a narrower child.
///
/// An agentic exchange spends one hop (INV-02). The child cannot outlive the
/// parent, cannot widen the audience, and must carry a new presenter key.
pub struct TokenExchange<'a> {
    issuer: &'a str,
    signer: &'a dyn Signer,
    clock: &'a dyn Clock,
}

impl<'a> TokenExchange<'a> {
    /// Builds an exchanger.
    #[must_use]
    pub fn new(issuer: &'a str, signer: &'a dyn Signer, clock: &'a dyn Clock) -> Self {
        Self { issuer, signer, clock }
    }

    /// Exchanges a parent for a child with the same audience.
    ///
    /// `requester` is the identity performing the exchange (recorded as `act.sub`).
    /// `new_aud` must equal the parent's audience.
    /// `new_cnf_jkt` is the JWK thumbprint of the new presenter.
    /// When `agentic` is true, one hop is spent; when false, hops are preserved.
    /// `state_isolation` is the child's isolation mode.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::NoHopsRemaining`] when `agentic` is true but the
    /// parent has no hops left, [`TokenError::AudienceMismatch`] when the child
    /// audience does not match, or [`TokenError::Expired`] when the parent's
    /// remaining lifetime is non-positive.
    pub fn exchange(
        &self,
        parent: &VerifiedToken,
        requester: Subject,
        new_aud: &ResourceUri,
        new_cnf_jkt: KeyId,
        agentic: bool,
        state_isolation: StateIsolation,
    ) -> Result<ExchangedToken, TokenError> {
        let pc = parent.claims();

        // INV-02: agentic targets spend a hop.
        if agentic && pc.hop_remaining() == 0 {
            return Err(TokenError::NoHopsRemaining);
        }

        if pc.aud() != new_aud {
            return Err(TokenError::AudienceMismatch);
        }

        let now = self.clock.now();
        let now_secs = now.0.checked_div(1000).ok_or(
            TokenError::InvalidClaims("clock returned an invalid time"),
        )?;

        // INV-02: exp = min(parent_exp, now + TOKEN_MAX_TTL).
        let max_ttl_secs = i64::try_from(TOKEN_MAX_TTL.as_secs())
            .unwrap_or(i64::MAX);
        let proposed_exp = now_secs.saturating_add(max_ttl_secs);
        let exp = pc.exp().min(proposed_exp);

        if exp <= now_secs {
            return Err(TokenError::Expired);
        }

        let child_hops = if agentic {
            pc.hop_remaining().saturating_sub(1)
        } else {
            pc.hop_remaining()
        };

        let mut jti_bytes = [0u8; 16];
        tatarus_crypto::random::fill(&mut jti_bytes)?;
        let child_jti = Jti::from_random(jti_bytes);

        let claims = DelegationClaims {
            iss: self.issuer.to_owned(),
            sub: pc.sub().clone(),
            aud: new_aud.clone(),
            exp,
            iat: now_secs,
            jti: child_jti.clone(),
            txn: pc.txn().clone(),
            act: Some(ActClaim { sub: requester.clone() }),
            cnf: CnfClaim { jkt: new_cnf_jkt.clone() },
            hop_remaining: child_hops,
            state_isolation,
        };

        claims.validate()?;

        let payload = canonical_bytes_of(&claims)?;
        let header = token_header(self.signer);
        let compact = tatarus_crypto::jws::sign_compact(&header, &payload, self.signer)?;

        let record = ExchangeRecord {
            at: now,
            txn: pc.txn().clone(),
            parent_jti: pc.jti().clone(),
            child_jti,
            requester,
            child_aud: new_aud.clone(),
            child_cnf_jkt: new_cnf_jkt,
            agentic,
            child_hop_remaining: child_hops,
            child_state_isolation: state_isolation,
        };

        Ok(ExchangedToken { compact, claims, record })
    }
}
