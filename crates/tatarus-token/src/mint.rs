//! Root-token minting.

use tatarus_canon::canonical_bytes_of;
use tatarus_core::limits::delegation::{HOPS_CEILING, TOKEN_MAX_TTL};
use tatarus_core::{Clock, Jti, KeyId, ResourceUri, StateIsolation, Subject, Txn};
use tatarus_crypto::Signer;

use crate::claims::{CnfClaim, DelegationClaims, token_header};
use crate::error::TokenError;
use crate::record::MintRecord;

/// A request to mint a delegation token with explicit parameters.
pub struct MintRequest {
    /// The originating principal.
    pub sub: Subject,
    /// The audience (single resource URI).
    pub aud: ResourceUri,
    /// The presenter's proof-of-possession key (JWK thumbprint).
    pub presenter_key: KeyId,
    /// How many agentic hops to allow (at most [`HOPS_CEILING`]).
    pub hops: u8,
    /// State-isolation mode.
    pub state_isolation: StateIsolation,
    /// Lifetime in seconds (1..=60).
    pub lifetime_secs: u16,
}

/// The result of a successful mint.
#[derive(Debug)]
pub struct MintedToken {
    compact: String,
    claims: DelegationClaims,
    record: MintRecord,
}

impl MintedToken {
    /// The JWS compact serialisation.
    #[must_use]
    pub fn compact(&self) -> &str { &self.compact }

    /// The claims.
    #[must_use]
    pub fn claims(&self) -> &DelegationClaims { &self.claims }

    /// The audit record.
    #[must_use]
    pub fn record(&self) -> &MintRecord { &self.record }

    /// Consumes the wrapper and returns the compact token.
    #[must_use]
    pub fn into_compact(self) -> String { self.compact }

    /// Consumes the wrapper and returns the claims.
    #[must_use]
    pub fn into_claims(self) -> DelegationClaims { self.claims }
}

/// Mints root delegation tokens.
///
/// A `TokenMint` holds a reference to the signing key and the clock. It has
/// no I/O and no mutable state.
pub struct TokenMint<'a> {
    issuer: &'a str,
    signer: &'a dyn Signer,
    clock: &'a dyn Clock,
}

impl<'a> TokenMint<'a> {
    /// Builds a minter.
    #[must_use]
    pub fn new(issuer: &'a str, signer: &'a dyn Signer, clock: &'a dyn Clock) -> Self {
        Self { issuer, signer, clock }
    }

    /// Mints a root token for a new delegation tree.
    ///
    /// The token carries the full hop budget ([`HOPS_CEILING`]) and the
    /// maximum lifetime ([`TOKEN_MAX_TTL`]). Each exchange narrows from here.
    /// Mints a token from explicit parameters.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidClaims`] when the hop budget or lifetime
    /// violates the specification ceiling.
    pub fn mint(&self, req: MintRequest) -> Result<MintedToken, TokenError> {
        if req.hops > HOPS_CEILING {
            return Err(TokenError::InvalidClaims(
                "hop budget exceeds HOPS_CEILING",
            ));
        }
        if req.lifetime_secs == 0 {
            return Err(TokenError::InvalidClaims("lifetime must be positive"));
        }
        let max_ttl = u16::try_from(TOKEN_MAX_TTL.as_secs()).unwrap_or(u16::MAX);
        if req.lifetime_secs > max_ttl {
            return Err(TokenError::InvalidClaims(
                "lifetime exceeds TOKEN_MAX_TTL",
            ));
        }
        self.mint_inner(
            req.sub, req.aud, req.presenter_key, req.state_isolation,
            None, req.hops, Some(req.lifetime_secs),
        )
    }

    /// Mints a root token for a new delegation tree.
    ///
    /// Uses the full hop budget and maximum lifetime from the specification.
    pub fn mint_root(
        &self,
        sub: Subject,
        aud: ResourceUri,
        cnf_jkt: KeyId,
        state_isolation: StateIsolation,
    ) -> Result<MintedToken, TokenError> {
        self.mint_inner(sub, aud, cnf_jkt, state_isolation, None, HOPS_CEILING, None)
    }

    /// Re-mints a token within an existing delegation tree.
    ///
    /// Used when a token needs refreshing without starting a new tree.
    /// `hop_remaining` must not exceed [`HOPS_CEILING`].
    pub fn mint_renewal(
        &self,
        sub: Subject,
        aud: ResourceUri,
        cnf_jkt: KeyId,
        state_isolation: StateIsolation,
        txn: Txn,
        hop_remaining: u8,
    ) -> Result<MintedToken, TokenError> {
        if hop_remaining > HOPS_CEILING {
            return Err(TokenError::InvalidClaims(
                "hop_remaining exceeds HOPS_CEILING",
            ));
        }
        self.mint_inner(sub, aud, cnf_jkt, state_isolation, Some(txn), hop_remaining, None)
    }

    fn mint_inner(
        &self,
        sub: Subject,
        aud: ResourceUri,
        cnf_jkt: KeyId,
        state_isolation: StateIsolation,
        existing_txn: Option<Txn>,
        hop_remaining: u8,
        custom_lifetime_secs: Option<u16>,
    ) -> Result<MintedToken, TokenError> {
        let now = self.clock.now();
        let iat = now.0.checked_div(1000).ok_or(
            TokenError::InvalidClaims("clock returned an invalid time"),
        )?;

        let lifetime_secs = match custom_lifetime_secs {
            Some(s) => i64::from(s),
            None => i64::try_from(TOKEN_MAX_TTL.as_secs()).unwrap_or(i64::MAX),
        };
        let exp = iat.checked_add(lifetime_secs).ok_or(
            TokenError::InvalidClaims("expiry overflow"),
        )?;

        let mut jti_bytes = [0u8; 16];
        tatarus_crypto::random::fill(&mut jti_bytes)?;
        let jti = Jti::from_random(jti_bytes);

        let txn = match existing_txn {
            Some(t) => t,
            None => {
                let mut txn_bytes = [0u8; 16];
                tatarus_crypto::random::fill(&mut txn_bytes)?;
                Txn::from_random(txn_bytes)
            }
        };

        let claims = DelegationClaims {
            iss: self.issuer.to_owned(),
            sub: sub.clone(),
            aud: aud.clone(),
            exp,
            iat,
            jti: jti.clone(),
            txn: txn.clone(),
            act: None,
            cnf: CnfClaim { jkt: cnf_jkt.clone() },
            hop_remaining,
            state_isolation,
        };

        claims.validate()?;

        let payload = canonical_bytes_of(&claims)?;
        let header = token_header(self.signer);
        let compact = tatarus_crypto::jws::sign_compact(&header, &payload, self.signer)?;

        let record = MintRecord {
            at: now,
            txn: txn.clone(),
            sub,
            aud,
            jti,
            cnf_jkt,
            hop_remaining,
            state_isolation,
        };

        Ok(MintedToken { compact, claims, record })
    }
}
