//! Root-token minting.

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    Clock, Jti, KeyId, Namespace, ResourceUri, StateIsolation, Subject, Txn,
};
use tatarus_crypto::jws;
use tatarus_crypto::Signer;

use crate::claims::{DelegationClaims, MAX_HOP_BUDGET, MAX_TOKEN_LIFETIME_MS};
use crate::error::TokenError;
use crate::record::MintRecord;

/// Parameters for minting a root delegation token.
pub struct MintRequest {
    /// The originating principal.
    pub sub: Subject,
    /// The single resource URI this token authorises.
    pub aud: ResourceUri,
    /// The tenant namespace.
    pub ns: Namespace,
    /// JWK thumbprint of the presenter key to bind.
    pub presenter_key: KeyId,
    /// How many agentic hops are allowed (0..=3).
    pub hops: u8,
    /// State-isolation mode for the delegation tree.
    pub state_isolation: StateIsolation,
    /// Token lifetime in seconds (1..=60).
    pub lifetime_secs: u16,
}

/// The result of a successful mint.
#[derive(Debug)]
pub struct MintedToken {
    /// The JWS compact serialisation.
    pub compact: String,
    /// The claims, for the caller's records.
    pub claims: DelegationClaims,
    /// An audit record of the mint.
    pub record: MintRecord,
}

/// Mints root delegation tokens.
///
/// A `TokenMint` holds a reference to the signing key and the clock. It has
/// no I/O and no mutable state.
pub struct TokenMint<'a> {
    issuer: String,
    signer: &'a dyn Signer,
    clock: &'a dyn Clock,
}

impl<'a> TokenMint<'a> {
    /// Builds a minter.
    #[must_use]
    pub fn new(issuer: String, signer: &'a dyn Signer, clock: &'a dyn Clock) -> Self {
        Self {
            issuer,
            signer,
            clock,
        }
    }

    /// Mints a root token for a new delegation tree.
    ///
    /// # Errors
    /// Returns [`TokenError::InvalidClaims`] when the hop budget exceeds the
    /// maximum, or [`TokenError`] on serialisation or signing failures.
    pub fn mint(&self, req: MintRequest) -> Result<MintedToken, TokenError> {
        if req.hops > MAX_HOP_BUDGET {
            return Err(TokenError::InvalidClaims("hop budget exceeds maximum"));
        }

        let lifetime_ms = i64::from(req.lifetime_secs).saturating_mul(1000);
        if lifetime_ms > MAX_TOKEN_LIFETIME_MS || lifetime_ms <= 0 {
            return Err(TokenError::InvalidClaims(
                "lifetime must be 1..=60 seconds",
            ));
        }

        let now = self.clock.now();
        let iat = now.0.checked_div(1000).ok_or(TokenError::InvalidClaims(
            "clock returned an invalid time",
        ))?;
        let exp = iat.checked_add(i64::from(req.lifetime_secs)).ok_or(
            TokenError::InvalidClaims("expiry overflow"),
        )?;

        let mut jti_bytes = [0u8; 16];
        tatarus_crypto::random::fill(&mut jti_bytes)?;
        let jti = Jti::from_random(jti_bytes);

        let mut txn_bytes = [0u8; 16];
        tatarus_crypto::random::fill(&mut txn_bytes)?;
        let txn = Txn::from_random(txn_bytes);

        let claims = DelegationClaims {
            jti: jti.clone(),
            iss: self.issuer.clone(),
            sub: req.sub.clone(),
            aud: req.aud.clone(),
            iat,
            exp,
            txn: txn.clone(),
            ns: req.ns.clone(),
            hops_remaining: req.hops,
            cnf_jkt: req.presenter_key.clone(),
            state_isolation: req.state_isolation,
        };

        let payload = canonical_bytes_of(&claims)?;

        let header = jws_header(self.signer);
        let compact = jws::sign_compact(&header, &payload, self.signer)?;

        let record = MintRecord {
            at: now,
            txn: txn.clone(),
            sub: req.sub,
            aud: req.aud,
            jti: jti.clone(),
            cnf_jkt: req.presenter_key,
            hop_remaining: req.hops,
            state_isolation: req.state_isolation,
        };

        Ok(MintedToken {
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
