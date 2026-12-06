//! Token errors.

/// Why a token operation failed.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The token has passed its `exp` claim.
    #[error("token has expired")]
    Expired,
    /// The `iat` claim is in the future (beyond clock skew tolerance).
    #[error("token is not yet valid")]
    NotYetValid,
    /// The token's `aud` does not match the resource the caller expected.
    #[error("token audience does not match the expected resource")]
    AudienceMismatch,
    /// The presenter's key does not match the token's `cnf.jkt`.
    #[error("confirmation key does not match the presenter")]
    CnfMismatch,
    /// The token's `iss` does not match the expected issuer.
    #[error("issuer does not match")]
    IssuerMismatch,
    /// An agentic exchange was requested but `hop_remaining` is zero.
    #[error("no remaining hops for agentic delegation")]
    NoHopsRemaining,
    /// A claim in the token is structurally wrong.
    #[error("invalid claims: {0}")]
    InvalidClaims(&'static str),
    /// The random source failed.
    #[error("the random source failed")]
    Random(#[from] tatarus_crypto::RandomError),
    /// The JWS layer rejected the token.
    #[error("JWS error: {0}")]
    Jws(#[from] tatarus_crypto::jws::JwsError),
    /// The claims could not be serialised to canonical JSON.
    #[error("claims serialisation failed: {0}")]
    Encode(#[from] tatarus_canon::EncodeError),
    /// The verified payload could not be parsed as claims.
    #[error("claims could not be parsed: {0}")]
    Decode(#[from] tatarus_canon::ParseAsError),
}
