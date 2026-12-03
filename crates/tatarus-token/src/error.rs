//! Error types. Every variant is a refusal; none carries policy text, key
//! material or attacker-supplied strings, so `Display` output is safe to log
//! and the reason codes are a short fixed list (spec: *Request lifecycle*,
//! "callers get reason from short fixed list + stage + trace ID").

use thiserror::Error;

/// Why a presented token was refused at gate 2. All variants map to HTTP 401
/// with `WWW-Authenticate: Bearer error="invalid_token"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// Not three base64url segments, too long, or a segment failed to decode.
    #[error("malformed token")]
    Malformed,
    /// Header or payload is not strict JSON (duplicate keys included).
    #[error("token JSON refused")]
    BadJson,
    /// `alg` is `none` or a symmetric (`HS*`) algorithm.
    #[error("algorithm refused")]
    AlgRefused,
    /// `alg` differs from the algorithm pinned for this issuer key.
    #[error("algorithm not pinned for key")]
    AlgNotPinned,
    /// `typ` is not `at+jwt` / `application/at+jwt`.
    #[error("token type refused")]
    TypRefused,
    /// A header parameter that would let the token choose its own key
    /// (`jwk`, `jku`, `x5u`, `x5c`, `x5t`) or extend processing (`crit`).
    #[error("header parameter refused")]
    ForbiddenHeader,
    /// Any other header parameter outside `alg`, `typ`, `kid`.
    #[error("unknown header parameter")]
    UnknownHeader,
    /// No pinned key for this `(iss, kid)`.
    #[error("unknown signing key")]
    UnknownKey,
    /// The pinned key is outside its validity window.
    #[error("signing key not valid now")]
    KeyNotValid,
    /// Signature did not verify.
    #[error("bad signature")]
    BadSignature,
    /// A required claim is absent.
    #[error("missing claim")]
    MissingClaim,
    /// A claim has the wrong type or shape.
    #[error("invalid claim")]
    BadClaim,
    /// A claim outside the profile's allowed set.
    #[error("unknown claim")]
    UnknownClaim,
    /// A `tenant` claim: tenant comes from the verified route namespace and
    /// actor SPIFFE ID, never from a token.
    #[error("tenant claim refused")]
    TenantClaim,
    /// `aud` is not exactly one string (arrays refused, even of length one).
    #[error("audience must be a single string")]
    AudienceNotSingle,
    /// `aud` is not this gateway's audience.
    #[error("wrong audience")]
    WrongAudience,
    /// `exp` − `iat` exceeds 60 seconds, or `exp` ≤ `iat`.
    #[error("token lifetime too long")]
    LifetimeTooLong,
    /// `iat` lies in the future beyond the allowed skew.
    #[error("token issued in the future")]
    NotYetValid,
    /// `exp` has passed.
    #[error("token expired")]
    Expired,
}

impl VerifyError {
    /// Fixed reason code for receipts.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "token_malformed",
            Self::BadJson => "token_json",
            Self::AlgRefused => "token_alg_refused",
            Self::AlgNotPinned => "token_alg_not_pinned",
            Self::TypRefused => "token_typ",
            Self::ForbiddenHeader => "token_header_forbidden",
            Self::UnknownHeader => "token_header_unknown",
            Self::UnknownKey => "token_key_unknown",
            Self::KeyNotValid => "token_key_not_valid",
            Self::BadSignature => "token_signature",
            Self::MissingClaim => "token_claim_missing",
            Self::BadClaim => "token_claim_invalid",
            Self::UnknownClaim => "token_claim_unknown",
            Self::TenantClaim => "token_claim_tenant",
            Self::AudienceNotSingle => "token_audience_not_single",
            Self::WrongAudience => "token_audience_wrong",
            Self::LifetimeTooLong => "token_lifetime",
            Self::NotYetValid => "token_not_yet_valid",
            Self::Expired => "token_expired",
        }
    }
}

/// Why the Token Service refused to sign a set of claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MintError {
    /// The claims would fail verification.
    #[error("claims would not verify: {0}")]
    InvalidClaims(VerifyError),
    /// The signing primitive failed.
    #[error("signing failed")]
    Signing,
}

/// Presented key does not match the token's `cnf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BindingError {
    /// The presenter proved a different kind of key than `cnf` names
    /// (certificate versus DPoP key).
    #[error("confirmation method mismatch")]
    MethodMismatch,
    /// Same kind, different key: a sibling replaying someone else's token.
    #[error("presenter key does not match token")]
    KeyMismatch,
}

/// OAuth 2.0 error codes the exchange endpoint returns (RFC 6749 §5.2,
/// RFC 8693 §2.2.2, RFC 8707 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthErrorCode {
    /// `invalid_request`
    InvalidRequest,
    /// `invalid_grant`
    InvalidGrant,
    /// `invalid_scope`
    InvalidScope,
    /// `invalid_target`
    InvalidTarget,
}

impl OAuthErrorCode {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
        }
    }
}

/// Why a token exchange was refused. Rule numbers refer to the twelve
/// exchange rules in the specification's *Delegation* section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExchangeError {
    /// Rule 1: the caller's verified identity is missing or malformed.
    #[error("actor identity refused")]
    ActorNotPinned,
    /// Rule 2: the caller is not the registered identity of the parent
    /// token's audience (audience replay / confused deputy).
    #[error("only the audience may exchange")]
    NotAudience,
    /// Rule 3: zero or several resources, or a target outside the tree's
    /// target set.
    #[error("exactly one registered target required")]
    InvalidTarget,
    /// Rule 4/12: requested scope missing, malformed, or wider than allowed.
    #[error("scope not allowed")]
    ScopeWidening,
    /// Rule 5: no positive lifetime remains (tree or session ending).
    #[error("no lifetime remains")]
    NoLifetime,
    /// Rule 6: no hops left to delegate to an agent.
    #[error("hop budget exhausted")]
    HopsExhausted,
    /// Rule 7: tree revoked, expired, suspended, or token from another tree.
    #[error("delegation tree not live")]
    TreeNotLive,
    /// The parent token has expired.
    #[error("parent token expired")]
    ParentExpired,
    /// Rule 8: no key to bind the new token to.
    #[error("no confirmation key")]
    NoConfirmationKey,
    /// Rule 9/11: approval required and no matching verified approval.
    #[error("approval required")]
    ApprovalRequired,
    /// Rule 11: the request carries an approval digest the Token Service did
    /// not verify.
    #[error("approval not verified")]
    ApprovalMismatch,
    /// The tree's call budget (`callsPerTxn`) is spent.
    #[error("call budget exhausted")]
    CallBudgetExhausted,
    /// Default-mode renewal window closed, or the route needs an
    /// agent-proven exchange (high-assurance mode).
    #[error("agent proof required")]
    AgentProofRequired,
    /// The child claims failed the token profile (defence in depth).
    #[error("child claims invalid")]
    ChildInvalid,
}

impl ExchangeError {
    /// The OAuth error code for the token endpoint response.
    #[must_use]
    pub fn oauth_code(self) -> OAuthErrorCode {
        match self {
            Self::InvalidTarget => OAuthErrorCode::InvalidTarget,
            Self::ScopeWidening => OAuthErrorCode::InvalidScope,
            Self::ActorNotPinned | Self::NoConfirmationKey | Self::ChildInvalid => {
                OAuthErrorCode::InvalidRequest
            }
            Self::NotAudience
            | Self::NoLifetime
            | Self::HopsExhausted
            | Self::TreeNotLive
            | Self::ParentExpired
            | Self::ApprovalRequired
            | Self::ApprovalMismatch
            | Self::CallBudgetExhausted
            | Self::AgentProofRequired => OAuthErrorCode::InvalidGrant,
        }
    }

    /// Fixed reason code for receipts.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::ActorNotPinned => "exchange_actor",
            Self::NotAudience => "exchange_not_audience",
            Self::InvalidTarget => "exchange_target",
            Self::ScopeWidening => "exchange_scope",
            Self::NoLifetime => "exchange_lifetime",
            Self::HopsExhausted => "exchange_hops",
            Self::TreeNotLive => "exchange_tree_not_live",
            Self::ParentExpired => "exchange_parent_expired",
            Self::NoConfirmationKey => "exchange_no_cnf",
            Self::ApprovalRequired => "exchange_approval_required",
            Self::ApprovalMismatch => "exchange_approval_mismatch",
            Self::CallBudgetExhausted => "exchange_call_budget",
            Self::AgentProofRequired => "exchange_agent_proof",
            Self::ChildInvalid => "exchange_child_invalid",
        }
    }
}
