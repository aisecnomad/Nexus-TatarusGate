//! Why the edge refused a request, the status it answers with, and the
//! `WWW-Authenticate` challenges it sends.
//!
//! The caller learns one of four error codes and a fixed description per
//! code: never which check failed, and never anything quoted from the
//! request. The precise reason is for the operator's log.

use std::time::Duration;

use tatarus_core::limits::implementation::DEFAULT_RETRY_AFTER_SECS;

use crate::access::TokenRefusal;
use crate::config::{EdgeConfig, Route};
use crate::credentials::Scheme;
use crate::dpop::ProofRefusal;
use crate::metadata::{DPOP_ALGORITHMS, metadata_url};

/// Why a request was refused: the precise reason, for the operator's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// No `Authorization` header of a scheme this resource reads.
    NoCredentials,
    /// More than one `Authorization` header, or one that is not a scheme,
    /// spaces and one token.
    MalformedCredentials,
    /// A `DPoP` header sent with the `Bearer` scheme: a proof is offered
    /// with the `DPoP` scheme only.
    ProofWithBearer,
    /// The access token failed gate 2.
    Token(TokenRefusal),
    /// The route requires DPoP and the token was presented as a bearer
    /// token.
    DpopRequired,
    /// A token bound to a DPoP key was presented as a bearer token
    /// (RFC 9449 section 7.2).
    BoundTokenAsBearer,
    /// The session has presented a DPoP proof and may not fall back to a
    /// bearer token (IDN-018).
    SessionHeldToDpop,
    /// A token presented with the `DPoP` scheme is not bound to a DPoP key.
    UnboundTokenWithDpop,
    /// The `DPoP` scheme without a `DPoP` header.
    ProofMissing,
    /// More than one `DPoP` header (RFC 9449 section 4.3).
    ProofsRepeated,
    /// The proof failed its checks.
    Proof(ProofRefusal),
    /// The proof's key is not the key the token is bound to.
    KeyMismatch,
    /// The proof was used before.
    ProofReplayed,
    /// The proof was acceptable before the replay store's memory begins.
    ProofPredatesMemory,
    /// The proof's key holds as many live proofs as the replay store allows
    /// one key.
    ProofQuotaExceeded,
    /// The proof's key holds as many live held sessions as the session store
    /// allows one key.
    SessionQuotaExceeded,
    /// The route sets `maxAuthAge` and the sign-in is older, or the token
    /// does not say when it was.
    SignInTooOld,
    /// The replay store or the session store cannot answer.
    StoreUnavailable,
}

/// The OAuth error code a refusal is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// `invalid_request` (RFC 6750), answered `400`.
    InvalidRequest,
    /// `invalid_token` (RFC 6750), answered `401`.
    InvalidToken,
    /// `invalid_dpop_proof` (RFC 9449), answered `401`.
    InvalidDpopProof,
    /// `insufficient_user_authentication` (RFC 9470), answered `401`.
    InsufficientUserAuthentication,
}

impl ErrorCode {
    /// The code as it is written on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidToken => "invalid_token",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::InsufficientUserAuthentication => "insufficient_user_authentication",
        }
    }

    /// The fixed description sent with the code.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::InvalidRequest => "The request's credentials are malformed",
            Self::InvalidToken => "The access token is not valid for this resource",
            Self::InvalidDpopProof => "The DPoP proof is not valid for this request",
            Self::InsufficientUserAuthentication => "A more recent sign-in is required",
        }
    }
}

/// A refused request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    reason: Reason,
    presented: Option<Scheme>,
    require_dpop: bool,
    max_auth_age: Option<Duration>,
}

impl Refusal {
    pub(crate) fn new(reason: Reason, presented: Option<Scheme>, route: &Route) -> Self {
        Self {
            reason,
            presented,
            require_dpop: route.requires_dpop(),
            max_auth_age: route.max_auth_age(),
        }
    }

    /// The precise reason, for the operator's log.
    #[must_use]
    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The error code sent to the caller, if any. A request that presented
    /// no credentials gets a challenge without one (RFC 6750 section 3.1),
    /// and a store outage gets none.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self.reason {
            Reason::NoCredentials
            | Reason::StoreUnavailable
            | Reason::ProofQuotaExceeded
            | Reason::SessionQuotaExceeded => None,
            Reason::MalformedCredentials | Reason::ProofWithBearer => {
                Some(ErrorCode::InvalidRequest)
            }
            Reason::Token(_)
            | Reason::DpopRequired
            | Reason::BoundTokenAsBearer
            | Reason::SessionHeldToDpop
            | Reason::UnboundTokenWithDpop => Some(ErrorCode::InvalidToken),
            Reason::ProofMissing
            | Reason::ProofsRepeated
            | Reason::Proof(_)
            | Reason::KeyMismatch
            | Reason::ProofReplayed
            | Reason::ProofPredatesMemory => Some(ErrorCode::InvalidDpopProof),
            Reason::SignInTooOld => Some(ErrorCode::InsufficientUserAuthentication),
        }
    }

    /// The HTTP status: `400`, `401`, `429` or `503`.
    #[must_use]
    pub fn status(&self) -> u16 {
        match (self.reason, self.error_code()) {
            (Reason::StoreUnavailable, _) => 503,
            (Reason::ProofQuotaExceeded | Reason::SessionQuotaExceeded, _) => 429,
            (_, Some(ErrorCode::InvalidRequest)) => 400,
            (_, Some(_) | None) => 401,
        }
    }

    /// The `Retry-After` value in seconds, for a `429` or a `503`.
    #[must_use]
    pub fn retry_after_secs(&self) -> Option<u32> {
        matches!(
            self.reason,
            Reason::StoreUnavailable | Reason::ProofQuotaExceeded | Reason::SessionQuotaExceeded
        )
        .then_some(DEFAULT_RETRY_AFTER_SECS)
    }

    /// Whether only the `DPoP` scheme can succeed: the route requires it, or
    /// the token or the session is held to it.
    fn dpop_only(&self) -> bool {
        self.require_dpop
            || matches!(
                self.reason,
                Reason::DpopRequired | Reason::BoundTokenAsBearer | Reason::SessionHeldToDpop
            )
    }

    /// The `WWW-Authenticate` header values, one per scheme, for every
    /// status but `429` and `503`.
    ///
    /// Each challenge names the metadata document (RFC 9728 section 5.1).
    /// The `DPoP` challenge lists the proof algorithms. The error code goes
    /// on the challenge of the scheme the caller presented, or on the `DPoP`
    /// challenge when only DPoP can succeed.
    #[must_use]
    pub fn www_authenticate(&self, config: &EdgeConfig) -> Vec<String> {
        if matches!(self.status(), 429 | 503) {
            return Vec::new();
        }
        let metadata = metadata_url(config.resource());
        let code = self.error_code();
        let dpop_only = self.dpop_only();
        let mut challenges = Vec::with_capacity(2);
        if !dpop_only {
            let error = code.filter(|_| self.presented != Some(Scheme::Dpop));
            challenges.push(challenge(
                "Bearer",
                &metadata,
                error,
                self.max_auth_age,
                false,
            ));
        }
        let error = code.filter(|_| dpop_only || self.presented == Some(Scheme::Dpop));
        challenges.push(challenge("DPoP", &metadata, error, self.max_auth_age, true));
        challenges
    }
}

/// One challenge: the scheme, then its parameters as quoted strings.
fn challenge(
    scheme: &str,
    metadata: &str,
    error: Option<ErrorCode>,
    max_auth_age: Option<Duration>,
    dpop: bool,
) -> String {
    let mut params = Vec::with_capacity(5);
    if let Some(error) = error {
        params.push(param("error", error.as_str()));
        params.push(param("error_description", error.description()));
        if error == ErrorCode::InsufficientUserAuthentication
            && let Some(max_age) = max_auth_age
        {
            params.push(param("max_age", &max_age.as_secs().to_string()));
        }
    }
    if dpop {
        params.push(param("algs", &DPOP_ALGORITHMS.join(" ")));
    }
    params.push(param("resource_metadata", metadata));
    format!("{scheme} {}", params.join(", "))
}

/// `name="value"`, with `"` and `\` escaped as RFC 9110 section 5.6.4 asks.
/// Every value here is fixed text or a URI in normal form, which holds
/// neither, so the escape is a guard and not a path that runs.
fn param(name: &str, value: &str) -> String {
    let mut quoted = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    format!("{name}=\"{quoted}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_escapes_quotes_and_backslashes() {
        assert_eq!(param("a", r#"x"y\z"#), r#"a="x\"y\\z""#);
        assert_eq!(param("a", ""), r#"a="""#);
    }
}
