//! OAuth access-token claims.
//!
//! [`AccessTokenClaims`] holds the claims from a decoded JWT access token.
//! Validation is separate: this module only holds the data and provides
//! predicate methods for scope, audience, and expiry checks.

use serde::{Deserialize, Serialize};

/// Clock-skew tolerance in seconds for expiry and issued-at checks.
const CLOCK_SKEW_SECS: i64 = 5;

/// The claims carried by an OAuth 2.0/2.1 JWT access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    /// Issuer (`iss`).
    pub iss: String,
    /// Subject (`sub`).
    pub sub: String,
    /// Audiences (`aud`). A single-string `aud` is deserialized as a
    /// one-element list.
    #[serde(deserialize_with = "deserialize_aud")]
    pub aud: Vec<String>,
    /// Expiry time in epoch seconds (`exp`).
    pub exp: i64,
    /// Issued-at time in epoch seconds (`iat`).
    pub iat: i64,
    /// Space-separated scopes (`scope`).
    #[serde(default)]
    pub scope: Option<String>,
    /// The OAuth client that obtained the token (`client_id`).
    pub client_id: String,
    /// Token identifier (`jti`).
    #[serde(default)]
    pub jti: Option<String>,
}

impl AccessTokenClaims {
    /// Whether the token has expired given the current time in epoch seconds.
    ///
    /// A clock-skew tolerance of 5 seconds is applied.
    #[must_use]
    pub fn is_expired(&self, now_secs: i64) -> bool {
        now_secs > self.exp.saturating_add(CLOCK_SKEW_SECS)
    }

    /// Whether the token was issued in the future (beyond skew tolerance).
    #[must_use]
    pub fn is_future(&self, now_secs: i64) -> bool {
        self.iat > now_secs.saturating_add(CLOCK_SKEW_SECS)
    }

    /// Whether the token's scope list contains the given scope.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope
            .as_deref()
            .is_some_and(|s| s.split(' ').any(|part| part == scope))
    }

    /// Whether the token's audience list contains the given audience.
    #[must_use]
    pub fn has_audience(&self, aud: &str) -> bool {
        self.aud.iter().any(|a| a == aud)
    }

    /// All scopes as an iterator.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope
            .as_deref()
            .into_iter()
            .flat_map(|s| s.split(' '))
            .filter(|s| !s.is_empty())
    }
}

/// Deserializes `aud` from either a single string or an array of strings.
fn deserialize_aud<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum AudValue {
        Single(String),
        Multiple(Vec<String>),
    }
    match AudValue::deserialize(d)? {
        AudValue::Single(s) => Ok(vec![s]),
        AudValue::Multiple(v) => Ok(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claims() -> AccessTokenClaims {
        AccessTokenClaims {
            iss: "https://idp.example.com".into(),
            sub: "user:opaque:abc123".into(),
            aud: vec!["https://api.tatarusgate.dev".into()],
            exp: 1_700_001_000,
            iat: 1_700_000_000,
            scope: Some("read write admin".into()),
            client_id: "agent-runner-01".into(),
            jti: Some("tok_abc".into()),
        }
    }

    #[test]
    fn has_scope_finds_present_scope() {
        let c = sample_claims();
        assert!(c.has_scope("read"));
        assert!(c.has_scope("write"));
        assert!(c.has_scope("admin"));
    }

    #[test]
    fn has_scope_rejects_absent_scope() {
        let c = sample_claims();
        assert!(!c.has_scope("delete"));
        assert!(!c.has_scope("rea"));
        assert!(!c.has_scope("read write"));
    }

    #[test]
    fn has_scope_handles_no_scope() {
        let mut c = sample_claims();
        c.scope = None;
        assert!(!c.has_scope("read"));
    }

    #[test]
    fn has_audience_checks_list() {
        let c = sample_claims();
        assert!(c.has_audience("https://api.tatarusgate.dev"));
        assert!(!c.has_audience("https://other.example.com"));
    }

    #[test]
    fn is_expired_respects_skew() {
        let c = sample_claims();
        assert!(!c.is_expired(1_700_001_000));
        assert!(!c.is_expired(1_700_001_004));
        assert!(!c.is_expired(1_700_001_005));
        assert!(c.is_expired(1_700_001_006));
    }

    #[test]
    fn is_future_respects_skew() {
        let c = sample_claims();
        assert!(!c.is_future(1_700_000_000));
        assert!(!c.is_future(1_699_999_996));
        assert!(!c.is_future(1_699_999_995));
        assert!(c.is_future(1_699_999_994));
    }

    #[test]
    fn scopes_iterator() {
        let c = sample_claims();
        let v: Vec<&str> = c.scopes().collect();
        assert_eq!(v, vec!["read", "write", "admin"]);
    }

    #[test]
    fn aud_deserializes_from_single_string() {
        let json = r#"{"iss":"a","sub":"b","aud":"single","exp":1,"iat":0,"client_id":"c"}"#;
        let c: AccessTokenClaims = serde_json::from_str(json).unwrap();
        assert_eq!(c.aud, vec!["single"]);
    }

    #[test]
    fn aud_deserializes_from_array() {
        let json = r#"{"iss":"a","sub":"b","aud":["one","two"],"exp":1,"iat":0,"client_id":"c"}"#;
        let c: AccessTokenClaims = serde_json::from_str(json).unwrap();
        assert_eq!(c.aud, vec!["one", "two"]);
    }
}
