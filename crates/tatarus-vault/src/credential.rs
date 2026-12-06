//! Sealed credentials and their kinds.
//!
//! A credential value is never held in the clear outside the vault adapter
//! and the calling enforcement point. It is never logged, never placed in a
//! receipt, never sent as a span attribute, and never serialised into a token
//! or a policy document.

use serde::{Deserialize, Serialize};
use tatarus_crypto::Zeroizing;

/// What kind of credential this is.
///
/// The kind determines how the enforcement point presents the credential to
/// the upstream service (bearer header, basic-auth header, query parameter,
/// client-credentials grant, etc.). New kinds may be added; a vault adapter
/// that does not recognise a kind refuses the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// A bearer token sent in the `Authorization: Bearer <value>` header.
    BearerToken,
    /// An API key sent in a named header (the header name is stored alongside
    /// the value).
    ApiKey,
    /// Basic authentication (username and password).
    BasicAuth,
    /// An OAuth 2.0 client-credentials grant (client ID and client secret).
    OAuth2ClientCredentials,
    /// A kind defined by the deployment, carried opaquely.
    Custom,
}

impl CredentialKind {
    /// The name used in policy, in receipts (without the value) and in logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BearerToken => "bearer_token",
            Self::ApiKey => "api_key",
            Self::BasicAuth => "basic_auth",
            Self::OAuth2ClientCredentials => "oauth2_client_credentials",
            Self::Custom => "custom",
        }
    }
}

impl std::fmt::Display for CredentialKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An opaque credential value that is zeroised when dropped.
///
/// The `Debug` implementation prints only the kind and byte length, never
/// the value. There is no `Display`, no `Serialize` and no `Clone`.
pub struct CredentialValue {
    kind: CredentialKind,
    value: Zeroizing<Vec<u8>>,
}

impl CredentialValue {
    /// Wraps raw credential bytes.
    #[must_use]
    pub fn new(kind: CredentialKind, value: Vec<u8>) -> Self {
        Self {
            kind,
            value: Zeroizing::new(value),
        }
    }

    /// The credential kind.
    #[must_use]
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// The raw bytes. The caller must not log, serialise or store these
    /// outside the credential flow.
    #[must_use]
    pub fn expose_value(&self) -> &[u8] {
        &self.value
    }

    /// The length in bytes, for diagnostics that must not see the value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.value.len()
    }

    /// Whether the value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }
}

impl std::fmt::Debug for CredentialValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CredentialValue({}, {} bytes, redacted)",
            self.kind,
            self.value.len()
        )
    }
}
