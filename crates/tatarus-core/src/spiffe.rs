//! SPIFFE identities.
//!
//! A workload is identified by the SPIFFE ID in the certificate it presented on
//! a mutually authenticated TLS connection, and by nothing else. This module
//! parses that ID strictly and never normalises: two spellings of one ID would
//! be two principals to a string comparison, so only the canonical spelling is
//! accepted.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ids::Namespace;

/// The longest SPIFFE ID the SPIFFE standard allows, in bytes.
const MAX_ID_LEN: usize = 2048;
/// The longest trust domain name the SPIFFE standard allows, in bytes.
const MAX_TRUST_DOMAIN_LEN: usize = 255;
const SCHEME: &str = "spiffe://";

/// Why a string is not an acceptable SPIFFE ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpiffeIdError {
    /// The value does not start with `spiffe://`.
    #[error("SPIFFE ID must start with spiffe://")]
    Scheme,
    /// The value is longer than 2048 bytes.
    #[error("SPIFFE ID is longer than 2048 bytes")]
    TooLong,
    /// The trust domain is empty, too long or has a character outside
    /// lowercase letters, digits, `.`, `-` and `_`.
    #[error("SPIFFE trust domain is empty, too long or has an invalid character")]
    TrustDomain,
    /// The path is missing. A workload identity always has a path.
    #[error("SPIFFE ID of a workload must have a path")]
    MissingPath,
    /// A path segment is empty, is `.` or `..`, or has a character outside
    /// letters, digits, `.`, `-` and `_`.
    #[error("SPIFFE ID path has an empty, relative or invalid segment")]
    Path,
}

/// A SPIFFE trust domain, such as `prod.corp.example`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TrustDomain(String);

impl TrustDomain {
    /// Parses a trust domain name.
    ///
    /// # Examples
    ///
    /// ```
    /// use tatarus_core::TrustDomain;
    ///
    /// let td = TrustDomain::parse("prod.corp.example")?;
    /// assert_eq!(td.as_str(), "prod.corp.example");
    /// # Ok::<(), tatarus_core::SpiffeIdError>(())
    /// ```
    ///
    /// # Errors
    /// Returns [`SpiffeIdError::TrustDomain`] when the name is empty, longer
    /// than 255 bytes or has a character outside `[a-z0-9._-]`.
    pub fn parse(s: &str) -> Result<Self, SpiffeIdError> {
        let ok = !s.is_empty()
            && s.len() <= MAX_TRUST_DOMAIN_LEN
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(SpiffeIdError::TrustDomain)
        }
    }

    /// The trust domain as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TrustDomain {
    type Error = SpiffeIdError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<TrustDomain> for String {
    fn from(v: TrustDomain) -> String {
        v.0
    }
}

/// The SPIFFE ID of a workload, such as
/// `spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent`.
///
/// Equality is exact string equality on the canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpiffeId {
    full: String,
    /// Byte length of the trust domain inside `full`.
    trust_domain_len: usize,
}

impl SpiffeId {
    /// Parses a SPIFFE ID in canonical form.
    ///
    /// # Examples
    ///
    /// ```
    /// use tatarus_core::SpiffeId;
    ///
    /// let id = SpiffeId::parse("spiffe://prod.example/ns/agents/sa/recon")?;
    /// assert_eq!(id.trust_domain(), "prod.example");
    ///
    /// // Uppercase, percent-encoding and fragments are rejected.
    /// assert!(SpiffeId::parse("spiffe://PROD.EXAMPLE/sa/recon").is_err());
    /// # Ok::<(), tatarus_core::SpiffeIdError>(())
    /// ```
    ///
    /// # Errors
    /// Returns [`SpiffeIdError`] when the value is not a canonical workload
    /// SPIFFE ID. Percent-encoding, a query, a fragment, a port and user
    /// information are all rejected, because none of their characters is in
    /// the allowed alphabet.
    pub fn parse(s: &str) -> Result<Self, SpiffeIdError> {
        if s.len() > MAX_ID_LEN {
            return Err(SpiffeIdError::TooLong);
        }
        let rest = s.strip_prefix(SCHEME).ok_or(SpiffeIdError::Scheme)?;
        let (trust_domain, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        TrustDomain::parse(trust_domain)?;
        if path.is_empty() {
            return Err(SpiffeIdError::MissingPath);
        }
        for segment in path.split('/').skip(1) {
            let ok = !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            if !ok {
                return Err(SpiffeIdError::Path);
            }
        }
        Ok(Self {
            full: s.to_owned(),
            trust_domain_len: trust_domain.len(),
        })
    }

    /// The whole ID as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.full
    }

    /// The trust domain name.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        let start = SCHEME.len();
        self.full
            .get(start..start.saturating_add(self.trust_domain_len))
            .unwrap_or("")
    }

    /// The path, starting with `/`.
    #[must_use]
    pub fn path(&self) -> &str {
        self.full
            .get(SCHEME.len().saturating_add(self.trust_domain_len)..)
            .unwrap_or("")
    }

    /// The namespace of a workload whose ID has the Kubernetes form
    /// `/ns/<namespace>/sa/<service-account>`.
    ///
    /// Returns `None` for any other path shape. A caller that needs a tenant
    /// and gets `None` must refuse the request: a tenant is never guessed.
    #[must_use]
    pub fn namespace(&self) -> Option<Namespace> {
        let mut segments = self.path().split('/').skip(1);
        let (ns_key, ns, sa_key, sa) = (
            segments.next()?,
            segments.next()?,
            segments.next()?,
            segments.next()?,
        );
        if ns_key != "ns" || sa_key != "sa" || sa.is_empty() || segments.next().is_some() {
            return None;
        }
        Namespace::parse(ns).ok()
    }

    /// The service account of a workload whose ID has the Kubernetes form
    /// `/ns/<namespace>/sa/<service-account>`.
    #[must_use]
    pub fn service_account(&self) -> Option<&str> {
        let mut segments = self.path().split('/').skip(1);
        let (ns_key, _ns, sa_key, sa) = (
            segments.next()?,
            segments.next()?,
            segments.next()?,
            segments.next()?,
        );
        if ns_key != "ns" || sa_key != "sa" || segments.next().is_some() {
            return None;
        }
        Some(sa)
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full)
    }
}

impl FromStr for SpiffeId {
    type Err = SpiffeIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for SpiffeId {
    type Error = SpiffeIdError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<SpiffeId> for String {
    fn from(v: SpiffeId) -> String {
        v.full
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_kubernetes_form() {
        let id = SpiffeId::parse("spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent")
            .unwrap();
        assert_eq!(id.trust_domain(), "prod.corp.example");
        assert_eq!(id.path(), "/ns/agents/sa/reconciliation-agent");
        assert_eq!(id.namespace().unwrap().as_str(), "agents");
        assert_eq!(id.service_account(), Some("reconciliation-agent"));
    }

    #[test]
    fn other_path_shapes_have_no_namespace() {
        for s in [
            "spiffe://prod.example/gateway",
            "spiffe://prod.example/ns/agents",
            "spiffe://prod.example/ns/agents/sa/a/extra",
            "spiffe://prod.example/NS/agents/sa/a",
            "spiffe://prod.example/ns/Agents/sa/a",
        ] {
            let id = SpiffeId::parse(s).unwrap();
            assert!(id.namespace().is_none(), "{s}");
        }
    }

    #[test]
    fn rejects_everything_that_is_not_canonical() {
        let long = format!("spiffe://prod.example/{}", "a".repeat(2048));
        let cases: &[(&str, SpiffeIdError)] = &[
            ("https://prod.example/ns/a/sa/b", SpiffeIdError::Scheme),
            ("SPIFFE://prod.example/ns/a/sa/b", SpiffeIdError::Scheme),
            ("spiffe://", SpiffeIdError::TrustDomain),
            ("spiffe:///ns/a/sa/b", SpiffeIdError::TrustDomain),
            (
                "spiffe://Prod.example/ns/a/sa/b",
                SpiffeIdError::TrustDomain,
            ),
            (
                "spiffe://prod.example:8443/ns/a/sa/b",
                SpiffeIdError::TrustDomain,
            ),
            (
                "spiffe://user@prod.example/ns/a/sa/b",
                SpiffeIdError::TrustDomain,
            ),
            ("spiffe://prod.example", SpiffeIdError::MissingPath),
            ("spiffe://prod.example/", SpiffeIdError::Path),
            ("spiffe://prod.example/ns//sa/b", SpiffeIdError::Path),
            ("spiffe://prod.example/ns/a/sa/b/", SpiffeIdError::Path),
            ("spiffe://prod.example/ns/../sa/b", SpiffeIdError::Path),
            ("spiffe://prod.example/ns/./sa/b", SpiffeIdError::Path),
            ("spiffe://prod.example/ns/a/sa/b?x=1", SpiffeIdError::Path),
            ("spiffe://prod.example/ns/a/sa/b#f", SpiffeIdError::Path),
            ("spiffe://prod.example/ns/a/sa/b%2f", SpiffeIdError::Path),
            ("spiffe://prod.example/ns/a/sa/b c", SpiffeIdError::Path),
            (long.as_str(), SpiffeIdError::TooLong),
        ];
        for (input, expected) in cases {
            assert_eq!(SpiffeId::parse(input).unwrap_err(), *expected, "{input}");
        }
    }

    #[test]
    fn equality_is_exact() {
        let a = SpiffeId::parse("spiffe://prod.example/ns/a/sa/b").unwrap();
        let b = SpiffeId::parse("spiffe://prod.example/ns/a/sa/B").unwrap();
        assert_ne!(a, b);
    }
}
