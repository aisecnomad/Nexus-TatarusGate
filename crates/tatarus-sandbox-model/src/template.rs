//! Operation templates: the pattern that an outbound request from a
//! sandboxed server must match at the egress enforcement point.
//!
//! An operation template describes the allowed HTTP method, host, and path
//! pattern of one kind of outbound request. The egress enforcement point
//! checks every request against the templates loaded for that pod. A
//! request that matches no template for a high-impact tool is refused
//! (SBX-059, SBX-060).
//!
//! Templates are stored in the Registry entry for the tool server.

use serde::{Deserialize, Serialize};

/// An HTTP method constraint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// HTTP GET.
    Get,
    /// HTTP POST.
    Post,
    /// HTTP PUT.
    Put,
    /// HTTP PATCH.
    Patch,
    /// HTTP DELETE.
    Delete,
}

/// One operation template for egress matching.
///
/// A template describes one kind of outbound request the tool server is
/// allowed to make. The egress enforcement point loads all templates for a
/// pod and checks every outbound request against them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationTemplate {
    /// The allowed HTTP method.
    pub method: HttpMethod,
    /// The exact host the request must target.
    pub host: String,
    /// A path prefix the request path must start with.
    /// For example, `/v1/accounts/` matches `/v1/accounts/123/balance`.
    pub path_prefix: String,
}

/// Why an operation template was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// The host must not be empty.
    #[error("template {index}: host must not be empty")]
    EmptyHost {
        /// Index of the template in the list.
        index: usize,
    },
    /// The path prefix must start with `/`.
    #[error("template {index}: path_prefix must start with '/', got {path:?}")]
    InvalidPathPrefix {
        /// Index of the template in the list.
        index: usize,
        /// The invalid path prefix.
        path: String,
    },
}

/// The result of matching an outbound request against a template set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateVerdict {
    /// The request matches the template at the given index.
    Match(usize),
    /// No template matches this request.
    NoMatch,
}

/// A set of operation templates loaded for one sandbox pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateSet {
    /// The templates. Empty means no outbound requests require template matching
    /// (the egress rule set still applies).
    pub templates: Vec<OperationTemplate>,
}

impl TemplateSet {
    /// Checks an outbound request against the templates.
    ///
    /// Returns [`TemplateVerdict::Match`] with the index of the first
    /// matching template, or [`TemplateVerdict::NoMatch`] if none match.
    #[must_use]
    pub fn check(&self, method: &HttpMethod, host: &str, path: &str) -> TemplateVerdict {
        for (i, t) in self.templates.iter().enumerate() {
            if &t.method == method && t.host == host && path.starts_with(&t.path_prefix) {
                return TemplateVerdict::Match(i);
            }
        }
        TemplateVerdict::NoMatch
    }

    /// Validates the template set.
    ///
    /// # Errors
    /// Returns the first violated constraint.
    pub fn validate(&self) -> Result<(), TemplateError> {
        for (i, t) in self.templates.iter().enumerate() {
            if t.host.is_empty() {
                return Err(TemplateError::EmptyHost { index: i });
            }
            if !t.path_prefix.starts_with('/') {
                return Err(TemplateError::InvalidPathPrefix {
                    index: i,
                    path: t.path_prefix.clone(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn templates() -> TemplateSet {
        TemplateSet {
            templates: vec![
                OperationTemplate {
                    method: HttpMethod::Post,
                    host: "api.stripe.com".into(),
                    path_prefix: "/v1/charges/".into(),
                },
                OperationTemplate {
                    method: HttpMethod::Get,
                    host: "api.stripe.com".into(),
                    path_prefix: "/v1/balance".into(),
                },
            ],
        }
    }

    #[test]
    fn exact_match_passes() {
        let t = templates();
        assert_eq!(
            t.check(&HttpMethod::Post, "api.stripe.com", "/v1/charges/ch_123"),
            TemplateVerdict::Match(0)
        );
    }

    #[test]
    fn wrong_method_fails() {
        let t = templates();
        assert_eq!(
            t.check(&HttpMethod::Get, "api.stripe.com", "/v1/charges/ch_123"),
            TemplateVerdict::NoMatch
        );
    }

    #[test]
    fn wrong_host_fails() {
        let t = templates();
        assert_eq!(
            t.check(&HttpMethod::Post, "api.evil.com", "/v1/charges/ch_123"),
            TemplateVerdict::NoMatch
        );
    }

    #[test]
    fn wrong_path_fails() {
        let t = templates();
        assert_eq!(
            t.check(&HttpMethod::Post, "api.stripe.com", "/v2/charges/ch_123"),
            TemplateVerdict::NoMatch
        );
    }

    #[test]
    fn path_prefix_matching() {
        let t = templates();
        assert_eq!(
            t.check(&HttpMethod::Get, "api.stripe.com", "/v1/balance"),
            TemplateVerdict::Match(1)
        );
        assert_eq!(
            t.check(&HttpMethod::Get, "api.stripe.com", "/v1/balance/history"),
            TemplateVerdict::Match(1)
        );
    }

    #[test]
    fn empty_template_set_matches_nothing() {
        let t = TemplateSet { templates: vec![] };
        assert_eq!(
            t.check(&HttpMethod::Get, "any.com", "/any"),
            TemplateVerdict::NoMatch
        );
    }

    #[test]
    fn validation_catches_empty_host() {
        let t = TemplateSet {
            templates: vec![OperationTemplate {
                method: HttpMethod::Get,
                host: String::new(),
                path_prefix: "/ok".into(),
            }],
        };
        assert!(matches!(
            t.validate(),
            Err(TemplateError::EmptyHost { index: 0 })
        ));
    }

    #[test]
    fn validation_catches_missing_slash() {
        let t = TemplateSet {
            templates: vec![OperationTemplate {
                method: HttpMethod::Get,
                host: "ok.com".into(),
                path_prefix: "no-slash".into(),
            }],
        };
        assert!(matches!(
            t.validate(),
            Err(TemplateError::InvalidPathPrefix { index: 0, .. })
        ));
    }
}
