//! Egress filtering rules.
//!
//! The sidecar enforces the sandbox egress allowlist from the compiled
//! configuration. Only destinations in the allowlist are permitted.

use serde::{Deserialize, Serialize};

/// An egress rule matching a destination.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EgressRule {
    /// The allowed domain (e.g. "api.example.com").
    domain: String,
    /// The allowed port, or `None` for any port.
    port: Option<u16>,
}

impl EgressRule {
    /// Creates a new egress rule.
    #[must_use]
    pub fn new(domain: String, port: Option<u16>) -> Self {
        Self { domain, port }
    }

    /// The allowed domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The allowed port, if restricted.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// Whether a request to the given domain and port matches this rule.
    #[must_use]
    pub fn matches(&self, target_domain: &str, target_port: u16) -> bool {
        if self.domain != target_domain {
            return false;
        }
        match self.port {
            None => true,
            Some(p) => p == target_port,
        }
    }
}

/// The result of checking egress rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EgressVerdict {
    /// The destination is allowed.
    Allow,
    /// The destination is not in the allowlist.
    Deny,
}

impl EgressVerdict {
    /// Checks whether a destination is allowed by any rule.
    #[must_use]
    pub fn check(rules: &[EgressRule], domain: &str, port: u16) -> Self {
        if rules.iter().any(|r| r.matches(domain, port)) {
            Self::Allow
        } else {
            Self::Deny
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_allows() {
        let rules = vec![EgressRule::new("api.example.com".to_string(), Some(443))];
        assert_eq!(
            EgressVerdict::check(&rules, "api.example.com", 443),
            EgressVerdict::Allow,
        );
    }

    #[test]
    fn wrong_port_denies() {
        let rules = vec![EgressRule::new("api.example.com".to_string(), Some(443))];
        assert_eq!(
            EgressVerdict::check(&rules, "api.example.com", 80),
            EgressVerdict::Deny,
        );
    }

    #[test]
    fn any_port_allows() {
        let rules = vec![EgressRule::new("api.example.com".to_string(), None)];
        assert_eq!(
            EgressVerdict::check(&rules, "api.example.com", 8080),
            EgressVerdict::Allow,
        );
    }

    #[test]
    fn wrong_domain_denies() {
        let rules = vec![EgressRule::new("api.example.com".to_string(), None)];
        assert_eq!(
            EgressVerdict::check(&rules, "evil.example.com", 443),
            EgressVerdict::Deny,
        );
    }

    #[test]
    fn empty_rules_deny_everything() {
        assert_eq!(
            EgressVerdict::check(&[], "api.example.com", 443),
            EgressVerdict::Deny,
        );
    }

    #[test]
    fn multiple_rules_check_all() {
        let rules = vec![
            EgressRule::new("api.example.com".to_string(), Some(443)),
            EgressRule::new("cdn.example.com".to_string(), None),
        ];
        assert_eq!(
            EgressVerdict::check(&rules, "cdn.example.com", 8080),
            EgressVerdict::Allow,
        );
        assert_eq!(
            EgressVerdict::check(&rules, "other.com", 443),
            EgressVerdict::Deny,
        );
    }
}
