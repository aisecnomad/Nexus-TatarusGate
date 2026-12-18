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
    /// Whether the destination is known to resolve to a cluster-internal
    /// address (RFC 1918 private, CGNAT pod CIDR, IPv6 ULA, or loopback when
    /// the domain is `localhost`). Link-local, cloud instance-metadata
    /// endpoints, unspecified, multicast, and loopback on non-`localhost`
    /// names remain unconditionally refused. Absent in a serialised rule
    /// means `false`.
    #[serde(default)]
    internal: bool,
}

impl EgressRule {
    /// Creates a new egress rule.
    #[must_use]
    pub fn new(domain: String, port: Option<u16>) -> Self {
        Self {
            domain,
            port,
            internal: false,
        }
    }

    /// Marks the destination as one that is expected to resolve to an
    /// internal address. See [`EgressRule::internal`].
    #[must_use]
    pub fn with_internal(mut self, internal: bool) -> Self {
        self.internal = internal;
        self
    }

    /// Whether the proxy may connect to a non-public address for this rule.
    #[must_use]
    pub fn internal(&self) -> bool {
        self.internal
    }

    /// The first rule in `rules` that matches the destination, if any.
    #[must_use]
    pub fn find<'a>(rules: &'a [Self], target_domain: &str, target_port: u16) -> Option<&'a Self> {
        rules.iter().find(|r| r.matches(target_domain, target_port))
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

    // --- Adversarial tests ---

    #[test]
    fn empty_rules_deny_all_ports() {
        for port in [80, 443, 8080, 8443, 0, u16::MAX] {
            assert_eq!(
                EgressVerdict::check(&[], "any.host.com", port),
                EgressVerdict::Deny,
            );
        }
    }

    #[test]
    fn subdomain_does_not_match_parent() {
        let rules = vec![EgressRule::new("example.com".to_string(), None)];
        assert_eq!(
            EgressVerdict::check(&rules, "sub.example.com", 443),
            EgressVerdict::Deny,
        );
    }

    #[test]
    fn parent_does_not_match_subdomain() {
        let rules = vec![EgressRule::new("api.example.com".to_string(), None)];
        assert_eq!(
            EgressVerdict::check(&rules, "example.com", 443),
            EgressVerdict::Deny,
        );
    }

    #[test]
    fn wildcard_star_treated_literally() {
        let rules = vec![EgressRule::new("*.example.com".to_string(), None)];
        assert_eq!(
            EgressVerdict::check(&rules, "api.example.com", 443),
            EgressVerdict::Deny,
        );
        assert_eq!(
            EgressVerdict::check(&rules, "*.example.com", 443),
            EgressVerdict::Allow,
        );
    }

    #[test]
    fn case_sensitive_domain() {
        let rules = vec![EgressRule::new("API.example.com".to_string(), None)];
        assert_eq!(
            EgressVerdict::check(&rules, "api.example.com", 443),
            EgressVerdict::Deny,
        );
        assert_eq!(
            EgressVerdict::check(&rules, "API.example.com", 443),
            EgressVerdict::Allow,
        );
    }

    #[test]
    fn port_zero_is_valid() {
        let rules = vec![EgressRule::new("host.com".to_string(), Some(0))];
        assert_eq!(
            EgressVerdict::check(&rules, "host.com", 0),
            EgressVerdict::Allow,
        );
        assert_eq!(
            EgressVerdict::check(&rules, "host.com", 1),
            EgressVerdict::Deny,
        );
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn empty_rules_always_deny(
            domain in "[a-z]{1,10}\\.[a-z]{2,4}",
            port in any::<u16>(),
        ) {
            prop_assert_eq!(EgressVerdict::check(&[], &domain, port), EgressVerdict::Deny);
        }

        #[test]
        fn exact_match_always_allows(
            domain in "[a-z]{1,10}\\.[a-z]{2,4}",
            port in any::<u16>(),
        ) {
            let rules = vec![EgressRule::new(domain.clone(), Some(port))];
            prop_assert_eq!(EgressVerdict::check(&rules, &domain, port), EgressVerdict::Allow);
        }
    }
}
