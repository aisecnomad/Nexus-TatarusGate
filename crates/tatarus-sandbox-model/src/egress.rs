//! Egress rules: the allowlist that the egress enforcement point consults
//! for every outbound connection from a sandbox pod.
//!
//! The egress enforcement point is the pod's only network path and its only
//! DNS resolver (SBX-022, SBX-023). Every connection and every DNS query
//! passes through it. The rule set here is loaded from the Registry entry
//! and is immutable for the lifetime of the sandbox.

use serde::{Deserialize, Serialize};

/// One allowed outbound destination.
///
/// The egress enforcement point resolves DNS names for the sandbox and
/// refuses any name or address not covered by an egress rule (SBX-031).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EgressDestination {
    /// The exact hostname the sandbox may connect to.
    /// No wildcards: each allowed host is listed explicitly.
    pub host: String,
    /// The port the sandbox may connect to (443 for HTTPS, etc.).
    pub port: u16,
    /// Whether TLS is required for this destination.
    pub require_tls: bool,
}

/// The complete egress rule set for one sandbox pod.
///
/// Default-deny: if a destination is not in the list, the connection is
/// refused and a finding is raised (SBX-021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRuleSet {
    /// The allowed destinations. Empty means no outbound connections at all.
    pub allow: Vec<EgressDestination>,
}

/// The result of checking one outbound connection against the rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressVerdict {
    /// The destination is allowed by the rule at the given index.
    Allow(usize),
    /// The destination is not in the allowlist.
    Deny,
}

impl EgressRuleSet {
    /// Checks whether a connection to `host:port` with the given TLS state
    /// is allowed.
    ///
    /// Returns [`EgressVerdict::Allow`] with the index of the matching rule,
    /// or [`EgressVerdict::Deny`] if no rule matches. When a rule requires
    /// TLS and the connection is plaintext, the rule does not match.
    #[must_use]
    pub fn check(&self, host: &str, port: u16, is_tls: bool) -> EgressVerdict {
        for (i, dest) in self.allow.iter().enumerate() {
            if dest.host == host && dest.port == port {
                if dest.require_tls && !is_tls {
                    continue;
                }
                return EgressVerdict::Allow(i);
            }
        }
        EgressVerdict::Deny
    }

    /// Checks a DNS resolution request. The sandbox's only DNS resolver is
    /// the egress enforcement point (SBX-023). A name is resolvable only
    /// when at least one rule allows it on any port.
    #[must_use]
    pub fn check_dns(&self, host: &str) -> EgressVerdict {
        for (i, dest) in self.allow.iter().enumerate() {
            if dest.host == host {
                return EgressVerdict::Allow(i);
            }
        }
        EgressVerdict::Deny
    }
}

/// Why an egress rule set was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressRuleError {
    /// An empty hostname is not a valid destination.
    #[error("destination {index}: host must not be empty")]
    EmptyHost {
        /// Index of the rule in the allow list.
        index: usize,
    },
    /// Port 0 is not a valid destination.
    #[error("destination {index}: port must not be 0")]
    ZeroPort {
        /// Index of the rule in the allow list.
        index: usize,
    },
}

impl EgressRuleSet {
    /// Validates the rule set. Each destination must have a non-empty host
    /// and a non-zero port.
    ///
    /// # Errors
    /// Returns the first violated constraint.
    pub fn validate(&self) -> Result<(), EgressRuleError> {
        for (i, dest) in self.allow.iter().enumerate() {
            if dest.host.is_empty() {
                return Err(EgressRuleError::EmptyHost { index: i });
            }
            if dest.port == 0 {
                return Err(EgressRuleError::ZeroPort { index: i });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> EgressRuleSet {
        EgressRuleSet {
            allow: vec![
                EgressDestination {
                    host: "api.example.com".into(),
                    port: 443,
                    require_tls: true,
                },
                EgressDestination {
                    host: "metrics.internal".into(),
                    port: 9090,
                    require_tls: false,
                },
            ],
        }
    }

    #[test]
    fn allowed_destination_passes() {
        let r = rules();
        assert_eq!(
            r.check("api.example.com", 443, true),
            EgressVerdict::Allow(0)
        );
        assert_eq!(
            r.check("metrics.internal", 9090, false),
            EgressVerdict::Allow(1)
        );
    }

    #[test]
    fn unlisted_destination_is_denied() {
        let r = rules();
        assert_eq!(r.check("evil.example.com", 443, true), EgressVerdict::Deny);
    }

    #[test]
    fn wrong_port_is_denied() {
        let r = rules();
        assert_eq!(r.check("api.example.com", 80, true), EgressVerdict::Deny);
    }

    #[test]
    fn plaintext_to_tls_required_destination_is_denied() {
        let r = rules();
        assert_eq!(r.check("api.example.com", 443, false), EgressVerdict::Deny);
    }

    #[test]
    fn dns_allows_any_port_for_known_host() {
        let r = rules();
        assert_eq!(r.check_dns("api.example.com"), EgressVerdict::Allow(0));
        assert_eq!(r.check_dns("unknown.example.com"), EgressVerdict::Deny);
    }

    #[test]
    fn empty_ruleset_denies_everything() {
        let r = EgressRuleSet { allow: vec![] };
        assert_eq!(r.check("anything.com", 443, true), EgressVerdict::Deny);
        assert_eq!(r.check_dns("anything.com"), EgressVerdict::Deny);
    }

    #[test]
    fn validation_catches_empty_host() {
        let r = EgressRuleSet {
            allow: vec![EgressDestination {
                host: String::new(),
                port: 443,
                require_tls: true,
            }],
        };
        assert!(matches!(
            r.validate(),
            Err(EgressRuleError::EmptyHost { index: 0 })
        ));
    }

    #[test]
    fn validation_catches_zero_port() {
        let r = EgressRuleSet {
            allow: vec![EgressDestination {
                host: "ok.com".into(),
                port: 0,
                require_tls: true,
            }],
        };
        assert!(matches!(
            r.validate(),
            Err(EgressRuleError::ZeroPort { index: 0 })
        ));
    }
}
