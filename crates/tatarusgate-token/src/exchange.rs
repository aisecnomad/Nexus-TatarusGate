use tatarusgate_types::identity::SpiffeId;

/// Tracks which namespaces an enforcement point may exchange tokens for.
///
/// A compromised enforcement point that tries to exchange tokens for
/// namespaces outside its assignment is refused. This prevents
/// cross-namespace escalation (CWE-863).
#[derive(Debug)]
pub struct TokenExchangeScope {
    allowed_namespaces: Vec<String>,
}

impl TokenExchangeScope {
    #[must_use]
    pub fn new(namespaces: &[&str]) -> Self {
        Self {
            allowed_namespaces: namespaces.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    /// Check whether a token exchange to the given audience is in scope.
    ///
    /// The audience's trust domain and first path segment determine its
    /// namespace. An exchange to a namespace not in this scope's assignment
    /// is refused.
    pub fn may_exchange(&self, audience: &SpiffeId) -> Result<(), ExchangeScopeError> {
        let namespace = extract_namespace(audience);
        if self.allowed_namespaces.iter().any(|n| n == &namespace) {
            Ok(())
        } else {
            Err(ExchangeScopeError::NamespaceNotAssigned {
                requested: namespace,
                allowed: self.allowed_namespaces.clone(),
            })
        }
    }
}

fn extract_namespace(id: &SpiffeId) -> String {
    let path = id.path();
    if path.is_empty() {
        return id.trust_domain().to_string();
    }
    // namespace = trust_domain + first path segment
    let first_segment = path
        .strip_prefix('/')
        .unwrap_or(path)
        .split('/')
        .next()
        .unwrap_or("");
    format!("{}/{}", id.trust_domain(), first_segment)
}

#[derive(Debug)]
pub enum ExchangeScopeError {
    NamespaceNotAssigned {
        requested: String,
        allowed: Vec<String>,
    },
}

impl std::fmt::Display for ExchangeScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NamespaceNotAssigned {
                requested,
                allowed,
            } => {
                write!(
                    f,
                    "namespace {requested} not in assignment (allowed: {allowed:?})"
                )
            }
        }
    }
}

impl std::error::Error for ExchangeScopeError {}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn spiffe(id: &str) -> SpiffeId {
        SpiffeId::new(id).expect("valid spiffe id")
    }

    #[test]
    fn in_scope_exchange_allowed() {
        let scope = TokenExchangeScope::new(&["trust/tools"]);
        assert!(scope
            .may_exchange(&spiffe("spiffe://trust/tools/calculator"))
            .is_ok());
    }

    #[test]
    fn out_of_scope_exchange_rejected() {
        let scope = TokenExchangeScope::new(&["trust/tools"]);
        assert!(scope
            .may_exchange(&spiffe("spiffe://evil/tools/backdoor"))
            .is_err());
    }

    #[test]
    fn cross_namespace_rejected() {
        let scope = TokenExchangeScope::new(&["trust/tools"]);
        assert!(scope
            .may_exchange(&spiffe("spiffe://trust/admin/secrets"))
            .is_err());
    }

    #[test]
    fn multiple_namespaces_allowed() {
        let scope = TokenExchangeScope::new(&["trust/tools", "trust/data"]);
        assert!(scope
            .may_exchange(&spiffe("spiffe://trust/tools/calc"))
            .is_ok());
        assert!(scope
            .may_exchange(&spiffe("spiffe://trust/data/store"))
            .is_ok());
        assert!(scope
            .may_exchange(&spiffe("spiffe://trust/admin/panel"))
            .is_err());
    }
}
