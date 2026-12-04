use tatarusgate_types::identity::SpiffeId;

pub trait RevocationChecker: Send + Sync {
    fn is_revoked(&self, entity: &SpiffeId) -> bool;
}

#[derive(Debug, Default)]
pub struct InMemoryRevocationList {
    revoked: Vec<String>,
}

impl InMemoryRevocationList {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revoke(&mut self, entity: &SpiffeId) {
        let id = entity.as_str().to_string();
        if !self.revoked.contains(&id) {
            self.revoked.push(id);
        }
    }

    pub fn lift(&mut self, entity: &SpiffeId) {
        self.revoked.retain(|e| e != entity.as_str());
    }
}

impl RevocationChecker for InMemoryRevocationList {
    fn is_revoked(&self, entity: &SpiffeId) -> bool {
        self.revoked.iter().any(|e| e == entity.as_str())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn spiffe(id: &str) -> SpiffeId {
        SpiffeId::new(id).expect("valid spiffe id")
    }

    #[test]
    fn empty_list_not_revoked() {
        let list = InMemoryRevocationList::new();
        assert!(!list.is_revoked(&spiffe("spiffe://trust/agent-a")));
    }

    #[test]
    fn revoked_entity_detected() {
        let mut list = InMemoryRevocationList::new();
        let agent = spiffe("spiffe://trust/agent-a");
        list.revoke(&agent);
        assert!(list.is_revoked(&agent));
    }

    #[test]
    fn lifted_entity_no_longer_revoked() {
        let mut list = InMemoryRevocationList::new();
        let agent = spiffe("spiffe://trust/agent-a");
        list.revoke(&agent);
        list.lift(&agent);
        assert!(!list.is_revoked(&agent));
    }

    #[test]
    fn revoke_idempotent() {
        let mut list = InMemoryRevocationList::new();
        let agent = spiffe("spiffe://trust/agent-a");
        list.revoke(&agent);
        list.revoke(&agent);
        assert_eq!(list.revoked.len(), 1);
    }
}
