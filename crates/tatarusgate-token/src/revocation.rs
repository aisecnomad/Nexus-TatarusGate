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

/// A revocation entry with a monotonically increasing sequence number.
#[derive(Debug, Clone)]
pub struct RevocationEntry {
    pub sequence: u64,
    pub entity: String,
    pub revoked: bool,
}

/// A revocation list with sequence-number anti-replay protection.
///
/// Entries must arrive with strictly increasing sequence numbers.
/// An entry with a sequence number less than or equal to the highest
/// seen is rejected — this prevents an attacker who captures an older
/// revocation set (before a kill was added) from replaying it.
#[derive(Debug)]
pub struct SequencedRevocationList {
    highest_sequence: u64,
    revoked: Vec<String>,
}

impl SequencedRevocationList {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest_sequence: 0,
            revoked: Vec::new(),
        }
    }

    /// Apply a revocation entry.
    ///
    /// # Errors
    ///
    /// Returns the entry's sequence number if it is not strictly greater
    /// than the highest sequence seen (replay detected).
    pub fn apply(&mut self, entry: &RevocationEntry) -> Result<(), u64> {
        if entry.sequence <= self.highest_sequence {
            return Err(entry.sequence);
        }
        self.highest_sequence = entry.sequence;

        if entry.revoked {
            if !self.revoked.contains(&entry.entity) {
                self.revoked.push(entry.entity.clone());
            }
        } else {
            self.revoked.retain(|e| e != &entry.entity);
        }
        Ok(())
    }

    #[must_use]
    pub const fn highest_sequence(&self) -> u64 {
        self.highest_sequence
    }
}

impl Default for SequencedRevocationList {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationChecker for SequencedRevocationList {
    fn is_revoked(&self, entity: &SpiffeId) -> bool {
        self.revoked.iter().any(|e| e == entity.as_str())
    }
}

/// A revocation lift that requires two distinct operators.
///
/// "Lifting an entry needs two people" (Security Model).
/// A lift signed by only one operator is rejected.
#[derive(Debug)]
pub struct TwoPersonLift {
    first_operator: Option<String>,
}

impl TwoPersonLift {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            first_operator: None,
        }
    }

    /// First operator approves the lift.
    pub fn approve_first(&mut self, operator: &str) {
        self.first_operator = Some(operator.to_string());
    }

    /// Second operator confirms the lift. Must be a different person.
    ///
    /// # Errors
    ///
    /// Returns an error if no first approval exists, or if the second
    /// operator is the same person as the first.
    pub fn confirm_second(&self, operator: &str) -> Result<(), LiftError> {
        match &self.first_operator {
            None => Err(LiftError::NoFirstApproval),
            Some(first) if first == operator => Err(LiftError::SameOperator {
                operator: operator.to_string(),
            }),
            Some(_) => Ok(()),
        }
    }

    pub fn reset(&mut self) {
        self.first_operator = None;
    }
}

impl Default for TwoPersonLift {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub enum LiftError {
    NoFirstApproval,
    SameOperator { operator: String },
}

impl std::fmt::Display for LiftError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoFirstApproval => write!(f, "no first approval for lift"),
            Self::SameOperator { operator } => {
                write!(f, "lift requires two people, got {operator} twice")
            }
        }
    }
}

impl std::error::Error for LiftError {}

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

    #[test]
    fn sequenced_accepts_increasing() {
        let mut list = SequencedRevocationList::new();
        assert!(list
            .apply(&RevocationEntry {
                sequence: 1,
                entity: "spiffe://trust/agent-a".into(),
                revoked: true,
            })
            .is_ok());
        assert!(list
            .apply(&RevocationEntry {
                sequence: 2,
                entity: "spiffe://trust/agent-b".into(),
                revoked: true,
            })
            .is_ok());
        assert_eq!(list.highest_sequence(), 2);
    }

    #[test]
    fn sequenced_rejects_replay() {
        let mut list = SequencedRevocationList::new();
        assert!(list
            .apply(&RevocationEntry {
                sequence: 5,
                entity: "spiffe://trust/agent-a".into(),
                revoked: true,
            })
            .is_ok());
        // Replay with lower sequence
        let result = list.apply(&RevocationEntry {
            sequence: 3,
            entity: "spiffe://trust/agent-a".into(),
            revoked: false,
        });
        assert!(result.is_err());
        // The revocation is still in effect
        assert!(list.is_revoked(&spiffe("spiffe://trust/agent-a")));
    }

    #[test]
    fn sequenced_rejects_same_sequence() {
        let mut list = SequencedRevocationList::new();
        assert!(list
            .apply(&RevocationEntry {
                sequence: 1,
                entity: "spiffe://trust/agent-a".into(),
                revoked: true,
            })
            .is_ok());
        let result = list.apply(&RevocationEntry {
            sequence: 1,
            entity: "spiffe://trust/agent-b".into(),
            revoked: true,
        });
        assert!(result.is_err());
    }

    #[test]
    fn two_person_lift_different_operators() {
        let mut lift = TwoPersonLift::new();
        lift.approve_first("alice");
        assert!(lift.confirm_second("bob").is_ok());
    }

    #[test]
    fn two_person_lift_same_operator_rejected() {
        let mut lift = TwoPersonLift::new();
        lift.approve_first("alice");
        assert!(lift.confirm_second("alice").is_err());
    }

    #[test]
    fn two_person_lift_no_first_approval_rejected() {
        let lift = TwoPersonLift::new();
        assert!(lift.confirm_second("bob").is_err());
    }
}
