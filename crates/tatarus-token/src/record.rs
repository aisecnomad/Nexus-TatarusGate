//! Transaction records.
//!
//! Every mint and exchange produces a record for the Token Service's log. These
//! types carry enough to reproduce the decision (who asked, what was granted,
//! what key was bound) without carrying the token itself.

use serde::{Deserialize, Serialize};

use tatarus_core::{
    Jti, KeyId, ResourceUri, StateIsolation, Subject, Txn, UnixMillis,
};

/// A mint event: a new root token was created.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintRecord {
    /// When the mint happened.
    pub at: UnixMillis,
    /// The delegation tree.
    pub txn: Txn,
    /// The originating principal.
    pub sub: Subject,
    /// The audience.
    pub aud: ResourceUri,
    /// The token's unique identifier.
    pub jti: Jti,
    /// The presenter's proof-of-possession key.
    pub cnf_jkt: KeyId,
    /// The hop budget.
    pub hop_remaining: u8,
    /// The target's isolation level.
    pub state_isolation: StateIsolation,
}

/// An exchange event: a child token was derived from a parent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeRecord {
    /// When the exchange happened.
    pub at: UnixMillis,
    /// The delegation tree (same as parent).
    pub txn: Txn,
    /// The parent token's `jti`.
    pub parent_jti: Jti,
    /// The child token's `jti`.
    pub child_jti: Jti,
    /// The identity that requested the exchange (becomes `act.sub`).
    pub requester: Subject,
    /// The child's audience.
    pub child_aud: ResourceUri,
    /// The child's presenter key.
    pub child_cnf_jkt: KeyId,
    /// Whether the exchange was agentic (spent a hop).
    pub agentic: bool,
    /// The child's hop budget after the exchange.
    pub child_hop_remaining: u8,
    /// The child's isolation level.
    pub child_state_isolation: StateIsolation,
}

/// An event in a delegation tree's lifecycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TxnEvent {
    /// A root token was minted.
    Mint(MintRecord),
    /// A token was exchanged for a narrower child.
    Exchange(ExchangeRecord),
}

impl TxnEvent {
    /// The delegation tree this event belongs to.
    #[must_use]
    pub fn txn(&self) -> &Txn {
        match self {
            Self::Mint(r) => &r.txn,
            Self::Exchange(r) => &r.txn,
        }
    }

    /// When the event happened.
    #[must_use]
    pub fn at(&self) -> UnixMillis {
        match self {
            Self::Mint(r) => r.at,
            Self::Exchange(r) => r.at,
        }
    }
}

impl From<MintRecord> for TxnEvent {
    fn from(r: MintRecord) -> Self {
        Self::Mint(r)
    }
}

impl From<ExchangeRecord> for TxnEvent {
    fn from(r: ExchangeRecord) -> Self {
        Self::Exchange(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{Jti, KeyId, ResourceUri, Subject, Txn, UserHandle};

    #[test]
    fn mint_record_round_trips_through_json() {
        let record = MintRecord {
            at: UnixMillis::from_secs(1_700_000_000),
            txn: Txn::from_random([0xaa; 16]),
            sub: Subject::User(UserHandle::from_bytes([1; 8])),
            aud: ResourceUri::parse("https://api.example.com/v1").unwrap(),
            jti: Jti::from_random([0xbb; 16]),
            cnf_jkt: KeyId::parse("LYqNxdWH4ggQ_tKyYqSjmn3A_rdd9hU-5N9K1kFZtI4").unwrap(),
            hop_remaining: 3,
            state_isolation: StateIsolation::PerRequest,
        };

        let json = serde_json::to_string(&record).unwrap();
        let back: MintRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.txn, record.txn);
        assert_eq!(back.jti, record.jti);
    }

    #[test]
    fn txn_event_tagged_serialisation() {
        let event = TxnEvent::Mint(MintRecord {
            at: UnixMillis::from_secs(1_700_000_000),
            txn: Txn::from_random([0xaa; 16]),
            sub: Subject::User(UserHandle::from_bytes([1; 8])),
            aud: ResourceUri::parse("https://api.example.com/v1").unwrap(),
            jti: Jti::from_random([0xbb; 16]),
            cnf_jkt: KeyId::parse("LYqNxdWH4ggQ_tKyYqSjmn3A_rdd9hU-5N9K1kFZtI4").unwrap(),
            hop_remaining: 3,
            state_isolation: StateIsolation::PerRequest,
        });

        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains(r#""kind":"mint""#));
        let back: TxnEvent = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, TxnEvent::Mint(_)));
    }
}
