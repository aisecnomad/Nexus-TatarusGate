//! In-memory stores for tests and development.

use std::collections::BTreeMap;

use tatarus_core::{Subject, Txn, UnixMillis};

use crate::error::{SessionError, SessionId};
use crate::session::{SessionRecord, SessionStore, TerminationReason};
use crate::transaction::{TransactionState, TransactionStore, TreeState};

/// In-memory session store.
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    records: BTreeMap<String, SessionRecord>,
}

impl MemorySessionStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionStore for MemorySessionStore {
    fn create(&mut self, record: SessionRecord) -> Result<(), SessionError> {
        let key = record.session_id.as_str().to_owned();
        if self.records.contains_key(&key) {
            return Err(SessionError::DuplicateSessionId { id: key });
        }
        self.records.insert(key, record);
        Ok(())
    }

    fn get(&self, id: &SessionId) -> Result<&SessionRecord, SessionError> {
        self.records
            .get(id.as_str())
            .ok_or_else(|| SessionError::SessionNotFound {
                id: id.as_str().to_owned(),
            })
    }

    fn terminate(
        &mut self,
        id: &SessionId,
        reason: TerminationReason,
        now: UnixMillis,
    ) -> Result<(), SessionError> {
        let record =
            self.records
                .get_mut(id.as_str())
                .ok_or_else(|| SessionError::SessionNotFound {
                    id: id.as_str().to_owned(),
                })?;
        record.terminate(reason, now)
    }

    fn suspend(&mut self, id: &SessionId) -> Result<(), SessionError> {
        let record =
            self.records
                .get_mut(id.as_str())
                .ok_or_else(|| SessionError::SessionNotFound {
                    id: id.as_str().to_owned(),
                })?;
        record.suspend()
    }

    fn list_by_subject(&self, subject: &Subject) -> Vec<&SessionRecord> {
        self.records
            .values()
            .filter(|r| r.subject == *subject)
            .collect()
    }

    fn list_by_tree(&self, txn: &Txn) -> Vec<&SessionRecord> {
        self.records.values().filter(|r| r.txn == *txn).collect()
    }
}

/// In-memory transaction store.
#[derive(Debug, Default)]
pub struct MemoryTransactionStore {
    records: BTreeMap<String, TransactionState>,
}

impl MemoryTransactionStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl TransactionStore for MemoryTransactionStore {
    fn create(&mut self, state: TransactionState) -> Result<(), SessionError> {
        let key = state.txn.as_str().to_owned();
        if self.records.contains_key(&key) {
            return Err(SessionError::DuplicateTransaction { txn: key });
        }
        self.records.insert(key, state);
        Ok(())
    }

    fn get(&self, txn: &Txn) -> Result<&TransactionState, SessionError> {
        self.records
            .get(txn.as_str())
            .ok_or_else(|| SessionError::TransactionNotFound {
                txn: txn.as_str().to_owned(),
            })
    }

    fn get_mut(&mut self, txn: &Txn) -> Result<&mut TransactionState, SessionError> {
        self.records
            .get_mut(txn.as_str())
            .ok_or_else(|| SessionError::TransactionNotFound {
                txn: txn.as_str().to_owned(),
            })
    }

    fn update_state(&mut self, txn: &Txn, new_state: TreeState) -> Result<(), SessionError> {
        let record = self.get_mut(txn)?;
        record.update_state(new_state)
    }

    fn record_action(&mut self, txn: &Txn) -> Result<u64, SessionError> {
        let record = self.get_mut(txn)?;
        record.record_action()
    }

    fn check_budget(&self, txn: &Txn, cost: u64, ceiling: u64) -> Result<bool, SessionError> {
        let record = self.get(txn)?;
        Ok(record.check_budget(cost, ceiling))
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{Subject, UserHandle};

    use super::*;

    fn test_session_id(suffix: &str) -> SessionId {
        SessionId::parse(&format!("sess-{suffix}")).expect("valid id")
    }

    fn test_subject() -> Subject {
        Subject::User(UserHandle::from_bytes([0x42; 8]))
    }

    fn test_subject_2() -> Subject {
        Subject::User(UserHandle::from_bytes([0x43; 8]))
    }

    fn test_txn() -> Txn {
        Txn::from_random([0xAA; 16])
    }

    fn test_txn_2() -> Txn {
        Txn::from_random([0xBB; 16])
    }

    fn now() -> UnixMillis {
        UnixMillis::from_secs(1_700_000_000)
    }

    #[test]
    fn session_store_create_and_get() {
        let mut store = MemorySessionStore::new();
        let rec = SessionRecord::new(test_session_id("1"), test_subject(), test_txn(), now());
        store.create(rec).expect("create");
        let found = store.get(&test_session_id("1")).expect("get");
        assert_eq!(found.subject, test_subject());
    }

    #[test]
    fn session_store_duplicate_rejected() {
        let mut store = MemorySessionStore::new();
        let rec = SessionRecord::new(test_session_id("dup"), test_subject(), test_txn(), now());
        store.create(rec).expect("first");
        let rec2 = SessionRecord::new(test_session_id("dup"), test_subject(), test_txn(), now());
        assert!(store.create(rec2).is_err());
    }

    #[test]
    fn session_store_not_found() {
        let store = MemorySessionStore::new();
        assert!(store.get(&test_session_id("missing")).is_err());
    }

    #[test]
    fn session_store_terminate_via_trait() {
        let mut store = MemorySessionStore::new();
        let rec = SessionRecord::new(test_session_id("t"), test_subject(), test_txn(), now());
        store.create(rec).expect("create");
        store
            .terminate(
                &test_session_id("t"),
                TerminationReason::KillSwitch,
                UnixMillis::from_secs(1_700_000_010),
            )
            .expect("terminate");
        let found = store.get(&test_session_id("t")).expect("get");
        assert_eq!(found.state, crate::session::SessionState::Terminated);
    }

    #[test]
    fn session_store_list_by_subject() {
        let mut store = MemorySessionStore::new();
        let txn1 = test_txn();
        let txn2 = test_txn_2();
        store
            .create(SessionRecord::new(
                test_session_id("a"),
                test_subject(),
                txn1.clone(),
                now(),
            ))
            .expect("a");
        store
            .create(SessionRecord::new(
                test_session_id("b"),
                test_subject_2(),
                txn2.clone(),
                now(),
            ))
            .expect("b");
        store
            .create(SessionRecord::new(
                test_session_id("c"),
                test_subject(),
                txn2,
                now(),
            ))
            .expect("c");

        let results = store.list_by_subject(&test_subject());
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn session_store_list_by_tree() {
        let mut store = MemorySessionStore::new();
        let txn = test_txn();
        store
            .create(SessionRecord::new(
                test_session_id("x"),
                test_subject(),
                txn.clone(),
                now(),
            ))
            .expect("x");
        store
            .create(SessionRecord::new(
                test_session_id("y"),
                test_subject_2(),
                txn.clone(),
                now(),
            ))
            .expect("y");
        store
            .create(SessionRecord::new(
                test_session_id("z"),
                test_subject(),
                test_txn_2(),
                now(),
            ))
            .expect("z");

        let results = store.list_by_tree(&txn);
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn transaction_store_create_and_get() {
        let mut store = MemoryTransactionStore::new();
        let txn = test_txn();
        let ts = TransactionState::new(txn.clone(), test_subject(), now());
        store.create(ts).expect("create");
        let found = store.get(&txn).expect("get");
        assert_eq!(found.root_subject, test_subject());
    }

    #[test]
    fn transaction_store_duplicate_rejected() {
        let mut store = MemoryTransactionStore::new();
        let txn = test_txn();
        store
            .create(TransactionState::new(txn.clone(), test_subject(), now()))
            .expect("first");
        let err = store
            .create(TransactionState::new(txn, test_subject(), now()))
            .unwrap_err();
        assert!(matches!(err, SessionError::DuplicateTransaction { .. }));
    }

    #[test]
    fn transaction_store_update_state() {
        let mut store = MemoryTransactionStore::new();
        let txn = test_txn();
        store
            .create(TransactionState::new(txn.clone(), test_subject(), now()))
            .expect("create");
        store
            .update_state(&txn, TreeState::Suspended)
            .expect("suspend");
        let found = store.get(&txn).expect("get");
        assert_eq!(found.state, TreeState::Suspended);
    }

    #[test]
    fn transaction_store_record_action() {
        let mut store = MemoryTransactionStore::new();
        let txn = test_txn();
        store
            .create(TransactionState::new(txn.clone(), test_subject(), now()))
            .expect("create");
        let count = store.record_action(&txn).expect("action");
        assert_eq!(count, 1);
        let count2 = store.record_action(&txn).expect("action2");
        assert_eq!(count2, 2);
    }

    #[test]
    fn transaction_store_check_budget() {
        let mut store = MemoryTransactionStore::new();
        let txn = test_txn();
        store
            .create(TransactionState::new(txn.clone(), test_subject(), now()))
            .expect("create");
        assert!(store.check_budget(&txn, 50, 100).expect("check"));
        assert!(!store.check_budget(&txn, 101, 100).expect("check2"));
    }
}
