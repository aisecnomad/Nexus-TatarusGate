//! End to end with the Phase 0 revocation journal: a session the provider
//! ends leaves one signed transaction entry per live tree, and a gateway's
//! verified copy of the list refuses those trees and nothing else.

use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

use tatarus_crypto::{PublicKey, SigningKey};
use tatarus_idp_events::Unavailable;
use tatarus_idp_session::{
    Answer, SessionPolicy, Signals, TreeEnding, TreeRevocationSink, check_session,
};
use tatarus_revocation_state::revocation::{Authority, Kill, Kind, Replica, Selector};
use tatarus_revocation_state::signing_key_from_seed;

use crate::common::*;

const CLUSTER: &str = "cluster-a";
const ENTRY_SEED: [u8; 32] = [0x3c; 32];
const FRESHNESS_SEED: [u8; 32] = [0xc3; 32];

fn entry_key() -> SigningKey {
    signing_key_from_seed(&ENTRY_SEED).unwrap()
}

fn freshness_key() -> SigningKey {
    signing_key_from_seed(&FRESHNESS_SEED).unwrap()
}

fn open_authority(path: &Path) -> Authority {
    Authority::open(path, CLUSTER, entry_key(), freshness_key()).unwrap()
}

fn replica(entry: &PublicKey, freshness: &PublicKey) -> Replica {
    Replica::new(CLUSTER, entry.clone(), freshness.clone()).unwrap()
}

fn txn_selector(tenant: &str, txn: &str) -> Selector {
    Selector {
        tenant: tenant.to_owned(),
        kind: Kind::Transaction,
        value: txn.to_owned(),
    }
}

/// The Revocation service's side of the port: one transaction entry per
/// tree, owned by the provider, with the session's reason.
struct JournalSink(Mutex<Authority>);

impl TreeRevocationSink for JournalSink {
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), Unavailable> {
        let mut authority = self.0.lock().unwrap();
        for txn in &ending.trees {
            let kill = Kill {
                selector: txn_selector(ending.tenant.as_str(), txn.as_str()),
                owner: format!("idp:{}", ending.issuer),
                reason_code: TreeEnding::REASON_CODE.to_owned(),
            };
            authority.kill(kill).map_err(|_| Unavailable)?;
        }
        Ok(())
    }
}

#[test]
fn an_ended_session_leaves_one_durable_entry_per_tree_and_the_gateway_refuses_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revocations.jsonl");
    Authority::initialize(&path).unwrap();
    let sink = JournalSink(Mutex::new(open_authority(&path)));

    let policy = SessionPolicy::with_defaults(Signals::IntrospectionOnly);
    let provider = Provider::default();
    let mut s = session(std::time::Duration::from_secs(3600));
    for n in 1..=2 {
        s.start_tree(txn(n), T0, &policy).unwrap();
    }
    provider.then(Ok(inactive()));
    let report = check_session(&mut s, &provider, &sink, at(60));
    assert_eq!(report.answer, Answer::Inactive);
    assert!(!report.ending_pending);

    drop(sink);
    let reopened = open_authority(&path);
    let mut gateway = replica(&entry_key().public_key(), &freshness_key().public_key());
    let mut seen = Vec::new();
    let mut cursor = 0;
    while let Some(record) = reopened.entry_after(cursor).unwrap() {
        assert_eq!(record.body.payload.owner, "idp:okta-prod");
        assert_eq!(record.body.payload.reason_code, "idp_session_inactive");
        assert_eq!(record.body.payload.selector.kind, Kind::Transaction);
        gateway.apply_entry(record).unwrap();
        seen.push(record.body.payload.selector.value.clone());
        cursor += 1;
    }
    seen.sort();
    let mut expected = vec![txn(1).as_str().to_owned(), txn(2).as_str().to_owned()];
    expected.sort();
    assert_eq!(seen, expected);

    for n in 1..=2 {
        let view = gateway
            .view(
                &[txn_selector("acme", txn(n).as_str())],
                None,
                Instant::now(),
            )
            .unwrap();
        assert!(view.listed, "tree {n} must be refused");
    }
    // Another tree of the same tenant, and the user, are not listed: the
    // person may start a new session.
    let other = gateway
        .view(
            &[txn_selector("acme", txn(9).as_str())],
            None,
            Instant::now(),
        )
        .unwrap();
    assert!(!other.listed);
    let user = Selector {
        tenant: "acme".to_owned(),
        kind: Kind::User,
        value: s.identity().user.as_str().to_owned(),
    };
    assert!(!gateway.view(&[user], None, Instant::now()).unwrap().listed);
}
