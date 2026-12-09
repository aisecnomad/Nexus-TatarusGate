//! Shared freshness-statement fixtures for the `tatarus-node-state` tests.

#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{KeyCustody, PersonId, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, KeyHandle, RootKeyClass, SignatureAlgorithm, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_node_state::{FreshnessStatement, sign_freshness_statement};
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner};

pub(crate) const DAY: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const THREE_DAYS: Duration = Duration::from_secs(3 * 24 * 60 * 60);
pub(crate) const THIRTY_DAYS: Duration = Duration::from_secs(30 * 24 * 60 * 60);
pub(crate) const SECOND: Duration = Duration::from_secs(1);
pub(crate) const CLUSTER: &str = "c1";

pub(crate) fn t_old() -> UnixMillis {
    UnixMillis::from_secs(1_800_000_000)
}

/// Three days after `t_old`, 490 revocations later.
pub(crate) fn t_now() -> UnixMillis {
    t_old().plus(THREE_DAYS)
}

pub(crate) fn seconds_after_now(seconds: u64) -> UnixMillis {
    t_now().plus(Duration::from_secs(seconds))
}

pub(crate) struct Authority {
    _dir: tempfile::TempDir,
    /// The freshness workload's handle on the store, bound once here.
    freshness: KeyHandle,
    pub(crate) roots: TrustRoots,
}

impl Authority {
    pub(crate) fn new() -> Self {
        let id = |n: &str| SpiffeId::parse(&format!("spiffe://example.org/{n}")).unwrap();
        let access = AccessPolicy {
            issuer: id("issuer"),
            revocation: id("revocation"),
            freshness: id("freshness"),
            enrolment: id("enrolment"),
            ledger_checkpoint: id("ledger"),
            agent_card: id("agent-card"),
            argument_hash: id("a"),
            session_seal: id("b"),
            approval_code: id("c"),
            subject_map: id("d"),
        };
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(SoftwareKeyStore::create(&dir.path().join("ks"), access.clone()).unwrap());
        let freshness = KeyHandle::bind(store, access.freshness);
        let person = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let doc = TrustRootsDocument::new(
            TrustDomain::parse("example.org").unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Freshness,
                key: freshness.root_public_key(RootKeyClass::Freshness).unwrap(),
                not_before: t_old().minus(THIRTY_DAYS),
                not_after: t_now().plus(THIRTY_DAYS),
            }],
            vec![TrustSigner {
                subject: PersonId::parse("person:a").unwrap(),
                key: person.public_key(),
                roles: [Role::PolicySigner].into(),
                not_after: t_now().plus(DAY),
            }],
        );
        let bytes = doc.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();
        Self {
            _dir: dir,
            freshness,
            roots,
        }
    }

    pub(crate) fn statement(
        &self,
        at: UnixMillis,
        revocation_seq: u64,
        bundle_version: u64,
    ) -> Envelope {
        sign_freshness_statement(
            &self.freshness,
            &FreshnessStatement {
                cluster: CLUSTER.into(),
                revocation_seq,
                bundle_version,
                authenticated_at: at,
                time_source: "signed-freshness".into(),
            },
        )
        .unwrap()
    }
}
