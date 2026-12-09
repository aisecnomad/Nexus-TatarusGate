//! Rehearse a three-custodian root ceremony with disposable evaluation keys.

use std::error::Error;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Clock, KeyCustody, PersonId, SpiffeId, SystemClock, TrustDomain};
use tatarus_crypto::{
    AccessPolicy, KeyHandle, KeyManager, RootKeyClass, SignatureAlgorithm, Signer, SigningKey,
    SoftwareKeyStore, sha256,
};
use tatarus_trust::{
    Role, StatementError, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, sign_statement,
    verify_signed_statement,
};

const PLAN_TYPE: &str = "application/vnd.tatarusgate.evaluation-key-ceremony-plan.v1+json";
const RECORD_TYPE: &str = "application/vnd.tatarusgate.evaluation-key-ceremony-record.v1+json";
const QUORUM: usize = 3;
const CUSTODIANS: usize = 5;

fn main() -> Result<(), Box<dyn Error>> {
    let now = SystemClock.now();
    let expires = now.plus(Duration::from_secs(3600));
    let domain = TrustDomain::parse("ceremony.test")?;
    let custodians = (0..CUSTODIANS)
        .map(|_| SigningKey::generate(SignatureAlgorithm::Es256))
        .collect::<Result<Vec<_>, _>>()?;
    let administrator = SigningKey::generate(SignatureAlgorithm::Es256)?;
    let bootstrap = SigningKey::generate(SignatureAlgorithm::Es256)?;
    let mut people = Vec::with_capacity(CUSTODIANS + 1);
    for (index, custodian) in custodians.iter().enumerate() {
        people.push(TrustSigner {
            subject: PersonId::parse(&format!("person:rehearsal-custodian-{index}"))?,
            key: custodian.public_key(),
            roles: [Role::KeyCustodian].into(),
            not_after: expires,
        });
    }
    people.push(TrustSigner {
        subject: PersonId::parse("person:rehearsal-platform-admin")?,
        key: administrator.public_key(),
        roles: [Role::PlatformAdmin].into(),
        not_after: expires,
    });
    let roster = TrustRootsDocument::new(
        domain.clone(),
        1,
        KeyCustody::Evaluation,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: bootstrap.public_key(),
            not_before: now,
            not_after: expires,
        }],
        people,
    );
    let roster_bytes = roster.to_canonical_bytes()?;
    let roster_digest = sha256(&roster_bytes);
    let roots = TrustRoots::load(&roster_bytes, &roster_digest)?;

    let workload = |name: &str| SpiffeId::parse(&format!("spiffe://{domain}/workload/{name}"));
    let access = AccessPolicy {
        issuer: workload("issuer")?,
        revocation: workload("revocation")?,
        freshness: workload("freshness")?,
        enrolment: workload("enrolment")?,
        ledger_checkpoint: workload("ledger-checkpoint")?,
        agent_card: workload("agent-card")?,
        argument_hash: workload("argument-hash")?,
        session_seal: workload("session-seal")?,
        approval_code: workload("approval-code")?,
        subject_map: workload("subject-map")?,
    };
    let plan = canonical_bytes_of(&json!({
        "operation": "create_evaluation_roots",
        "roster_sha256": roster_digest,
        "custody": KeyCustody::Evaluation,
        "planned_at": now,
        "root_classes": RootKeyClass::ALL,
        "access_policy": access,
    }))?;

    let [first, second, third, ..] = custodians.as_slice() else {
        return Err("the rehearsal did not enroll a custodian quorum".into());
    };
    let two: [&dyn Signer; 2] = [first, second];
    let two_and_admin: [&dyn Signer; QUORUM] = [first, second, &administrator];
    for unapproved in [two.as_slice(), two_and_admin.as_slice()] {
        let insufficient_plan = sign_statement(PLAN_TYPE, &plan, unapproved)?;
        if !matches!(
            verify_signed_statement(
                &insufficient_plan,
                &roots,
                PLAN_TYPE,
                Role::KeyCustodian,
                QUORUM,
                now
            ),
            Err(StatementError::InsufficientSigners {
                required: QUORUM,
                found: 2
            })
        ) {
            return Err("the rehearsal did not refuse a two-custodian plan".into());
        }
    }

    let quorum: [&dyn Signer; QUORUM] = [first, second, third];
    let approved_plan = sign_statement(PLAN_TYPE, &plan, &quorum)?;
    verify_signed_statement(
        &approved_plan,
        &roots,
        PLAN_TYPE,
        Role::KeyCustodian,
        QUORUM,
        now,
    )?;

    let directory = tempfile::tempdir()?;
    let store: Arc<dyn KeyManager> = Arc::new(SoftwareKeyStore::create(
        &directory.path().join("evaluation"),
        access.clone(),
    )?);
    let mut public_roots = Vec::with_capacity(RootKeyClass::ALL.len());
    for class in RootKeyClass::ALL {
        // Each root proves itself through a handle bound to the one workload
        // the access policy assigns it, as that workload's process would.
        let workload = KeyHandle::bind(store.clone(), access.root_user(class).clone());
        let key = workload.root_public_key(class)?;
        let proof = workload.sign_with_root(class, &plan)?;
        key.verify(&plan, &proof)?;
        public_roots.push(json!({ "class": class, "key": key }));
    }

    let record = canonical_bytes_of(&json!({
        "plan_sha256": sha256(&plan),
        "roster_sha256": roster_digest,
        "rehearsed_at": SystemClock.now(),
        "custody": store.custody(),
        "custodians_available": CUSTODIANS,
        "custodians_required": QUORUM,
        "two_custodians_refused": true,
        "platform_admin_vote_refused": true,
        "public_roots": public_roots,
    }))?;
    let signed_record = sign_statement(RECORD_TYPE, &record, &quorum)?;
    verify_signed_statement(
        &signed_record,
        &roots,
        RECORD_TYPE,
        Role::KeyCustodian,
        QUORUM,
        now,
    )?;

    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string(&json!({
            "schema": "tatarusgate/evaluation-key-ceremony/v1",
            "roster": roster,
            "roster_sha256": roster_digest,
            "approved_plan": approved_plan,
            "signed_record": signed_record,
        }))?
    )?;
    Ok(())
}
