//! Regression tests for the `swarm-audit-6975c446` findings on
//! `tatarus-revocation-global`: the post-use review (`CCA-022`), the kill
//! drill (`CCA-023`), region names (`CCA-024`), kills issued with the outbox
//! full (`CCA-052`), and one key signing a partition declaration under two
//! names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{PersonId, Sha256Digest, Subject, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    ClusterRevocationNode, CrossClusterKillDrill, DRILL_STALENESS_LIMIT, GlobalRevocationTier,
    GlobalTierError, KillDrillError, KillDrillSample, KillPropagationStatus, MAX_DRILL_SAMPLES,
    MAX_PENDING_OUTBOX, MAX_REGION_NAME_LEN, NOT_APPLIED_LATENCY_MS, PartitionDeclaration,
    PartitionModeController, PartitionModeError, PartitionReviewSignature, PartitionSignature,
    ReviewRole, RevocationTarget, normalize_region_name, sign_partition_declaration,
    sign_post_use_review,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const REPORT: Sha256Digest = Sha256Digest::from_bytes([0x5a; 32]);
const OTHER_REPORT: Sha256Digest = Sha256Digest::from_bytes([0xa5; 32]);
const INCIDENT: &str = "INC-2026-300";

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

fn sample(issued_at: UnixMillis, max_cluster_latency_ms: u64) -> KillDrillSample {
    KillDrillSample {
        issued_at,
        max_cluster_latency_ms,
    }
}

fn person(name: &str) -> PersonId {
    PersonId::parse(name).unwrap()
}

fn key() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap()
}

fn principal(n: usize) -> RevocationTarget {
    RevocationTarget::Principal(Subject::parse(&format!("usr_{n:016x}")).unwrap())
}

fn regions(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// A declaration for `cluster-ap`, from `T0` for an hour.
fn declaration() -> PartitionDeclaration {
    PartitionDeclaration {
        incident_id: INCIDENT.to_owned(),
        cluster_id: "cluster-ap".to_owned(),
        reason: "Link to the global tier is down".to_owned(),
        declared_at: T0,
        expires_at: at(3_600),
    }
}

/// Operators for the review tests: two declarers, an incident commander and
/// security, each with a key of their own and the review roles granted.
struct Desk {
    ctrl: PartitionModeController,
    alice: (PersonId, SigningKey),
    bob: (PersonId, SigningKey),
    ic: (PersonId, SigningKey),
    sec: (PersonId, SigningKey),
}

impl Desk {
    fn new() -> Self {
        let mut ctrl = PartitionModeController::new();
        let alice = (person("person_alice"), key());
        let bob = (person("person_bob"), key());
        let ic = (person("person_ic"), key());
        let sec = (person("person_security"), key());
        for (who, signer) in [&alice, &bob, &ic, &sec] {
            ctrl.register_operator(who.clone(), signer.public_key().clone());
        }
        ctrl.grant_review_role(&ic.0, ReviewRole::IncidentCommander)
            .unwrap();
        ctrl.grant_review_role(&sec.0, ReviewRole::SecurityReviewer)
            .unwrap();
        Self {
            ctrl,
            alice,
            bob,
            ic,
            sec,
        }
    }

    /// Alice and Bob declare [`declaration`].
    fn declared() -> Self {
        let mut desk = Self::new();
        let decl = declaration();
        let signatures = [
            sign_partition_declaration(desk.alice.0.clone(), &desk.alice.1, &decl).unwrap(),
            sign_partition_declaration(desk.bob.0.clone(), &desk.bob.1, &decl).unwrap(),
        ];
        desk.ctrl
            .activate_partition_mode(decl, &signatures, T0)
            .unwrap();
        desk
    }
}

fn review(
    who: &PersonId,
    signer: &SigningKey,
    role: ReviewRole,
    reviewed_at: UnixMillis,
    report: Sha256Digest,
) -> PartitionReviewSignature {
    sign_post_use_review(
        who.clone(),
        role.as_str(),
        reviewed_at,
        report,
        signer,
        INCIDENT,
    )
    .unwrap()
}

fn before(at: UnixMillis) -> UnixMillis {
    UnixMillis(at.0.checked_sub(1).unwrap())
}

// ---------------------------------------------------------------- CCA-023

#[test]
fn a_drill_sample_dated_in_the_future_is_refused_and_does_not_hold_off_the_drill() {
    let mut drill = CrossClusterKillDrill::new();
    drill.record_sample(sample(T0, 400), T0).unwrap();

    let ten_years = T0.plus(Duration::from_secs(10 * 365 * 86_400));
    assert_eq!(
        drill.record_sample(sample(ten_years, 400), at(60)),
        Err(KillDrillError::FutureSample)
    );
    assert!(drill.is_drill_due(at(60)));
    assert_eq!(drill.rolling_report(at(60)).unwrap().sample_count, 1);

    // A sample dated exactly now is taken.
    assert_eq!(drill.record_sample(sample(at(60), 400), at(60)), Ok(()));
}

#[test]
fn a_clock_behind_the_last_drill_makes_a_drill_due() {
    let mut drill = CrossClusterKillDrill::new();
    drill.record_sample(sample(at(120), 400), at(120)).unwrap();
    assert!(!drill.is_drill_due(at(150)));
    assert!(drill.is_drill_due(at(119)));
}

#[test]
fn a_report_whose_newest_sample_is_stale_does_not_pass() {
    let limit = DRILL_STALENESS_LIMIT.as_secs();
    let mut drill = CrossClusterKillDrill::new();
    drill.record_sample(sample(T0, 400), T0).unwrap();

    let fresh = drill.rolling_report(at(limit)).unwrap();
    assert_eq!(fresh.newest_sample_age, Some(DRILL_STALENESS_LIMIT));
    assert!(fresh.is_current);
    assert!(fresh.passes_five_second_target);

    let stale = drill
        .rolling_report(
            T0.plus(DRILL_STALENESS_LIMIT)
                .plus(Duration::from_millis(1)),
        )
        .unwrap();
    assert!(!stale.is_current);
    assert!(!stale.passes_five_second_target);

    // The audit's case: one sample, 29 days old.
    let old = drill.rolling_report(at(29 * 86_400)).unwrap();
    assert_eq!(old.sample_count, 1);
    assert!(!old.passes_five_second_target);

    // A report clock earlier than the newest sample cannot tell its age.
    let behind = drill.rolling_report(before(T0)).unwrap();
    assert_eq!(behind.newest_sample_age, None);
    assert!(!behind.is_current);
    assert!(!behind.passes_five_second_target);
}

#[test]
fn a_kill_some_cluster_never_applied_fails_the_gate() {
    let lost = KillDrillSample::not_applied(at(60));
    assert!(!lost.is_applied());
    assert!(!lost.meets_five_second_gate());
    assert!(sample(T0, 5_000).is_applied());

    let mut drill = CrossClusterKillDrill::new();
    drill.record_sample(sample(T0, 400), T0).unwrap();
    drill.record_sample(lost, at(60)).unwrap();
    let report = drill.rolling_report(at(60)).unwrap();
    assert_eq!(report.sample_count, 2);
    assert_eq!(report.not_applied_count, 1);
    assert_eq!(report.max_ms, NOT_APPLIED_LATENCY_MS);
    assert!(report.is_current);
    assert!(!report.passes_five_second_target);
}

#[test]
fn samples_that_arrive_out_of_order_are_evicted_oldest_first() {
    let day = 86_400;
    let mut drill = CrossClusterKillDrill::new();
    let now = at(40 * day);
    drill.record_sample(sample(now, 100), now).unwrap();
    // A slow sample from 29 days earlier arrives late.
    drill
        .record_sample(sample(at(11 * day), 9_000), now)
        .unwrap();
    assert_eq!(drill.rolling_report(now).unwrap().max_ms, 9_000);

    // Two days on, the late sample is 31 days old and leaves the window.
    let report = drill.rolling_report(at(42 * day)).unwrap();
    assert_eq!(report.sample_count, 1);
    assert_eq!(report.max_ms, 100);
}

#[test]
fn the_drill_keeps_at_most_max_drill_samples_and_drops_the_oldest() {
    let mut drill = CrossClusterKillDrill::new();
    let extra = 5_usize;
    let total = MAX_DRILL_SAMPLES.checked_add(extra).unwrap();
    let mut now = T0;
    for i in 0..total {
        now = T0.plus(Duration::from_secs(u64::try_from(i).unwrap()));
        let latency = if i < extra { 9_000 } else { 100 };
        drill.record_sample(sample(now, latency), now).unwrap();
    }
    let report = drill.rolling_report(now).unwrap();
    assert_eq!(report.sample_count, MAX_DRILL_SAMPLES);
    assert_eq!(report.max_ms, 100);
    assert!(report.passes_five_second_target);
}

// ---------------------------------------------------------------- CCA-024

#[test]
fn region_names_that_differ_only_in_case_or_spacing_are_one_region() {
    let signer = key();
    let pk = || signer.public_key().clone();
    assert_eq!(
        GlobalRevocationTier::new(regions(&["US-East-1", "us-east-1", " US-EAST-1 "]), pk()).err(),
        Some(GlobalTierError::InsufficientRegions)
    );
    assert_eq!(
        GlobalRevocationTier::new(
            regions(&["us-east-1", "eu-west-1", "EU-WEST-1", "ap-1"]),
            pk()
        )
        .unwrap()
        .region_count(),
        3
    );

    let mut tier =
        GlobalRevocationTier::new(regions(&["us-east-1", "eu-west-1", "ap-1"]), pk()).unwrap();
    tier.simulate_region_loss(" US-EAST-1 ").unwrap();
    assert_eq!(tier.healthy_region_count(), 2);
}

#[test]
fn a_region_name_that_is_not_a_dns_label_is_refused() {
    let signer = key();
    let longest = "a".repeat(MAX_REGION_NAME_LEN);
    let too_long = "a".repeat(MAX_REGION_NAME_LEN.checked_add(1).unwrap());
    for bad in [
        "",
        "   ",
        "eu_west-1",
        "-eu",
        "eu-",
        "eu west",
        "eu.west",
        "ëu-west",
        &too_long,
    ] {
        assert_eq!(normalize_region_name(bad), None, "{bad:?}");
        assert_eq!(
            GlobalRevocationTier::new(
                regions(&["us-east-1", "eu-west-1", "ap-1", bad]),
                signer.public_key().clone()
            )
            .err(),
            Some(GlobalTierError::InvalidRegionName),
            "{bad:?}"
        );
    }
    assert_eq!(
        normalize_region_name(" EU-West-1\t").as_deref(),
        Some("eu-west-1")
    );
    assert_eq!(
        normalize_region_name(&longest).as_deref(),
        Some(longest.as_str())
    );
}

// ---------------------------------------------------------------- CCA-052

#[test]
fn a_kill_issued_with_the_outbox_full_is_reported_held_and_reaches_every_cluster() {
    let signer = key();
    let mut tier = GlobalRevocationTier::new(
        regions(&["us-east-1", "eu-west-1", "ap-1"]),
        signer.public_key().clone(),
    )
    .unwrap();
    let mut ap = ClusterRevocationNode::new("cluster-ap");
    let mut eu = ClusterRevocationNode::new("cluster-eu");
    ap.set_global_connectivity(false);

    for i in 0..MAX_PENDING_OUTBOX {
        let receipt = ap.issue_kill(&mut tier, &signer, principal(i), T0);
        assert_eq!(receipt.status, KillPropagationStatus::LocalOnlyNotYetGlobal);
    }
    // A kill already queued is not queued twice.
    let again = ap.issue_kill(&mut tier, &signer, principal(0), at(1));
    assert_eq!(again.status, KillPropagationStatus::LocalOnlyNotYetGlobal);
    assert_eq!(ap.pending_outbox_len(), MAX_PENDING_OUTBOX);
    assert_eq!(ap.overflow_len(), 0);

    // The next kill says the outbox is full, and is still held.
    let overflow = principal(MAX_PENDING_OUTBOX);
    let receipt = ap.issue_kill(&mut tier, &signer, overflow.clone(), at(2));
    assert_eq!(receipt.status, KillPropagationStatus::LocalOnlyOutboxFull);
    assert!(ap.is_listed(&overflow));
    assert_eq!(ap.overflow_len(), 1);
    let again = ap.issue_kill(&mut tier, &signer, overflow.clone(), at(3));
    assert_eq!(again.status, KillPropagationStatus::LocalOnlyOutboxFull);
    assert_eq!(ap.overflow_len(), 1);

    // The fallible form reports it, and holds the kill too.
    let second = principal(MAX_PENDING_OUTBOX.checked_add(1).unwrap());
    assert_eq!(
        ap.try_issue_kill(&mut tier, &signer, second.clone(), at(4))
            .unwrap_err(),
        GlobalTierError::OutboxFull
    );
    assert!(ap.is_listed(&second));
    assert_eq!(ap.overflow_len(), 2);

    ap.set_global_connectivity(true);
    let reconciled = ap
        .reconcile_with_global(&mut tier, &signer, at(10))
        .unwrap();
    assert_eq!(reconciled, MAX_PENDING_OUTBOX.checked_add(2).unwrap());
    assert_eq!(ap.pending_outbox_len(), 0);
    assert_eq!(ap.overflow_len(), 0);

    assert_eq!(
        eu.sync_from_global(&tier, at(11)).unwrap(),
        MAX_PENDING_OUTBOX.checked_add(2).unwrap()
    );
    assert!(eu.is_listed(&overflow));
    assert!(eu.is_listed(&second));
    assert!(eu.is_listed(&principal(0)));
}

// ------------------------------------------------- partition declarations

#[test]
fn one_key_registered_under_two_names_is_one_signer() {
    let mut ctrl = PartitionModeController::new();
    let shared = key();
    let alice = person("person_alice");
    let alias = person("person_alice_alias");
    ctrl.register_operator(alice.clone(), shared.public_key().clone());
    ctrl.register_operator(alias.clone(), shared.public_key().clone());
    let decl = declaration();

    // The audit's case: one signature presented under both names.
    let signature = sign_partition_declaration(alice.clone(), &shared, &decl).unwrap();
    let relabelled = PartitionSignature {
        person: alias.clone(),
        signature: signature.signature.clone(),
    };
    assert_eq!(
        ctrl.activate_partition_mode(decl.clone(), &[signature.clone(), relabelled], T0),
        Err(PartitionModeError::InvalidSignature)
    );

    // The same key signing once for each name is still one key.
    let for_alias = sign_partition_declaration(alias, &shared, &decl).unwrap();
    assert_eq!(
        ctrl.activate_partition_mode(decl.clone(), &[signature, for_alias], T0),
        Err(PartitionModeError::InsufficientDistinctSigners { verified: 1 })
    );
    assert!(!ctrl.is_in_partition_mode("cluster-ap", T0));
}

#[test]
fn the_declaration_transcript_names_the_signer() {
    let decl = declaration();
    assert_ne!(
        decl.signing_transcript(&person("person_alice")),
        decl.signing_transcript(&person("person_bob"))
    );
}

// ---------------------------------------------------------------- CCA-022

#[test]
fn a_review_dated_inside_the_mode_or_in_the_future_is_refused() {
    let mut desk = Desk::declared();
    let ended = declaration().expires_at;

    // The audit's case: a review signed while the mode is still open.
    let inside = before(ended);
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        inside,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        ended,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, ended),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        ended,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        inside,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, ended),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );

    // Dated after the time it is recorded.
    let later = ended.plus(Duration::from_secs(60));
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        later,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        ended,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, ended),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );
    assert!(!desk.ctrl.review_records()[0].is_review_complete());

    // Dated the instant the mode ended is after it ended.
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        ended,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        ended,
        REPORT,
    );
    let rec = desk
        .ctrl
        .record_post_use_review(INCIDENT, &ic, &sec, ended)
        .unwrap();
    assert!(rec.is_review_complete());
    assert_eq!(rec.reconciliation_report, Some(REPORT));
}

#[test]
fn a_reviewer_must_hold_the_role_they_sign_in() {
    let mut desk = Desk::declared();
    let when = at(4_000);

    // Security signing as incident commander.
    let ic = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::IncidentCommander,
        when,
        REPORT,
    );
    let sec = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::SecurityReviewer,
        when,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::ReviewRoleNotGranted)
    );

    // A registered operator with no role.
    let carol = (person("person_carol"), key());
    desk.ctrl
        .register_operator(carol.0.clone(), carol.1.public_key().clone());
    let ic = review(
        &carol.0,
        &carol.1,
        ReviewRole::IncidentCommander,
        when,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        when,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::ReviewRoleNotGranted)
    );

    // A role is granted only to a registered operator.
    assert_eq!(
        desk.ctrl
            .grant_review_role(&person("person_nobody"), ReviewRole::IncidentCommander),
        Err(PartitionModeError::UnknownOperator)
    );

    desk.ctrl
        .grant_review_role(&carol.0, ReviewRole::IncidentCommander)
        .unwrap();
    assert!(
        desk.ctrl
            .record_post_use_review(INCIDENT, &ic, &sec, when)
            .unwrap()
            .is_review_complete()
    );
}

#[test]
fn both_reviewers_must_cite_the_same_reconciliation_report() {
    let mut desk = Desk::declared();
    let when = at(4_000);
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        when,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        when,
        OTHER_REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::ReconciliationReportMismatch)
    );

    // The report is signed: changing it afterwards breaks the signature.
    let mut swapped = sec.clone();
    swapped.reconciliation_report = REPORT;
    assert_eq!(
        desk.ctrl
            .record_post_use_review(INCIDENT, &ic, &swapped, when),
        Err(PartitionModeError::InvalidSignature)
    );
    assert!(!desk.ctrl.review_records()[0].is_review_complete());
}

#[test]
fn a_reviewer_who_shares_a_key_with_a_declarer_or_the_other_reviewer_is_refused() {
    let mut desk = Desk::declared();
    let when = at(4_000);

    // A second name for a declarer's key.
    let alice_again = person("person_alice_again");
    desk.ctrl
        .register_operator(alice_again.clone(), desk.alice.1.public_key().clone());
    desk.ctrl
        .grant_review_role(&alice_again, ReviewRole::IncidentCommander)
        .unwrap();
    let ic = review(
        &alice_again,
        &desk.alice.1,
        ReviewRole::IncidentCommander,
        when,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        when,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::SelfReviewDisallowed)
    );

    // The declarer's key moved to another name after activation.
    desk.ctrl
        .register_operator(desk.alice.0.clone(), key().public_key().clone());
    desk.ctrl
        .register_operator(alice_again.clone(), desk.alice.1.public_key().clone());
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::SelfReviewDisallowed)
    );

    // Both reviewers on one key.
    let sec_on_ic_key = person("person_security_2");
    desk.ctrl
        .register_operator(sec_on_ic_key.clone(), desk.ic.1.public_key().clone());
    desk.ctrl
        .grant_review_role(&sec_on_ic_key, ReviewRole::SecurityReviewer)
        .unwrap();
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        when,
        REPORT,
    );
    let sec = review(
        &sec_on_ic_key,
        &desk.ic.1,
        ReviewRole::SecurityReviewer,
        when,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::SelfReviewDisallowed)
    );
    assert!(!desk.ctrl.review_records()[0].is_review_complete());
}

#[test]
fn ended_unreviewed_uses_are_listed_and_do_not_block_a_renewal() {
    let mut desk = Desk::declared();
    let ended = declaration().expires_at;
    assert!(desk.ctrl.outstanding_reviews(T0).is_empty());
    assert!(desk.ctrl.outstanding_reviews(before(ended)).is_empty());
    let outstanding = desk.ctrl.outstanding_reviews(ended);
    assert_eq!(outstanding.len(), 1);
    assert_eq!(outstanding[0].incident_id, INCIDENT);

    // The partition goes on: two people renew it before anyone can review.
    let renewal = PartitionDeclaration {
        incident_id: "INC-2026-301".to_owned(),
        declared_at: ended,
        expires_at: ended.plus(Duration::from_secs(3_600)),
        ..declaration()
    };
    let signatures = [
        sign_partition_declaration(desk.alice.0.clone(), &desk.alice.1, &renewal).unwrap(),
        sign_partition_declaration(desk.bob.0.clone(), &desk.bob.1, &renewal).unwrap(),
    ];
    desk.ctrl
        .activate_partition_mode(renewal, &signatures, ended)
        .unwrap();
    assert!(desk.ctrl.is_in_partition_mode("cluster-ap", ended));
    assert_eq!(desk.ctrl.outstanding_reviews(ended).len(), 1);

    let when = ended.plus(Duration::from_secs(60));
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        when,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        when,
        REPORT,
    );
    desk.ctrl
        .record_post_use_review(INCIDENT, &ic, &sec, when)
        .unwrap();
    assert!(desk.ctrl.outstanding_reviews(when).is_empty());
}
