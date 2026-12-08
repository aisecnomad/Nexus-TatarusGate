//! Regression tests for the `swarm-audit-6975c446` findings on
//! `tatarus-revocation-global`: the post-use review (`CCA-022`), the kill
//! drill (`CCA-023`), region names (`CCA-024`), kills issued with the outbox
//! full (`CCA-052`), and one key signing a partition declaration under two
//! names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tatarus_core::{PersonId, Sha256Digest, Subject, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    ClusterRevocationNode, CrossClusterKillDrill, DRILL_STALENESS_LIMIT, Freshness,
    GlobalRevocationTier, GlobalTierError, KillDrillError, KillDrillSample, KillPropagationStatus,
    MAX_DRILL_SAMPLES, MAX_PENDING_OUTBOX, MAX_REGION_NAME_LEN, MonotonicClock,
    NOT_APPLIED_LATENCY_MS, PartitionDeclaration, PartitionModeController, PartitionModeError,
    PartitionReviewSignature, PartitionSignature, ReviewRole, RevocationTarget,
    normalize_region_name, sign_partition_declaration, sign_post_use_review,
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

    /// Alice's and Bob's signatures over `decl`.
    fn signed(&self, decl: &PartitionDeclaration) -> [PartitionSignature; 2] {
        [
            sign_partition_declaration(self.alice.0.clone(), &self.alice.1, decl).unwrap(),
            sign_partition_declaration(self.bob.0.clone(), &self.bob.1, decl).unwrap(),
        ]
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
    assert_eq!(fresh.largest_gap, None);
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
fn the_drill_keeps_at_most_max_drill_samples_and_never_drops_a_failure_for_room() {
    // A kill never applied and a slow one, then a flood of good samples.
    let mut drill = CrossClusterKillDrill::new();
    drill
        .record_sample(KillDrillSample::not_applied(T0), T0)
        .unwrap();
    drill.record_sample(sample(at(1), 9_000), at(1)).unwrap();
    let mut now = at(1);
    for i in 0..MAX_DRILL_SAMPLES {
        now = at(u64::try_from(i).unwrap().checked_add(2).unwrap());
        drill.record_sample(sample(now, 100), now).unwrap();
    }
    let report = drill.rolling_report(now).unwrap();
    assert_eq!(report.sample_count, MAX_DRILL_SAMPLES);
    assert_eq!(report.not_applied_count, 1);
    assert_eq!(report.max_ms, NOT_APPLIED_LATENCY_MS);
    assert!(!report.passes_five_second_target);
    // The two oldest good samples (at 2 s and 3 s) made the room.
    assert_eq!(report.largest_gap, Some(Duration::from_secs(3)));
}

#[test]
fn a_drill_of_failures_only_drops_the_oldest_past_the_bound() {
    let mut drill = CrossClusterKillDrill::new();
    drill.record_sample(sample(T0, 9_001), T0).unwrap();
    let mut now = T0;
    for i in 0..MAX_DRILL_SAMPLES {
        now = at(u64::try_from(i).unwrap().checked_add(1).unwrap());
        drill.record_sample(sample(now, 9_000), now).unwrap();
    }
    let report = drill.rolling_report(now).unwrap();
    assert_eq!(report.sample_count, MAX_DRILL_SAMPLES);
    assert_eq!(report.max_ms, 9_000);
}

#[test]
fn the_report_shows_the_largest_gap_between_drills() {
    let mut drill = CrossClusterKillDrill::new();
    for seconds in [0, 60, 300, 360] {
        drill
            .record_sample(sample(at(seconds), 400), at(seconds))
            .unwrap();
    }
    let report = drill.rolling_report(at(360)).unwrap();
    assert_eq!(report.largest_gap, Some(Duration::from_secs(240)));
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
    // A declaration that has expired cannot be ended: it already has.
    assert_eq!(
        desk.ctrl.end_partition_mode("cluster-ap", ended),
        Err(PartitionModeError::NotInPartitionMode)
    );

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

    // The first use cannot be reviewed while the renewal is in force, even
    // though its own declaration has expired.
    let during = ended.plus(Duration::from_secs(60));
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        during,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        during,
        REPORT,
    );
    assert_eq!(
        desk.ctrl
            .record_post_use_review(INCIDENT, &ic, &sec, during),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );
    // Nor recorded during it, whenever it was signed.
    let contact = ended.plus(Duration::from_secs(600));
    assert_eq!(
        desk.ctrl.record_post_use_review(
            INCIDENT,
            &review(
                &desk.ic.0,
                &desk.ic.1,
                ReviewRole::IncidentCommander,
                ended,
                REPORT
            ),
            &review(
                &desk.sec.0,
                &desk.sec.1,
                ReviewRole::SecurityReviewer,
                ended,
                REPORT
            ),
            before(contact)
        ),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );

    // Contact returns: the renewal ends, and both uses can be reviewed.
    desk.ctrl.end_partition_mode("cluster-ap", contact).unwrap();
    let outstanding = desk.ctrl.outstanding_reviews(contact);
    assert_eq!(outstanding.len(), 2);
    let when = contact.plus(Duration::from_secs(60));
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );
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
    let outstanding = desk.ctrl.outstanding_reviews(when);
    assert_eq!(outstanding.len(), 1);
    assert_eq!(outstanding[0].incident_id, "INC-2026-301");
}

#[test]
fn a_use_ended_when_contact_returned_is_reviewed_from_that_end() {
    let mut desk = Desk::declared();
    let contact = at(600);
    desk.ctrl.end_partition_mode("cluster-ap", contact).unwrap();
    assert_eq!(desk.ctrl.outstanding_reviews(contact).len(), 1);

    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        before(contact),
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        contact,
        REPORT,
    );
    assert_eq!(
        desk.ctrl
            .record_post_use_review(INCIDENT, &ic, &sec, contact),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );
    // Signed long before the declared expiry, once the mode has ended.
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        contact,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.end_partition_mode("cluster-ap", contact),
        Err(PartitionModeError::NotInPartitionMode)
    );

    // The next cut waits for the review of this use, which can be recorded
    // as soon as the mode has ended.
    let next = PartitionDeclaration {
        incident_id: "INC-2026-302".to_owned(),
        declared_at: at(900),
        expires_at: at(4_500),
        ..declaration()
    };
    let signatures = [
        sign_partition_declaration(desk.alice.0.clone(), &desk.alice.1, &next).unwrap(),
        sign_partition_declaration(desk.bob.0.clone(), &desk.bob.1, &next).unwrap(),
    ];
    assert_eq!(
        desk.ctrl
            .activate_partition_mode(next.clone(), &signatures, at(900)),
        Err(PartitionModeError::PriorReviewOutstanding)
    );
    assert!(
        desk.ctrl
            .record_post_use_review(INCIDENT, &ic, &sec, at(900))
            .unwrap()
            .is_review_complete()
    );
    desk.ctrl
        .activate_partition_mode(next, &signatures, at(900))
        .unwrap();
    assert_eq!(
        desk.ctrl.end_partition_mode("cluster-eu", at(900)),
        Err(PartitionModeError::NotInPartitionMode)
    );
    desk.ctrl
        .end_partition_mode("cluster-ap", at(1_200))
        .unwrap();
    let outstanding = desk.ctrl.outstanding_reviews(at(1_200));
    assert_eq!(outstanding.len(), 1);
    assert_eq!(outstanding[0].incident_id, "INC-2026-302");
}

#[test]
fn a_new_use_waits_for_the_review_of_an_earlier_use_that_has_ended() {
    let mut desk = Desk::declared();
    let contact = at(600);
    desk.ctrl.end_partition_mode("cluster-ap", contact).unwrap();

    // The review's case: contact returned, the cluster is cut again, and the
    // first use has not been reviewed.
    let next = PartitionDeclaration {
        incident_id: "INC-2026-303".to_owned(),
        declared_at: at(700),
        expires_at: at(4_300),
        ..declaration()
    };
    let signatures = desk.signed(&next);
    assert_eq!(
        desk.ctrl
            .activate_partition_mode(next.clone(), &signatures, at(700)),
        Err(PartitionModeError::PriorReviewOutstanding)
    );
    assert!(!desk.ctrl.is_in_partition_mode("cluster-ap", at(700)));
    assert_eq!(desk.ctrl.review_records().len(), 1);
    assert_eq!(desk.ctrl.outstanding_reviews(at(700)).len(), 1);

    // Another cluster is not held back by this cluster's review.
    let elsewhere = PartitionDeclaration {
        incident_id: "INC-2026-304".to_owned(),
        cluster_id: "cluster-eu".to_owned(),
        ..next.clone()
    };
    let elsewhere_signatures = desk.signed(&elsewhere);
    desk.ctrl
        .activate_partition_mode(elsewhere, &elsewhere_signatures, at(700))
        .unwrap();

    // Once the first use is reviewed, the same declaration is accepted.
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        contact,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        contact,
        REPORT,
    );
    desk.ctrl
        .record_post_use_review(INCIDENT, &ic, &sec, at(700))
        .unwrap();
    desk.ctrl
        .activate_partition_mode(next, &signatures, at(700))
        .unwrap();
    assert!(desk.ctrl.is_in_partition_mode("cluster-ap", at(700)));
}

#[test]
fn renewals_continue_a_use_and_a_declaration_after_it_ended_waits_for_its_review() {
    let mut desk = Desk::declared();
    let first_end = declaration().expires_at;

    // A declaration dated one millisecond after the first use expired starts
    // a new use, so it waits for the first use's review.
    let late_start = first_end.plus(Duration::from_millis(1));
    let late = PartitionDeclaration {
        incident_id: "INC-2026-305".to_owned(),
        declared_at: late_start,
        expires_at: at(7_200),
        ..declaration()
    };
    let signatures = desk.signed(&late);
    assert_eq!(
        desk.ctrl
            .activate_partition_mode(late, &signatures, late_start),
        Err(PartitionModeError::PriorReviewOutstanding)
    );

    // Renewals signed while the mode is in force continue it, however many
    // there are, although none of the earlier uses can be reviewed yet.
    let second = PartitionDeclaration {
        incident_id: "INC-2026-306".to_owned(),
        declared_at: at(3_000),
        expires_at: at(7_200),
        ..declaration()
    };
    let signatures = desk.signed(&second);
    desk.ctrl
        .activate_partition_mode(second, &signatures, at(3_605))
        .unwrap();
    // A review signed in the gap before the renewal was activated is not
    // recorded while the renewal is in force.
    let gap = at(3_602);
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        gap,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        gap,
        REPORT,
    );
    assert_eq!(
        desk.ctrl
            .record_post_use_review(INCIDENT, &ic, &sec, at(3_700)),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );
    let third = PartitionDeclaration {
        incident_id: "INC-2026-307".to_owned(),
        declared_at: at(7_000),
        expires_at: at(10_800),
        ..declaration()
    };
    let signatures = desk.signed(&third);
    desk.ctrl
        .activate_partition_mode(third, &signatures, at(7_205))
        .unwrap();
    assert!(desk.ctrl.is_in_partition_mode("cluster-ap", at(7_205)));

    // Contact returns: the next cut waits for all three reviews. The first
    // use's review is recorded now, and two remain.
    let contact = at(8_000);
    desk.ctrl.end_partition_mode("cluster-ap", contact).unwrap();
    assert_eq!(desk.ctrl.outstanding_reviews(contact).len(), 3);
    desk.ctrl
        .record_post_use_review(INCIDENT, &ic, &sec, contact)
        .unwrap();
    assert_eq!(desk.ctrl.outstanding_reviews(contact).len(), 2);
    let next = PartitionDeclaration {
        incident_id: "INC-2026-308".to_owned(),
        declared_at: at(8_100),
        expires_at: at(11_700),
        ..declaration()
    };
    let signatures = desk.signed(&next);
    assert_eq!(
        desk.ctrl
            .activate_partition_mode(next, &signatures, at(8_100)),
        Err(PartitionModeError::PriorReviewOutstanding)
    );
}

/// Both reviewers sign off `incident` at `reviewed_at`, citing [`REPORT`].
fn review_of(
    desk: &Desk,
    incident: &str,
    reviewed_at: UnixMillis,
) -> (PartitionReviewSignature, PartitionReviewSignature) {
    let sign = |who: &(PersonId, SigningKey), role: ReviewRole| {
        sign_post_use_review(
            who.0.clone(),
            role.as_str(),
            reviewed_at,
            REPORT,
            &who.1,
            incident,
        )
        .unwrap()
    };
    (
        sign(&desk.ic, ReviewRole::IncidentCommander),
        sign(&desk.sec, ReviewRole::SecurityReviewer),
    )
}

#[test]
fn a_declaration_dated_back_into_a_use_that_contact_ended_is_not_a_renewal() {
    // Contact returns ten minutes in. A new cut declared with a date inside
    // the use that contact ended, or at its end, renews nothing: it waits for
    // that use's review.
    let mut desk = Desk::declared();
    let contact = at(600);
    desk.ctrl.end_partition_mode("cluster-ap", contact).unwrap();
    for (incident, declared_at) in [("INC-2026-309", at(300)), ("INC-2026-310", contact)] {
        let backdated = PartitionDeclaration {
            incident_id: incident.to_owned(),
            declared_at,
            expires_at: at(3_900),
            ..declaration()
        };
        let signatures = desk.signed(&backdated);
        assert_eq!(
            desk.ctrl
                .activate_partition_mode(backdated, &signatures, at(700)),
            Err(PartitionModeError::PriorReviewOutstanding),
            "a declaration dated {declared_at:?} passed as a renewal"
        );
    }
    assert!(!desk.ctrl.is_in_partition_mode("cluster-ap", at(700)));

    // Only the latest use can be renewed. The first use expires during the
    // partition and is renewed; contact then ends the renewal. A cut dated
    // back into the first use does not renew it.
    let mut desk = Desk::declared();
    let renewal = PartitionDeclaration {
        incident_id: "INC-2026-311".to_owned(),
        declared_at: at(3_000),
        expires_at: at(7_200),
        ..declaration()
    };
    let signatures = desk.signed(&renewal);
    desk.ctrl
        .activate_partition_mode(renewal, &signatures, at(3_605))
        .unwrap();
    let contact = at(4_000);
    desk.ctrl.end_partition_mode("cluster-ap", contact).unwrap();
    let backdated = PartitionDeclaration {
        incident_id: "INC-2026-312".to_owned(),
        declared_at: at(3_500),
        expires_at: at(7_000),
        ..declaration()
    };
    let signatures = desk.signed(&backdated);
    assert_eq!(
        desk.ctrl
            .activate_partition_mode(backdated.clone(), &signatures, at(4_100)),
        Err(PartitionModeError::PriorReviewOutstanding)
    );

    // Once both uses are reviewed, the same declaration is accepted.
    for incident in [INCIDENT, "INC-2026-311"] {
        let (ic, sec) = review_of(&desk, incident, at(4_050));
        desk.ctrl
            .record_post_use_review(incident, &ic, &sec, at(4_050))
            .unwrap();
    }
    desk.ctrl
        .activate_partition_mode(backdated, &signatures, at(4_100))
        .unwrap();
    assert!(desk.ctrl.is_in_partition_mode("cluster-ap", at(4_100)));
}

#[test]
fn partition_mode_cannot_end_before_it_was_activated() {
    // The review's case: declared at T0, activated ten minutes later, and
    // ended on a clock that reads earlier than the activation.
    let mut desk = Desk::new();
    let decl = declaration();
    let signatures = desk.signed(&decl);
    desk.ctrl
        .activate_partition_mode(decl, &signatures, at(600))
        .unwrap();
    assert_eq!(
        desk.ctrl.end_partition_mode("cluster-ap", at(60)),
        Err(PartitionModeError::EndBeforeActivation)
    );
    // Nothing was ended, so no review dated before the activation is taken.
    assert!(desk.ctrl.is_in_partition_mode("cluster-ap", at(600)));
    assert_eq!(desk.ctrl.review_records()[0].ended_at, None);
    assert!(desk.ctrl.outstanding_reviews(at(600)).is_empty());
    let early = at(120);
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        early,
        REPORT,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        early,
        REPORT,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, early),
        Err(PartitionModeError::ReviewNotAfterModeEnded)
    );

    // It can end at the instant it was activated.
    desk.ctrl.end_partition_mode("cluster-ap", at(600)).unwrap();
    assert_eq!(desk.ctrl.review_records()[0].mode_ended_at(), at(600));
}

#[test]
fn a_review_that_cites_no_reconciliation_report_is_refused() {
    let mut desk = Desk::declared();
    let when = at(4_000);
    let none = Sha256Digest::from_bytes([0; 32]);
    let ic = review(
        &desk.ic.0,
        &desk.ic.1,
        ReviewRole::IncidentCommander,
        when,
        none,
    );
    let sec = review(
        &desk.sec.0,
        &desk.sec.1,
        ReviewRole::SecurityReviewer,
        when,
        none,
    );
    assert_eq!(
        desk.ctrl.record_post_use_review(INCIDENT, &ic, &sec, when),
        Err(PartitionModeError::MissingReconciliationReport)
    );
    assert!(!desk.ctrl.review_records()[0].is_review_complete());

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
    assert!(
        desk.ctrl
            .record_post_use_review(INCIDENT, &ic, &sec, when)
            .unwrap()
            .is_review_complete()
    );
}

// ---------------------------------------------------------------- F109-3

fn five_regions(signer: &SigningKey) -> GlobalRevocationTier {
    GlobalRevocationTier::new(
        regions(&["r1", "r2", "r3", "r4", "r5"]),
        signer.public_key().clone(),
    )
    .unwrap()
}

#[test]
fn a_read_served_by_a_quorum_that_reaches_the_head_makes_a_cluster_current() {
    let signer = key();
    let mut tier = five_regions(&signer);
    let mut origin = ClusterRevocationNode::new("cluster-us");
    let killed = principal(1);
    let _ = origin.issue_kill(&mut tier, &signer, killed.clone(), T0);
    assert_eq!(tier.head_sequence(), 1);

    tier.simulate_region_loss("r4").unwrap();
    tier.simulate_region_loss("r5").unwrap();
    let read = tier.authoritative_read().unwrap();
    assert_eq!((read.healthy_regions, read.quorum), (3, 3));
    assert!(read.is_complete());

    let mut late = ClusterRevocationNode::new("late-joiner");
    assert_eq!(late.sync_from_global(&tier, at(1)).unwrap(), 1);
    assert!(late.is_listed(&killed));
    assert_eq!(late.last_global_sync(), Some(at(1)));
    assert_eq!(late.global_head(), 1);
    assert_eq!(late.global_freshness(at(1)), Freshness::Fresh);
}

#[test]
fn a_read_below_the_read_quorum_applies_its_kills_but_is_not_contact() {
    let signer = key();
    let mut tier = five_regions(&signer);
    let mut origin = ClusterRevocationNode::new("cluster-us");
    let killed = principal(2);
    let _ = origin.issue_kill(&mut tier, &signer, killed.clone(), T0);

    let mut current = ClusterRevocationNode::new("cluster-eu");
    current.sync_from_global(&tier, at(1)).unwrap();
    assert_eq!(current.last_global_sync(), Some(at(1)));

    for lost in ["r3", "r4", "r5"] {
        tier.simulate_region_loss(lost).unwrap();
    }
    let read = tier.authoritative_read().unwrap();
    assert_eq!((read.healthy_regions, read.quorum), (2, 3));
    assert!(!read.is_complete());

    // The audit's reproduction: a late joiner reads from too few regions.
    let mut late = ClusterRevocationNode::new("late-joiner");
    assert_eq!(late.sync_from_global(&tier, at(2)).unwrap(), 1);
    assert!(late.is_listed(&killed));
    assert_eq!(late.last_global_sync(), None);
    assert_eq!(late.global_freshness(at(2)), Freshness::Unverified);

    // A cluster that was current keeps its earlier sync and ages on.
    current.sync_from_global(&tier, at(10)).unwrap();
    assert_eq!(current.last_global_sync(), Some(at(1)));
    assert_eq!(current.global_freshness(at(10)), Freshness::Restricted);

    for lost in ["r1", "r2"] {
        tier.simulate_region_loss(lost).unwrap();
    }
    assert_eq!(
        late.sync_from_global(&tier, at(3)),
        Err(GlobalTierError::QuorumUnavailable)
    );
}

#[test]
fn a_read_is_complete_only_with_every_sequence_up_to_the_head() {
    let signer = key();
    let mut tier = five_regions(&signer);
    let mut origin = ClusterRevocationNode::new("cluster-us");
    for n in 0..3 {
        let _ = origin.issue_kill(&mut tier, &signer, principal(n), T0);
    }
    let full = tier.authoritative_read().unwrap();
    assert_eq!(full.head_sequence, 3);
    assert!(full.is_complete());

    let mut missing_middle = full.clone();
    missing_middle.entries.remove(1);
    assert!(!missing_middle.is_complete());

    let mut duplicated = full.clone();
    duplicated.entries[1] = duplicated.entries[2].clone();
    assert!(!duplicated.is_complete());

    let mut missing_last = full.clone();
    missing_last.entries.pop();
    assert!(!missing_last.is_complete());

    let mut short_of_head = full.clone();
    short_of_head.head_sequence = 4;
    assert!(!short_of_head.is_complete());

    let mut below_quorum = full;
    below_quorum.healthy_regions = below_quorum.quorum.checked_sub(1).unwrap();
    assert!(!below_quorum.is_complete());

    // An empty tier read by a quorum is complete.
    let empty = five_regions(&signer).authoritative_read().unwrap();
    assert_eq!(empty.head_sequence, 0);
    assert!(empty.is_complete());
}

// ---------------------------------------------------------------- sync age

/// A monotonic clock the test moves by hand.
#[derive(Clone)]
struct ManualClock {
    elapsed_ms: Arc<AtomicU64>,
}

impl ManualClock {
    fn new() -> Self {
        Self {
            elapsed_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn advance(&self, seconds: u64) {
        self.elapsed_ms
            .fetch_add(seconds.checked_mul(1_000).unwrap(), Ordering::SeqCst);
    }

    fn clock(&self) -> MonotonicClock {
        let this = self.clone();
        MonotonicClock::from_fn(move || {
            Duration::from_millis(this.elapsed_ms.load(Ordering::SeqCst))
        })
    }
}

/// The review's case: the host clock ran 600 s ahead at a full sync and was
/// then corrected. The cluster fails closed until real time passes the
/// skewed reading, and then reads its true age, not the 4 s the wall clock
/// alone would give.
#[test]
fn a_sync_on_a_clock_that_ran_ahead_does_not_make_the_cluster_read_younger() {
    let signer = key();
    let tier = five_regions(&signer);
    let monotonic = ManualClock::new();
    let mut node = ClusterRevocationNode::new("cluster-eu").with_monotonic_clock(monotonic.clock());
    node.sync_from_global(&tier, at(600)).unwrap();

    monotonic.advance(10);
    assert_eq!(node.global_freshness(at(10)), Freshness::Unverified);
    monotonic.advance(594);
    assert_eq!(
        node.global_freshness(at(604)),
        Freshness::SustainedPartition,
        "604 s after the sync, the cluster read as {:?}",
        node.global_freshness(at(604))
    );
    monotonic.advance(300);
    assert_eq!(node.global_freshness(at(904)), Freshness::Contained);
}

/// A wall clock held still does not keep a cut-off cluster fresh, and a new
/// full sync, live contact with the tier, restarts the age.
#[test]
fn a_wall_clock_held_still_does_not_keep_the_cluster_fresh() {
    let signer = key();
    let tier = five_regions(&signer);
    let monotonic = ManualClock::new();
    let mut node = ClusterRevocationNode::new("cluster-eu").with_monotonic_clock(monotonic.clock());
    node.sync_from_global(&tier, T0).unwrap();
    let held = at(1);
    for (elapsed, expected) in [
        (1, Freshness::Fresh),
        (2, Freshness::Warning),
        (3, Freshness::Restricted),
        (25, Freshness::SustainedPartition),
        (15 * 60, Freshness::Contained),
    ] {
        monotonic.advance(elapsed);
        assert_eq!(
            node.global_freshness(held),
            expected,
            "the wall clock held at +1 s, monotonic time moved on by {elapsed} s"
        );
    }

    node.sync_from_global(&tier, held).unwrap();
    assert_eq!(node.global_freshness(held), Freshness::Fresh);
}

/// The review's lockout: after a full sync on a clock that ran ahead, the
/// next full sync on the corrected clock makes the cluster current again,
/// rather than leaving it `Unverified` until real time passes the skewed
/// reading.
#[test]
fn a_full_sync_on_the_corrected_clock_ends_the_skew_lockout() {
    let signer = key();
    let tier = five_regions(&signer);
    let monotonic = ManualClock::new();
    let mut node = ClusterRevocationNode::new("cluster-eu").with_monotonic_clock(monotonic.clock());
    node.sync_from_global(&tier, at(600)).unwrap();
    monotonic.advance(10);
    assert_eq!(node.global_freshness(at(10)), Freshness::Unverified);

    node.sync_from_global(&tier, at(11)).unwrap();
    assert_eq!(node.last_global_sync(), Some(at(11)));
    monotonic.advance(1);
    assert_eq!(node.global_freshness(at(12)), Freshness::Fresh);
}

/// A wall clock stepped back after a full sync does not lock out a cluster
/// that keeps syncing, and the monotonic age still bounds the step.
#[test]
fn a_clock_stepped_back_after_a_sync_does_not_lock_out_a_cluster_that_keeps_syncing() {
    let signer = key();
    let tier = five_regions(&signer);
    let monotonic = ManualClock::new();
    let mut node = ClusterRevocationNode::new("cluster-eu").with_monotonic_clock(monotonic.clock());
    node.sync_from_global(&tier, at(300)).unwrap();
    monotonic.advance(1);
    // The clock is stepped back 200 s; syncs go on.
    node.sync_from_global(&tier, at(101)).unwrap();
    monotonic.advance(1);
    assert_eq!(node.global_freshness(at(102)), Freshness::Fresh);

    // Then the link is cut: the monotonic time since the last full sync,
    // not the wall clock, ages the cluster.
    monotonic.advance(15 * 60);
    assert_eq!(node.global_freshness(at(103)), Freshness::Contained);
}
