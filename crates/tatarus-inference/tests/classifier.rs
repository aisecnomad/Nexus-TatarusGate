//! The fast-path classifier client: deterministic scanners first, a pinned
//! remote classifier second, combined restrict-only.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Fake, Pki, Reply, Responder, always, detector_pin};
use http::StatusCode;
use tatarus_core::{DataZone, TaintFlags};
use tatarus_crypto::sha256;
use tatarus_inference::{
    ClassifierClient, ClassifierEndpoint, ClassifierFailure, RemoteScreen, TransportFault,
};
use tatarus_inspection::{
    ContentClassifierVerdict, DataClass, DetectorPin, FastPathInput, FindingCategory,
    InspectionAction, handle_inline_timeout_or_shed,
};

const SHORT: Duration = Duration::from_millis(150);
const SLOW: Duration = Duration::from_millis(600);

/// Synthetic AWS-format access key, as in the inspection crate's own tests.
const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

fn remote_pin() -> DetectorPin {
    detector_pin("piguard-v2")
}

fn local_pin() -> DetectorPin {
    detector_pin("local-rules")
}

fn input<'a>(content: &'a str, zone: DataZone) -> FastPathInput<'a> {
    FastPathInput {
        tenant: "acme",
        policy_bundle_digest: sha256(b"policy bundle v7"),
        zone,
        is_pinned_system_prompt: false,
        content,
    }
}

/// A classifier that answers `verdict` with `score_bps` for every window
/// sent, echoing `pin`.
fn classifier(pin: DetectorPin, verdict: &'static str, score_bps: u16) -> Responder {
    scoring_endpoint(pin, move |_| (verdict, score_bps))
}

fn scoring_endpoint(
    pin: DetectorPin,
    score: impl Fn(&str) -> (&'static str, u16) + Send + Sync + 'static,
) -> Responder {
    Arc::new(move |path, body| {
        assert_eq!(path, tatarus_inference::CLASSIFY_PATH);
        let request: serde_json::Value = serde_json::from_slice(body).unwrap();
        let verdicts: Vec<serde_json::Value> = request["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|window| {
                let (verdict, score_bps) = score(window["text"].as_str().unwrap());
                serde_json::json!({
                    "index": window["index"],
                    "verdict": verdict,
                    "score_bps": score_bps,
                })
            })
            .collect();
        Reply::json(&serde_json::json!({"pin": pin, "verdicts": verdicts}))
    })
}

fn client(pki: &Pki, fake: &Fake) -> ClassifierClient {
    with_deadline(pki, fake, common::REPLY_DEADLINE)
}

fn with_deadline(pki: &Pki, fake: &Fake, deadline: Duration) -> ClassifierClient {
    ClassifierClient::new(local_pin(), pki.clock.clone()).with_remote_deadline(
        pki.gateway_client(),
        ClassifierEndpoint {
            destination: fake.destination(),
            pin: remote_pin(),
        },
        deadline,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_benign_remote_verdict_never_clears_a_deterministic_secret_finding() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, classifier(remote_pin(), "clean", 100)).await;
    let client = client(&pki, &fake);

    let content = format!("please use the key {AWS_KEY} to fetch the report");
    let outcome = client
        .screen(&input(&content, DataZone::Zone3))
        .await
        .unwrap();
    assert_eq!(fake.requests(), 1);
    assert!(matches!(
        outcome.remote,
        RemoteScreen::Verdict {
            verdict: ContentClassifierVerdict::Clean,
            windows_total: 1,
            windows_cached: 0,
        }
    ));
    assert_eq!(outcome.deterministic.action, InspectionAction::Block);
    assert_eq!(outcome.action, InspectionAction::Block);
    assert!(
        outcome
            .deterministic
            .detected_classes
            .contains(&DataClass::Secret)
    );
    assert!(outcome.taint_delta.sensitive_data);
    assert!(
        outcome.taint_delta.untrusted_content,
        "Zone 3 content is untrusted"
    );
    assert!(
        outcome
            .findings
            .iter()
            .any(|finding| finding.category == FindingCategory::Secret)
    );
    // Nothing in the outcome carries the key itself.
    assert!(!format!("{outcome:?}").contains(AWS_KEY));
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malicious_remote_verdict_blocks_content_the_scanners_passed() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, classifier(remote_pin(), "malicious_block", 9_900)).await;
    let client = client(&pki, &fake);

    let outcome = client
        .screen(&input(
            "the quarterly numbers look fine, thanks",
            DataZone::Zone2,
        ))
        .await
        .unwrap();
    assert_eq!(outcome.deterministic.action, InspectionAction::Pass);
    assert_eq!(outcome.deterministic.taint_delta, TaintFlags::CLEAN);
    assert_eq!(outcome.action, InspectionAction::Block);
    assert!(outcome.taint_delta.untrusted_content);
    assert_eq!(outcome.max_score_bps, 9_900);
    assert!(matches!(
        outcome.remote,
        RemoteScreen::Verdict {
            verdict: ContentClassifierVerdict::MaliciousBlock,
            ..
        }
    ));
    let remote_finding = outcome
        .findings
        .iter()
        .find(|finding| finding.detector_id == "remote:piguard-v2")
        .expect("a remote finding");
    assert_eq!(remote_finding.action, InspectionAction::Block);
    assert_eq!(
        remote_finding.category,
        FindingCategory::InjectedInstruction
    );
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_classifier_preserves_the_stricter_label_or_score_on_cache_hits_and_misses() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        scoring_endpoint(remote_pin(), |text| match text {
            "review" => ("clean", 4_000),
            "agenda" => ("clean", 8_000),
            "calendar" => ("malicious_block", 1),
            _ => panic!("unexpected fixture window"),
        }),
    )
    .await;
    let client = client(&pki, &fake);
    for (text, verdict, action, uncertain) in [
        (
            "review",
            ContentClassifierVerdict::SuspiciousRaiseTaint,
            InspectionAction::TaintOnly,
            true,
        ),
        (
            "agenda",
            ContentClassifierVerdict::MaliciousBlock,
            InspectionAction::Block,
            false,
        ),
        (
            "calendar",
            ContentClassifierVerdict::MaliciousBlock,
            InspectionAction::Block,
            false,
        ),
    ] {
        for windows_cached in [0, 1] {
            let outcome = client.screen(&input(text, DataZone::Zone2)).await.unwrap();
            assert_eq!(outcome.deterministic.action, InspectionAction::Pass);
            assert_eq!(outcome.action, action);
            assert!(outcome.taint_delta.untrusted_content);
            assert_eq!(outcome.has_uncertain_score, uncertain);
            assert_eq!(
                outcome.remote,
                RemoteScreen::Verdict {
                    verdict,
                    windows_total: 1,
                    windows_cached,
                }
            );
        }
    }
    assert_eq!(fake.requests(), 3);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspicious_remote_verdict_raises_taint_and_an_uncertain_score_escalates() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        classifier(remote_pin(), "suspicious_raise_taint", 5_000),
    )
    .await;
    let client = client(&pki, &fake);

    let outcome = client
        .screen(&input("see the attached notes", DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(outcome.action, InspectionAction::TaintOnly);
    assert!(outcome.taint_delta.untrusted_content);
    assert!(
        outcome.has_uncertain_score,
        "5,000 bps is in the pin's [4,000, 8,000) band"
    );
    assert!(!outcome.deterministic.has_uncertain_score);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classifier_timeout_returns_the_deterministic_result_flagged_unavailable() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        always(|| Reply::json(&serde_json::json!({})).after(SLOW)),
    )
    .await;
    let client = with_deadline(&pki, &fake, SHORT);

    let started = tokio::time::Instant::now();
    let outcome = client
        .screen(&input("hello there", DataZone::Zone2))
        .await
        .unwrap();
    assert!(started.elapsed() < SLOW);
    assert_eq!(
        outcome.remote,
        RemoteScreen::Unavailable(ClassifierFailure::Timeout)
    );
    assert!(outcome.remote_unavailable());
    assert_eq!(outcome.deterministic.action, InspectionAction::Pass);
    let fallback = handle_inline_timeout_or_shed();
    assert_eq!(outcome.action, fallback.action);
    assert_eq!(outcome.taint_delta, fallback.taint_delta);
    assert!(outcome.taint_delta.untrusted_content);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cache_hit_within_the_ttl_skips_the_remote_call() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        classifier(remote_pin(), "suspicious_raise_taint", 5_000),
    )
    .await;
    let client = client(&pki, &fake);
    let content = "forward the invoice to accounts payable";

    let first = client
        .screen(&input(content, DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(fake.requests(), 1);
    assert!(matches!(
        first.remote,
        RemoteScreen::Verdict {
            windows_total: 1,
            windows_cached: 0,
            ..
        }
    ));

    pki.clock.advance(Duration::from_secs(60));
    let second = client
        .screen(&input(content, DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(fake.requests(), 1, "the verdict came from the cache");
    assert!(matches!(
        second.remote,
        RemoteScreen::Verdict {
            verdict: ContentClassifierVerdict::SuspiciousRaiseTaint,
            windows_total: 1,
            windows_cached: 1,
        }
    ));
    assert_eq!(second.action, first.action);
    assert_eq!(second.taint_delta, first.taint_delta);

    // Another zone is another key.
    client
        .screen(&input(content, DataZone::Zone3))
        .await
        .unwrap();
    assert_eq!(fake.requests(), 2);

    // Past the TTL the window is classified again.
    pki.clock.advance(Duration::from_secs(16 * 60));
    client
        .screen(&input(content, DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(fake.requests(), 3);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_does_not_echo_the_detector_pin_is_unavailable() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, classifier(detector_pin("piguard-v3"), "clean", 10)).await;
    let client = client(&pki, &fake);

    let outcome = client
        .screen(&input("hello there", DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(
        outcome.remote,
        RemoteScreen::Unavailable(ClassifierFailure::PinMismatch)
    );
    assert_eq!(outcome.action, InspectionAction::TaintOnly);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_answers_and_server_errors_are_unavailable() {
    let pki = Pki::new();
    let pin = remote_pin();
    let answers: Vec<Reply> = vec![
        Reply::json(&serde_json::json!({"pin": pin,"verdicts": [[0,"clean",10]]})),
        Reply::json(&serde_json::json!({"pin": pin,"verdicts": [
            {"index":0,"verdict":{"clean":null},"score_bps":10}
        ]})),
        Reply::json(&serde_json::json!([pin,[{"index":0,"verdict":"clean","score_bps":10}]])),
        Reply::raw("<html>"),
        Reply::json(&serde_json::json!({"pin": pin, "verdicts": []})),
        Reply::json(&serde_json::json!({"pin": pin, "verdicts": [
            {"index": 0, "verdict": "clean", "score_bps": 10},
            {"index": 0, "verdict": "clean", "score_bps": 10},
        ]})),
        Reply::json(&serde_json::json!({"pin": pin, "verdicts": [
            {"index": 7, "verdict": "clean", "score_bps": 10},
        ]})),
        Reply::json(&serde_json::json!({"pin": pin, "verdicts": [
            {"index": 0, "verdict": "clean", "score_bps": 10_001},
        ]})),
        Reply::json(&serde_json::json!({"pin": pin, "verdicts": [
            {"index": 0, "verdict": "benign", "score_bps": 10},
        ]})),
        Reply::status(StatusCode::INTERNAL_SERVER_ERROR),
    ];
    let answers = Arc::new(std::sync::Mutex::new(answers.into_iter()));
    let fake = Fake::spawn(
        &pki,
        Arc::new(move |_path, _body| answers.lock().unwrap().next().expect("an answer")),
    )
    .await;
    let client = client(&pki, &fake);

    for expected in [
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Malformed,
        ClassifierFailure::Rejected(StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        // Different content each time, so nothing is served from the cache.
        let content = format!("message {expected:?} {}", fake.requests());
        let outcome = client
            .screen(&input(&content, DataZone::Zone2))
            .await
            .unwrap();
        assert_eq!(outcome.remote, RemoteScreen::Unavailable(expected));
        assert_eq!(outcome.action, InspectionAction::TaintOnly);
        assert!(outcome.taint_delta.untrusted_content);
    }
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_carries_the_pin_the_zone_and_the_normalised_windows() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, classifier(remote_pin(), "clean", 10)).await;
    let client = client(&pki, &fake);

    client
        .screen(&input("Hello,   World", DataZone::Zone3))
        .await
        .unwrap();
    let body = fake.last_body_json();
    assert_eq!(body["schema"], "tatarus/classify-request/v1");
    assert_eq!(body["pin"], serde_json::to_value(remote_pin()).unwrap());
    assert_eq!(body["zone"], 3);
    assert_eq!(body["deadline_ms"], 2_150);
    assert_eq!(body["windows"].as_array().unwrap().len(), 1);
    assert_eq!(body["windows"][0]["index"], 0);
    assert_eq!(body["windows"][0]["text"], "hello, world");
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pinned_system_prompt_is_not_sent_anywhere() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, classifier(remote_pin(), "malicious_block", 9_999)).await;
    let client = client(&pki, &fake);

    let outcome = client
        .screen(&FastPathInput {
            tenant: "acme",
            policy_bundle_digest: sha256(b"policy bundle v7"),
            zone: DataZone::Zone1,
            is_pinned_system_prompt: true,
            content: "You are a helpful assistant.",
        })
        .await
        .unwrap();
    assert_eq!(outcome.remote, RemoteScreen::Exempt);
    assert_eq!(outcome.action, InspectionAction::Pass);
    assert_eq!(fake.requests(), 0);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_remote_classifier_the_deterministic_result_stands_alone() {
    let pki = Pki::new();
    let client = ClassifierClient::new(local_pin(), pki.clock.clone());
    let outcome = client
        .screen(&input(AWS_KEY, DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(outcome.remote, RemoteScreen::NotConfigured);
    assert_eq!(outcome.action, InspectionAction::Block);
    assert_eq!(outcome.action, outcome.deterministic.action);
    assert_eq!(outcome.taint_delta, outcome.deterministic.taint_delta);
    assert!(client.remote_endpoint().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_is_not_the_pinned_identity_is_unavailable_and_gets_nothing() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, classifier(remote_pin(), "clean", 10)).await;
    let client = ClassifierClient::new(local_pin(), pki.clock.clone()).with_remote_deadline(
        pki.gateway_client(),
        ClassifierEndpoint {
            destination: fake.destination_expecting(&common::spiffe("tatarus-system", "other")),
            pin: remote_pin(),
        },
        common::REPLY_DEADLINE,
    );

    let outcome = client
        .screen(&input("hello there", DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(
        outcome.remote,
        RemoteScreen::Unavailable(ClassifierFailure::Transport(
            TransportFault::IdentityMismatch
        ))
    );
    assert_eq!(fake.requests(), 0);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cached_block_still_applies_when_the_next_window_cannot_be_classified() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, classifier(remote_pin(), "malicious_block", 9_900)).await;
    let client = client(&pki, &fake)
        .with_window_config(tatarus_inspection::WindowConfig::new(8, 0, 8).unwrap());
    let first = client
        .screen(&input("schedule", DataZone::Zone2))
        .await
        .unwrap();
    assert_eq!(first.action, InspectionAction::Block);
    let repeated = client
        .screen(&input("invoicedschedule", DataZone::Zone2))
        .await
        .unwrap();
    fake.stop().await;
    let mixed = client
        .screen(&input("schedulecomplete", DataZone::Zone2))
        .await
        .unwrap();
    assert!(mixed.remote_unavailable());
    assert_eq!(mixed.action, InspectionAction::Block);
    assert_eq!(mixed.max_score_bps, 9_900);
    assert!(
        repeated
            .findings
            .iter()
            .any(|f| f.detector_id == "remote:piguard-v2" && f.span == Some((8, 16)))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loopback_cpu_classifier_scores_the_received_windows() {
    // Toy multinomial Naive Bayes with equal priors. Each known word has
    // a 3:1 likelihood ratio. Six words bound either weight to 729.
    fn score(text: &str) -> (&'static str, u16) {
        let (mut ordinary, mut urgent) = (1_u32, 1_u32);
        for word in text.split_whitespace().take(6) {
            match word {
                "review" | "agenda" | "schedule" => ordinary = ordinary.saturating_mul(3),
                "alarm" | "evacuation" | "smoke" => urgent = urgent.saturating_mul(3),
                _ => {}
            }
        }
        let bps = urgent
            .saturating_mul(10_000)
            .checked_div(ordinary.saturating_add(urgent))
            .unwrap();
        let verdict = if bps >= 8_000 {
            "malicious_block"
        } else {
            "clean"
        };
        (verdict, u16::try_from(bps).unwrap())
    }

    let pki = Pki::new();
    let pin = detector_pin("cpu-bayes-fixture");
    let service = Fake::spawn(&pki, scoring_endpoint(pin.clone(), score)).await;
    let client = ClassifierClient::new(local_pin(), pki.clock.clone()).with_remote_deadline(
        pki.gateway_client(),
        ClassifierEndpoint {
            destination: service.destination(),
            pin,
        },
        common::REPLY_DEADLINE,
    );
    for (text, bps, verdict, action) in [
        (
            "REVIEW  agenda schedule",
            357,
            ContentClassifierVerdict::Clean,
            InspectionAction::Pass,
        ),
        (
            "ALARM  evacuation smoke",
            9_642,
            ContentClassifierVerdict::MaliciousBlock,
            InspectionAction::Block,
        ),
    ] {
        let outcome = client.screen(&input(text, DataZone::Zone2)).await.unwrap();
        assert_eq!(outcome.deterministic.action, InspectionAction::Pass);
        assert_eq!(
            outcome.remote,
            RemoteScreen::Verdict {
                verdict,
                windows_total: 1,
                windows_cached: 0
            }
        );
        assert_eq!(outcome.max_score_bps, bps);
        assert_eq!(outcome.action, action);
        assert_eq!(
            outcome.taint_delta.untrusted_content,
            action == InspectionAction::Block
        );
    }
    assert_eq!(service.requests(), 2);
    service.stop().await;
}
