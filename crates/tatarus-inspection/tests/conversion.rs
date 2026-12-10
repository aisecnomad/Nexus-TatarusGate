//! Source binding, domain, timeout and scanner regressions for converted media.

#![allow(clippy::unwrap_used, clippy::panic)] // Test fixtures and assertions only.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tatarus_core::{
    DataZone, ManualClock, Namespace, OperationId, Sha256Digest, SpiffeId, TaintFlags, TaintView,
    UnixMillis,
};
use tatarus_inspection::conversion::*;
use tatarus_inspection::{
    ComplianceList, ContentModality, DataClass, DetectorPin, DomainMatrix, InspectionAction,
    IsolationTier, ProcessingDomain, ProviderClass, RetentionPolicy, WindowCache, WindowConfig,
};
use tokio::time::Instant;

#[derive(Clone, Copy)]
enum Fault {
    None,
    Operation,
    Source,
    Revision,
    Modality,
    Incomplete,
    Unavailable,
    Delay,
    Blocking,
}

struct Worker {
    text: String,
    fault: Fault,
    calls: AtomicUsize,
    completed: AtomicBool,
    dropped: AtomicBool,
}

struct OnDrop<'a>(&'a AtomicBool);
impl Drop for OnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Worker {
    fn new(text: &str, fault: Fault) -> Self {
        Self {
            text: text.into(),
            fault,
            calls: AtomicUsize::new(0),
            completed: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
        }
    }
}

impl ConversionWorker for Worker {
    async fn convert(
        &self,
        endpoint: &ConversionEndpoint,
        request: ConversionRequest<'_>,
        deadline: Instant,
    ) -> Result<ConversionReply, ConversionFailure> {
        let _guard = OnDrop(&self.dropped);
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(endpoint.domain, "local");
        assert_eq!(request.source, b"exact-source-bytes");
        assert!(deadline > Instant::now());
        assert!(!format!("{request:?}").contains("exact-source-bytes"));
        match self.fault {
            Fault::Delay => tokio::time::sleep(Duration::from_millis(30)).await,
            Fault::Blocking => std::thread::sleep(Duration::from_millis(15)),
            Fault::Unavailable => return Err(ConversionFailure::Unavailable),
            Fault::None
            | Fault::Operation
            | Fault::Source
            | Fault::Revision
            | Fault::Modality
            | Fault::Incomplete => {}
        }
        let mut binding = request.binding.clone();
        match self.fault {
            Fault::Operation => binding.operation = OperationId::from_random([9; 16]),
            Fault::Source => binding.source_digest = Sha256Digest::from_bytes([9; 32]),
            Fault::Revision => binding.revision = Sha256Digest::from_bytes([9; 32]),
            Fault::Modality => binding.modality = ContentModality::Audio,
            Fault::None
            | Fault::Incomplete
            | Fault::Unavailable
            | Fault::Delay
            | Fault::Blocking => {}
        }
        self.completed.store(true, Ordering::SeqCst);
        Ok(ConversionReply {
            binding,
            text: self.text.clone(),
            complete: !matches!(self.fault, Fault::Incomplete),
        })
    }
}

struct Fixture {
    tenant: Namespace,
    endpoint: ConversionEndpoint,
    matrix: DomainMatrix,
    classes: BTreeSet<DataClass>,
    clock: ManualClock,
    pin: DetectorPin,
}

impl Fixture {
    fn new() -> Self {
        let mut matrix = DomainMatrix::new();
        matrix.register_domain(ProcessingDomain {
            id: "local".into(),
            jurisdiction: "GB".into(),
            provider_class: ProviderClass::SelfHosted,
            retention_policy: RetentionPolicy::ZeroRetention,
            isolation_tier: IsolationTier::Standard,
        });
        for class in [
            DataClass::Public,
            DataClass::Internal,
            DataClass::PersonalData,
            DataClass::Secret,
            DataClass::Mnpi,
        ] {
            assert!(matrix.allow(class, "local"));
        }
        Self {
            tenant: Namespace::parse("tenant-a").unwrap(),
            endpoint: ConversionEndpoint {
                identity: SpiffeId::parse("spiffe://example.test/worker/ocr").unwrap(),
                domain: "local".into(),
                revision: Sha256Digest::from_bytes([2; 32]),
            },
            matrix,
            classes: BTreeSet::from([DataClass::Public]),
            clock: ManualClock::new(UnixMillis(1000)),
            pin: DetectorPin::new("builtin", "v1", "unicode", 4000, 9000).unwrap(),
        }
    }

    fn input(&self, modality: ContentModality, zone: DataZone) -> MediaInput<'_> {
        MediaInput {
            tenant: &self.tenant,
            policy_bundle: Sha256Digest::from_bytes([1; 32]),
            operation: OperationId::from_random([1; 16]),
            modality,
            source: b"exact-source-bytes",
            source_zone: zone,
            classes: &self.classes,
        }
    }

    fn route(&self) -> ConversionRoute<'_> {
        ConversionRoute {
            endpoint: &self.endpoint,
            matrix: &self.matrix,
            request_domain: "local",
            limits: ConversionLimits::new(1024, 4096, Duration::from_secs(1)).unwrap(),
            high_impact: false,
            tree_taint: TaintView::Known(TaintFlags::CLEAN),
        }
    }

    fn screening(&self) -> ConversionScreening<'_> {
        ConversionScreening {
            clock: &self.clock,
            detector: &self.pin,
            windows: WindowConfig::default(),
            compliance: None,
            cache: None,
        }
    }
}

fn inspected(outcome: ConversionOutcome) -> Box<InspectedMedia> {
    match outcome {
        ConversionOutcome::Inspected(result) => result,
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn every_recorded_modality_keeps_its_zone_and_uses_the_text_scanner() {
    let f = Fixture::new();
    for modality in [
        ContentModality::Image,
        ContentModality::Audio,
        ContentModality::Video,
    ] {
        for zone in [DataZone::Zone1, DataZone::Zone2, DataZone::Zone3] {
            let worker = Worker::new("ordinary conversion content", Fault::None);
            let input = f.input(modality, zone);
            let result = inspected(
                inspect_media(&worker, &f.route(), &input, f.screening())
                    .await
                    .unwrap(),
            );
            assert_eq!(result.zone(), zone);
            assert_eq!(
                result.binding().source_digest,
                tatarus_crypto::sha256(input.source)
            );
            assert_eq!(result.binding().modality, modality);
            assert!(result.verdict().windows_total > 0);
            assert_eq!(
                result.verdict().taint_delta.untrusted_content,
                zone == DataZone::Zone3
            );
            assert_eq!(result.permitted_text(), Some("ordinary conversion content"));
            assert!(!format!("{result:?}").contains("ordinary conversion content"));
            assert!(result.elapsed().0 < Duration::from_secs(1));
        }
    }
}

#[tokio::test]
async fn personal_data_blocks_all_media_even_from_zone_one() {
    let f = Fixture::new();
    for modality in [
        ContentModality::Image,
        ContentModality::Audio,
        ContentModality::Video,
    ] {
        let worker = Worker::new("Contact alice@example.com", Fault::None);
        let result = inspected(
            inspect_media(
                &worker,
                &f.route(),
                &f.input(modality, DataZone::Zone1),
                f.screening(),
            )
            .await
            .unwrap(),
        );
        assert_eq!(result.verdict().action, InspectionAction::Block);
        assert!(result.verdict().taint_delta.sensitive_data);
        assert_eq!(result.permitted_text(), None);
    }
}

#[tokio::test]
async fn wrong_operation_source_revision_or_modality_never_reaches_screening() {
    let f = Fixture::new();
    for fault in [
        Fault::Operation,
        Fault::Source,
        Fault::Revision,
        Fault::Modality,
    ] {
        let worker = Worker::new("benign substituted result", fault);
        assert!(matches!(
            inspect_media(
                &worker,
                &f.route(),
                &f.input(ContentModality::Image, DataZone::Zone3),
                f.screening()
            )
            .await,
            Err(ConversionError::Binding)
        ));
    }
}

#[tokio::test]
async fn wrong_or_forbidden_domains_send_no_source_bytes() {
    let mut f = Fixture::new();
    let worker = Worker::new("benign", Fault::None);
    let mut route = f.route();
    route.request_domain = "elsewhere";
    assert!(matches!(
        inspect_media(
            &worker,
            &route,
            &f.input(ContentModality::Image, DataZone::Zone3),
            f.screening()
        )
        .await,
        Err(ConversionError::Domain(_))
    ));
    f.classes.insert(DataClass::Custom("unapproved".into()));
    assert!(matches!(
        inspect_media(
            &worker,
            &f.route(),
            &f.input(ContentModality::Image, DataZone::Zone3),
            f.screening()
        )
        .await,
        Err(ConversionError::Domain(_))
    ));
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn deadline_cancels_the_worker_and_never_reports_clean_content() {
    let f = Fixture::new();
    for (high_impact, taint, expected) in [
        (
            false,
            TaintView::Known(TaintFlags::CLEAN),
            InspectionAction::TaintOnly,
        ),
        (
            true,
            TaintView::Known(TaintFlags::CLEAN),
            InspectionAction::Block,
        ),
        (false, TaintView::Unknown, InspectionAction::Block),
    ] {
        let worker = Worker::new("must never arrive", Fault::Delay);
        let mut route = f.route();
        route.high_impact = high_impact;
        route.tree_taint = taint;
        route.limits = ConversionLimits::new(1024, 1024, Duration::from_millis(2)).unwrap();
        let outcome = inspect_media(
            &worker,
            &route,
            &f.input(ContentModality::Image, DataZone::Zone3),
            f.screening(),
        )
        .await
        .unwrap();
        let ConversionOutcome::Uninspected { failure, decision } = outcome else {
            panic!("late content accepted")
        };
        assert_eq!(failure, ConversionFailure::Deadline);
        assert_eq!(decision.action, expected);
        assert!(decision.label_uninspected && decision.taint_delta.untrusted_content);
        assert!(worker.dropped.load(Ordering::SeqCst));
        assert!(!worker.completed.load(Ordering::SeqCst));
    }
}

#[tokio::test]
async fn a_worker_which_blocks_the_executor_cannot_return_a_late_clean_reply() {
    let f = Fixture::new();
    let worker = Worker::new("late clean reply", Fault::Blocking);
    let mut route = f.route();
    route.high_impact = true;
    route.limits = ConversionLimits::new(1024, 1024, Duration::from_millis(2)).unwrap();
    assert!(matches!(
        inspect_media(
            &worker,
            &route,
            &f.input(ContentModality::Image, DataZone::Zone2),
            f.screening()
        )
        .await
        .unwrap(),
        ConversionOutcome::Uninspected {
            failure: ConversionFailure::Deadline,
            ..
        }
    ));
}

#[tokio::test]
async fn unavailable_and_partial_conversions_are_explicitly_uninspected() {
    let f = Fixture::new();
    for fault in [Fault::Unavailable, Fault::Incomplete] {
        let worker = Worker::new("partial safe text", fault);
        let mut route = f.route();
        route.high_impact = true;
        let outcome = inspect_media(
            &worker,
            &route,
            &f.input(ContentModality::Video, DataZone::Zone2),
            f.screening(),
        )
        .await
        .unwrap();
        let ConversionOutcome::Uninspected { decision, .. } = outcome else {
            panic!("incomplete content accepted")
        };
        assert_eq!(decision.action, InspectionAction::Block);
        assert!(decision.label_uninspected);
    }
}

#[tokio::test]
async fn source_and_text_limits_fail_closed_without_truncation() {
    let f = Fixture::new();
    let worker = Worker::new("this is too long", Fault::None);
    let mut route = f.route();
    route.limits = ConversionLimits::new(1, 1024, Duration::from_secs(1)).unwrap();
    assert!(matches!(
        inspect_media(
            &worker,
            &route,
            &f.input(ContentModality::Image, DataZone::Zone3),
            f.screening()
        )
        .await,
        Err(ConversionError::Source)
    ));
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
    route.limits = ConversionLimits::new(1024, 1, Duration::from_secs(1)).unwrap();
    assert!(matches!(
        inspect_media(
            &worker,
            &route,
            &f.input(ContentModality::Image, DataZone::Zone3),
            f.screening()
        )
        .await,
        Err(ConversionError::OutputLimit)
    ));
}

#[tokio::test]
async fn realtime_text_and_uninspectable_types_never_enter_the_worker() {
    let f = Fixture::new();
    let worker = Worker::new("unused", Fault::None);
    for modality in [
        ContentModality::Text,
        ContentModality::RealtimeAudioVideo,
        ContentModality::Uninspectable,
    ] {
        assert!(matches!(
            inspect_media(
                &worker,
                &f.route(),
                &f.input(modality, DataZone::Zone3),
                f.screening()
            )
            .await,
            Err(ConversionError::Source)
        ));
    }
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn normal_window_and_compliance_errors_cannot_be_bypassed() {
    let f = Fixture::new();
    let worker = Worker::new("many words to exceed one tiny window", Fault::None);
    let mut screening = f.screening();
    screening.windows = WindowConfig::new(4, 1, 1).unwrap();
    assert!(matches!(
        inspect_media(
            &worker,
            &f.route(),
            &f.input(ContentModality::Image, DataZone::Zone3),
            screening
        )
        .await,
        Err(ConversionError::Screening(_))
    ));
    let stale = ComplianceList::new(UnixMillis(0), Duration::from_millis(1));
    let mut screening = f.screening();
    screening.compliance = Some(&stale);
    assert!(matches!(
        inspect_media(
            &worker,
            &f.route(),
            &f.input(ContentModality::Image, DataZone::Zone3),
            screening
        )
        .await,
        Err(ConversionError::Screening(_))
    ));
}

#[tokio::test]
async fn restricted_terms_are_blocked_and_not_returned_as_redacted_media() {
    let f = Fixture::new();
    let worker = Worker::new("Project codename-a details", Fault::None);
    let mut list = ComplianceList::new(UnixMillis(1000), Duration::from_secs(60));
    list.add_restricted("codename-a");
    let mut screening = f.screening();
    screening.compliance = Some(&list);
    let result = inspected(
        inspect_media(
            &worker,
            &f.route(),
            &f.input(ContentModality::Video, DataZone::Zone3),
            screening,
        )
        .await
        .unwrap(),
    );
    assert_eq!(result.verdict().action, InspectionAction::Block);
    assert_eq!(result.permitted_text(), None);
}

#[tokio::test]
async fn converted_text_uses_the_existing_tenant_and_policy_scoped_cache() {
    let f = Fixture::new();
    let worker = Worker::new("ordinary cached output", Fault::None);
    let mut cache = WindowCache::new(Duration::from_secs(60), 32);
    let other = Namespace::parse("tenant-b").unwrap();
    for (tenant, bundle, cached) in [
        (&f.tenant, 1, false),
        (&f.tenant, 1, true),
        (&other, 1, false),
        (&other, 2, false),
    ] {
        let mut input = f.input(ContentModality::Image, DataZone::Zone3);
        input.tenant = tenant;
        input.policy_bundle = Sha256Digest::from_bytes([bundle; 32]);
        let mut screening = f.screening();
        screening.cache = Some(&mut cache);
        let result = inspected(
            inspect_media(&worker, &f.route(), &input, screening)
                .await
                .unwrap(),
        );
        assert_eq!(result.verdict().windows_cached > 0, cached);
    }
}

#[tokio::test]
async fn newly_detected_classes_are_checked_against_the_worker_domain() {
    let f = Fixture::new();
    let worker = Worker::new("Contact alice@example.com", Fault::None);
    let mut matrix = DomainMatrix::new();
    matrix.register_domain(ProcessingDomain {
        id: "local".into(),
        jurisdiction: "GB".into(),
        provider_class: ProviderClass::SelfHosted,
        retention_policy: RetentionPolicy::ZeroRetention,
        isolation_tier: IsolationTier::Standard,
    });
    assert!(matrix.allow(DataClass::Public, "local"));
    let mut route = f.route();
    route.matrix = &matrix;
    assert!(matches!(
        inspect_media(
            &worker,
            &route,
            &f.input(ContentModality::Image, DataZone::Zone3),
            f.screening(),
        )
        .await,
        Err(ConversionError::Domain(_))
    ));
    assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn empty_or_unclassified_sources_never_dispatch_and_approval_withholds_text() {
    let f = Fixture::new();
    let worker = Worker::new("Project pending-merger details", Fault::None);
    let empty_classes = BTreeSet::new();
    for empty_source in [true, false] {
        let mut input = f.input(ContentModality::Image, DataZone::Zone3);
        if empty_source {
            input.source = b"";
        } else {
            input.classes = &empty_classes;
        }
        assert!(matches!(
            inspect_media(&worker, &f.route(), &input, f.screening()).await,
            Err(ConversionError::Source)
        ));
    }
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
    let mut list = ComplianceList::new(UnixMillis(1000), Duration::from_secs(60));
    list.add_ambiguous("pending-merger");
    let mut screening = f.screening();
    screening.compliance = Some(&list);
    let result = inspected(
        inspect_media(
            &worker,
            &f.route(),
            &f.input(ContentModality::Image, DataZone::Zone3),
            screening,
        )
        .await
        .unwrap(),
    );
    assert_eq!(result.verdict().action, InspectionAction::RequireApproval);
    assert_eq!(result.permitted_text(), None);
}

#[test]
fn invalid_route_limits_and_plaintext_debug_are_refused() {
    for (source, text, duration) in [
        (0, 1, Duration::from_secs(1)),
        (1, 0, Duration::from_secs(1)),
        (33 * 1024 * 1024, 1, Duration::from_secs(1)),
        (1, 2 * 1024 * 1024, Duration::from_secs(1)),
        (1, 1, Duration::ZERO),
        (1, 1, Duration::from_secs(31)),
    ] {
        assert!(ConversionLimits::new(source, text, duration).is_err());
    }
    let reply = ConversionReply {
        binding: ConversionBinding {
            operation: OperationId::from_random([1; 16]),
            source_digest: Sha256Digest::from_bytes([1; 32]),
            revision: Sha256Digest::from_bytes([2; 32]),
            modality: ContentModality::Image,
        },
        text: "private extracted text".into(),
        complete: true,
    };
    assert!(!format!("{reply:?}").contains("private extracted text"));
}
