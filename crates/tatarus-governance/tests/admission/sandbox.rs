use super::*;
use tatarus_core::ManualClock;
use tatarus_governance::admission::{SandboxRule, pod_template_digest};

#[derive(Debug, Clone, Default)]
struct TestClock(Arc<ManualClock>);

impl Clock for TestClock {
    fn now(&self) -> UnixMillis {
        self.0.now()
    }
}

#[derive(Default)]
struct Holds {
    held: AtomicBool,
    clock: TestClock,
    advance_during_read: AtomicBool,
}

impl HoldReader for Holds {
    async fn admission_state(
        &self,
        rule: &Rule,
        _: UnixMillis,
    ) -> Result<discovery::AdmissionState, LedgerError> {
        assert_eq!(rule.identity, identity("alpha"));
        assert_eq!(rule.discovery_generation, 2);
        if self.advance_during_read.swap(false, Ordering::SeqCst) {
            self.clock.0.advance(Duration::from_secs(60));
        }
        Ok(discovery::AdmissionState {
            held: self.held.load(Ordering::SeqCst),
            promotions_open: true,
        })
    }
}

fn pin(pair: &mut SandboxRule, request: &Value) {
    let pod = request.pointer("/request/object").unwrap();
    let digest = pod_template_digest(&canonical_bytes_of(pod).unwrap()).unwrap();
    pair.tool.template_digest = digest;
    pair.shim.template_digest = digest;
}

pub(super) fn fixture(name: &str, now: UnixMillis) -> (SandboxRule, Value) {
    let mut request = review(name);
    let mut pod: Value = serde_json::from_str(include_str!("kata.json")).unwrap();
    *pod.pointer_mut("/metadata/namespace").unwrap() = json!("finance");
    *pod.pointer_mut("/spec/serviceAccountName").unwrap() = json!(name);
    *request.pointer_mut("/request/object").unwrap() = pod;
    let mut pair = SandboxRule {
        tool: release_for_image(name, now, false, sha256(b"tool")),
        shim: release_for_image(name, now, false, sha256(b"shim")),
    };
    pin(&mut pair, &request);
    (pair, request)
}

#[test]
fn enrollment_checks_both_attestations_and_the_shared_scope() {
    let now = SystemClock.now();
    let (pair, _) = fixture("alpha", now);
    let restore = |pair| {
        Webhook::with_sandboxes(
            identity("api-server"),
            vec![],
            vec![pair],
            Holds::default(),
            SystemClock,
        )
    };
    assert!(restore(pair.clone()).is_ok());
    let mut wrong = pair.clone();
    wrong.shim.provenance = wrong.tool.provenance.clone();
    assert!(restore(wrong).is_err());
    let mut wrong = pair.clone();
    wrong.tool.inventory = wrong.shim.inventory.clone();
    assert!(restore(wrong).is_err());
    let mut wrong = pair.clone();
    wrong.shim.discovery_generation += 1;
    assert!(restore(wrong).is_err());
    let mut wrong = pair.clone();
    wrong.shim.template_digest = sha256(b"other");
    assert!(restore(wrong).is_err());
    let mut wrong = pair.clone();
    wrong.shim = wrong.tool.clone();
    assert!(restore(wrong).is_err());
    assert!(
        Webhook::with_sandboxes(
            identity("api-server"),
            vec![pair.tool.clone()],
            vec![pair],
            Holds::default(),
            SystemClock,
        )
        .is_err()
    );
}

#[tokio::test]
async fn changed_role_image_requires_a_new_paired_template() {
    let now = SystemClock.now();
    let (mut pair, _) = fixture("alpha", now);
    let installed = pair.tool.template_digest;
    let webhook = Webhook::with_sandboxes(
        identity("api-server"),
        vec![],
        vec![pair.clone()],
        Holds::default(),
        SystemClock,
    )
    .unwrap();

    // Each replacement has valid evidence but reuses the previous Pod pin.
    let mut updated = pair.clone();
    updated.tool = release_for_image("alpha", now, false, sha256(b"new tool"));
    updated.tool.template_digest = installed;
    let mut moved = pair.clone();
    moved.shim = release_for_repository(
        "alpha",
        now,
        false,
        "images.fixture.test/apps/proxy",
        pair.shim.image_digest,
    );
    moved.shim.template_digest = installed;
    for mut stale in [updated, moved] {
        stale.tool.registry_version = 2;
        stale.shim.registry_version = 2;
        assert!(webhook.promote_sandbox(1, installed, stale).await.is_err());
    }

    // Both refusals leave v1 in place. A version-only update and retry work.
    pair.tool.registry_version = 2;
    pair.shim.registry_version = 2;
    webhook
        .promote_sandbox(1, installed, pair.clone())
        .await
        .unwrap();
    webhook.promote_sandbox(1, installed, pair).await.unwrap();
}

#[tokio::test]
async fn paired_admission_and_replacement_over_authenticated_http() {
    let ca = DevCa::generate(&trust_domain()).unwrap();
    let now = SystemClock.now();
    let (pair, request) = fixture("alpha", now);
    let holds = Arc::new(Holds::default());
    holds.clock.0.set(now);
    let webhook = Arc::new(
        Webhook::with_sandboxes(
            identity("api-server"),
            vec![],
            vec![pair.clone()],
            holds.clone(),
            holds.clock.clone(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Destination {
        address: listener.local_addr().unwrap().into(),
        expected: ExpectedServer::Exact(identity("admission")),
    };
    let (stop, shutdown) = oneshot::channel::<()>();
    let tls = server_config(m_tls(&ca, &identity("admission"), now), tls_policy()).unwrap();
    let serving = webhook.clone();
    let handle = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        move |request, peer| {
            let webhook = serving.clone();
            async move { webhook.handle(request, &peer).await }
        },
        async {
            let _shutdown = shutdown.await;
        },
    ));
    let api = Client::new(m_tls(&ca, &identity("api-server"), now));
    let submit = |request: &Value| {
        post(
            &api,
            &destination,
            "/admit/pods",
            canonical_bytes_of(request).unwrap(),
        )
    };
    assert_decision(submit(&request).await, true);
    let mut edited = request.clone();
    *edited.pointer_mut("/request/userInfo/username").unwrap() = json!("other");
    assert_decision(submit(&edited).await, false);

    let mut redirected = request.clone();
    *redirected
        .pointer_mut("/request/object/spec/containers/1/env/1/value")
        .unwrap() = json!("10.0.0.3:8443");
    assert_decision(submit(&redirected).await, false);

    let (mut next, mut candidate) = (pair.clone(), request.clone());
    next.tool.registry_version = 2;
    next.shim = release_for_image("alpha", now, false, sha256(b"updated"));
    next.shim.registry_version = 2;
    next.shim.builder.signer.valid_until = now.plus(Duration::from_secs(60));
    *candidate
        .pointer_mut("/request/object/spec/containers/1/image")
        .unwrap() = json!(format!(
        "{IMAGE}@sha256:{}",
        next.shim.image_digest.to_hex()
    ));
    pin(&mut next, &candidate);
    let expected = pair.tool.template_digest;
    let promote = || webhook.promote_sandbox(1, expected, next.clone());
    assert!(
        webhook
            .promote(1, expected, next.tool.clone())
            .await
            .is_err()
    );
    holds.held.store(true, Ordering::SeqCst);
    assert!(promote().await.is_err());
    assert_decision(submit(&request).await, false);
    holds.held.store(false, Ordering::SeqCst);
    assert_decision(submit(&request).await, true);
    assert_decision(submit(&candidate).await, false);
    promote().await.unwrap();
    promote().await.unwrap();
    assert_decision(submit(&request).await, false);
    assert_decision(submit(&candidate).await, true);

    // Independently exercise the containment floor even if a publisher
    // accidentally pins a weakened template.
    let mut mounted = candidate
        .pointer("/request/object/spec/containers/0")
        .unwrap()
        .clone();
    mounted.as_object_mut().unwrap().insert(
        "volumeMounts".into(),
        candidate
            .pointer("/request/object/spec/containers/1/volumeMounts")
            .unwrap()
            .clone(),
    );
    for (field, value) in [
        ("containers/0", mounted),
        ("automountServiceAccountToken", json!(true)),
        ("runtimeClassName", json!("ordinary")),
        (
            "containers/1/image",
            json!(format!(
                "{IMAGE}@sha256:{}",
                pair.tool.image_digest.to_hex()
            )),
        ),
        ("containers/1/name", json!("other")),
        (
            "containers/0/securityContext/allowPrivilegeEscalation",
            json!(true),
        ),
        ("containers/0/securityContext/runAsUser", json!(21002)),
        ("volumes/0/csi/readOnly", json!(false)),
    ] {
        let mut edited = candidate.clone();
        *edited
            .pointer_mut(&format!("/request/object/spec/{field}"))
            .unwrap() = value;
        let mut changed = next.clone();
        changed.tool.registry_version += 1;
        changed.shim.registry_version += 1;
        pin(&mut changed, &edited);
        webhook
            .promote_sandbox(
                next.tool.registry_version,
                next.tool.template_digest,
                changed.clone(),
            )
            .await
            .unwrap();
        assert_decision(submit(&edited).await, false);
        next.tool.registry_version += 2;
        next.shim.registry_version += 2;
        webhook
            .promote_sandbox(
                changed.tool.registry_version,
                changed.tool.template_digest,
                next.clone(),
            )
            .await
            .unwrap();
        assert_decision(submit(&candidate).await, true);
    }
    // Only the shim builder pin expires between the initial verification
    // and the live read. Neither the tool nor the mTLS peer has expired.
    holds.advance_during_read.store(true, Ordering::SeqCst);
    assert_decision(submit(&candidate).await, false);
    assert!(!holds.advance_during_read.load(Ordering::SeqCst));
    assert!(webhook.promote_sandbox(1, expected, next).await.is_err());
    stop.send(()).unwrap();
    handle.await.unwrap();
}
