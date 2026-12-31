//! Hosted confirmation of the reversible annotation. The processor's inputs
//! are test fixtures. No Envoy, human approver or hardware signer is simulated
//! as a deployed service.

use super::*;
use tatarus_approval::{ApprovalSubject, AssertionResponse, OwnerGrantTicket, PreviewBinding};
use tatarus_approval_verifier::wire::{IntakeReceipt, PreviewWire};
use tatarus_canon::{canonical_bytes_of, from_serde_json, to_canonical_string};
use tatarus_connector::{Record, RecordId, tools::Tool};
use tatarus_core::{GrantBound, GrantClause, GrantSelector, RevocationCheck, TraceId, UserHandle};
use tatarus_crypto::{dsse, random::random_array};
use tatarus_dispatch_record::{CallByDigest, DispatchRecorder, IntentFacts, RecorderConfig};
use tatarus_envoy::TokenExchangeRequest;
use tatarus_extproc::{ExchangeRoutes, RegistryRoutes};
use tatarus_pep::{Caller, PresentedToken, Target, TargetKind, TokenFacts};
use tatarus_registry::{ImageRepository, ReviewPolicy, UndoEvidence};
use tatarus_token_service::annotation::{AnnotationGrant, AnnotationTask, PAYLOAD_TYPE};

const WRITE: Tool = Tool::AnnotateRecord;
const CONFIRM: &str = "pilot::confirm-annotation";

/// Review the same tool pin and operator-only reversal as the stock Envoy
/// exercise. Neither the agent nor the Token Service gets a retraction scope.
fn install(fixture: &Fixture, user: UserHandle) -> Arc<Registry> {
    let finance = Namespace::parse("finance").unwrap();
    let audience = ResourceUri::parse("https://records.internal/mcp").unwrap();
    let scope = WRITE.scope().unwrap();
    let mut catalog = fixture.catalog_doc(2);
    catalog
        .agents
        .retain(|agent| agent.spiffe_id == fixture.specialist);
    catalog.agents[0].allowed_targets = BTreeMap::from([
        (
            name("specialist-agent"),
            BTreeSet::from([ScopeName::parse("a2a:invoke").unwrap()]),
        ),
        (name("records"), BTreeSet::from([scope.clone()])),
    ]);
    catalog.backends = vec![MinimalBackendEntry {
        name: name("records"),
        namespace: finance.clone(),
        spiffe_id: spiffe("finance", "records"),
        resource_uri: audience.clone(),
        agentic: Some(false),
        supported_scopes: BTreeSet::from([scope.clone()]),
        cumulative_limits: BTreeMap::new(),
        high_impact_tools: BTreeSet::from([ToolName::parse(WRITE.name()).unwrap()]),
        read_only_tools: BTreeMap::new(),
        external_sink: false,
        destructive_scopes: BTreeSet::new(),
    }];
    fixture.write_catalog(&catalog);

    let definition = from_serde_json(&WRITE.definition()).unwrap();
    let pin = pin_tool_definition(&definition).unwrap();
    let mut write = ToolEntry::new(
        ToolName::parse(WRITE.name()).unwrap(),
        definition,
        pin,
        scope.clone(),
    )
    .with_effect(WRITE.effect())
    .with_action_classes(vec![WRITE.class()])
    .with_source_labels(SourceLabels::new(false, false))
    .with_output_zone(DataZone::Zone2)
    .with_idempotent(true);
    write.record_argument = Some("record_id".to_owned());
    write.idempotency_key_argument = Some("idempotency_key".to_owned());
    write.preview_supported = Some(true);
    write.backend_enforces_preview_digest = true;
    let undo_def = from_serde_json(&json!({
        "name": "retract_annotation",
        "description": "Operator retraction of a specific note on a record.",
        "inputSchema": {
            "type": "object",
            "properties": {"record_id": {"type": "string"}, "note_id": {"type": "integer"}},
            "required": ["record_id", "note_id"], "additionalProperties": false
        }
    }))
    .unwrap();
    let undo_pin = pin_tool_definition(&undo_def).unwrap();
    let undo = ToolEntry::new(
        ToolName::parse("retract_annotation").unwrap(),
        undo_def,
        undo_pin,
        ScopeName::parse("records:retract").unwrap(),
    )
    .with_effect(Effect::Destructive)
    .with_action_classes(vec![ActionClass::InternalRecord]);
    assert!(Tool::by_name(&undo.name).is_none());
    let image_digest = sha256(b"fixture: records connector");
    let review_due_at = fixture.now.plus(HOUR);
    write.undo_tool = Some(undo.name.clone());
    write.undo_evidence = Some(UndoEvidence {
        conformance_report: sha256(b"fixture: records annotation and operator retraction"),
        forward_pin: write.pin.clone(),
        undo_pin: undo.pin.clone(),
        image_digest,
        review_due_at,
    });
    let mut backend = BackendEntry::new(
        name("records"),
        finance.clone(),
        spiffe("finance", "records"),
        "records.internal:8443",
        audience,
    )
    .with_agentic(false)
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_revocation_check(RevocationCheck::OrderedWithCommit)
    .with_image(
        ImageRepository::parse("ghcr.io/aisecnomad/records-connector").unwrap(),
        image_digest,
    )
    .with_review(ReviewPolicy::new(
        PersonId::parse("person:records-owner").unwrap(),
        review_due_at,
    ));
    backend.tools = vec![write, undo];

    let mut file = fixture.registry_file(2, false);
    file.approvers[0].user = Some(user);
    file.agents
        .retain(|agent| agent.spiffe_id == fixture.specialist);
    file.agents[0].grants = vec![Grant {
        backend: name("records"),
        scopes: vec![scope],
    }];
    file.edges[0].may_start = vec![name("specialist-agent")];
    file.backends = vec![backend];
    let route = RouteId::parse("records-route").unwrap();
    file.routes = vec![RouteEntry::new(
        route.clone(),
        finance,
        name("records"),
        false,
    )];
    let [first, second] = &fixture.reviewers;
    let signed = canonical_bytes_of(&sign_registry(&file, &[first, second]).unwrap()).unwrap();
    fixture.write("registry.json", &signed);
    let guard = tatarus_trust::VersionGuard::open(&fixture.path("processor-guard.json")).unwrap();
    let registry = Registry::load_staged(&signed, &fixture.roots, &guard, fixture.now).unwrap();
    registry
        .assure_tool_call(&route, &ToolName::parse(WRITE.name()).unwrap(), fixture.now)
        .unwrap();
    Arc::new(registry)
}

/// The owner's grant covers every canonical argument, separately from the
/// later WebAuthn confirmation and the three independent task signatures.
fn owner_grant(
    fixture: &Fixture,
    registry: &Registry,
    task: &AnnotationTask,
    args: &CanonValue,
) -> Box<tatarus_core::SignedTaskGrant> {
    let selector = GrantSelector::Tool {
        backend: name("records"),
        tool: ToolName::parse(WRITE.name()).unwrap(),
    };
    let clauses = args
        .as_object()
        .unwrap()
        .iter()
        .map(|(argument, value)| GrantClause {
            selector: selector.clone(),
            argument: argument.to_string(),
            bound: GrantBound::Equals(to_canonical_string(value)),
        })
        .collect();
    let owner = OwnerGrantTicket::open(
        registry,
        task.txn.clone(),
        task.subject.clone(),
        task.actor.clone(),
        task.issued,
        task.expires,
        clauses,
    )
    .unwrap();
    let (challenge, digest) = owner.challenge();
    let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();
    let (authenticator_data, client_data_json, signature) = sign_webauthn_approve(
        &rp,
        &fixture.alice_key,
        &b64url_encode(challenge.as_bytes()),
        &digest.to_prefixed(),
        1,
    );
    let (verified, counter) = owner
        .approve(
            registry,
            &rp,
            &AssertionResponse {
                credential_id: fixture.alice_cred_id.as_str(),
                authenticator_data: &authenticator_data,
                client_data_json: &client_data_json,
                signature: &signature,
            },
            0,
            SystemClock.now(),
        )
        .unwrap();
    assert_eq!(counter, 1);
    assert!(verified.applies_to(&task.txn, &task.subject, &task.actor, SystemClock.now()));
    Box::new(verified.record().clone())
}

fn signed_task(hosted: &HostedDesk, task: &AnnotationTask) -> AnnotationGrant {
    let workflow = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let entitlement = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let key =
        PrivatePkcs8KeyDer::from_pem_slice(hosted.specialist_cert.private_key_pem().as_bytes())
            .unwrap();
    let sender = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, key.secret_pkcs8_der()).unwrap();
    let envelope = dsse::sign(
        PAYLOAD_TYPE,
        &canonical_bytes_of(task).unwrap(),
        &[&workflow, &entitlement, &sender],
    )
    .unwrap();
    AnnotationGrant::verify(
        &canonical_bytes_of(&envelope).unwrap(),
        [
            workflow.public_key(),
            entitlement.public_key(),
            sender.public_key(),
        ],
        SystemClock.now(),
    )
    .unwrap()
}

/// The real Desk gets only its normal intake, never the local grant, signing
/// keys or fixture root token. Check its H against the processor-side subject.
async fn confirm(
    fixture: &Fixture,
    hosted: &HostedDesk,
    subject: &ApprovalSubject,
    changed: &ApprovalSubject,
    record: &Record,
    created_at: UnixMillis,
) {
    let tid = TicketId::from_random(random_array().unwrap());
    let preview = record.preview_digest().unwrap();
    let intake = TicketIntake {
        ticket_id: tid.as_str().to_owned(),
        tenant: "finance".to_owned(),
        subject: SubjectWire {
            backend: subject.backend.as_str().to_owned(),
            tool: subject.tool.as_str().to_owned(),
            tool_pin: subject.tool_pin,
            arguments: tatarus_canon::to_serde_json(&subject.arguments).unwrap(),
            idempotency_key: subject.idempotency_key.clone(),
            target: subject.target.clone(),
            sub: subject.sub.clone(),
            actor_chain: subject.actor_chain.clone(),
            txn: subject.txn.as_str().to_owned(),
            policy_version: subject.policy_version.clone(),
            holding_rules: subject.holding_rules.iter().cloned().collect(),
            scopes: subject.scopes.iter().cloned().collect(),
            ticket_nonce: Sha256Digest::from_bytes(subject.ticket_nonce).to_hex(),
            expires_at: subject.expires_at,
            preview: PreviewBindingWire::Digest {
                digest: preview,
                enforced_at_commit: true,
            },
        },
        action_classes: vec![WRITE.class()],
        effect: WRITE.effect(),
        holds: vec![HoldIntake {
            rule: CONFIRM.to_owned(),
            approvers: ApproversWire::SelfUser,
            approver_count: 1,
            code_mode: CodeModeWire::Entry,
        }],
        created_at,
        async_ttl_ms: None,
        max_wrong_code_attempts: None,
        min_read_ms: None,
        distinct_person_across_rules: Some(true),
        display: DisplayWire {
            preview_summary: Some(String::from_utf8(canonical_bytes_of(record).unwrap()).unwrap()),
            ..DisplayWire::default()
        },
        exclusions: ExclusionsWire::default(),
    };
    let desk_pod = |id: &SpiffeId| {
        if id == &fixture.processor {
            Some(PodUid::parse("pod-processor-annotation").unwrap())
        } else if id == &fixture.verifier {
            Some(PodUid::parse("pod-verifier-annotation").unwrap())
        } else {
            None
        }
    };
    let client = |id| {
        let pod = desk_pod(id);
        Client::new(
            fixture
                .identity_source(id, pod.as_ref(), Arc::new(SystemClock))
                .0,
        )
    };
    let processor = client(&fixture.processor);
    let remote = RemoteDesk::new(
        client(&fixture.verifier),
        Destination {
            address: Address::new(&hosted.desk_addr.ip().to_string(), hosted.desk_addr.port())
                .unwrap(),
            expected: ExpectedServer::Exact(fixture.service.clone()),
        },
        Duration::from_secs(5),
    );
    let bytes = serde_json::to_vec(&intake).unwrap();
    let post = || {
        send_mtls_json(
            &processor,
            hosted.desk_addr,
            &fixture.service,
            Method::POST,
            "/v1/tickets",
            Some(&bytes),
        )
    };
    let (status, response) = post().await;
    assert_eq!(status, StatusCode::CREATED);
    let receipt: IntakeReceipt = serde_json::from_slice(&response).unwrap();
    let expected = subject.digest().unwrap().to_prefixed();
    assert_eq!(receipt.h, expected);
    assert!(receipt.notified);
    let code = {
        let notices = hosted.notices.lock().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].peer, fixture.service);
        assert_eq!(notices[0].ticket_id, tid.as_str());
        assert_eq!(notices[0].h, expected);
        notices[0].code.clone()
    };
    let page = remote.page(&tid).await.unwrap();
    assert_eq!(page.h, expected);
    assert_eq!(page.tool, WRITE.name());
    assert_eq!(page.scopes, ["records:write"]);
    assert!(
        matches!(page.preview, PreviewWire::EnforcedAtCommit { digest, .. } if digest == preview.to_prefixed())
    );

    // A valid assertion for the changed note must fail even with this ticket's
    // fresh challenge, credential and entry code.
    let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();
    let rule = RuleId::parse(CONFIRM).unwrap();
    let assertion = |challenge_id: String, h: &str, count| {
        let (ad, cd, sig) = sign_webauthn_approve(&rp, &fixture.alice_key, &challenge_id, h, count);
        AssertionSubmission {
            rule: CONFIRM.to_owned(),
            decision: Decision::Approve,
            challenge_id,
            credential_id: fixture.alice_cred_id.as_str().to_owned(),
            authenticator_data: b64url_encode(&ad),
            client_data_json: b64url_encode(&cd),
            signature: b64url_encode(&sig),
            entry_code: Some(code.clone()),
            spc_used: false,
        }
    };
    let challenge = remote
        .challenge(&tid, &rule, Decision::Approve)
        .await
        .unwrap();
    let wrong = assertion(
        challenge.challenge_id,
        &changed.digest().unwrap().to_prefixed(),
        2,
    );
    let error = remote.submit(&tid, wrong).await.unwrap_err();
    assert_eq!(error.status(), StatusCode::FORBIDDEN);
    assert_eq!(error.code(), "assertion_refused");
    assert_eq!(remote.page(&tid).await.unwrap().state, StateWire::Pending);

    let challenge = remote
        .challenge(&tid, &rule, Decision::Approve)
        .await
        .unwrap();
    let correct = assertion(challenge.challenge_id, &expected, 3);
    let approved = remote.submit(&tid, correct.clone()).await.unwrap();
    assert_eq!(approved.outcome, OutcomeKind::Approved);
    assert!(matches!(
        remote.submit(&tid, correct).await,
        Err(DeskError::UnknownTicket)
    ));
    assert_eq!(post().await.0, StatusCode::CONFLICT);
    assert_eq!(hosted.notices.lock().unwrap().len(), 1);

    // Only a successful in-process handoff retains the approved status while
    // removing the ticket from the signing surface.
    let (status, response) = send_mtls_json(
        &processor,
        hosted.desk_addr,
        &fixture.service,
        Method::GET,
        &format!("/v1/tickets/{tid}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let approved: TicketStatus = serde_json::from_slice(&response).unwrap();
    assert_eq!(approved.state, StateWire::Approved);
    assert_eq!(approved.h, expected);
    assert_eq!(approved.approvals.len(), 1);
    assert_eq!(approved.approvals[0].rule, CONFIRM);
    assert_eq!(approved.approvals[0].person, "person:alice");
}

/// Strict custody prevents an approval-bound intent. Independently read
/// the live WAL to verify that handoff alone caused no second mint or use.
async fn custody_boundary(
    fixture: &Fixture,
    hosted: &HostedDesk,
    call: CallByDigest<'_>,
    facts: IntentFacts,
) {
    let signer = NodeSigner::new(
        Arc::new(
            SigningKey::from_pkcs8(
                SignatureAlgorithm::Ed25519,
                &fixture.processor_wal_key.to_pkcs8().unwrap(),
            )
            .unwrap(),
        ),
        KeyCustody::Evaluation,
        fixture.processor_wal_chain.clone(),
        &fixture.roots,
        SystemClock.now(),
    )
    .unwrap();
    let replica = ReplicaSpec {
        address: Address::new(&hosted.wal_addr.ip().to_string(), hosted.wal_addr.port()).unwrap(),
        identity: fixture.wal_id.clone(),
    };
    let transport = |id| {
        let (identity, _) = fixture.identity_source(id, None, Arc::new(SystemClock));
        MtlsTransport::new(Client::new(identity))
    };
    let writer = WalClient::with_deadline(
        Replication::single(replica.clone()),
        Arc::new(transport(&fixture.processor)),
        Duration::from_secs(2),
    );
    let recorder = DispatchRecorder::new(
        writer,
        signer,
        Arc::new(SystemClock),
        RecorderConfig::default(),
    );
    // Recording the real signed grant must fail before an intent or dispatch
    // credential can exist. A transport error must fail this test.
    let mut refusal = recorder.record_by_digest(call, facts).await.unwrap_err();
    assert_eq!(refusal.reason(), Reason::EvaluationKeyCustody);
    assert!(refusal.take_close().is_none());
    let wal = transport(&spiffe("audit", "wal-reader"));
    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(5))
        .unwrap();
    let page = wal.read_page(&replica, 0, 2, deadline).await.unwrap();
    assert_eq!(page.last_position, 1);
    assert_eq!(page.records.len(), 1);
    let wire = &page.records[0];
    let verified = tatarus_wal::WalRecord::from_envelope(wire.envelope.clone())
        .unwrap()
        .verify_with_chain(&wire.node_chain, &fixture.roots, SystemClock.now())
        .unwrap();
    assert!(
        matches!(verified.statement(), Statement::Mint(mint) if mint.txn == hosted.root.txn
        && mint.node == fixture.service && mint.actor == fixture.specialist && mint.audience == hosted.root.audience
        && mint.operation_id.is_none() && mint.approval_h.is_none() && mint.request_digest.is_none())
    );
}

#[tokio::test]
async fn hosted_annotation_hands_off_the_exact_request_and_stops_at_evaluation_custody() {
    let fixture = Fixture::new(KeyCustody::Evaluation, SystemClock.now());
    let user = UserHandle::from_bytes([0x12; 8]);
    let registry = install(&fixture, user.clone());
    let sub = Subject::User(user);
    let hosted = Box::pin(start_hosted_desk(
        &fixture,
        name("specialist-agent"),
        sub.clone(),
        WalAccess::new()
            .allow_writer(fixture.processor.clone(), [StatementKind::TaskGrant])
            .allow_reader(spiffe("audit", "wal-reader")),
    ))
    .await;
    assert_eq!(
        hosted.root.cnf,
        ConfirmationBody::X5tS256(sha256(hosted.specialist_cert.certificate_der()))
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (gateway, _) = fixture.identity_source(&fixture.gateway, None, clock.clone());
    let now = clock.now();
    let record = Record {
        id: RecordId::parse("inv-2026-001").unwrap(),
        body: "Invoice".to_owned(),
        notes: vec![],
    };
    let arguments = json!({"record_id": record.id, "note": "Reviewed", "idempotency_key": "k1"});
    let mut changed = arguments.clone();
    changed["note"] = json!("Different");
    let request_digest = |args: &Value| {
        sha256(
            &canonical_bytes_of(&json!({
                "jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":WRITE.name(),"arguments":args},
            }))
            .unwrap(),
        )
    };
    let tool = ToolName::parse(WRITE.name()).unwrap();
    let backend = registry.backend_by_name(&name("records")).unwrap();
    let registered = registry.tool_at(&backend.name, &tool, now).unwrap();
    assert!(!registered.is_irreversible_at(backend, now));
    assert!(registered.is_irreversible_at(backend, fixture.now.plus(HOUR)));
    let task = AnnotationTask {
        tenant: backend.namespace.clone(),
        audience: backend.resource.clone(),
        pin: registered.pin.digest,
        actor: fixture.specialist.clone(),
        pod: PodUid::parse("pod-spec-0").unwrap(),
        subject: sub.clone(),
        txn: hosted.root.txn.clone(),
        parent: sha256(hosted.root.access_token.as_bytes()),
        gateway: *gateway.current().certificate_thumbprint(),
        request: request_digest(&arguments),
        issued: now,
        expires: now.plus(Duration::from_secs(50)),
    };
    let args = from_serde_json(&arguments).unwrap();
    let grant = owner_grant(&fixture, &registry, &task, &args);
    let entitlement = signed_task(&hosted, &task);
    let routes =
        RegistryRoutes::new(registry.clone(), clock.clone()).with_annotation(Arc::new(entitlement));
    let operation = OperationId::from_random(random_array().unwrap());
    let versions = BundleVersions::new(BTreeMap::from([
        (Namespace::parse("platform").unwrap(), 1),
        (task.tenant.clone(), 1),
    ]))
    .unwrap();
    let policy = sha256(&canonical_bytes_of(&versions).unwrap());
    let target = Target {
        audience: Some(task.audience.clone()),
        kind: TargetKind::Tool,
        classes: registered.action_classes(),
        effect: registered.effect(),
    };
    let scope_for = |digest: &Sha256Digest| {
        routes.annotation_scope(
            &backend.name,
            &tool,
            &TokenExchangeRequest {
                operation: &operation,
                request_digest: digest,
                policy_version: policy,
                registry_version: registry.version(),
                target: &target,
                audience: &backend.resource,
                caller: Some(&Caller::Workload {
                    id: hosted.specialist.spiffe_id().clone(),
                    instance: hosted.specialist.pod_uid().cloned(),
                }),
                subject_token: Some(PresentedToken::new(&hosted.root.access_token)),
                token: Some(&TokenFacts::new(hosted.root.txn.clone(), sub.clone())),
                sender_cnf_thumbprint: gateway.current().certificate_thumbprint(),
                hops_left: 1,
                trace_id: &TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
            },
        )
    };
    assert_eq!(scope_for(&task.request), Some(WRITE.scope().unwrap()));
    assert_eq!(scope_for(&request_digest(&changed)), None);

    let subject = ApprovalSubject {
        backend: backend.name.clone(),
        tool: tool.clone(),
        tool_pin: task.pin,
        arguments: args,
        idempotency_key: Some("k1".to_owned()),
        target: backend.resource.clone(),
        sub: sub.clone(),
        actor_chain: vec![task.actor.clone()],
        txn: task.txn.clone(),
        policy_version: policy.to_prefixed(),
        holding_rules: BTreeSet::from([RuleId::parse(CONFIRM).unwrap()]),
        scopes: BTreeSet::from([registered.scope.clone()]),
        ticket_nonce: random_array().unwrap(),
        expires_at: now.plus(SINGLE_APPROVER_TTL),
        preview: PreviewBinding::Digest {
            digest: record.preview_digest().unwrap(),
            enforced_at_commit: true,
        },
    };
    let changed_subject = ApprovalSubject {
        arguments: from_serde_json(&changed).unwrap(),
        ..subject.clone()
    };
    Box::pin(confirm(
        &fixture,
        &hosted,
        &subject,
        &changed_subject,
        &record,
        now,
    ))
    .await;
    assert_eq!(scope_for(&task.request), Some(WRITE.scope().unwrap()));
    let call = CallByDigest {
        operation: &operation,
        target: &target,
        request_digest: &task.request,
    };
    let facts = IntentFacts {
        txn: task.txn,
        sub,
        actor: task.actor,
        backend: backend.name.clone(),
        tool,
        target: task.audience,
        idempotency_key_digest: Some(sha256(br#""k1""#)),
        tool_pin: task.pin,
        registry_version: registry.version(),
        policy_bundle_versions: versions,
        revocation_seq: 0,
        call_deadline: task.expires,
        task_grant: Some(grant),
        approval_h: Some(subject.digest().unwrap()),
    };
    Box::pin(custody_boundary(&fixture, &hosted, call, facts)).await;
    hosted.stop().await;
}
