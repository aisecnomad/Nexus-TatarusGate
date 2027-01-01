//! An approved write through the gateway, the Token Service and the connector.
//! A test authenticator supplies the owner's assertions. The optional stock Envoy
//! test drives the pilot supervisor protocol, authenticated session and
//! delivery services, proxy and live connector inventory. It uses disposable
//! local identities and never provides human approval or release evidence.

use super::store::SocketStore;
use super::*;
use common::deployment::{CONNECTOR_NAME, root_request};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::os::unix::fs::PermissionsExt;
use tatarus_approval::{
    ApprovalSubject, AssertionResponse, CodeMode, DisplayInput, ExclusionContext, OwnerGrantTicket,
    PreviewBinding, RelyingParty, SINGLE_APPROVER_TTL, TicketProgress, TicketSpec,
    verifier::Counters,
};
use tatarus_canon::{Value, canonical_bytes_of, from_serde_json, to_canonical_string};
use tatarus_connector::tools::Tool;
use tatarus_core::{
    ActionClasses, BackendName, GrantBound, GrantClause, GrantSelector, Namespace, PersonId,
    RouteId, Subject, TicketId, ToolName, UserHandle,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, random::random_array, sha256};
use tatarus_dispatch_record::{DispatchRecorder, RecorderConfig};
use tatarus_exchange_proof::{ExchangeRequest, sign};
use tatarus_extproc_server::approval_host::annotation::AnnotationAdmission;
use tatarus_extproc_server::approval_host::{ApprovalHost, DurableCounters, HostError};
use tatarus_registry::{ApproverEntry, Credential, CredentialId, Registry, RegistryFile};
use tatarus_trust::VersionGuard;
use tatarus_wal::StatementKind;
use tatarus_wal::outbox::OutcomeJournal;

#[path = "approved/supervisor.rs"]
mod supervisor;

#[path = "approved/processes.rs"]
mod processes;

#[path = "approved/recovery.rs"]
mod recovery;

#[path = "../../../tatarus-approval/tests/common/mod.rs"]
mod webauthn;

#[path = "approval_adapters.rs"]
mod network_adapters;

const RECORD: &str = "inv-2026-001";
const WRITE: Tool = Tool::AnnotateRecord;

fn private_dir() -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn user() -> UserHandle {
    UserHandle::from_bytes([0x12; 8])
}

fn registry_file(world: &World, key: &SigningKey) -> RegistryFile {
    let mut file = world.registry_file_at(2);
    let mut other = file.routes[0].clone();
    other.id = RouteId::parse("records-v2").unwrap();
    file.routes.push(other);
    let backend = &file.backends[0];
    let annotation = backend
        .tools
        .iter()
        .find(|tool| tool.name.as_str() == WRITE.name())
        .unwrap();
    let undo = annotation.undo_tool.as_ref().unwrap();
    assert!(Tool::by_name(undo).is_none());
    let undo = backend
        .tools
        .iter()
        .find(|tool| &tool.name == undo)
        .unwrap();
    assert!(
        file.agents
            .iter()
            .flat_map(|a| &a.grants)
            .all(|grant| !grant.scopes.contains(&undo.scope))
    );
    let credential = |seed: u8, key: &SigningKey| Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
        public_key: key.public_key(),
        rp_id: webauthn::RP_ID.to_owned(),
        enrolled_at: world.now,
    };
    file.with_approver(ApproverEntry {
        person: PersonId::parse("person:requester").unwrap(),
        user: Some(user()),
        credentials: vec![credential(1, key)],
        revoked: false,
    })
    .with_approver(ApproverEntry {
        person: PersonId::parse("person:owner-1").unwrap(),
        user: None,
        credentials: vec![credential(
            2,
            &SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        )],
        revoked: false,
    })
}

fn signed_scope(
    registry: &Registry,
    root: &MintedToken,
    key: &SigningKey,
    arguments: &Value,
    body: &[u8],
    annotation: Arc<tatarus_token_service::annotation::AnnotationGrant>,
    gateway: Sha256Digest,
) -> (AnnotationAdmission, u32) {
    let now = annotation.task().issued;
    let entry = registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    let credential = &entry.credentials[0];
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let backend = BackendName::parse(CONNECTOR_NAME).unwrap();
    let tool = ToolName::parse(WRITE.name()).unwrap();
    let clauses = arguments
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| GrantClause {
            selector: GrantSelector::Tool {
                backend: backend.clone(),
                tool: tool.clone(),
            },
            argument: name.to_string(),
            bound: GrantBound::Equals(to_canonical_string(value)),
        })
        .collect();
    let owner = OwnerGrantTicket::open(
        registry,
        root.claims.txn.clone(),
        root.claims.sub.clone(),
        agent(),
        now,
        now.plus(common::HOUR),
        clauses,
    )
    .unwrap();
    let (challenge, digest) = owner.challenge();
    let assertion = webauthn::build_es256_assertion(&rp, key, &challenge, &digest, 0x05, 1);
    let (grant, counter) = owner
        .approve(
            registry,
            &rp,
            &AssertionResponse {
                credential_id: credential.credential_id.as_str(),
                authenticator_data: &assertion.auth_data,
                client_data_json: &assertion.client_data_json,
                signature: &assertion.signature_der,
            },
            0,
            now,
        )
        .unwrap();
    let ingress = private_dir();
    write_inputs(ingress.path(), grant.record(), body);
    let checked =
        AnnotationAdmission::load(ingress.path(), annotation, &rp, registry, gateway, now).unwrap();
    assert_eq!(checked.grant().digest(), grant.digest());
    (checked, counter)
}

fn write_inputs(dir: &std::path::Path, signed: &tatarus_core::SignedTaskGrant, body: &[u8]) {
    let statement = dir.join("grant.json");
    let request = dir.join("request.json");
    fs::write(&statement, canonical_bytes_of(signed).unwrap()).unwrap();
    fs::write(&request, body).unwrap();
    for path in [statement, request] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[tokio::test]
async fn annotation_requires_the_exact_signed_task_private_files_and_current_sender() {
    let mut world = World::new();
    world.annotation = true;
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let file = registry_file(&world, &key);
    let dir = private_dir();
    let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
    let registry =
        Registry::load(&world.signed_registry(&file), &world.roots, &guard, NOW).unwrap();
    let mut service = world.another_token_service();
    let mut req = root_request(&pod(AGENT_POD), world.agent_thumbprint);
    req.sub = Subject::User(user());
    req.session_started_at = Some(NOW);
    let root = service
        .mint_root(req, &world.roots, &RevocationSet::new(), NOW)
        .unwrap();
    let args = serde_json::json!({"record_id":RECORD, "note":"paid","idempotency_key":"k1"});
    let body = canonical_bytes_of(&serde_json::json!({
        "id":1, "jsonrpc":"2.0", "method":"tools/call",
        "params":{"name":WRITE.name(),"arguments":args}
    }))
    .unwrap();
    let gateway = sha256(b"sender certificate");
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let annotation = live::task(&root, &body, gateway);
    let (checked, _) = signed_scope(
        &registry,
        &root,
        &key,
        &from_serde_json(&args).unwrap(),
        &body,
        annotation.clone(),
        gateway,
    );
    let grant = checked.grant();
    let ingress = private_dir();
    let request = ingress.path().join("request.json");
    let statement = ingress.path().join("grant.json");
    let bytes = canonical_bytes_of(grant.record()).unwrap();
    fs::write(&statement, &bytes).unwrap();
    fs::write(&request, &body).unwrap();
    for path in [&statement, &request] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let load = |sender, now| {
        AnnotationAdmission::load(
            ingress.path(),
            annotation.clone(),
            &rp,
            &registry,
            sender,
            now,
        )
    };
    assert!(load(sha256(b"another gateway"), NOW).is_err());
    assert!(load(gateway, annotation.task().expires).is_err());
    fs::write(&request, b"{}").unwrap();
    assert!(load(gateway, NOW).is_err());
    fs::write(&request, &body).unwrap();
    let mut padded = bytes.clone();
    padded.push(b' ');
    fs::write(&statement, padded).unwrap();
    assert!(load(gateway, NOW).is_err());
    fs::write(&statement, bytes).unwrap();
    fs::set_permissions(&statement, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(gateway, NOW).is_err());
    fs::set_permissions(&statement, fs::Permissions::from_mode(0o600)).unwrap();
    let reloaded = load(gateway, NOW).unwrap();
    assert_eq!(reloaded.grant().digest(), grant.digest());
    let mut other = grant.record().clone();
    other.subject.clauses[0].bound = GrantBound::Unbounded;
    write_inputs(ingress.path(), &other, &body);
    assert!(load(gateway, NOW).is_err());
}

#[derive(Clone, Copy)]
enum Handoff {
    Supervisor,
    Direct,
    DuplicateTicket,
    Retry,
}

// The signed grant and the individual approval are distinct ceremonies. Both
// must bind the same user, agent, transaction and exact argument values.
#[allow(clippy::too_many_arguments)]
async fn authorize(
    deployment: Arc<Deployment<TokenServiceExchange>>,
    endpoint: Arc<TokenEndpoint>,
    clock: Arc<tatarus_core::ManualClock>,
    ca: &DevCa,
    source: Arc<IdentitySource>,
    root: &MintedToken,
    key: &SigningKey,
    arguments: Value,
    preview: Sha256Digest,
    preview_summary: String,
    body: Vec<u8>,
    proof: String,
    handoff: Handoff,
    annotation: Arc<tatarus_token_service::annotation::AnnotationGrant>,
    grant_state: &std::path::Path,
) -> Result<(Sha256Digest, Sha256Digest), HostError> {
    let now = clock.now();
    let loaded = deployment.trust();
    let registry = &loaded.registry;
    let entry = registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap();
    let credential = &entry.credentials[0];
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let backend = BackendName::parse(CONNECTOR_NAME).unwrap();
    let tool = ToolName::parse(WRITE.name()).unwrap();
    let (checked, counter) = signed_scope(
        registry,
        root,
        key,
        &arguments,
        &body,
        annotation,
        *source.current().certificate_thumbprint(),
    );
    let grant = checked.grant().clone();
    let grant_digest = grant.digest();
    let preinstall = matches!(handoff, Handoff::Supervisor | Handoff::Direct);
    if preinstall {
        assert!(deployment.install_task_grant(grant.clone()));
    }
    let checked = Arc::new(checked);
    deployment.replace_engine(
        World::engine(registry)
            .with_record_check(checked.clone())
            .with_grant_counter(Arc::new(tatarus_engine::GrantJournal::new(grant_state))),
    );

    let hold = webauthn::self_hold("finance::approve-note", CodeMode::Compare);
    let rule = hold.rule.clone();
    let versions = decision_versions(2);
    let approved_scope = registry
        .tool_at(&backend, &tool, now)
        .unwrap()
        .scope
        .clone();
    let subject = ApprovalSubject {
        tool_pin: registry.tool_at(&backend, &tool, now).unwrap().pin.digest,
        backend,
        tool,
        idempotency_key: Some("k1".to_owned()),
        arguments,
        target: ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        sub: root.claims.sub.clone(),
        actor_chain: vec![agent()],
        txn: root.claims.txn.clone(),
        policy_version: sha256(&canonical_bytes_of(&versions.policy_bundle_versions).unwrap())
            .to_prefixed(),
        holding_rules: BTreeSet::from([rule.clone()]),
        scopes: BTreeSet::from([approved_scope]),
        ticket_nonce: random_array().unwrap(),
        expires_at: now.plus(SINGLE_APPROVER_TTL),
        preview: PreviewBinding::Digest {
            digest: preview,
            enforced_at_commit: true,
        },
    };
    let spec = TicketSpec {
        ticket_id: TicketId::from_random(random_array().unwrap()),
        tenant: Namespace::parse("finance").unwrap(),
        subject,
        action_classes: ActionClasses::try_from(vec![WRITE.class()]).unwrap(),
        effect: WRITE.effect(),
        holds: vec![hold],
        created_at: now,
        async_ttl: None,
        max_wrong_code_attempts: 3,
        min_read_duration: Duration::ZERO,
        distinct_person_across_rules: true,
    };
    // Both independent ceremonies use the same durable authenticator store.
    let dir = private_dir();
    let mut counters = DurableCounters::create(dir.path()).unwrap();
    counters.enroll(&credential.credential_id).unwrap();
    assert!(counters.advance(&credential.credential_id, 0, counter));
    let mut adapters = network_adapters::Adapters::start(ca, source.clone(), clock.clone()).await;
    let exclusions = ExclusionContext::default();
    if matches!(handoff, Handoff::DuplicateTicket) {
        // The real Token Service rejects a second handoff of this ID.
        let held = tatarus_approval::Ticket::register(spec.clone(), registry, &exclusions).unwrap();
        endpoint.hold_approval_ticket(held).unwrap();
    }
    let mut host = ApprovalHost::new(deployment, endpoint, rp.clone(), clock.clone(), counters);
    let original_nonce = spec.subject.ticket_nonce;
    let display = DisplayInput {
        preview_summary: Some(preview_summary),
        ..DisplayInput::default()
    };
    let mut changed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    changed["params"]["arguments"]["note"] = serde_json::json!("another note");
    assert!(
        host.register(
            spec.clone(),
            display.clone(),
            grant.record().clone(),
            canonical_bytes_of(&changed).unwrap(),
            proof.clone(),
            &exclusions,
        )
        .is_err(),
        "a changed canonical call cannot enter the ceremony"
    );
    let mut weakened = spec.clone();
    weakened.distinct_person_across_rules = false;
    assert!(
        host.register(
            weakened,
            display.clone(),
            grant.record().clone(),
            body.clone(),
            proof.clone(),
            &exclusions,
        )
        .is_err(),
        "an adapter cannot relax separation of duties"
    );
    if matches!(handoff, Handoff::Supervisor) {
        let next = counter.checked_add(1).unwrap();
        let client = supervisor::SigningClient {
            key,
            credential: &credential.credential_id,
            counter: next,
            args: &spec.subject.arguments,
            scope: spec.subject.scopes.first().unwrap().as_str(),
            clock: &clock,
        };
        let preview = display.preview_summary.as_deref().unwrap().as_bytes();
        let h = Box::pin(client.confirm(host, &checked, preview, &proof, source, &adapters)).await;
        assert_eq!(
            DurableCounters::open(dir.path())
                .unwrap()
                .current(&credential.credential_id),
            Some(next)
        );
        adapters.stop().await;
        return Ok((h, grant_digest));
    }
    let (registered, rule) = if preinstall {
        // The direct-host cases also exercise negative login and replay checks.
        let summary = display.preview_summary.as_deref().unwrap();
        let (registered, rule) = host.register_annotation(&checked, summary.as_bytes(), proof)?;
        assert_eq!(
            registered.subject.policy_version,
            spec.subject.policy_version
        );
        assert_eq!(registered.subject.preview, spec.subject.preview);
        assert_eq!(registered.subject.scopes, spec.subject.scopes);
        (registered, rule)
    } else {
        // The duplicate-handoff case needs a caller-chosen duplicate ID.
        (
            host.register(
                spec,
                display,
                grant.record().clone(),
                body,
                proof,
                &exclusions,
            )?,
            rule,
        )
    };
    assert_ne!(registered.subject.ticket_nonce, original_nonce);
    let authenticated = adapters
        .authenticator
        .authenticate(webauthn::ORIGIN, "opaque-browser-session")
        .await
        .unwrap();
    let login = || authenticated.login();
    let id = &registered.ticket_id;
    let mut wrong_origin = login();
    wrong_origin.origin = "https://agent.example";
    assert!(
        host.open(
            id,
            wrong_origin,
            &exclusions,
            &rule,
            None,
            &mut adapters.notifier
        )
        .is_err()
    );
    assert!(
        host.open(
            id,
            login(),
            &exclusions,
            &rule,
            None,
            &mut adapters.notifier
        )
        .is_err()
    );
    adapters.confirm_delivery();
    let open_login = adapters
        .authenticator
        .authenticate(webauthn::ORIGIN, "opaque-browser-session")
        .await
        .unwrap();
    let page = host
        .open(
            id,
            open_login.login(),
            &exclusions,
            &rule,
            None,
            &mut adapters.notifier,
        )
        .unwrap();
    let h = registered.subject.digest().unwrap();
    let assertion = webauthn::build_es256_assertion(
        &rp,
        key,
        &page.challenge_id,
        &h,
        0x05,
        counter.checked_add(1).unwrap(),
    );
    let response = AssertionResponse {
        credential_id: credential.credential_id.as_str(),
        authenticator_data: &assertion.auth_data,
        client_data_json: &assertion.client_data_json,
        signature: &assertion.signature_der,
    };
    let mut other_session = login();
    other_session.session = sha256(b"another authenticated session");
    assert!(
        host.submit(
            id,
            other_session,
            &exclusions,
            page.challenge_id,
            &response,
            None,
            None
        )
        .is_err()
    );
    let submit_login = adapters
        .authenticator
        .authenticate(webauthn::ORIGIN, "opaque-browser-session")
        .await
        .unwrap();
    let result = host.submit(
        id,
        submit_login.login(),
        &exclusions,
        page.challenge_id,
        &response,
        None,
        None,
    );
    assert!(
        host.submit(
            id,
            login(),
            &exclusions,
            page.challenge_id,
            &response,
            None,
            None
        )
        .is_err(),
        "a completed challenge cannot stage twice"
    );
    drop(host);
    assert_eq!(
        DurableCounters::open(dir.path())
            .unwrap()
            .current(&credential.credential_id),
        counter.checked_add(1)
    );
    adapters.stop().await;
    assert_eq!(result?, TicketProgress::AllRulesApproved);
    Ok((h, grant_digest))
}

struct Pilot {
    world: World,
    ca: DevCa,
    source: Arc<IdentitySource>,
    workload: Arc<IdentitySource>,
    deployment: Arc<Deployment<TokenServiceExchange>>,
    tokens: TokenServiceProcess,
    root: MintedToken,
    connector: Connector,
    store: SocketStore,
    recovery: Option<recovery::Trial>,
    body: Vec<u8>,
    grant: Sha256Digest,
    approval: Sha256Digest,
    task: TempDir,
    _state: TempDir,
    _grant_state: TempDir,
}

impl Pilot {
    async fn new() -> Self {
        Self::configured(None, false, |_| {}).await
    }

    async fn configured(
        live_backend: Option<(&std::path::Path, u16)>,
        recover: bool,
        configure: impl FnOnce(&mut RegistryFile),
    ) -> Self {
        Self::with_handoff(live_backend, recover, configure, false, NOW).await
    }

    async fn with_handoff(
        live_backend: Option<(&std::path::Path, u16)>,
        recover: bool,
        configure: impl FnOnce(&mut RegistryFile),
        retry_after_refusal: bool,
        now: tatarus_core::UnixMillis,
    ) -> Self {
        let mut world = World::new_at(now);
        world.annotation = true;
        let ca = world.take_ca();
        let (source, start, life) = if let Some((dir, port)) = live_backend {
            let source = live::identity(
                &world,
                &ca,
                dir,
                "egress",
                &engine(),
                Some(&pod(GATEWAY_POD)),
            );
            world.connector_address = format!("localhost:{port}");
            world.inventory = Arc::new(tatarus_extproc_server::deployment::MtlsInventory::new(
                tatarus_net::Client::new(source.clone()),
                Handle::current(),
                GENEROUS,
            ));
            let current = tatarus_core::SystemClock.now();
            let life =
                Duration::from_millis(current.0.abs_diff(now.0)).saturating_add(common::HOUR);
            (source, current.min(now), life)
        } else {
            (
                identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock),
                now,
                common::HOUR,
            )
        };
        let issued = ca
            .issue_workload(&agent(), Some(&pod(AGENT_POD)), life, start)
            .unwrap();
        let workload = IdentitySource::fixed(
            tatarus_net::WorkloadIdentity::from_pem(
                issued.cert_chain_pem().as_bytes(),
                issued.private_key_pem().as_bytes(),
                ca.bundle_pem().as_bytes(),
            )
            .unwrap(),
            world.clock.clone(),
        );
        world.agent_thumbprint = sha256(issued.certificate_der());
        world.agent_certificate =
            tatarus_extproc_server::peer::percent_encode(issued.cert_chain_pem());
        let user_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let mut file = registry_file(&world, &user_key);
        configure(&mut file);
        let dir = private_dir();
        let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
        let registry =
            Registry::load(&world.signed_registry(&file), &world.roots, &guard, now).unwrap();
        let mut service = world.another_token_service();
        let working = service.published_working_certificates().to_vec();
        let mut req = root_request(&pod(AGENT_POD), world.agent_thumbprint);
        req.sub = Subject::User(user());
        req.session_started_at = Some(now);
        req.session_ends_at = Some(now.plus(common::HOUR));
        let root = service
            .mint_root(req, &world.roots, &RevocationSet::new(), now)
            .unwrap();
        service.set_approver_registry(registry);

        let trust = TokenTrust::new(
            world.roots.clone(),
            working.clone(),
            service.catalog(),
            decision_versions(file.version),
        );
        let record = Record {
            id: RecordId::parse(RECORD).unwrap(),
            body: "Invoice".to_owned(),
            notes: Vec::new(),
        };
        let preview = record.preview_digest().unwrap();
        let preview_summary = String::from_utf8(canonical_bytes_of(&record).unwrap()).unwrap();
        let grant_state = private_dir();
        let (store, port) = SocketStore::start(world.clock.clone(), record);
        let args = serde_json::json!({"record_id":RECORD, "note":"paid","idempotency_key":"k1"});
        let body = canonical_bytes_of(&serde_json::json!({
            "id":1, "jsonrpc":"2.0", "method":"tools/call",
            "params":{"name":WRITE.name(),"arguments":args}
        }))
        .unwrap();
        let (annotation, task) = live::task_at(
            &root,
            &body,
            *source.current().certificate_thumbprint(),
            now,
        );
        let connector = Connector::new(
            Authorizer::new(backend(), trust),
            Arc::new(port),
            world.clock.clone(),
        )
        .unwrap()
        .with_annotation_task(Some(annotation.clone()));
        let tokens = TokenServiceProcess::start(service, &world, &ca).await;
        let exchange = TokenServiceExchange::new(
            source.clone(),
            tokens.address.clone(),
            token_service_id(),
            Handle::current(),
            GENEROUS,
            world.clock.clone(),
        )
        .with_annotation(annotation.clone());
        let (deployment, recovery) = if recover {
            let (gateway, trial) = recovery::Trial::new(&world, exchange, working);
            (Arc::new(gateway), Some(trial))
        } else {
            let signer = world.pki.signer(&world.pki.node(&engine()));
            let journal = OutcomeJournal::open(
                &dir.path().join("dispatch-outcomes"),
                signer.writer().clone(),
                world.pki.roots.as_ref().clone(),
            )
            .unwrap();
            let recorder = DispatchRecorder::new(
                world.replicas.client(2, GENEROUS),
                signer,
                world.clock.clone(),
                RecorderConfig::default(),
            )
            .with_outcome_journal(journal);
            (
                Arc::new(world.build_with_recorder(Some(600), exchange, working, recorder)),
                None,
            )
        };
        world.reload_registry(&deployment, &file);
        let pkcs8 =
            PrivatePkcs8KeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap();
        let key =
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, pkcs8.secret_pkcs8_der()).unwrap();
        let leaf = CertificateDer::from(issued.certificate_der());
        let target = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
        let request =
            ExchangeRequest::new(&target, &http::Method::POST, &body, &root.compact_jws).unwrap();
        let proof = sign(&key, &leaf, &request, now).unwrap();
        let ceremony = |handoff| {
            Box::pin(authorize(
                deployment.clone(),
                tokens.endpoint.clone(),
                world.clock.clone(),
                &ca,
                source.clone(),
                &root,
                &user_key,
                from_serde_json(&args).unwrap(),
                preview,
                preview_summary.clone(),
                body.clone(),
                proof.clone(),
                handoff,
                annotation.clone(),
                grant_state.path(),
            ))
        };
        let handoff = if retry_after_refusal {
            assert!(matches!(
                ceremony(Handoff::DuplicateTicket).await,
                Err(HostError::TokenService)
            ));
            Handoff::Retry
        } else if live_backend.is_some() {
            Handoff::Supervisor
        } else {
            Handoff::Direct
        };
        // A new owner nonce and approval for the same exact request must
        // succeed. A leaked grant or a staged write would each prevent this.
        let (approval, grant) = ceremony(handoff).await.unwrap();
        assert!(
            tokens.records().is_empty(),
            "confirmation alone must not mint"
        );
        assert!(
            store.data.journal().is_empty(),
            "confirmation alone must not write"
        );
        Self {
            world,
            ca,
            source,
            workload,
            deployment,
            tokens,
            root,
            connector,
            store,
            recovery,
            body,
            grant,
            approval,
            task,
            _state: dir,
            _grant_state: grant_state,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_ticket_handoff_leaves_both_local_slots_free() {
    let pilot = Box::pin(Pilot::with_handoff(None, false, |_| {}, true, NOW)).await;
    assert!(pilot.store.data.journal().is_empty());
    assert!(pilot.tokens.records().is_empty());
    pilot.tokens.stop().await;
    drop(pilot.connector);
    pilot.store.stop().await;
}

pub(super) async fn check_reversal_evidence(version: u64) {
    let pilot = Pilot::configured(None, false, |file| {
        let tool = file.backends[0]
            .tools
            .iter_mut()
            .find(|t| t.name.as_str() == WRITE.name())
            .unwrap();
        match version {
            2 => tool.undo_evidence = None,
            3 => tool.undo_evidence.as_mut().unwrap().review_due_at = NOW,
            _ => tool.undo_evidence.as_mut().unwrap().image_digest = sha256(b"previous release"),
        }
    })
    .await;
    let world = &pilot.world;
    let registry = pilot.deployment.trust().registry.clone();
    let route = RouteId::parse(ROUTE).unwrap();
    let tool = ToolName::parse(WRITE.name()).unwrap();
    assert!(registry.assure_tool_call(&route, &tool, NOW).is_ok());
    let harness = Harness::start_gateway_as(
        pilot.deployment,
        pilot.ca,
        world.clock.clone(),
        pilot.source,
        |s| s,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) =
        submit_body(&mut envoy, world, &pilot.root.compact_jws, &pilot.body).await;
    let Some(EnvoyResponse::ImmediateResponse(denied)) = reply.response else {
        panic!("annotation forwarded without reversal evidence, case {version}");
    };
    assert_eq!(denied.status.unwrap().code, 403);
    assert_eq!(stream.finish().await, 0);
    let records = world.replicas.sorted(&world.pki.roots);
    assert_eq!(records.intents.len(), 1);
    assert_eq!(records.outcomes.len(), 1);
    assert_eq!(records.outcomes[0].statement().outcome, Outcome::NotSent);
    assert!(records.mints.is_empty());
    assert!(records.approval_uses.is_empty());
    assert!(pilot.store.data.journal().is_empty());
    harness.stop().await;
    assert!(pilot.store.stop().await.reopen().await.journal().is_empty());
}

fn open_calls(gateway: &Deployment<TokenServiceExchange>, root: &MintedToken) -> u32 {
    gateway
        .try_with_engine(|engine| {
            engine
                .behaviour()
                .counters_for_tenant(DOMAIN, &root.claims.txn)
                .expect("tracked tree")
                .in_flight
        })
        .expect("available engine")
}

pub(super) async fn run(unreadable: bool) {
    let pilot = Pilot::new().await;
    let world = &pilot.world;
    let peer = gateway_peer(&pilot.ca, world, pilot.source.clone()).await;
    let harness = Harness::start_gateway_as(
        Arc::clone(&pilot.deployment),
        pilot.ca,
        world.clock.clone(),
        pilot.source,
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let (mut stream, reply) =
        submit_body(&mut envoy, world, &pilot.root.compact_jws, &pilot.body).await;
    let (body, token) = forwarded(reply);
    assert_eq!(body, pilot.body);
    // The credential was released only after the replicated evidence. No
    // resource mutation is needed to make this ordering assertion.
    let durable: Vec<_> = world
        .replicas
        .quorum_page(0)
        .records
        .into_iter()
        .map(|wire| wire.into_stored().unwrap().record.kind())
        .collect();
    assert_eq!(
        durable,
        [
            StatementKind::TaskGrant,
            StatementKind::DispatchIntent,
            StatementKind::ApprovalUse,
            StatementKind::MintRecord,
        ]
    );
    let response = pilot.connector.handle(request(&body, &token), &peer).await;
    assert!(response.status().is_success(), "{response:?}");
    let result = response.into_body().collect().await.unwrap().to_bytes();
    let expected = if unreadable {
        stream.send(&response_headers("200")).await;
        stream.next().await.unwrap();
        stream.send(&response_body(b"garbage")).await;
        let response = stream.next().await.unwrap();
        assert!(
            matches!(response.response, Some(EnvoyResponse::ImmediateResponse(_))),
            "{response:?}"
        );
        assert_eq!(stream.finish().await, 0);
        Outcome::Unknown
    } else {
        answer_with(stream, &result).await;
        Outcome::Committed
    };

    assert_eq!(
        open_calls(&pilot.deployment, &pilot.root),
        u32::from(unreadable)
    );
    // The signed grant is still live, but the individual approval has
    // already been spent. No second intent or exchange may be opened.
    let (stream, reply) =
        submit_body(&mut envoy, world, &pilot.root.compact_jws, &pilot.body).await;
    assert!(matches!(
        reply.response,
        Some(EnvoyResponse::ImmediateResponse(_))
    ));
    assert_eq!(stream.finish().await, 0);

    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.task_grants.len(), 1);
    assert_eq!(sorted.intents.len(), 1);
    assert!(sorted.task_grant_for(&sorted.intents[0]).is_some());
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.task_grant_digest, Some(pilot.grant));
    assert_eq!(intent.approval_h, Some(pilot.approval));
    assert_eq!(intent.request_digest, sha256(&body));
    assert_eq!(sorted.approval_uses.len(), 1);
    assert_eq!(sorted.approval_uses[0].statement().h, pilot.approval);
    assert_eq!(
        sorted.approval_uses[0].statement().operation_id,
        intent.operation_id
    );
    assert_eq!(sorted.mints.len(), 1);
    let mint = sorted.mints[0].statement();
    assert_eq!(mint.approval_h, Some(pilot.approval));
    assert_eq!(mint.operation_id.as_ref(), Some(&intent.operation_id));
    assert_eq!(mint.request_digest, Some(intent.request_digest));
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.operation_id, intent.operation_id);
    assert_eq!(outcome.outcome, expected);
    let commit = pilot.store.data.commit(&intent.operation_id).unwrap();
    assert_eq!(commit.evidence.approval_h, pilot.approval);
    assert_eq!(commit.evidence.request_digest, intent.request_digest);
    let replay = pilot.connector.handle(request(&body, &token), &peer).await;
    let replay: serde_json::Value =
        serde_json::from_slice(&replay.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(replay["result"]["structuredContent"]["replayed"], true);
    assert_eq!(pilot.store.data.journal().len(), 1);
    harness.stop().await;
    // After a success or an ambiguous reply, reopen the actual resource
    // without its live handler and check the operation and its single effect.
    drop(pilot.connector);
    pilot.tokens.stop().await;
    let files = pilot.store.stop().await;
    let reopened = files.reopen().await;
    assert_eq!(
        reopened.commit(&intent.operation_id).as_ref(),
        Some(&commit)
    );
    assert_eq!(reopened.journal(), vec![commit]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_write_joins_the_signed_grant_intent_mint_and_resource_commit() {
    Box::pin(run(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_write_reply_is_unknown_even_when_the_resource_committed() {
    Box::pin(run(true)).await;
}

/// The default suite uses the gRPC client in place of the proxy. The live
/// test below additionally requires the caller to see the operation headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrecorded_write_is_recovered_without_a_second_effect() {
    let pilot = Box::pin(Pilot::configured(None, true, |_| {})).await;
    let world = &pilot.world;
    let peer = gateway_peer(&pilot.ca, world, pilot.source.clone()).await;
    let harness = Harness::start_gateway_as(
        Arc::clone(&pilot.deployment),
        pilot.ca,
        world.clock.clone(),
        pilot.source,
        |settings| settings,
    )
    .await;
    let mut envoy = harness.envoy().await;
    let (stream, reply) =
        submit_body(&mut envoy, world, &pilot.root.compact_jws, &pilot.body).await;
    let (body, token) = forwarded(reply);
    let response = pilot.connector.handle(request(&body, &token), &peer).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    let result = response.into_body().collect().await.unwrap().to_bytes();
    let commits = pilot.store.data.journal();
    assert_eq!(commits.len(), 1);
    let before = world.replicas.begin_disk_outage().await;
    answer_with(stream, &result).await;
    assert_eq!(open_calls(&pilot.deployment, &pilot.root), 1);
    drop(pilot.deployment);
    drop(envoy);
    harness.stop().await;
    drop(pilot.connector);
    pilot.tokens.stop().await;
    let files = pilot.store.stop().await;
    pilot
        .recovery
        .unwrap()
        .recover(world, before, &commits)
        .await;
    assert_eq!(files.reopen().await.journal(), commits);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatch_rechecks_the_approved_route_at_the_review_boundary() {
    use tatarus_envoy::{ExtAuthzOutcome, InboundHeaderNames, RouteAudiencePort, check_ext_authz};
    use tatarus_extproc_server::peer::read_forwarded_certificate;
    use tatarus_extproc_server::{Gateway as _, RequestSink};
    use tatarus_pep::{Call, Ports, PresentedToken, Ruling};

    let pilot = Pilot::new().await;
    let world = &pilot.world;
    let token = pilot.root.compact_jws;
    let gateway = pilot.deployment;
    let route = RouteId::parse(ROUTE).unwrap();
    let other = RouteId::parse("records-v2").unwrap();
    // The session comes from the same gateway, over its served path.
    let harness = Harness::start_gateway_as(
        gateway.clone(),
        pilot.ca,
        world.clock.clone(),
        pilot.source.clone(),
        |settings| settings,
    )
    .await;
    let session = open_session(
        &mut harness.envoy().await,
        &world.agent_certificate,
        ROUTE,
        &token,
    )
    .await;

    let peer = read_forwarded_certificate(
        &world.agent_certificate,
        gateway.trust_domain(),
        common::NOW,
    )
    .unwrap();
    let mut parts = gateway.begin(&route, Some(&peer));
    let call = Call {
        trace_id: tatarus_core::TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap(),
        route,
        caller: Some(peer.caller()),
        token: Some(PresentedToken::new(&token)),
        target: parts.target,
    };
    let names = InboundHeaderNames::new([":method", ":path", "authorization"]).unwrap();
    let ExtAuthzOutcome::Allow { admitted, .. } = check_ext_authz(&call, &names, &mut parts.ports)
    else {
        panic!("credential should pass admission");
    };
    let headers = mcp_headers(&session)
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()))
        .collect::<Vec<_>>();
    parts.ports.request_arrived(&headers, &pilot.body);
    let reply = parts.ports.engine(&call, &admitted);
    let Ruling::Allow(cleared) = admitted.engine(reply) else {
        panic!("the signed proof and policy should initially allow this call");
    };
    // Pause after policy and before the last pre-WAL route lookup. A
    // second signed route with the same audience cannot stand in for it.
    assert!(parts.ports.route_audience(&call.route).is_some());
    let redirected = parts.ports.route_audience(&other);
    world.clock.set(common::NOW.plus(common::HOUR));
    assert!(parts.ports.route_audience(&call.route).is_none());
    assert!(redirected.is_none());
    gateway.settle(cleared.abandon());
    harness.stop().await;
    assert!(pilot.store.data.journal().is_empty());
    assert_eq!(world.replicas.appends_attempted(), 0);
    assert!(pilot.store.stop().await.reopen().await.journal().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn an_approved_write_through_stock_envoy_commits_once() {
    for scenario in [
        WriteCase::WalUnavailable,
        WriteCase::IntentUnavailable,
        WriteCase::OtherTask,
        WriteCase::Commit,
        WriteCase::OutcomeUnavailable { retry: true },
    ] {
        Box::pin(run_write_pilot(scenario)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned Envoy executable in TATARUS_ENVOY_BIN"]
async fn an_unrecorded_approved_write_through_stock_envoy_recovers_its_original_outcome() {
    Box::pin(run_write_pilot(WriteCase::OutcomeUnavailable {
        retry: false,
    }))
    .await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteCase {
    WalUnavailable,
    IntentUnavailable,
    OtherTask,
    Commit,
    OutcomeUnavailable { retry: bool },
}

async fn run_write_pilot(scenario: WriteCase) {
    let dir = private_dir();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let outage = matches!(scenario, WriteCase::OutcomeUnavailable { .. });
    let pilot = Box::pin(Pilot::configured(Some((dir.path(), port)), outage, |_| {})).await;
    let world = &pilot.world;
    fs::write(dir.path().join("ca.pem"), pilot.ca.bundle_pem()).unwrap();
    let _proxy = live::identity(
        world,
        &pilot.ca,
        dir.path(),
        "envoy",
        &common::envoy::envoy(),
        None,
    );
    let tls = server_config(
        live::identity(
            world,
            &pilot.ca,
            dir.path(),
            "backend",
            &common::deployment::connector(),
            None,
        ),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let app = Arc::new(if scenario == WriteCase::OtherTask {
        pilot.connector.with_annotation_task(Some(live::task(
            &pilot.root,
            b"other request",
            *pilot.source.current().certificate_thumbprint(),
        )))
    } else {
        pilot.connector
    });
    // Switch off the replicas after the resource has committed, before
    // Envoy can forward the connector response to the processing server.
    let outage_start = Arc::new(std::sync::OnceLock::new());
    let fail = outage.then(|| {
        (
            pilot.store.data.clone(),
            world.replicas.clone(),
            outage_start.clone(),
        )
    });
    let handler = move |request, peer: Arc<tatarus_net::PeerIdentity>| {
        let app = app.clone();
        let fail = fail.clone();
        async move {
            let response = app.handle(request, &peer).await;
            if let Some((store, replicas, before)) = fail
                && before.get().is_none()
                && !store.journal().is_empty()
            {
                before.set(replicas.begin_disk_outage().await).unwrap();
            }
            response
        }
    };
    let serving = tokio::spawn(tatarus_net::serve(
        listener,
        tls,
        ServerLimits::default(),
        handler,
        async {
            let _stopped = stopped.await;
        },
    ));
    let harness = Harness::start_gateway_as(
        pilot.deployment,
        pilot.ca,
        world.clock.clone(),
        pilot.source,
        |settings| settings,
    )
    .await;
    let (envoy, destination) = live::start(
        dir.path(),
        harness.addr.port(),
        port,
        pilot.workload.clone(),
    )
    .await;
    let client = tatarus_net::Client::new(pilot.workload);
    let session = gateway_session(&client, &destination, &pilot.root.compact_jws).await;
    let call = || request_in(&session, &pilot.body, &pilot.root.compact_jws);
    if scenario == WriteCase::WalUnavailable {
        // The first append for a write is the signed task grant.
        world.replicas.set_all(common::Mode::Refuse);
    } else if scenario == WriteCase::IntentUnavailable {
        // A durable grant alone must never release a credential.
        world.replicas.refuse_intents();
    }
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    let status = result.status();
    if outage {
        let records = world.replicas.sorted(&world.pki.roots);
        let operation = records.intents[0].statement().operation_id.to_string();
        for (name, expected) in [
            ("x-tatarus-outcome-record", "unrecorded"),
            ("x-tatarus-operation", operation.as_str()),
        ] {
            let mut values = result.headers().get_all(name).iter();
            assert_eq!(values.next().expect("missing recovery header"), expected);
            assert!(values.next().is_none(), "duplicate {name}");
        }
    } else {
        assert!(!result.headers().contains_key("x-tatarus-outcome-record"));
        assert!(!result.headers().contains_key("x-tatarus-operation"));
    }
    let payload = result.into_body().collect().await.unwrap().to_bytes();
    if scenario != WriteCase::Commit && !outage {
        let records = world.replicas.sorted(&world.pki.roots);
        assert!(pilot.store.data.journal().is_empty());
        if scenario != WriteCase::OtherTask {
            assert_eq!(status, http::StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                records.task_grants.len(),
                usize::from(scenario == WriteCase::IntentUnavailable)
            );
            assert!(records.intents.is_empty());
            assert!(records.mints.is_empty());
            assert!(records.approval_uses.is_empty());
            assert!(records.outcomes.is_empty());
        } else {
            assert_eq!(status, http::StatusCode::GATEWAY_TIMEOUT);
            assert_eq!(records.intents.len(), 1);
            assert_eq!(records.mints.len(), 1);
            assert_eq!(records.approval_uses.len(), 1);
            assert_eq!(records.outcomes.len(), 1);
            assert_eq!(records.outcomes[0].statement().outcome, Outcome::Unknown);
        }
        drop(envoy);
        harness.stop().await;
        stop.send(()).unwrap();
        serving.await.unwrap();
        pilot.tokens.stop().await;
        assert!(pilot.store.stop().await.reopen().await.journal().is_empty());
        if scenario != WriteCase::WalUnavailable {
            world.replicas.verify_recovery(2).await;
        }
        return;
    }
    let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(status, http::StatusCode::OK, "unexpected refusal {json}");
    assert_eq!(json["result"]["structuredContent"]["replayed"], false);
    if matches!(
        scenario,
        WriteCase::Commit | WriteCase::OutcomeUnavailable { retry: true }
    ) {
        let retry = client.send(&destination, call(), GENEROUS).await.unwrap();
        assert!(
            retry.status().is_client_error(),
            "unexpected second response {}",
            retry.status()
        );
    }
    drop(client);
    drop(envoy);
    harness.stop().await;
    stop.send(()).unwrap();
    serving.await.unwrap();
    pilot.tokens.stop().await;
    if let Some(trial) = pilot.recovery {
        trial
            .recover(
                world,
                *outage_start.get().unwrap(),
                &pilot.store.data.journal(),
            )
            .await;
    }
    let commit = verify_commit(
        world,
        &pilot.store.data,
        &pilot.body,
        pilot.grant,
        pilot.approval,
    );
    let before = pilot.store.data.read(&commit.record).await.unwrap();
    assert_eq!(before.notes.as_slice(), std::slice::from_ref(&commit.note));
    let files = pilot.store.stop().await;
    world.replicas.verify_recovery(2).await;

    verify_retraction(&files, commit, before).await;
}

fn verify_commit(
    world: &World,
    store: &MemoryBackend,
    body: &[u8],
    grant: Sha256Digest,
    approval: Sha256Digest,
) -> tatarus_connector::JournalEntry {
    let sorted = world.replicas.sorted(&world.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert!(sorted.task_grant_for(&sorted.intents[0]).is_some());
    assert_eq!(sorted.approval_uses.len(), 1);
    assert_eq!(sorted.mints.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.task_grant_digest, Some(grant));
    assert_eq!(intent.approval_h, Some(approval));
    assert_eq!(intent.request_digest, sha256(body));
    // The digest came from the signing page delivered over the Unix socket.
    // Verify it independently in each signed record and the durable effect.
    assert_eq!(sorted.approval_uses[0].statement().h, approval);
    assert_eq!(sorted.mints[0].statement().approval_h, Some(approval));
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::Committed);
    assert_eq!(store.journal().len(), 1);
    let commit = store.commit(&intent.operation_id).unwrap();
    assert_eq!(commit.evidence.approval_h, approval);
    assert_eq!(commit.evidence.request_digest, intent.request_digest);
    assert_eq!(commit.record.as_str(), RECORD);
    assert_eq!(commit.note.text.as_str(), "paid");
    assert_eq!(commit.note.key.as_str(), "k1");
    commit
}

async fn verify_retraction(
    files: &super::store::Files,
    commit: tatarus_connector::JournalEntry,
    before: Record,
) {
    // Reconcile the recovered transaction with the gateway's evidence.
    // The operator retracts the note only after this first restart.
    let restored = files.reopen().await;
    assert_eq!(restored.journal(), vec![commit.clone()]);
    assert_eq!(restored.read(&commit.record).await.unwrap(), before);
    assert_eq!(
        restored.retract(&commit.record, commit.note.id).unwrap(),
        commit.note
    );
    assert!(restored.retract(&commit.record, commit.note.id).is_err());
    drop(restored);

    // A second restart must preserve both the retraction and the original
    // operation. The journal is still the authority for an uncertain reply.
    let restored = files.reopen().await;
    assert!(
        restored
            .read(&commit.record)
            .await
            .unwrap()
            .notes
            .is_empty()
    );
    assert!(
        restored
            .commit(&commit.evidence.operation)
            .unwrap()
            .retracted
    );
    assert!(restored.retract(&commit.record, commit.note.id).is_err());
    let mut expected = commit;
    expected.retracted = true;
    assert_eq!(restored.journal(), vec![expected]);
}
