//! Exercise the complete signing protocol over a connected Unix socket.
//! The signing application sees only the frames an external supervisor sees.

use super::*;
use serde_json::{Value as Json, json};
use tatarus_extproc_server::approval_host::supervisor::Supervisor;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

async fn send(stream: &mut UnixStream, value: Json) {
    let mut frame = serde_json::to_vec(&value).unwrap();
    frame.push(b'\n');
    stream.write_all(&frame).await.unwrap();
}

async fn receive(stream: &mut BufReader<UnixStream>) -> Json {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert!(line.ends_with('\n'));
    serde_json::from_str(&line).unwrap()
}

// Sign the actual challenge delivered on the wire. The authenticator has
// neither the host's private challenge ID nor the original ticket.
fn assertion(challenge: &str, credential: &CredentialId, key: &SigningKey, count: u32) -> Json {
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let client = serde_json::to_vec(&json!({
        "type": "webauthn.get", "challenge": challenge,
        "origin": webauthn::ORIGIN, "crossOrigin": false
    }))
    .unwrap();
    let mut data = rp.rp_id_hash().to_vec();
    data.push(0x05); // User present and verified.
    data.extend_from_slice(&count.to_be_bytes());
    let mut signed = data.clone();
    signed.extend_from_slice(sha256(&client).as_bytes());
    let signature = webauthn::fixed_es256_to_der(&key.sign(&signed).unwrap());
    json!({
        "origin": webauthn::ORIGIN,
        "session": "opaque-browser-session",
        "credential_id": credential.as_str(),
        "authenticator_data": b64url_encode(&data),
        "client_data_json": b64url_encode(&client),
        "signature": b64url_encode(&signature),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_confirms_the_displayed_annotation_and_persists_the_counter() {
    let mut world = World::new();
    world.annotation = true;
    let ca = world.take_ca();
    let source = identity_of(&ca, &engine(), Some(&pod(GATEWAY_POD)), &world.clock);
    let gateway = *source.current().certificate_thumbprint();
    let issued = ca
        .issue_workload(&agent(), Some(&pod(AGENT_POD)), common::HOUR, NOW)
        .unwrap();
    world.agent_thumbprint = sha256(issued.certificate_der());
    let user_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let file = registry_file(&world, &user_key);
    let state = private_dir();
    let guard = VersionGuard::open(&state.path().join("versions.json")).unwrap();
    let registry =
        Registry::load(&world.signed_registry(&file), &world.roots, &guard, NOW).unwrap();
    let credential = registry
        .approver_by_person(&PersonId::parse("person:requester").unwrap())
        .unwrap()
        .credentials[0]
        .credential_id
        .clone();
    let mut service = world.another_token_service();
    let working = service.published_working_certificates().to_vec();
    let mut req = root_request(&pod(AGENT_POD), world.agent_thumbprint);
    req.sub = Subject::User(user());
    req.session_started_at = Some(NOW);
    let root = service
        .mint_root(req, &world.roots, &RevocationSet::new(), NOW)
        .unwrap();
    let args = json!({"record_id": RECORD, "note": "paid", "idempotency_key": "k1"});
    let body = canonical_bytes_of(&json!({
        "id": 1, "jsonrpc": "2.0", "method": "tools/call",
        "params": {"name": WRITE.name(), "arguments": args}
    }))
    .unwrap();
    let annotation = live::task(&root, &body, gateway);
    let (admission, count) = signed_scope(
        &registry,
        &root,
        &user_key,
        &from_serde_json(&args).unwrap(),
        &body,
        annotation.clone(),
        gateway,
    );
    service.set_approver_registry(registry);
    let tokens = TokenServiceProcess::start(service, &world, &ca).await;
    let exchange = TokenServiceExchange::new(
        source.clone(),
        tokens.address.clone(),
        token_service_id(),
        Handle::current(),
        GENEROUS,
        world.clock.clone(),
    )
    .with_annotation(annotation);
    let deployment = world.deployment_with(Some(600), exchange, working);
    world.reload_registry(&deployment, &file);
    assert!(deployment.install_task_grant(admission.grant().clone()));
    let pkcs8 = PrivatePkcs8KeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap();
    let key = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, pkcs8.secret_pkcs8_der()).unwrap();
    let leaf = CertificateDer::from(issued.certificate_der());
    let target = ResourceUri::parse(CONNECTOR_RESOURCE).unwrap();
    let request =
        ExchangeRequest::new(&target, &http::Method::POST, &body, &root.compact_jws).unwrap();
    let proof = sign(&key, &leaf, &request, NOW).unwrap();
    let mut record = Record {
        id: RecordId::parse(RECORD).unwrap(),
        body: "Invoice".to_owned(),
        notes: Vec::new(),
    };
    let preview = canonical_bytes_of(&record).unwrap();
    let dir = private_dir();
    let mut counters = DurableCounters::create(dir.path()).unwrap();
    counters.enroll(&credential).unwrap();
    assert!(counters.advance(&credential, 0, count));
    let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
    let mut host = ApprovalHost::new(
        deployment,
        tokens.endpoint.clone(),
        rp,
        world.clock.clone(),
        counters,
    );
    record.id = RecordId::parse("inv-2026-002").unwrap();
    let other_record = canonical_bytes_of(&record).unwrap();
    let mut padded = preview.clone();
    padded.push(b' ');
    for invalid in [&other_record, &padded] {
        assert!(matches!(
            host.register_annotation(&admission, invalid, proof.clone()),
            Err(HostError::Binding)
        ));
    }
    let adapters =
        network_adapters::Adapters::start(&ca, source.clone(), world.clock.clone()).await;
    adapters.confirm_delivery();
    let next = count.checked_add(1).unwrap();
    let (server, client) = UnixStream::pair().unwrap();
    let supervisor = async {
        Supervisor::from_stream(server)
            .await
            .unwrap()
            .confirm(
                host,
                &admission,
                &preview,
                adapters.config.clone(),
                tatarus_net::Client::new(source),
            )
            .await
            .unwrap();
    };
    let application = async {
        let mut stream = BufReader::new(client);
        send(
            stream.get_mut(),
            json!({
                "origin": webauthn::ORIGIN, "session": "opaque-browser-session", "proof": proof,
            }),
        )
        .await;
        let page = receive(&mut stream).await;
        assert_eq!(page["tool"], WRITE.name());
        assert_eq!(page["target"], CONNECTOR_RESOURCE);
        assert_eq!(page["credentials"], json!([credential.as_str()]));
        assert_eq!(page["preview"]["digest"], sha256(&preview).to_prefixed());
        assert_eq!(
            page["preview"]["summary"],
            std::str::from_utf8(&preview).unwrap()
        );
        assert_eq!(page["preview"]["enforced_at_commit"], true);
        assert!(!page["compare_code"].as_str().unwrap().is_empty());
        assert_eq!(page["arguments"].as_array().unwrap().len(), 3);
        for argument in page["arguments"].as_array().unwrap() {
            let name = argument["name"].as_str().unwrap();
            assert_eq!(argument["canonical_value"], args[name].to_string());
        }
        world
            .clock
            .advance(tatarus_approval::DEFAULT_MIN_READ_DURATION);
        let response = assertion(
            page["challenge"].as_str().unwrap(),
            &credential,
            &user_key,
            next,
        );
        send(stream.get_mut(), response).await;
        assert_eq!(receive(&mut stream).await, json!({"approved": true}));
    };
    tokio::time::timeout(GENEROUS, async { tokio::join!(supervisor, application) })
        .await
        .expect("the single approval ceremony must complete");
    assert_eq!(
        DurableCounters::open(dir.path())
            .unwrap()
            .current(&credential),
        Some(next)
    );
    assert!(
        tokens.records().is_empty(),
        "confirmation alone must not mint"
    );
    adapters.stop().await;
    tokens.stop().await;
}
