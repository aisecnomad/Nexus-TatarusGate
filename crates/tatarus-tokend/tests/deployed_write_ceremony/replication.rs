//! Loopback only. Run the configured Token Service with evaluation keys and
//! the ordinary low-impact read protocol, with one failing WAL member.

use super::*;
use tatarus_core::Txn;
use tatarus_wal::wire::{ReadResponse, WireRecord};

fn read_fixture() -> Fixture {
    let f = Fixture::new(KeyCustody::Evaluation, SystemClock.now());
    let mut catalog = f.catalog_doc(1);
    let agent = &mut catalog.agents[1];
    agent
        .allowed_targets
        .insert(agent.name.clone(), agent.supported_scopes.clone());
    let backend = &mut catalog.backends[0];
    let read = ScopeName::parse("payments:read").unwrap();
    backend.high_impact_tools.clear();
    backend.destructive_scopes.clear();
    backend
        .read_only_tools
        .insert(ToolName::parse("pay.read").unwrap(), read.clone());
    backend.supported_scopes = BTreeSet::from([read]);
    agent
        .allowed_targets
        .insert(backend.name.clone(), backend.supported_scopes.clone());
    f.write_catalog(&catalog);
    f
}

fn reader_access(f: &Fixture) -> WalAccess {
    WalAccess::new()
        .allow_writer(f.processor.clone(), [StatementKind::DispatchIntent])
        .allow_writer(f.service.clone(), [StatementKind::MintRecord])
        .allow_reader(f.service.clone())
        .allow_reader(f.processor.clone())
}

fn read_intent(f: &Fixture, txn: &Txn) -> DispatchIntent {
    DispatchIntent {
        operation_id: OperationId::from_random([0x41; 16]),
        node: f.processor.clone(),
        time: f.now,
        txn: txn.clone(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        actor: f.specialist.clone(),
        backend: name("payments-mcp"),
        tool: ToolName::parse("pay.read").unwrap(),
        target: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        request_digest: sha256(b"read one payment"),
        idempotency_key_digest: None,
        tool_pin: sha256(b"pay.read-v1"),
        registry_version: 1,
        policy_bundle_versions: BundleVersions::new(BTreeMap::from([(
            Namespace::parse("platform").unwrap(),
            1,
        )]))
        .unwrap(),
        revocation_seq: 0,
        call_deadline: f.now.plus(Duration::from_secs(60)),
        high_impact: false,
        task_grant_digest: None,
        approval_h: None,
    }
}

fn sign(f: &Fixture, intent: &DispatchIntent) -> tatarus_wal::WalRecord {
    let key = SigningKey::from_pkcs8(
        SignatureAlgorithm::Ed25519,
        &f.processor_wal_key.to_pkcs8().unwrap(),
    )
    .unwrap();
    NodeSigner::new(
        Arc::new(key),
        KeyCustody::Evaluation,
        f.processor_wal_chain.clone(),
        &f.roots,
        f.now,
    )
    .unwrap()
    .sign(&Statement::Intent(intent.clone()), &SystemClock)
    .unwrap()
}

#[test]
fn duplicate_and_conflicting_intents_at_different_positions_share_one_decision() {
    let f = read_fixture();
    let catalog = tatarus_token_service::SignedEntryCatalog::load_from_bytes(
        &fs::read(f.path("entry-catalog.json")).unwrap(),
        &f.roots,
        2,
        f.now,
    )
    .unwrap();
    let mut service = TokenService::new(
        f.service.clone(),
        ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
        SignatureAlgorithm::Es256,
        &SoftwareKeyStore::open(&f.path("km")).unwrap(),
        catalog,
        f.now,
    )
    .unwrap();
    let intent = read_intent(&f, &Txn::from_random([1; 16]));
    let signed = sign(&f, &intent);
    let page = |position: u64, record: &tatarus_wal::WalRecord| ReadResponse {
        records: vec![WireRecord {
            position,
            envelope: record.envelope().clone(),
            node_chain: f.processor_wal_chain.clone(),
        }],
        next_after: position,
        last_position: position,
    };
    let member = |port| ReplicaSpec {
        address: Address::new("127.0.0.1", port).unwrap(),
        identity: spiffe("tatarus-system", &format!("wal-{port}")),
    };
    let peers = [member(7001), member(7002), member(7003)];
    let quorum = tatarus_wal::client::QuorumSet::new(peers.to_vec(), 2).unwrap();
    let feed = |peer: &ReplicaSpec| {
        IntentFeed::for_quorum_member((*f.roots).clone(), reader_access(&f), &quorum, peer)
    };
    let mut other = member(7004);
    assert!(feed(&other).is_none());
    other.identity = peers[0].identity.clone();
    assert!(feed(&other).is_none());
    let [mut first, mut second, mut third] = peers.each_ref().map(|peer| feed(peer).unwrap());
    second = second.starting_after(7);
    for position in 1..=2 {
        let report = first
            .apply_page(page(position, &signed), &mut service, f.now)
            .unwrap();
        assert_eq!(report.pending_quorum, 1);
        assert_eq!(report.intents_stored, 0);
        assert!(!service.holds_intent(&intent.operation_id, signed.digest()));
    }
    assert_eq!(
        second
            .apply_page(page(8, &signed), &mut service, f.now)
            .unwrap()
            .intents_stored,
        1
    );
    assert!(
        second
            .apply_page(page(7, &signed), &mut service, f.now)
            .is_err()
    );
    assert_eq!((first.cursor(), second.cursor(), third.cursor()), (2, 8, 0));
    assert!(service.holds_intent(&intent.operation_id, signed.digest()));
    let conflicting = sign(
        &f,
        &DispatchIntent {
            request_digest: sha256(b"other"),
            ..intent.clone()
        },
    );
    let refused = third
        .apply_page(page(1, &conflicting), &mut service, f.now)
        .unwrap();
    assert_eq!(refused.intents_refused.len(), 1);
    // A subsequent copy of the original cannot clear the contradiction.
    first
        .apply_page(page(3, &signed), &mut service, f.now)
        .unwrap();
    assert!(!service.holds_intent(&intent.operation_id, signed.digest()));
    assert!(!service.holds_intent(&intent.operation_id, conflicting.digest()));
}

fn read_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now()
        .checked_add(Duration::from_secs(2))
        .unwrap()
}

async fn with_failed_member(failed: usize) {
    let f = read_fixture();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut peers = Vec::new();
    let mut members = Vec::new();
    let mut stops = Vec::new();
    // A connection to this address can never finish the TLS handshake. A
    // serial reader waiting here would miss the 1.5 s exchange deadline.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for n in 0..3 {
        let id = spiffe("tatarus-system", &format!("wal-{n}"));
        let addr = if n == failed && n != 1 {
            silent.local_addr().unwrap()
        } else {
            let actual = if n == failed {
                spiffe("tatarus-system", "not-the-enrolled-replica")
            } else {
                id.clone()
            };
            let (addr, _, stop) = start_wal_member(
                &f,
                clock.clone(),
                reader_access(&f),
                WalProfile::PRODUCTION,
                &actual,
                &format!("replica-{n}"),
            )
            .await;
            stops.push((n, stop));
            addr
        };
        peers.push(json!({"host": "127.0.0.1", "port": addr.port(), "identity": id}));
        members.push(ReplicaSpec {
            address: Address::new("127.0.0.1", addr.port()).unwrap(),
            identity: id,
        });
    }
    let (rev, entry, freshness, _updates, stop_rev) =
        start_live_revocation(&f, clock.clone()).await;
    let mut config = f.config_json(members[0].address.port(), rev.port(), 1, &entry, &freshness);
    config["approval_desk"] = Value::Null;
    config["receipt_wal"]["replicas"] = json!(peers);
    config["receipt_wal"]["quorum"] = json!(2);
    config["intent_feed"]["all_replicas"] = json!(true);
    let running = f.load_config(&config).unwrap().start().await.unwrap();
    let token = running.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(running.run(async move {
        stopped.await.ok();
    }));
    let (root, specialist, certificate) = specialist_root(
        &f,
        clock.clone(),
        token,
        name("specialist-agent"),
        Subject::Service(spiffe("finance", "scheduler")),
    )
    .await;
    let (processor, _) = f.identity_source(&f.processor, None, clock.clone());
    let transport = Arc::new(MtlsTransport::new(Client::new(processor)));
    let writer = WalClient::with_deadline(
        Replication::quorum(members.clone(), 2).unwrap(),
        transport.clone(),
        Duration::from_secs(1),
    )
    .require_access_document(1, sha256(b"wal-access-v1"));
    let mut intent = read_intent(&f, &root.txn);
    let record = sign(&f, &intent);
    let (gateway, _) =
        f.identity_source(&f.gateway, Some(&PodUid::parse("pod-gw-1").unwrap()), clock);
    let client = Client::new(gateway);
    let exchange = async |digest| {
        let request = ExchangeBody {
            grant_type: TOKEN_EXCHANGE_GRANT.to_owned(),
            subject_token: root.access_token.clone(),
            subject_token_type: tatarus_tokend::wire::ACCESS_TOKEN_TYPE.to_owned(),
            requested_token_type: None,
            audience: intent.backend.clone(),
            tool: Some(intent.tool.clone()),
            scope: BTreeSet::from([ScopeName::parse("payments:read").unwrap()]),
            actor: Some(ActorBody {
                spiffe_id: f.specialist.clone(),
                pod_uid: specialist.pod_uid().unwrap().clone(),
                certificate_chain: vec![b64_encode(certificate.certificate_der())],
                proof: None,
            }),
            operation: Some(OperationBody {
                operation_id: intent.operation_id.clone(),
                request_digest: intent.request_digest,
                intent_digest: Some(digest),
            }),
            canonical_request: None,
            egress: None,
        };
        send_mtls_json(
            &client,
            token,
            &f.service,
            Method::POST,
            EXCHANGE_PATH,
            Some(&serde_json::to_vec(&request).unwrap()),
        )
        .await
    };
    if failed == 0 {
        // A partial write on one live member must not authorize an exchange,
        // even when two members are available to acknowledge a mint.
        let partial = WalClient::with_deadline(
            Replication::single(members[1].clone()),
            transport.clone(),
            Duration::from_secs(1),
        )
        .require_access_document(1, sha256(b"wal-access-v1"));
        partial.append(&record).await.unwrap();
        let (status, body) =
            tokio::time::timeout(Duration::from_secs(3), exchange(record.digest()))
                .await
                .unwrap();
        assert!(!status.is_success());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["reason"],
            "overloaded"
        );
        for (index, expected) in [(1, 2), (2, 1)] {
            let page = transport
                .read_page(&members[index], 0, 10, read_deadline())
                .await
                .unwrap();
            assert_eq!(
                page.last_position, expected,
                "minority record must not mint"
            );
        }
    }
    let receipt = writer.append(&record).await.unwrap();
    assert_eq!(receipt.acks().len(), 2);
    assert_eq!(receipt.digest(), record.digest());
    if failed == 1 {
        // This is a real WAL peer with a valid certificate from the same CA,
        // but the identity does not belong to this slot.
        let deadline = read_deadline();
        assert!(
            transport
                .read_page(&members[failed], 0, 1, deadline)
                .await
                .is_err()
        );
        let (status, body) =
            tokio::time::timeout(Duration::from_secs(3), exchange(sha256(b"wrong")))
                .await
                .unwrap();
        assert!(!status.is_success());
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["reason"],
            "overloaded"
        );
    }
    let (status, body) = exchange(receipt.digest()).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<TokenResponse>(&body).unwrap().txn,
        root.txn
    );
    // Neither repeated observations nor a repeated exchange can spend the
    // operation a second time.
    assert!(!exchange(receipt.digest()).await.0.is_success());
    for (index, member) in members.iter().enumerate().filter(|(i, _)| *i != failed) {
        let deadline = read_deadline();
        let page = transport.read_page(member, 0, 10, deadline).await.unwrap();
        assert_eq!(
            page.last_position, 3,
            "member {index} expected root, intent and one mint"
        );
    }
    if failed == 1 {
        // Now only one enrolled member remains. The processor cannot claim
        // durability and must not send an exchange for the second operation.
        let (_, close) = stops.pop().unwrap();
        close.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while transport.health(&members[2], read_deadline()).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        intent.operation_id = OperationId::from_random([0x42; 16]);
        assert!(writer.append(&sign(&f, &intent)).await.is_err());
    }
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    stop_rev.send(()).unwrap();
    drop(stops);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authenticated_read_survives_each_single_wal_failure_but_not_loss_of_quorum() {
    for failed in 0..3 {
        Box::pin(with_failed_member(failed)).await;
    }
}
