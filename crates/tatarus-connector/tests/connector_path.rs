//! The connector acts only on a credential minted for it, bound to the peer
//! that presents it, carrying the tool's scope, and spent once. Everything
//! else is refused with a fixed reason, and the backend is not touched.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{
    OTHER_POD, T0, World, annotate, backend, body_json, get_record, mcp, mcp_in_session, pod,
    tools_call,
};
use http::StatusCode;
use tatarus_connector::uds::{BackendCredential, UdsBackend};
use tatarus_connector::{
    Annotation, ArrivalKind, BackendError, BackendFuture, BackendPort, Connector, IdempotencyKey,
    JournalEntry, MAX_NOTES_PER_RECORD, MemoryBackend, NoteText, Record, RecordId, TokenTrust,
    WriteContext,
};
use tatarus_core::{Namespace, OperationId};
use tatarus_net::{PeerCredPolicy, PeerIdentity};
use tatarus_token_service::MintedToken;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

struct Path {
    world: World,
    svc: tatarus_token_service::TokenService,
    backend: Arc<MemoryBackend>,
    connector: Connector,
    gateway: PeerIdentity,
    agent: PeerIdentity,
}

impl Path {
    async fn new() -> Self {
        let world = World::new();
        let svc = world.token_service();
        let backend = backend(world.clock.clone());
        let connector = world.connector(&svc, backend.clone());
        let gateway = world.gateway_peer().await;
        let agent = world.agent_peer().await;
        Self {
            world,
            svc,
            backend,
            connector,
            gateway,
            agent,
        }
    }

    fn bound(&mut self, body: &str) -> String {
        self.world
            .bound(&mut self.svc, &self.gateway, &self.agent, body, None)
            .compact_jws
    }

    async fn approved(&mut self, body: &str) -> String {
        self.approved_credential(body).await.compact_jws
    }

    async fn approved_credential(&mut self, body: &str) -> MintedToken {
        let record = self
            .backend
            .read(&RecordId::parse("inv-2026-001").unwrap())
            .await
            .unwrap();
        self.world.bound(
            &mut self.svc,
            &self.gateway,
            &self.agent,
            body,
            Some(record.preview_digest().unwrap()),
        )
    }

    fn credential(&mut self, scopes: &[&str]) -> String {
        self.world
            .credential(&mut self.svc, &self.gateway, &self.agent, scopes, T0)
            .compact_jws
    }
}

#[tokio::test]
async fn the_read_returns_the_record_to_the_gateway_with_a_read_credential() {
    let mut path = Path::new().await;
    let token = path.bound(&get_record(1, "inv-2026-001"));
    let response = path
        .connector
        .handle(
            mcp(&get_record(1, "inv-2026-001"), Some(&token)),
            &path.gateway,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = body_json(response).await;
    assert_eq!(body["id"], 1);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(body["result"]["structuredContent"]["id"], "inv-2026-001");
    assert!(
        body["result"]["structuredContent"]["body"]
            .as_str()
            .unwrap()
            .starts_with("Invoice 2026-001")
    );
}

#[tokio::test]
async fn the_write_is_made_once_and_the_retry_of_the_same_dispatch_is_the_same_write() {
    let mut path = Path::new().await;
    let request = annotate(2, "inv-2026-001", "paid in full", "k-0001");
    let token = path.approved(&request).await;

    let first = path
        .connector
        .handle(mcp(&request, Some(&token)), &path.gateway)
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let first = body_json(first).await;
    assert_eq!(first["result"]["structuredContent"]["replayed"], false);
    let note = first["result"]["structuredContent"]["note"].clone();

    // The gateway's one retry after an unknown outcome: same credential, same
    // bytes. The backend is not written again.
    let again = path
        .connector
        .handle(mcp(&request, Some(&token)), &path.gateway)
        .await;
    assert_eq!(again.status(), StatusCode::OK);
    let again = body_json(again).await;
    assert_eq!(again["result"]["structuredContent"]["replayed"], true);
    assert_eq!(again["result"]["structuredContent"]["note"], note);
    assert_eq!(path.backend.journal().len(), 1);

    // The same credential on other bytes is a captured credential spent on a
    // second request. It is refused and nothing is written.
    let other = annotate(3, "inv-2026-001", "and refunded", "k-0002");
    let refused = path
        .connector
        .handle(mcp(&other, Some(&token)), &path.gateway)
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let refused = body_json(refused).await;
    assert_eq!(refused["error"]["data"]["reason"], "invalid_token");
    assert_eq!(path.backend.journal().len(), 1);
}

fn signed_annotation(
    task: &tatarus_token_service::annotation::AnnotationTask,
) -> Arc<tatarus_token_service::annotation::AnnotationGrant> {
    use tatarus_canon::canonical_bytes_of;
    use tatarus_crypto::{SignatureAlgorithm, SigningKey, dsse};
    use tatarus_token_service::annotation::{AnnotationGrant, PAYLOAD_TYPE};

    let key = || SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let (workflow, entitlement, sender) = (key(), key(), key());
    let pins = [
        workflow.public_key(),
        entitlement.public_key(),
        sender.public_key(),
    ];
    let envelope = dsse::sign(
        PAYLOAD_TYPE,
        &canonical_bytes_of(task).unwrap(),
        &[&workflow, &entitlement, &sender],
    )
    .unwrap();
    Arc::new(
        AnnotationGrant::verify(&canonical_bytes_of(&envelope).unwrap(), pins, task.issued)
            .unwrap(),
    )
}

#[tokio::test]
async fn the_deployed_connector_needs_both_the_exact_task_and_the_approved_operation() {
    use tatarus_core::UnixMillis;
    use tatarus_crypto::sha256;
    use tatarus_token_service::annotation::AnnotationTask;

    let mut path = Path::new().await;
    let body = annotate(2, "inv-2026-001", "settled", "k-deployed");
    let record = path
        .backend
        .read(&RecordId::parse("inv-2026-001").unwrap())
        .await
        .unwrap();
    let (token, parent) = path.world.bound_with_parent(
        &mut path.svc,
        &path.gateway,
        &path.agent,
        &body,
        Some(record.preview_digest().unwrap()),
    );
    let claims = &token.claims;
    let op = claims.operation.as_ref().unwrap();
    let expires = T0.plus(Duration::from_secs(8));
    assert!(expires < UnixMillis::from_secs(claims.exp));
    let task = || AnnotationTask {
        tenant: Namespace::parse("finance").unwrap(),
        actor: path.agent.spiffe_id().clone(),
        pod: path.agent.pod_uid().unwrap().clone(),
        gateway: *path.gateway.certificate_thumbprint(),
        subject: claims.sub.clone(),
        txn: claims.txn.clone(),
        audience: path.world.resource(),
        pin: op.tool_pin,
        parent,
        request: sha256(body.as_bytes()),
        issued: T0,
        expires,
    };
    let connector = |grant| {
        path.world
            .connector(&path.svc, path.backend.clone())
            .with_annotation_task(grant)
    };
    let call = || mcp(&body, Some(&token.compact_jws));
    for grant in [
        None,
        Some(signed_annotation(&AnnotationTask {
            pin: sha256(b"other"),
            ..task()
        })),
        Some(signed_annotation(&AnnotationTask {
            tenant: Namespace::parse("other").unwrap(),
            ..task()
        })),
        Some(signed_annotation(&AnnotationTask {
            pod: pod(OTHER_POD),
            ..task()
        })),
        Some(signed_annotation(&AnnotationTask {
            request: sha256(b"other"),
            ..task()
        })),
        Some(signed_annotation(&AnnotationTask {
            gateway: sha256(b"other"),
            ..task()
        })),
    ] {
        let response = connector(grant).handle(call(), &path.gateway).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(path.backend.journal().is_empty());
    }
    let permitted = connector(Some(signed_annotation(&task())));
    assert_eq!(
        permitted.handle(call(), &path.gateway).await.status(),
        StatusCode::OK
    );
    let commit = path.backend.commit(&op.operation_id).unwrap();
    assert_eq!(commit.evidence.expires_at, expires);
    assert_eq!(Some(commit.evidence.approval_h), claims.approval);

    // A signed task expiring earlier than its token stops a retry at the same instant.
    path.world.clock.set(expires);
    let refused = permitted.handle(call(), &path.gateway).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(path.backend.journal().len(), 1);
}

#[tokio::test]
async fn the_operator_can_reverse_the_write_and_the_agent_cannot() {
    let mut path = Path::new().await;
    let request = annotate(1, "inv-2026-001", "paid", "k-1");
    let token = path.approved(&request).await;
    let written = path
        .connector
        .handle(mcp(&request, Some(&token)), &path.gateway)
        .await;
    let written = body_json(written).await;
    let note = written["result"]["structuredContent"]["note"]
        .as_u64()
        .unwrap();

    // There is no tool that retracts. A call to one is refused before the
    // credential is even looked at.
    let token2 = path.bound(&get_record(3, "inv-2026-001"));
    let retract = path
        .connector
        .handle(
            mcp(
                &tools_call(
                    2,
                    "retract_note",
                    r#"{"record_id":"inv-2026-001","note":1}"#,
                ),
                Some(&token2),
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(
        body_json(retract).await["error"]["data"]["reason"],
        "tool_unavailable"
    );

    // The operator retracts through the backend, and the read shows it gone.
    path.backend
        .retract(
            &tatarus_connector::RecordId::parse("inv-2026-001").unwrap(),
            tatarus_connector::NoteId(note),
        )
        .unwrap();
    let read = path
        .connector
        .handle(
            mcp(&get_record(3, "inv-2026-001"), Some(&token2)),
            &path.gateway,
        )
        .await;
    let read = body_json(read).await;
    assert_eq!(
        read["result"]["structuredContent"]["notes"],
        serde_json::json!([])
    );
    assert!(path.backend.journal()[0].retracted);
}

#[tokio::test]
async fn a_credential_is_refused_unless_minted_for_this_connector_and_this_peer() {
    let mut path = Path::new().await;
    let request = get_record(1, "inv-2026-001");
    let token = path.bound(&request);

    // No credential.
    let none = path
        .connector
        .handle(mcp(&request, None), &path.gateway)
        .await;
    assert_eq!(none.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(none).await["error"]["data"]["reason"],
        "unauthenticated"
    );

    // The gateway's credential presented by the agent: wrong `cnf`, wrong
    // actor, wrong pod. One reason is told.
    let agent_presents = path
        .connector
        .handle(mcp(&request, Some(&token)), &path.agent)
        .await;
    assert_eq!(agent_presents.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(agent_presents).await["error"]["data"]["reason"],
        "invalid_token"
    );

    // The gateway's identity in another pod: the certificate differs, so the
    // sender binding fails.
    let other_pod = path.world.peer(&path.world.gateway, &pod(OTHER_POD)).await;
    let other = path
        .connector
        .handle(mcp(&request, Some(&token)), &other_pod)
        .await;
    assert_eq!(other.status(), StatusCode::UNAUTHORIZED);

    // The agent's own root token, never exchanged: bound to the agent, not
    // to the gateway, and the gateway may not present it.
    let root = path.world.root(&mut path.svc, &path.agent, T0).compact_jws;
    let unexchanged = path
        .connector
        .handle(mcp(&request, Some(&root)), &path.gateway)
        .await;
    assert_eq!(unexchanged.status(), StatusCode::UNAUTHORIZED);

    // A token that is not a token.
    let garbage = path
        .connector
        .handle(mcp(&request, Some("eyJ.not.a.token")), &path.gateway)
        .await;
    assert_eq!(garbage.status(), StatusCode::UNAUTHORIZED);

    // Nothing above reached the backend.
    assert!(path.backend.journal().is_empty());
}

/// The Token Service lets an agent exchange its root for a credential with
/// this connector as audience and its own certificate as `cnf`, with no
/// gateway in the exchange. The resource server alone would accept that
/// credential from the agent: audience, actor, pod and `cnf` all match. The
/// connector refuses it, because a call that did not come through the
/// gateway did not pass the gates.
#[tokio::test]
async fn an_agent_presenting_its_own_direct_exchanged_credential_is_refused() {
    let mut path = Path::new().await;
    let direct = path
        .world
        .direct_credential(&mut path.svc, &path.agent, &["records:read"], T0);
    // The credential is what the agent would hold: minted for this connector.
    assert_eq!(direct.claims.aud.as_str(), common::CONNECTOR_RESOURCE);
    let request = get_record(1, "inv-2026-001");

    let from_agent = path
        .connector
        .handle(mcp(&request, Some(&direct.compact_jws)), &path.agent)
        .await;
    assert_eq!(from_agent.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(from_agent).await["error"]["data"]["reason"],
        "invalid_token"
    );

    // The same credential relayed by the gateway fails the sender binding.
    let from_gateway = path
        .connector
        .handle(mcp(&request, Some(&direct.compact_jws)), &path.gateway)
        .await;
    assert_eq!(from_gateway.status(), StatusCode::UNAUTHORIZED);

    // The gateway's own exchange of the same root is what the connector
    // serves.
    let token = path.bound(&request);
    let served = path
        .connector
        .handle(mcp(&request, Some(&token)), &path.gateway)
        .await;
    assert_eq!(served.status(), StatusCode::OK);
}

/// A reload replaces the roots, the working certificates and the gateway
/// set together, and keeps the replay cache.
#[tokio::test]
async fn a_trust_reload_changes_the_gateway_set_and_keeps_spent_credentials() {
    let mut path = Path::new().await;
    let write = annotate(1, "inv-2026-001", "paid", "key-reload");
    let token = path.approved(&write).await;
    let first = path
        .connector
        .handle(mcp(&write, Some(&token)), &path.gateway)
        .await;
    assert_eq!(first.status(), StatusCode::OK);

    // A catalog without this gateway: its credentials are refused at once.
    let mut without = path.world.trust(&path.svc);
    without.forwarding_gateways.clear();
    path.connector.authorizer().replace_trust(without);
    assert!(path.connector.authorizer().forwarding_gateways().is_empty());
    let fresh = path.bound(&get_record(3, "inv-2026-001"));
    let refused = path
        .connector
        .handle(
            mcp(&get_record(3, "inv-2026-001"), Some(&fresh)),
            &path.gateway,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    // The gateway restored: served again, and the credential spent before
    // the reload is still spent on its body alone.
    let restored: TokenTrust = path.world.trust(&path.svc);
    path.connector.authorizer().replace_trust(restored);
    let served = path
        .connector
        .handle(
            mcp(&get_record(3, "inv-2026-001"), Some(&fresh)),
            &path.gateway,
        )
        .await;
    assert_eq!(served.status(), StatusCode::OK);
    let replay = path
        .connector
        .handle(
            mcp(
                &annotate(4, "inv-2026-001", "paid twice", "key-reload-2"),
                Some(&token),
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(path.backend.journal().len(), 1);
}

/// A record holds [`MAX_NOTES_PER_RECORD`] notes. The write after that is a
/// tool error, the record stays readable, and the operator's retraction
/// makes room again.
#[tokio::test]
async fn a_full_record_refuses_the_next_write_and_stays_readable() {
    let mut path = Path::new().await;
    for n in 0..MAX_NOTES_PER_RECORD {
        let request = annotate(1, "inv-2026-001", &format!("note {n}"), &format!("key-{n}"));
        let token = path.approved(&request).await;
        let written = path
            .connector
            .handle(mcp(&request, Some(&token)), &path.gateway)
            .await;
        assert_eq!(written.status(), StatusCode::OK);
    }
    let request = annotate(2, "inv-2026-001", "one more", "key-over");
    let token = path.approved(&request).await;
    let over = path
        .connector
        .handle(mcp(&request, Some(&token)), &path.gateway)
        .await;
    assert_eq!(over.status(), StatusCode::OK);
    let over = body_json(over).await;
    assert_eq!(over["result"]["isError"], true);
    assert_eq!(over["result"]["structuredContent"]["error"], "record_full");

    let token = path.bound(&get_record(3, "inv-2026-001"));
    let read = path
        .connector
        .handle(
            mcp(&get_record(3, "inv-2026-001"), Some(&token)),
            &path.gateway,
        )
        .await;
    assert_eq!(read.status(), StatusCode::OK);
    let read = body_json(read).await;
    assert_eq!(
        read["result"]["structuredContent"]["notes"]
            .as_array()
            .unwrap()
            .len(),
        MAX_NOTES_PER_RECORD
    );

    let first = path.backend.journal()[0].note.id;
    path.backend
        .retract(
            &tatarus_connector::RecordId::parse("inv-2026-001").unwrap(),
            first,
        )
        .unwrap();
    let request = annotate(4, "inv-2026-001", "one more", "key-over");
    let token = path.approved(&request).await;
    let again = path
        .connector
        .handle(mcp(&request, Some(&token)), &path.gateway)
        .await;
    let again = body_json(again).await;
    assert_eq!(again["result"]["isError"], false);
}

/// A client that follows the handshake holds nothing but what `initialize`
/// returned. The connector issues the session identifier the legacy
/// transport requires on every later request.
#[tokio::test]
async fn a_client_needs_only_what_initialize_returned() {
    let mut path = Path::new().await;
    let init = path
        .connector
        .handle(
            mcp_in_session(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"envoy","version":"1"}}}"#,
                None,
                None,
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(init.status(), StatusCode::OK);
    let session = init
        .headers()
        .get("mcp-session-id")
        .expect("initialize returns a session")
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(session.len(), 32);
    assert!(session.bytes().all(|b| b.is_ascii_hexdigit()));

    // Another initialize gets another session.
    let second = path
        .connector
        .handle(
            mcp_in_session(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"envoy","version":"1"}}}"#,
                None,
                None,
            ),
            &path.gateway,
        )
        .await;
    assert_ne!(second.headers().get("mcp-session-id").unwrap(), &session);

    let notified = path
        .connector
        .handle(
            mcp_in_session(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                None,
                Some(&session),
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(notified.status(), StatusCode::ACCEPTED);

    let list = path
        .connector
        .handle(
            mcp_in_session(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                None,
                Some(&session),
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(list.status(), StatusCode::OK);

    let token = path.bound(&get_record(3, "inv-2026-001"));
    let read = path
        .connector
        .handle(
            mcp_in_session(&get_record(3, "inv-2026-001"), Some(&token), Some(&session)),
            &path.gateway,
        )
        .await;
    assert_eq!(read.status(), StatusCode::OK);

    // Without a session, a request after initialize is not classified.
    let sessionless = path
        .connector
        .handle(
            mcp_in_session(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
                None,
                None,
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(sessionless.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_expired_credential_is_refused() {
    let mut path = Path::new().await;
    let token = path.bound(&get_record(1, "inv-2026-001"));
    path.world.clock.set(T0.plus(Duration::from_secs(61)));
    let late = path
        .connector
        .handle(
            mcp(&get_record(1, "inv-2026-001"), Some(&token)),
            &path.gateway,
        )
        .await;
    assert_eq!(late.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(late).await["error"]["data"]["reason"],
        "invalid_token"
    );
}

#[tokio::test]
async fn a_credential_without_the_tools_scope_is_refused_with_insufficient_scope() {
    let mut path = Path::new().await;
    let read_only = path.credential(&["records:read"]);
    let write = path
        .connector
        .handle(
            mcp(
                &annotate(1, "inv-2026-001", "paid", "k-1"),
                Some(&read_only),
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(write.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(write).await["error"]["data"]["reason"],
        "insufficient_scope"
    );
    assert!(path.backend.journal().is_empty());

    let write_only = path.credential(&["records:write"]);
    let read = path
        .connector
        .handle(
            mcp(&get_record(2, "inv-2026-001"), Some(&write_only)),
            &path.gateway,
        )
        .await;
    assert_eq!(read.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn arguments_are_checked_after_the_credential_and_the_backend_answers_tool_errors() {
    let mut path = Path::new().await;
    let token = path.bound(&get_record(5, "inv-0000"));

    // A record identifier outside the alphabet, an extra argument, a missing
    // one: invalid arguments, with the credential spent on each body.
    for (n, arguments) in [
        (1, r#"{"record_id":"../etc/passwd"}"#),
        (2, r#"{"record_id":"inv-2026-001","extra":true}"#),
        (3, r#"{}"#),
        (4, r#"{"record_id":17}"#),
    ] {
        let token = path.bound(&tools_call(n, "get_record", arguments));
        let response = path
            .connector
            .handle(
                mcp(&tools_call(n, "get_record", arguments), Some(&token)),
                &path.gateway,
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{arguments}");
        assert_eq!(
            body_json(response).await["error"]["data"]["reason"],
            "invalid_arguments"
        );
    }

    // An unknown record is the tool's answer, not a protocol fault.
    let missing = path
        .connector
        .handle(mcp(&get_record(5, "inv-0000"), Some(&token)), &path.gateway)
        .await;
    assert_eq!(missing.status(), StatusCode::OK);
    let missing = body_json(missing).await;
    assert_eq!(missing["result"]["isError"], true);
    assert_eq!(
        missing["result"]["structuredContent"]["error"],
        "record_not_found"
    );

    // A key reused with another text is a conflict the caller can act on.
    let t1 = path
        .approved(&annotate(6, "inv-2026-001", "paid", "k-9"))
        .await;
    path.connector
        .handle(
            mcp(&annotate(6, "inv-2026-001", "paid", "k-9"), Some(&t1)),
            &path.gateway,
        )
        .await;
    let t2 = path
        .approved(&annotate(7, "inv-2026-001", "unpaid", "k-9"))
        .await;
    let conflict = path
        .connector
        .handle(
            mcp(&annotate(7, "inv-2026-001", "unpaid", "k-9"), Some(&t2)),
            &path.gateway,
        )
        .await;
    let conflict = body_json(conflict).await;
    assert_eq!(conflict["result"]["isError"], true);
    assert_eq!(
        conflict["result"]["structuredContent"]["error"],
        "idempotency_key_conflict"
    );
    assert_eq!(path.backend.journal().len(), 1);
}

#[tokio::test]
async fn the_protocol_surface_is_initialize_list_ping_and_the_two_tools() {
    let path = Path::new().await;
    let init = path
        .connector
        .handle(
            mcp(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"envoy","version":"1"}}}"#,
                None,
            ),
            &path.gateway,
        )
        .await;
    assert_eq!(init.status(), StatusCode::OK);
    let init = body_json(init).await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "tatarus-connector");

    let list = path
        .connector
        .handle(
            mcp(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, None),
            &path.gateway,
        )
        .await;
    assert_eq!(list.status(), StatusCode::OK);
    let list = body_json(list).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["get_record", "annotate_record"]);

    let ping = path
        .connector
        .handle(
            mcp(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#, None),
            &path.gateway,
        )
        .await;
    assert_eq!(ping.status(), StatusCode::OK);

    // Not JSON-RPC.
    let malformed = path
        .connector
        .handle(mcp(r#"{"hello":"world"}"#, None), &path.gateway)
        .await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    // Another path, another method.
    let mut elsewhere = mcp(r#"{}"#, None);
    *elsewhere.uri_mut() = http::Uri::from_static("https://records.internal/admin");
    assert_eq!(
        path.connector
            .handle(elsewhere, &path.gateway)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let mut get = mcp(r#"{}"#, None);
    *get.method_mut() = http::Method::GET;
    assert_eq!(
        path.connector.handle(get, &path.gateway).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // Over the body limit: refused before it is parsed.
    let huge = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{{"pad":"{}"}}}}"#,
        "x".repeat(70 * 1024)
    );
    let too_large = path.connector.handle(mcp(&huge, None), &path.gateway).await;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn an_envelope_is_checked_before_first_use_and_a_read_consumes_it() {
    let mut path = Path::new().await;
    let body = get_record(1, "inv-2026-001");
    let token = path.bound(&body);

    // Same resource and semantics, different final bytes. A token's first
    // use cannot choose the body that later uses must match.
    for other in [get_record(1, "inv-2026-002"), format!("{body} ")] {
        let response = path
            .connector
            .handle(mcp(&other, Some(&token)), &path.gateway)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let mut elsewhere = mcp(&body, Some(&token));
    *elsewhere.uri_mut() = http::Uri::from_static("https://other.internal/mcp");
    assert_eq!(
        path.connector
            .handle(elsewhere, &path.gateway)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let call = || mcp(&body, Some(&token));
    assert_eq!(
        path.connector.handle(call(), &path.gateway).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        path.connector.handle(call(), &path.gateway).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn gateway_headers_cannot_supply_an_operation_or_approval() {
    let mut path = Path::new().await;
    let write = annotate(1, "inv-2026-001", "paid", "no-approval");
    let read = get_record(2, "inv-2026-001");
    for (body, token) in [
        (&read, path.credential(&["records:read"])),
        (&write, path.credential(&["records:write"])),
        (&write, path.bound(&write)),
    ] {
        let mut request = mcp(body, Some(&token));
        for name in [
            "x-tatarus-approval",
            "x-tatarus-expected-preview-digest",
            "x-tatarus-operation",
        ] {
            request
                .headers_mut()
                .insert(name, http::HeaderValue::from_static("supplied-by-gateway"));
        }
        let refused = path.connector.handle(request, &path.gateway).await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(refused).await["error"]["data"]["reason"],
            "invalid_token"
        );
    }
    assert!(path.backend.journal().is_empty());
}

#[tokio::test]
async fn an_earlier_registry_or_policy_generation_is_refused_on_the_first_call() {
    let mut path = Path::new().await;
    let request = annotate(1, "inv-2026-001", "paid", "versions");
    let token = path.approved(&request).await;
    let mut different_registry = path.world.trust(&path.svc);
    different_registry.versions.registry_version = 2;
    let mut different_policy = path.world.trust(&path.svc);
    different_policy
        .versions
        .policy_bundle_versions
        .insert(Namespace::parse("finance").unwrap(), 2);
    for trust in [different_registry, different_policy] {
        path.connector.authorizer().replace_trust(trust);
        let response = path
            .connector
            .handle(mcp(&request, Some(&token)), &path.gateway)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(path.backend.journal().is_empty());
}

#[tokio::test]
async fn two_writes_approved_at_the_same_version_cannot_both_commit() {
    let mut path = Path::new().await;
    let first = annotate(1, "inv-2026-001", "paid", "first");
    let second = annotate(2, "inv-2026-001", "refunded", "second");
    let token = path.approved_credential(&first).await;
    let stale = path.approved(&second).await;

    let written = path
        .connector
        .handle(mcp(&first, Some(&token.compact_jws)), &path.gateway)
        .await;
    assert_eq!(body_json(written).await["result"]["isError"], false);
    let mut request = mcp(&second, Some(&stale));
    // Replacing the version with a current header cannot alter the signed precondition.
    let current = path
        .backend
        .read(&RecordId::parse("inv-2026-001").unwrap())
        .await
        .unwrap();
    let digest = current.preview_digest().unwrap().to_prefixed();
    request
        .headers_mut()
        .insert("x-tatarus-expected-preview-digest", digest.parse().unwrap());
    let refused = path.connector.handle(request, &path.gateway).await;
    assert_eq!(
        body_json(refused).await["result"]["structuredContent"]["error"],
        "stale_preview"
    );
    assert_eq!(path.backend.journal().len(), 1);
    let op = token.claims.operation.unwrap();
    let evidence = path.backend.commit(&op.operation_id).unwrap().evidence;
    assert_eq!(evidence.approval_h, token.claims.approval.unwrap());
    assert_eq!(evidence.request_digest, op.request_digest);
    assert_eq!(evidence.expected_preview, op.expected_preview.unwrap());
}

/// The first call committed, but neither the response nor the first
/// resolution attempt reaches the connector.
struct LostReply {
    data: Arc<MemoryBackend>,
    sent: AtomicUsize,
    lookups: AtomicUsize,
}

impl BackendPort for LostReply {
    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
        self.data.read(id)
    }

    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
    ) -> BackendFuture<'_, Annotation> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        let response = self.data.annotate(id, text, key, context);
        Box::pin(async move {
            response.await?;
            Err(BackendError::OutcomeUnknown)
        })
    }

    fn resolve(&self, operation: &OperationId) -> BackendFuture<'_, JournalEntry> {
        if self.lookups.fetch_add(1, Ordering::SeqCst) == 0 {
            return Box::pin(async { Err(BackendError::Unavailable) });
        }
        self.data.resolve(operation)
    }
}

#[tokio::test]
async fn a_lost_write_response_is_resolved_from_the_commit_without_redispatch() {
    let mut path = Path::new().await;
    let body = annotate(1, "inv-2026-001", "paid", "lost");
    let token = path.approved_credential(&body).await;
    let operation = token.claims.operation.unwrap().operation_id;
    let backend = Arc::new(LostReply {
        data: path.backend.clone(),
        sent: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
    });
    let connector = Connector::new(
        path.world.authorizer(&path.svc),
        backend.clone(),
        path.world.clock.clone(),
    )
    .unwrap();
    let request = || mcp(&body, Some(&token.compact_jws));
    for _ in 0..2 {
        let reply = connector.handle(request(), &path.gateway).await;
        assert_eq!(reply.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(!reply.headers().contains_key("retry-after"));
        let result = body_json(reply).await;
        assert_eq!(result["error"]["data"]["reason"], "outcome_unknown");
        assert_eq!(result["error"]["data"]["operation_id"], operation.as_str());
    }
    let resolved = connector.handle(request(), &path.gateway).await;
    assert_eq!(
        body_json(resolved).await["result"]["structuredContent"]["replayed"],
        true
    );
    assert_eq!(backend.sent.load(Ordering::SeqCst), 1);
    assert_eq!(backend.lookups.load(Ordering::SeqCst), 2);
    assert_eq!(path.backend.journal().len(), 1);
}

/// A restarted connector has forgotten which credentials it spent, and so has
/// a second one that never knew. The record store has not.
#[tokio::test]
async fn a_later_or_second_connector_cannot_read_with_a_spent_credential() {
    let mut path = Path::new().await;
    let read = get_record(1, "inv-2026-001");
    let token = path.bound(&read);
    let request = || mcp(&read, Some(&token));
    let first = path.connector.handle(request(), &path.gateway).await;
    assert_eq!(first.status(), StatusCode::OK);

    let second = path.world.connector(&path.svc, path.backend.clone());
    let again = second.handle(request(), &path.gateway).await;
    assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(again).await["error"]["data"]["reason"],
        "invalid_token"
    );
    assert_eq!(path.backend.arrivals().unwrap().len(), 1);
}

/// A write that the store refused had its one try. Once the record is as the
/// approver saw it again, a connector that never saw the first try must not
/// make the write with the same credential.
#[tokio::test]
async fn a_write_the_store_refused_is_not_made_later_by_another_connector() {
    let mut path = Path::new().await;
    let write = annotate(1, "inv-2026-001", "paid", "k-1");
    let token = path.approved(&write).await;
    let request = || mcp(&write, Some(&token));
    let record = path
        .backend
        .read(&RecordId::parse("inv-2026-001").unwrap())
        .await
        .unwrap();
    path.backend
        .seed(Record {
            body: "changed after the approval".to_owned(),
            ..record.clone()
        })
        .unwrap();
    let stale = path.connector.handle(request(), &path.gateway).await;
    assert_eq!(
        body_json(stale).await["result"]["structuredContent"]["error"],
        "stale_preview"
    );

    path.backend.seed(record).unwrap();
    let second = path.world.connector(&path.svc, path.backend.clone());
    let again = second.handle(request(), &path.gateway).await;
    assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
    assert!(path.backend.journal().is_empty());
    let arrivals = path.backend.arrivals().unwrap();
    assert_eq!(arrivals.len(), 1);
    assert_eq!(arrivals[0].record.kind, ArrivalKind::Refused);
}

/// The record store may have read the record although its answer is lost. The
/// same credential must not be sent to it once more.
#[tokio::test]
async fn a_read_that_was_sent_keeps_its_credential_spent() {
    let mut path = Path::new().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("backend.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let credential = BackendCredential::parse(&"c".repeat(48)).unwrap();
    let store = UdsBackend::new(
        &socket,
        PeerCredPolicy::current_process().unwrap(),
        credential,
    )
    .with_timeout(Duration::from_secs(2));
    let connector = Connector::new(
        path.world.authorizer(&path.svc),
        Arc::new(store),
        path.world.clock.clone(),
    )
    .unwrap();
    // No answer, half an answer, an unreadable one and a fault of the store.
    for (id, answer) in [
        (1, ""),
        (2, "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{"),
        (3, "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n[]"),
        (
            4,
            "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n",
        ),
    ] {
        let read = get_record(id, "inv-2026-001");
        let token = path.bound(&read);
        let request = || mcp(&read, Some(&token));
        let answered = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut sent = Vec::new();
            while !sent.ends_with(b"\r\n\r\n") {
                assert_ne!(stream.read_buf(&mut sent).await.unwrap(), 0);
            }
            stream.write_all(answer.as_bytes()).await.unwrap();
        };
        let (lost, ()) = tokio::join!(connector.handle(request(), &path.gateway), answered);
        assert_eq!(lost.status(), StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
        let again = connector.handle(request(), &path.gateway).await;
        assert_eq!(again.status(), StatusCode::UNAUTHORIZED, "{answer:?}");
    }
}
