//! Exercise cumulative admission through the normal mTLS entry point.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;
use tatarus_core::{Clock, SystemClock, ToolName};
use tatarus_crypto::{SoftwareKeyStore, b64url_encode, sha256};
use tatarus_token_service::{CumulativeLimit, IntentFeed, MintError};
use tatarus_wal::{Statement, wire::ReadResponse};

use super::Writer;
use crate::wire::{EXCHANGE_PATH, OperationBody, TokenResponse};
#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "../../tests/common/provider.rs"]
mod provider;

use common::{DOMAIN, Harness, T0, World, spiffe};
struct Phase1World {
    km: Arc<SoftwareKeyStore>,
}

#[path = "../../../tatarus-token-service/tests/support/wal.rs"]
mod wal;

pub(super) enum Path {
    Direct,
    Vouched,
    Forwarded,
    ReceiptOutage,
    LateConflict,
}

pub(super) struct Session {
    world: World,
    root: TokenResponse,
    receipt: wal::ReceiptWal,
    feed: IntentFeed,
    tool: ToolName,
}

pub(super) async fn exchange(
    writer: Option<Writer>,
    n: u8,
    amount: u64,
    path: Path,
    expected: u16,
) -> Session {
    let now = SystemClock.now();
    let mut catalog = common::catalog_doc();
    let tool = ToolName::parse("refund.create").unwrap();
    let backend = catalog
        .backends
        .iter_mut()
        .find(|b| b.name == common::name("payments-mcp"))
        .unwrap();
    backend.cumulative_limits.insert(
        tool.clone(),
        CumulativeLimit {
            argument: "amount_minor".into(),
            window_secs: 3600,
            max_minor_units: 100,
        },
    );
    let w = World::over(
        Harness::start_at(
            Duration::from_secs(3),
            Default::default(),
            catalog,
            false,
            None,
            now,
            |endpoint| match writer {
                Some(writer) => endpoint.with_writer(writer),
                None => endpoint,
            },
        )
        .await,
    );
    let root = if matches!(path, Path::Vouched) {
        w.self_root().await
    } else {
        w.root().await
    };
    let receipt = wal::ReceiptWal::at(
        &Phase1World {
            km: w.harness.keys.inner.clone(),
        },
        now.minus(Duration::from_secs(60)),
    );
    let feed = IntentFeed::new(receipt.roots(), wal::grants());
    let mut session = Session {
        world: w,
        root,
        receipt,
        feed,
        tool,
    };
    exchange_again(&mut session, n, amount, path, expected).await;
    session
}

pub(super) async fn exchange_again(
    session: &mut Session,
    n: u8,
    amount: u64,
    path: Path,
    expected: u16,
) {
    let w = &session.world;
    let root = &session.root;
    let now = w.harness.clock.now();
    let forwarded = matches!(path, Path::Vouched | Path::Forwarded);
    let request = tatarus_canon::canonical_bytes_of(&serde_json::json!({
        "id":7,"jsonrpc":"2.0","method":"tools/call",
        "params":{"arguments":{"amount_minor":amount},"name":"refund.create"}
    }))
    .unwrap();
    let digest = sha256(&request);
    let mut intent = wal::intent(&wal::engine(), n, now);
    intent.txn = root.txn.clone();
    intent.sub = common::root_body(sha256(b"planner"), 1).sub;
    intent.request_digest = digest;
    let mut apply = |intent| {
        let position = session.feed.cursor().saturating_add(1);
        let page = ReadResponse {
            records: vec![session.receipt.wire(
                &wal::engine(),
                &Statement::Intent(intent),
                position,
            )],
            next_after: position,
            last_position: position,
        };
        w.harness
            .endpoint
            .apply_intent_page(&mut session.feed, page, now)
            .unwrap()
    };
    assert_eq!(apply(intent.clone()).intents_stored, 1);
    let mut actor = forwarded.then(|| w.actor_for(&w.specialist));
    if let (Path::Forwarded, Some(proven)) = (&path, actor.as_mut()) {
        use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
        use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64_encode};
        use tatarus_exchange_proof::{ExchangeRequest, sign};
        let issued = w
            .harness
            .ca
            .issue_workload(
                &w.specialist.id,
                Some(&w.specialist.pod),
                common::SVID_LIFETIME,
                now,
            )
            .unwrap();
        proven.certificate_chain = vec![b64_encode(issued.certificate_der())];
        let key = PrivatePkcs8KeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap();
        let signer =
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, key.secret_pkcs8_der()).unwrap();
        let target = tatarus_core::ResourceUri::parse("https://payments.internal/mcp").unwrap();
        let binding =
            ExchangeRequest::new(&target, &http::Method::POST, &request, &root.access_token)
                .unwrap();
        proven.proof = Some(crate::wire::ProofBody {
            compact_proof: sign(
                &signer,
                &CertificateDer::from(issued.certificate_der()),
                &binding,
                now,
            )
            .unwrap(),
            method: "POST".into(),
            body: b64url_encode(&request),
        });
    }
    let mut body = common::exchange_body(root.access_token.clone(), actor);
    body.tool = Some(session.tool.clone());
    body.operation = Some(OperationBody {
        intent_digest: None,
        operation_id: wal::op(n),
        request_digest: digest,
    });
    body.canonical_request = Some(b64url_encode(&request));
    let before = w.harness.records().len();
    let caller = if forwarded { &w.egress } else { &w.specialist };
    w.harness.log.refuse.store(
        matches!(path, Path::ReceiptOutage),
        std::sync::atomic::Ordering::SeqCst,
    );
    let post = w.harness.post(caller, EXCHANGE_PATH, &body);
    let late_conflict = matches!(path, Path::LateConflict);
    let (status, bytes) = if late_conflict {
        // The PostgreSQL transaction has committed by the time the log is called.
        // Contradict the original intent before the log acknowledges the mint.
        let (arrived, resume) = w.harness.log.hold_next();
        let contradict = async {
            tokio::time::timeout(common::PATIENCE, arrived)
                .await
                .unwrap()
                .unwrap();
            intent.registry_version = 4;
            assert_eq!(
                apply(intent).intents_refused,
                vec![(wal::op(n), MintError::ConflictingIntent(wal::op(n)))]
            );
            resume.send(()).unwrap();
        };
        tokio::join!(post, contradict).0
    } else {
        post.await
    };
    assert_eq!(status.as_u16(), expected, "exchange for operation {n}");
    if status.is_success() {
        let token: TokenResponse = serde_json::from_slice(&bytes).unwrap();
        let records = w.harness.records();
        assert_eq!(records.len(), before.saturating_add(1));
        assert_eq!(records.last().unwrap().jti, token.jti);
        assert_eq!(records.last().unwrap().request_digest, Some(digest));
    } else {
        let reason = common::refusal(&bytes).reason;
        assert_eq!(
            reason,
            match (path, expected) {
                (Path::ReceiptOutage, _) => tatarus_core::Reason::RecordUnavailable,
                (Path::Vouched, _) => tatarus_core::Reason::ProofRequired,
                (_, 403) => tatarus_core::Reason::PolicyDenied,
                (_, 429) => tatarus_core::Reason::BudgetExhausted,
                (_, _) => tatarus_core::Reason::DependencyUnavailable,
            }
        );
        common::assert_fixed_refusal(&bytes);
        let records = w.harness.records();
        if late_conflict {
            assert_eq!(records.len(), before.saturating_add(1));
            assert_eq!(records.last().unwrap().operation_id, Some(wal::op(n)));
        } else {
            assert_eq!(records.len(), before);
        }
    }
}

// Reissue a signed credential with the same provider JTI after promotion.
// A fresh endpoint must refuse it before recording a root, yet still accept
// the same signed route with a new credential ID.
pub(super) async fn federated_root(
    writer: Writer,
    key: &tatarus_crypto::SigningKey,
    after_promotion: bool,
) {
    use crate::wire::{FEDERATED_ROOT_PATH, ProviderBody};
    use http::StatusCode;
    let now = SystemClock.now();
    let mut catalog = common::catalog_doc();
    let provider = ProviderBody::Keycloak;
    catalog
        .federation
        .push(provider::binding(provider, provider::REALM, key));
    let h = Harness::start_at(
        Duration::from_secs(3),
        Default::default(),
        catalog,
        false,
        None,
        now,
        |endpoint| endpoint.with_writer(writer),
    )
    .await;
    let edge = h.workload(&spiffe("tatarus-system", "gateway-edge"), common::pod(90));
    let mut claims = provider::claims(provider::REALM, now);
    if after_promotion {
        let duplicate = provider::request(provider, key, &claims, "at+jwt");
        let (status, body) = h.post(&edge, FEDERATED_ROOT_PATH, &duplicate).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        common::assert_fixed_refusal(&body);
        assert_eq!(
            common::refusal(&body).reason,
            tatarus_core::Reason::Unauthenticated
        );
        assert!(h.records().is_empty());
        *claims.get_mut("jti").unwrap() = serde_json::json!("new-after-promotion");
    }
    let request = provider::request(provider, key, &claims, "at+jwt");
    let (status, body) = h.post(&edge, FEDERATED_ROOT_PATH, &request).await;
    assert_eq!(status, StatusCode::OK);
    let token: TokenResponse = serde_json::from_slice(&body).unwrap();
    let records = h.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records.last().unwrap().jti, token.jti);
}
