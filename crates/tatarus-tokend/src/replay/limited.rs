//! Exercise cumulative admission through the normal mTLS entry point.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;
use tatarus_core::{Clock, SystemClock, ToolName};
use tatarus_crypto::{SoftwareKeyStore, b64url_encode, sha256};
use tatarus_token_service::{CumulativeLimit, IntentFeed};
use tatarus_wal::{Statement, wire::ReadResponse};

use super::Writer;
use crate::wire::{EXCHANGE_PATH, OperationBody, TokenResponse};
#[path = "../../tests/common/mod.rs"]
mod common;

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
}

pub(super) async fn exchange(
    writer: Option<Writer>,
    n: u8,
    amount: u64,
    path: Path,
    expected: u16,
) {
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
    let forwarded = matches!(path, Path::Vouched | Path::Forwarded);
    let root = if matches!(path, Path::Vouched) {
        w.self_root().await
    } else {
        w.root().await
    };
    let request = tatarus_canon::canonical_bytes_of(&serde_json::json!({
        "id":7,"jsonrpc":"2.0","method":"tools/call",
        "params":{"arguments":{"amount_minor":amount},"name":"refund.create"}
    }))
    .unwrap();
    let digest = sha256(&request);
    let mut intent = wal::intent(&wal::engine(), n, now);
    intent.txn = root.txn;
    intent.sub = common::root_body(sha256(b"planner"), 1).sub;
    intent.request_digest = digest;
    let receipt = wal::ReceiptWal::at(
        &Phase1World {
            km: w.harness.keys.inner.clone(),
        },
        now.minus(Duration::from_secs(60)),
    );
    let page = ReadResponse {
        records: vec![receipt.wire(&wal::engine(), &Statement::Intent(intent), 1)],
        next_after: 1,
        last_position: 1,
    };
    let mut feed = IntentFeed::new(receipt.roots(), wal::grants());
    w.harness
        .endpoint
        .apply_intent_page(&mut feed, page, now)
        .unwrap();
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
    let mut body = common::exchange_body(root.access_token, actor);
    body.tool = Some(tool);
    body.operation = Some(OperationBody {
        operation_id: wal::op(n),
        request_digest: digest,
    });
    body.canonical_request = Some(b64url_encode(&request));
    let before = w.harness.records().len();
    let caller = if forwarded { &w.egress } else { &w.specialist };
    if matches!(path, Path::ReceiptOutage) {
        w.harness
            .log
            .refuse
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let (status, bytes) = w.harness.post(caller, EXCHANGE_PATH, &body).await;
    assert_eq!(status.as_u16(), expected, "unexpected exchange status");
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
                (_, _) => tatarus_core::Reason::DependencyUnavailable,
            }
        );
        common::assert_fixed_refusal(&bytes);
        assert_eq!(w.harness.records().len(), before);
    }
}
