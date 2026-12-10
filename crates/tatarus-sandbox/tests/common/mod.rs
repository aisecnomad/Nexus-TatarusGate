//! Fixtures shared by the call-handle tests.
#![allow(
    dead_code,
    reason = "each test file uses its own part of these fixtures"
)]

use std::time::Duration;

use tatarus_core::{
    BackendName, Namespace, OperationId, ScopeName, SpiffeId, Subject, ToolName, Txn, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_egress::PinnedOrigin;
use tatarus_sandbox::handle::{CallHandleClaims, HandleKeys};

pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);

pub(crate) fn op(n: u32) -> OperationId {
    OperationId::parse(&format!("op-00000000-0000-4000-8000-{n:012x}")).unwrap()
}

pub(crate) fn txn(n: u32) -> Txn {
    Txn::parse(&format!("del-00000000-0000-4000-8000-{n:012x}")).unwrap()
}

pub(crate) fn pod(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://prod.example/ns/sandboxes/sa/{name}")).unwrap()
}

pub(crate) fn origin(host: &str) -> PinnedOrigin {
    PinnedOrigin::parse(&format!("https://{host}")).unwrap()
}

/// A handle for call `n` in tree `n`, given to pod `server-a` for
/// `api.tracker.example`, issued at `T0` with the default 30-second deadline.
pub(crate) fn claims(n: u32) -> CallHandleClaims {
    CallHandleClaims {
        op: op(n),
        txn: txn(n),
        sub: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant: Namespace::parse("team-a").unwrap(),
        backend: BackendName::parse("tracker-mcp").unwrap(),
        tool: ToolName::parse("create_issue").unwrap(),
        scope: ScopeName::parse("issues:write").unwrap(),
        origin: origin("api.tracker.example"),
        pod: pod("server-a"),
        approval: None,
        issued_at: T0,
        expires_at: T0.plus(Duration::from_secs(30)),
    }
}

pub(crate) fn key(algorithm: SignatureAlgorithm) -> SigningKey {
    SigningKey::generate(algorithm).unwrap()
}

pub(crate) fn pinned(key: &SigningKey) -> HandleKeys {
    let mut keys = HandleKeys::new();
    keys.pin(key.public_key());
    keys
}
