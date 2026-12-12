//! Signed OIDC credentials and matching catalog policy for loopback tests.

use std::time::Duration;

use super::common::{name, pod, scopes, spiffe};
use serde_json::{Value, json};
use tatarus_core::{Namespace, UnixMillis};
use tatarus_crypto::{SigningKey, jws::sign_compact, sha256};
use tatarus_token_service::oidc::Binding;
use tatarus_tokend::wire::{ConfirmationBody, FederatedRootBody, FlowBody, ProviderBody};

const EDGE: &str = "https://edge.example/finance";
pub(super) const REALM: &str = "https://idp.example/realms/finance";

pub(super) fn binding(provider: ProviderBody, issuer: &str, key: &SigningKey) -> Binding {
    serde_json::from_value(json!({
        "name": "finance-idp",
        "provider": provider,
        "edge": spiffe("tatarus-system", "gateway-edge"),
        "entry_agent": "planner-agent",
        "issuer": issuer,
        "audience": EDGE,
        "client_id": "edge-web",
        "keys": {"current": key.public_key()},
    }))
    .unwrap()
}

pub(super) fn claims(issuer: &str, now: UnixMillis) -> Value {
    json!({
        "iss": issuer, "aud": EDGE, "sub": "person",
        "client_id": "edge-web", "azp": "edge-web",
        "sid": "session", "jti": "first", "scope": "a2a:invoke",
        "iat": now.minus(Duration::from_secs(15)).as_secs(), "exp": now.plus(Duration::from_secs(30)).as_secs(),
    })
}

pub(super) fn request(
    provider: ProviderBody,
    key: &SigningKey,
    claims: &Value,
    typ: &str,
) -> FederatedRootBody {
    let header = serde_json::to_vec(&json!({"alg": "ES256", "kid": "current", "typ":typ})).unwrap();
    FederatedRootBody {
        client_id: "edge-web".to_owned(),
        provider,
        flow: FlowBody::ThreeLegged,
        tenant: Namespace::parse("finance").unwrap(),
        credential: sign_compact(&header, &serde_json::to_vec(claims).unwrap(), key).unwrap(),
        session_started_at: None,
        session_issuer: None,
        entry_agent: name("planner-agent"),
        agent_pod_uid: pod(1),
        agent_cnf: ConfirmationBody::X5tS256(sha256(b"planner")),
        audience: name("specialist-agent"),
        tool: None,
        scope: scopes(&["a2a:invoke"]),
        requested_hops: Some(2),
        requested_tree_ttl_secs: None,
        high_assurance: false,
        advisory_label: None,
    }
}
