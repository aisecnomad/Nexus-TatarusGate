//! Integration and adversarial tests covering:
//! - `RMP-032`: full 6-cell matrix (`{TwoLegged, ThreeLegged} × {Keycloak, Entra, Okta}`)
//! - `RMP-034`: Entra ID, Okta/Ping, AWS STS, and Google Cloud STS exchange bootstrap

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::json;
use tatarus_core::{Namespace, ResourceUri, UnixMillis};
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::sig::{SignatureAlgorithm, SigningKey};
use tatarus_federation::{
    AuthFlow, AwsStsAdapter, AwsStsConfig, EntraAdapter, EntraConfig, FederationError,
    FederationRouter, GcpStsAdapter, GcpStsConfig, KeycloakAdapter, KeycloakConfig, OktaAdapter,
    OktaConfig, PinnedKeySet, ProviderKind,
};

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const TARGET: &str = "https://mcp.eval.example/payments";

fn ns(name: &str) -> Namespace {
    Namespace::parse(name).unwrap()
}

fn target_aud() -> ResourceUri {
    ResourceUri::parse(TARGET).unwrap()
}

fn sign_jwt(key: &SigningKey, kid: &str, claims: &serde_json::Value) -> String {
    let alg = match key.algorithm() {
        SignatureAlgorithm::Es256 => "ES256",
        SignatureAlgorithm::Ed25519 => "EdDSA",
    };
    let header = serde_json::to_vec(&json!({ "alg": alg, "kid": kid, "typ": "JWT" })).unwrap();
    let payload = serde_json::to_vec(claims).unwrap();
    sign_compact(&header, &payload, key).unwrap()
}

struct TestKeys {
    entra: SigningKey,
    okta: SigningKey,
    keycloak: SigningKey,
    aws: SigningKey,
    gcp: SigningKey,
    rogue: SigningKey,
}

fn build_router() -> (FederationRouter, TestKeys) {
    let keys = TestKeys {
        entra: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        okta: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        keycloak: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        aws: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        gcp: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        rogue: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
    };
    let mut router = FederationRouter::new();

    let mut entra_keys = PinnedKeySet::new();
    entra_keys
        .insert("entra-k1", keys.entra.public_key())
        .unwrap();
    router
        .register_entra(EntraAdapter::new(EntraConfig {
            tenant_id: "11111111-2222-3333-4444-555555555555".to_owned(),
            issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
                .to_owned(),
            audience: "api://tatarus-gateway".to_owned(),
            allowed_clients: BTreeSet::from([
                "entra-agent-blueprint".to_owned(),
                "entra-edge-app".to_owned(),
            ]),
            allowed_typs: BTreeSet::from(["JWT".to_owned()]),
            namespace: ns("finance"),
            keys: entra_keys,
        }))
        .unwrap();

    let mut okta_keys = PinnedKeySet::new();
    okta_keys.insert("okta-k1", keys.okta.public_key()).unwrap();
    router
        .register_okta(OktaAdapter::new(OktaConfig {
            issuer: "https://acme.okta.com/oauth2/default".to_owned(),
            audience: "api://tatarus-gateway".to_owned(),
            allowed_clients: BTreeSet::from(["okta-agent-client".to_owned()]),
            allowed_typs: BTreeSet::from(["JWT".to_owned()]),
            namespace: ns("finance"),
            keys: okta_keys,
        }))
        .unwrap();

    let mut kc_keys = PinnedKeySet::new();
    kc_keys.insert("kc-k1", keys.keycloak.public_key()).unwrap();
    router
        .register_keycloak(KeycloakAdapter::new(KeycloakConfig {
            issuer: "https://idp.eval.example/realms/finance".to_owned(),
            audience: "tatarus-gateway".to_owned(),
            two_legged_clients: BTreeSet::from(["kc-agent-client".to_owned()]),
            three_legged_clients: BTreeSet::from(["kc-edge-app".to_owned()]),
            allowed_typs: BTreeSet::from(["JWT".to_owned()]),
            namespace: ns("finance"),
            keys: kc_keys,
        }))
        .unwrap();

    let mut aws_keys = PinnedKeySet::new();
    aws_keys.insert("aws-k1", keys.aws.public_key()).unwrap();
    router
        .register_aws_sts(AwsStsAdapter::new(AwsStsConfig {
            issuer: "https://sts.us-east-1.amazonaws.com".to_owned(),
            audience: "tatarus-gateway".to_owned(),
            allowed_account_roles: BTreeSet::from([(
                "123456789012".to_owned(),
                "TatarusAgentRole".to_owned(),
            )]),
            allowed_typs: BTreeSet::from(["JWT".to_owned()]),
            namespace: ns("finance"),
            keys: aws_keys,
        }))
        .unwrap();

    let mut gcp_keys = PinnedKeySet::new();
    gcp_keys.insert("gcp-k1", keys.gcp.public_key()).unwrap();
    router
        .register_gcp_sts(GcpStsAdapter::new(GcpStsConfig {
            issuer: "https://sts.googleapis.com".to_owned(),
            audience: "tatarus-gateway".to_owned(),
            allowed_principal_prefixes: BTreeSet::from([
                "principal://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/subject/"
                    .to_owned(),
            ]),
            allowed_typs: BTreeSet::from(["JWT".to_owned()]),
            namespace: ns("finance"),
            keys: gcp_keys,
        }))
        .unwrap();

    (router, keys)
}

#[test]
fn six_cell_matrix_two_legged_and_three_legged_across_keycloak_entra_and_okta() {
    let (router, keys) = build_router();
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);
    let tenant = ns("finance");

    // Cell 1: Keycloak 2-legged (service account)
    let kc_2l = sign_jwt(
        &keys.keycloak,
        "kc-k1",
        &json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "sa-uuid-1",
            "azp": "kc-agent-client",
            "client_id": "kc-agent-client",
            "scope": "payments:read",
            "iat": iat,
            "exp": exp,
        }),
    );
    let b1 = router
        .bootstrap_exchange(
            ProviderKind::Keycloak,
            AuthFlow::TwoLegged,
            &tenant,
            target_aud(),
            &kc_2l,
            NOW,
        )
        .unwrap();
    assert_eq!(b1.identity.flow, AuthFlow::TwoLegged);
    assert!(b1.identity.session_id.is_none());

    // Cell 2: Keycloak 3-legged (human delegated session)
    let kc_3l = sign_jwt(
        &keys.keycloak,
        "kc-k1",
        &json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "user-alice",
            "azp": "kc-edge-app",
            "sid": "kc-sess-77",
            "scope": "payments:read payments:write",
            "iat": iat,
            "exp": exp,
        }),
    );
    let b2 = router
        .bootstrap_exchange(
            ProviderKind::Keycloak,
            AuthFlow::ThreeLegged,
            &tenant,
            target_aud(),
            &kc_3l,
            NOW,
        )
        .unwrap();
    assert_eq!(b2.identity.flow, AuthFlow::ThreeLegged);
    assert_eq!(b2.identity.session_id.as_deref(), Some("kc-sess-77"));

    // Cell 3: Entra 2-legged (Agent ID / app token)
    let entra_2l = sign_jwt(
        &keys.entra,
        "entra-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "11111111-2222-3333-4444-555555555555",
            "sub": "app-sub-1",
            "oid": "agent-oid-1",
            "azp": "entra-agent-blueprint",
            "idtyp": "app",
            "roles": ["payments:read"],
            "iat": iat,
            "exp": exp,
        }),
    );
    let b3 = router
        .bootstrap_exchange(
            ProviderKind::Entra,
            AuthFlow::TwoLegged,
            &tenant,
            target_aud(),
            &entra_2l,
            NOW,
        )
        .unwrap();
    assert_eq!(b3.identity.provider, ProviderKind::Entra);
    assert_eq!(b3.identity.flow, AuthFlow::TwoLegged);

    // Cell 4: Entra 3-legged (OBO delegated human session)
    let entra_3l = sign_jwt(
        &keys.entra,
        "entra-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "11111111-2222-3333-4444-555555555555",
            "sub": "user-sub-1",
            "oid": "user-oid-1",
            "azp": "entra-edge-app",
            "sid": "entra-sid-42",
            "scp": "payments:read",
            "iat": iat,
            "exp": exp,
        }),
    );
    let b4 = router
        .bootstrap_exchange(
            ProviderKind::Entra,
            AuthFlow::ThreeLegged,
            &tenant,
            target_aud(),
            &entra_3l,
            NOW,
        )
        .unwrap();
    assert_eq!(b4.identity.flow, AuthFlow::ThreeLegged);
    assert_eq!(b4.identity.session_id.as_deref(), Some("entra-sid-42"));

    // Cell 5: Okta 2-legged (client credentials)
    let okta_2l = sign_jwt(
        &keys.okta,
        "okta-k1",
        &json!({
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "api://tatarus-gateway",
            "sub": "okta-agent-client",
            "cid": "okta-agent-client",
            "scp": ["payments:read"],
            "iat": iat,
            "exp": exp,
        }),
    );
    let b5 = router
        .bootstrap_exchange(
            ProviderKind::Okta,
            AuthFlow::TwoLegged,
            &tenant,
            target_aud(),
            &okta_2l,
            NOW,
        )
        .unwrap();
    assert_eq!(b5.identity.provider, ProviderKind::Okta);
    assert_eq!(b5.identity.flow, AuthFlow::TwoLegged);

    // Cell 6: Okta 3-legged (human session)
    let okta_3l = sign_jwt(
        &keys.okta,
        "okta-k1",
        &json!({
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "api://tatarus-gateway",
            "sub": "alice@acme.example",
            "cid": "okta-agent-client",
            "uid": "00u12345",
            "sid": "okta-sid-99",
            "scp": ["payments:read"],
            "iat": iat,
            "exp": exp,
        }),
    );
    let b6 = router
        .bootstrap_exchange(
            ProviderKind::Okta,
            AuthFlow::ThreeLegged,
            &tenant,
            target_aud(),
            &okta_3l,
            NOW,
        )
        .unwrap();
    assert_eq!(b6.identity.flow, AuthFlow::ThreeLegged);
    assert_eq!(b6.identity.session_id.as_deref(), Some("okta-sid-99"));

    // Flow confusion attack: 2-legged Entra token MUST NOT pass as 3-legged.
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::Entra,
                AuthFlow::ThreeLegged,
                &tenant,
                target_aud(),
                &entra_2l,
                NOW,
            )
            .unwrap_err(),
        FederationError::FlowMismatch
    );
}

#[test]
fn cloud_sts_adapters_bootstrap_exchange_and_reject_rogue_account_tenant_or_expired_credentials() {
    let (router, keys) = build_router();
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(900);
    let tenant = ns("finance");

    // 1. AWS STS happy path (RMP-034)
    let aws_token = sign_jwt(
        &keys.aws,
        "aws-k1",
        &json!({
            "iss": "https://sts.us-east-1.amazonaws.com",
            "aud": "tatarus-gateway",
            "account": "123456789012",
            "arn": "arn:aws:sts::123456789012:assumed-role/TatarusAgentRole/pod-01",
            "scopes": ["payments:read"],
            "iat": iat,
            "exp": exp,
        }),
    );
    let aws_boot = router
        .bootstrap_exchange(
            ProviderKind::AwsSts,
            AuthFlow::TwoLegged,
            &tenant,
            target_aud(),
            &aws_token,
            NOW,
        )
        .unwrap();
    assert_eq!(aws_boot.identity.provider, ProviderKind::AwsSts);
    assert_eq!(
        aws_boot.identity.client_id.as_deref(),
        Some("TatarusAgentRole")
    );

    // 2. Google Cloud STS happy path (RMP-034)
    let gcp_token = sign_jwt(
        &keys.gcp,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "principal://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/subject/planner-01",
            "email": "planner@finance-proj.iam.gserviceaccount.com",
            "scopes": ["payments:read"],
            "iat": iat,
            "exp": exp,
        }),
    );
    let gcp_boot = router
        .bootstrap_exchange(
            ProviderKind::GcpSts,
            AuthFlow::TwoLegged,
            &tenant,
            target_aud(),
            &gcp_token,
            NOW,
        )
        .unwrap();
    assert_eq!(gcp_boot.identity.provider, ProviderKind::GcpSts);

    // 3. Adversarial: AWS cross-account ARN spoofing -> TenantMismatch
    let wrong_aws = sign_jwt(
        &keys.aws,
        "aws-k1",
        &json!({
            "iss": "https://sts.us-east-1.amazonaws.com",
            "aud": "tatarus-gateway",
            "account": "999999999999",
            "arn": "arn:aws:sts::999999999999:assumed-role/TatarusAgentRole/pod-01",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::AwsSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &wrong_aws,
                NOW,
            )
            .unwrap_err(),
        FederationError::TenantMismatch
    );

    // 4. Adversarial: Entra cross-tenant `tid` confusion -> TenantMismatch
    let wrong_tid = sign_jwt(
        &keys.entra,
        "entra-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "sub": "u",
            "oid": "o",
            "idtyp": "app",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::Entra,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &wrong_tid,
                NOW,
            )
            .unwrap_err(),
        FederationError::TenantMismatch
    );

    // 5. Adversarial: rogue key signing under pinned kid -> InvalidSignature
    let forged = sign_jwt(
        &keys.rogue,
        "aws-k1",
        &json!({
            "iss": "https://sts.us-east-1.amazonaws.com",
            "aud": "tatarus-gateway",
            "account": "123456789012",
            "arn": "arn:aws:sts::123456789012:assumed-role/TatarusAgentRole/pod-01",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::AwsSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &forged,
                NOW,
            )
            .unwrap_err(),
        FederationError::InvalidSignature
    );

    // 6. Adversarial: expired credential -> TimeWindow
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::GcpSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &gcp_token,
                NOW.plus(Duration::from_secs(1000)),
            )
            .unwrap_err(),
        FederationError::TimeWindow
    );

    // 7. Adversarial: cross-tenant router check (adapter maps to `finance`, caller expects `hr`).
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::AwsSts,
                AuthFlow::TwoLegged,
                &ns("hr"),
                target_aud(),
                &aws_token,
                NOW,
            )
            .unwrap_err(),
        FederationError::TenantMismatch
    );

    // 8. Adversarial: GCP STS prefix sibling bypass (`tatarus-pool-evil` vs `tatarus-pool`) and `..` traversal.
    let sibling_pool = sign_jwt(
        &keys.gcp,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "principal://iam.googleapis.com/projects/998877/locations/global/workloadIdentityPools/tatarus-pool-evil/subject/agent-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::GcpSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &sibling_pool,
                NOW,
            )
            .unwrap_err(),
        FederationError::TenantMismatch
    );

    let traversal_sub = sign_jwt(
        &keys.gcp,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "principal://iam.googleapis.com/projects/998877/locations/global/workloadIdentityPools/tatarus-pool/../other-pool/subject/agent-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::GcpSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &traversal_sub,
                NOW,
            )
            .unwrap_err(),
        FederationError::TenantMismatch
    );

    // 9. Adversarial: future `nbf` beyond clock skew -> TimeWindow.
    let future_nbf = sign_jwt(
        &keys.aws,
        "aws-k1",
        &json!({
            "iss": "https://sts.us-east-1.amazonaws.com",
            "aud": "tatarus-gateway",
            "account": "123456789012",
            "arn": "arn:aws:sts::123456789012:assumed-role/TatarusAgentRole/pod-01",
            "iat": iat,
            "nbf": NOW.as_secs() + 120,
            "exp": exp,
        }),
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::AwsSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &future_nbf,
                NOW,
            )
            .unwrap_err(),
        FederationError::TimeWindow
    );

    // 10. Adversarial: duplicate JSON key in JWT claims payload -> MalformedCredential via tatarus-canon.
    let header_bytes =
        serde_json::to_vec(&json!({ "alg": "ES256", "kid": "aws-k1", "typ": "JWT" })).unwrap();
    let dup_payload = format!(
        r#"{{"iss":"https://evil.example","iss":"https://sts.us-east-1.amazonaws.com","aud":"tatarus-gateway","account":"123456789012","arn":"arn:aws:sts::123456789012:assumed-role/TatarusAgentRole/pod-01","iat":{iat},"exp":{exp}}}"#
    );
    let dup_token = sign_compact(&header_bytes, dup_payload.as_bytes(), &keys.aws).unwrap();
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::AwsSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &dup_token,
                NOW,
            )
            .unwrap_err(),
        FederationError::MalformedCredential
    );

    // 11. Adversarial: malformed Entra 3-legged `oid` MUST fail closed rather than falling back to `sub`.
    let bad_oid_token = sign_jwt(
        &keys.entra,
        "entra-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "11111111-2222-3333-4444-555555555555",
            "sub": "clean-subject",
            "oid": "bad:colon-oid",
            "azp": "entra-edge-app",
            "sid": "entra-sid-42",
            "scp": "payments:read",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::Entra,
                AuthFlow::ThreeLegged,
                &tenant,
                target_aud(),
                &bad_oid_token,
                NOW,
            )
            .unwrap_err(),
        FederationError::MissingClaim
    );

    // 12. Adversarial: JSON-array JWT header or payload is refused as MalformedCredential.
    let array_header = serde_json::to_vec(&json!(["aws-k1", "ES256"])).unwrap();
    let ok_payload = serde_json::to_vec(&json!({
        "iss": "https://sts.us-east-1.amazonaws.com",
        "aud": "tatarus-gateway",
        "account": "123456789012",
        "arn": "arn:aws:sts::123456789012:assumed-role/TatarusAgentRole/pod-01",
        "iat": iat,
        "exp": exp,
    }))
    .unwrap();
    let array_hdr_tok = sign_compact(&array_header, &ok_payload, &keys.aws).unwrap();
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::AwsSts,
                AuthFlow::TwoLegged,
                &tenant,
                target_aud(),
                &array_hdr_tok,
                NOW,
            )
            .unwrap_err(),
        FederationError::MalformedCredential
    );

    // 13. Adversarial: GCP percent-encoded or normalized path confusion is refused.
    for tricky_sub in [
        "principal://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/subject/%2e%2e/other",
        "principal://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/subject/./evil",
        "principal://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus//subject/evil",
    ] {
        let tok = sign_jwt(
            &keys.gcp,
            "gcp-k1",
            &json!({
                "iss": "https://sts.googleapis.com",
                "aud": "tatarus-gateway",
                "sub": tricky_sub,
                "iat": iat,
                "exp": exp,
            }),
        );
        assert_eq!(
            router
                .bootstrap_exchange(
                    ProviderKind::GcpSts,
                    AuthFlow::TwoLegged,
                    &tenant,
                    target_aud(),
                    &tok,
                    NOW,
                )
                .unwrap_err(),
            FederationError::TenantMismatch,
            "expected TenantMismatch for {tricky_sub}"
        );
    }
}

fn sign_jwt_with_header(
    key: &SigningKey,
    header_val: &serde_json::Value,
    claims: &serde_json::Value,
) -> String {
    let header = serde_json::to_vec(header_val).unwrap();
    let payload = serde_json::to_vec(claims).unwrap();
    sign_compact(&header, &payload, key).unwrap()
}

#[test]
fn jws_typ_enforcement_rejects_missing_wrong_and_confused_token_types() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("kc-k1", key.public_key()).unwrap();
    let adapter = KeycloakAdapter::new(KeycloakConfig {
        issuer: "https://idp.eval.example/realms/finance".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        two_legged_clients: BTreeSet::from(["kc-agent-client".to_owned()]),
        three_legged_clients: BTreeSet::from(["kc-edge-app".to_owned()]),
        allowed_typs: BTreeSet::from(["at+jwt".to_owned()]),
        namespace: ns("finance"),
        keys,
    });
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);
    let claims = json!({
        "iss": "https://idp.eval.example/realms/finance",
        "aud": "tatarus-gateway",
        "sub": "sa-1",
        "azp": "kc-agent-client",
        "jti": "typ-test-1",
        "iat": iat,
        "exp": exp,
    });

    // Reject missing `typ`, dangerous `typ`, trailing space, and `JWT` vs `at+jwt` confusion.
    for bad_hdr in [
        json!({ "alg": "ES256", "kid": "kc-k1" }),
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": "" }),
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": "JWT" }),
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": "secevent+jwt" }),
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": "dpop+jwt" }),
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": "logout+jwt" }),
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": "at+jwt " }),
    ] {
        let tok = sign_jwt_with_header(&key, &bad_hdr, &claims);
        assert_eq!(
            adapter.verify(&tok, AuthFlow::TwoLegged, NOW).unwrap_err(),
            FederationError::InvalidTokenType,
            "expected InvalidTokenType for {bad_hdr}"
        );
    }

    // Non-string/null `typ` is malformed.
    for non_str_hdr in [
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": null }),
        json!({ "alg": "ES256", "kid": "kc-k1", "typ": 42 }),
    ] {
        let tok = sign_jwt_with_header(&key, &non_str_hdr, &claims);
        assert_eq!(
            adapter.verify(&tok, AuthFlow::TwoLegged, NOW).unwrap_err(),
            FederationError::MalformedCredential,
            "expected MalformedCredential for {non_str_hdr}"
        );
    }

    // Valid RFC 9068 `application/at+jwt` (case-insensitive) succeeds.
    for (idx, good_typ) in ["at+jwt", "AT+JWT", "application/at+jwt"]
        .into_iter()
        .enumerate()
    {
        let c = json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "sa-1",
            "azp": "kc-agent-client",
            "jti": format!("typ-good-{idx}"),
            "iat": iat,
            "exp": exp,
        });
        let tok = sign_jwt_with_header(
            &key,
            &json!({ "alg": "ES256", "kid": "kc-k1", "typ": good_typ }),
            &c,
        );
        assert!(adapter.verify(&tok, AuthFlow::TwoLegged, NOW).is_ok());
    }
}

#[test]
fn entra_validates_azp_allowlist_and_sub_even_when_oid_is_present() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("entra-k1", key.public_key()).unwrap();
    let adapter = EntraAdapter::new(EntraConfig {
        tenant_id: "11111111-2222-3333-4444-555555555555".to_owned(),
        issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
            .to_owned(),
        audience: "api://tatarus-gateway".to_owned(),
        allowed_clients: BTreeSet::from(["allowed-app".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    });
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);

    // Missing `azp` -> MissingClaim.
    let no_azp = sign_jwt(
        &key,
        "entra-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "11111111-2222-3333-4444-555555555555",
            "sub": "user-sub",
            "oid": "user-oid",
            "sid": "sid-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        adapter
            .verify(&no_azp, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::MissingClaim
    );

    // Un-allowlisted `azp` -> TenantMismatch.
    let rogue_azp = sign_jwt(
        &key,
        "entra-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "11111111-2222-3333-4444-555555555555",
            "sub": "user-sub",
            "oid": "user-oid",
            "azp": "rogue-app",
            "sid": "sid-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        adapter
            .verify(&rogue_azp, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::TenantMismatch
    );

    // Malformed `azp` (whitespace/colon) -> MissingClaim.
    let bad_azp = sign_jwt(
        &key,
        "entra-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "11111111-2222-3333-4444-555555555555",
            "sub": "user-sub",
            "oid": "user-oid",
            "azp": "bad:app",
            "sid": "sid-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        adapter
            .verify(&bad_azp, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::MissingClaim
    );

    // Malformed `sub` MUST be rejected even when `oid` is valid (both 2-legged and 3-legged).
    for (flow, extra) in [
        (AuthFlow::ThreeLegged, json!({ "sid": "sid-1" })),
        (AuthFlow::TwoLegged, json!({ "idtyp": "app" })),
    ] {
        for bad_sub in ["", "bad sub", "entra:user:colon"] {
            let mut body = json!({
                "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
                "aud": "api://tatarus-gateway",
                "tid": "11111111-2222-3333-4444-555555555555",
                "sub": bad_sub,
                "oid": "valid-oid",
                "azp": "allowed-app",
                "iat": iat,
                "exp": exp,
            });
            for (k, v) in extra.as_object().unwrap() {
                body.as_object_mut().unwrap().insert(k.clone(), v.clone());
            }
            let tok = sign_jwt(&key, "entra-k1", &body);
            assert_eq!(
                adapter.verify(&tok, flow, NOW).unwrap_err(),
                FederationError::MissingClaim
            );
        }
    }
}

#[test]
fn keycloak_flow_classification_enforces_strict_two_legged_vs_three_legged_separation() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("kc-k1", key.public_key()).unwrap();
    let adapter = KeycloakAdapter::new(KeycloakConfig {
        issuer: "https://idp.eval.example/realms/finance".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        two_legged_clients: BTreeSet::from(["kc-sa-only".to_owned(), "kc-shared".to_owned()]),
        three_legged_clients: BTreeSet::from(["kc-web-only".to_owned(), "kc-shared".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    });
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);

    // 1. Standard Keycloak `client_credentials` omitting `client_id` succeeds on dedicated SA client.
    let sa_no_client_id = sign_jwt(
        &key,
        "kc-k1",
        &json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "sa-uuid-1",
            "azp": "kc-sa-only",
            "jti": "kc-sa-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    let id = adapter
        .verify(&sa_no_client_id, AuthFlow::TwoLegged, NOW)
        .unwrap();
    assert_eq!(id.principal, "keycloak:sa:kc-sa-only:sa-uuid-1");

    // 2. User token without `sid` (even with `client_id == azp`!) fails `TwoLegged` AND fails `ThreeLegged` with `FlowMismatch`.
    let sidless_user = sign_jwt(
        &key,
        "kc-k1",
        &json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "user-alice",
            "azp": "kc-web-only",
            "client_id": "kc-web-only",
            "jti": "kc-user-nosid",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        adapter
            .verify(&sidless_user, AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::FlowMismatch
    );
    assert_eq!(
        adapter
            .verify(&sidless_user, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::FlowMismatch
    );

    // 3. Shared client without explicit SA marker rejects `sid`-less token for `TwoLegged` as `FlowMismatch`.
    let shared_ambiguous = sign_jwt(
        &key,
        "kc-k1",
        &json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "user-alice",
            "azp": "kc-shared",
            "client_id": "kc-shared",
            "jti": "kc-shared-ambig",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        adapter
            .verify(&shared_ambiguous, AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::FlowMismatch
    );

    // 4. Shared client WITH explicit SA marker (`preferred_username: "service-account-<azp>"`) passes `TwoLegged`.
    let shared_explicit_sa = sign_jwt(
        &key,
        "kc-k1",
        &json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "sa-shared-uuid",
            "azp": "kc-shared",
            "preferred_username": "service-account-kc-shared",
            "jti": "kc-shared-sa",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert!(
        adapter
            .verify(&shared_explicit_sa, AuthFlow::TwoLegged, NOW)
            .is_ok()
    );
    assert_eq!(
        adapter
            .verify(&shared_explicit_sa, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::FlowMismatch
    );

    // 5. SA client carrying human profile claim (`email`) is refused for `TwoLegged`.
    let spoofed_human = sign_jwt(
        &key,
        "kc-k1",
        &json!({
            "iss": "https://idp.eval.example/realms/finance",
            "aud": "tatarus-gateway",
            "sub": "user-bob",
            "azp": "kc-sa-only",
            "email": "bob@corp.example",
            "jti": "kc-spoofed-human",
            "iat": iat,
            "exp": exp,
        }),
    );
    assert_eq!(
        adapter
            .verify(&spoofed_human, AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::FlowMismatch
    );
}

#[test]
fn gcp_sts_accepts_valid_principal_set_and_rejects_traversal_and_scheme_confusion() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("gcp-k1", key.public_key()).unwrap();
    let adapter = GcpStsAdapter::new(GcpStsConfig {
        issuer: "https://sts.googleapis.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_principal_prefixes: BTreeSet::from([
            "principalSet://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/group/"
                .to_owned(),
        ]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    });
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);

    // Valid `principalSet://` passes.
    let valid = sign_jwt(
        &key,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "principalSet://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/group/eng-platform",
            "jti": "gcp-pset-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    let id = adapter.verify(&valid, AuthFlow::TwoLegged, NOW).unwrap();
    assert!(id.principal.starts_with("principalSet://"));

    // Cross-scheme (`principal://` against `principalSet://`), trailing slash, trailing dot, and `..` fail.
    for bad_sub in [
        "principal://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/group/eng-platform",
        "principalSet://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/group/",
        "principalSet://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/group/.",
        "principalSet://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/group/eng/..",
    ] {
        let tok = sign_jwt(
            &key,
            "gcp-k1",
            &json!({
                "iss": "https://sts.googleapis.com",
                "aud": "tatarus-gateway",
                "sub": bad_sub,
                "iat": iat,
                "exp": exp,
            }),
        );
        assert_eq!(
            adapter.verify(&tok, AuthFlow::TwoLegged, NOW).unwrap_err(),
            FederationError::TenantMismatch,
            "expected TenantMismatch for {bad_sub}"
        );
    }
}

#[test]
fn aws_sts_pairs_account_and_role_without_cross_account_substitution() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("aws-k1", key.public_key()).unwrap();
    let adapter = AwsStsAdapter::new(AwsStsConfig {
        issuer: "https://sts.us-east-1.amazonaws.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_account_roles: BTreeSet::from([
            ("111111111111".to_owned(), "SandboxReadOnly".to_owned()),
            ("222222222222".to_owned(), "ProdAdminRole".to_owned()),
        ]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    });
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);

    // Valid pairs succeed.
    for (acct, role, jti) in [
        ("111111111111", "SandboxReadOnly", "aws-ok-1"),
        ("222222222222", "ProdAdminRole", "aws-ok-2"),
    ] {
        let tok = sign_jwt(
            &key,
            "aws-k1",
            &json!({
                "iss": "https://sts.us-east-1.amazonaws.com",
                "aud": "tatarus-gateway",
                "account": acct,
                "arn": format!("arn:aws:sts::{acct}:assumed-role/{role}/pod-1"),
                "jti": jti,
                "iat": iat,
                "exp": exp,
            }),
        );
        assert!(adapter.verify(&tok, AuthFlow::TwoLegged, NOW).is_ok());
    }

    // Cross-account substitution `(111111111111, ProdAdminRole)` and `(222222222222, SandboxReadOnly)` MUST FAIL!
    for (acct, role) in [
        ("111111111111", "ProdAdminRole"),
        ("222222222222", "SandboxReadOnly"),
    ] {
        let tok = sign_jwt(
            &key,
            "aws-k1",
            &json!({
                "iss": "https://sts.us-east-1.amazonaws.com",
                "aud": "tatarus-gateway",
                "account": acct,
                "arn": format!("arn:aws:sts::{acct}:assumed-role/{role}/pod-1"),
                "iat": iat,
                "exp": exp,
            }),
        );
        assert_eq!(
            adapter.verify(&tok, AuthFlow::TwoLegged, NOW).unwrap_err(),
            FederationError::TenantMismatch
        );
    }
}

/// Gate 2 checks a single audience. `aud` may be written as a string or, as
/// RFC 7519 allows, as an array of one string; both name one audience and are
/// accepted when it is this resource. An empty array and an array of two or
/// more members are refused with the audience reason, whatever the members
/// are, and so is a lone audience that is not this resource. The same rule is
/// applied by all five adapters; the GCP adapter is exercised directly and the
/// Keycloak adapter, whose provider emits the array form, through the router.
#[test]
fn an_audience_is_one_string_or_an_array_of_one_and_more_than_one_is_refused() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("gcp-k1", key.public_key()).unwrap();
    let adapter = GcpStsAdapter::new(GcpStsConfig {
        issuer: "https://sts.googleapis.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_principal_prefixes: BTreeSet::from(["10987654321".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    });
    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);
    let token = |aud: serde_json::Value, jti: &str| {
        sign_jwt(
            &key,
            "gcp-k1",
            &json!({
                "iss": "https://sts.googleapis.com",
                "aud": aud,
                "sub": "10987654321",
                "jti": jti,
                "iat": iat,
                "exp": exp,
            }),
        )
    };

    // One audience, as a string and as an array of one.
    let as_string = token(json!("tatarus-gateway"), "aud-string");
    let as_array = token(json!(["tatarus-gateway"]), "aud-array");
    let from_string = adapter
        .verify(&as_string, AuthFlow::TwoLegged, NOW)
        .unwrap();
    let from_array = adapter.verify(&as_array, AuthFlow::TwoLegged, NOW).unwrap();
    assert_eq!(from_string.principal, from_array.principal);

    // More than one audience is refused even when this resource is among
    // them: such a token is also another resource's.
    for (bad_aud, jti) in [
        (json!(["tatarus-gateway", "companion-aud"]), "aud-two"),
        (
            json!(["companion-aud", "tatarus-gateway"]),
            "aud-two-reversed",
        ),
        (
            json!(["tatarus-gateway", "tatarus-gateway"]),
            "aud-duplicate",
        ),
        (json!(["tatarus-gateway", "a", "b", "c"]), "aud-many"),
        (json!([]), "aud-empty"),
        (json!(["companion-aud"]), "aud-other"),
        (json!("companion-aud"), "aud-other-string"),
    ] {
        assert_eq!(
            adapter
                .verify(&token(bad_aud.clone(), jti), AuthFlow::TwoLegged, NOW)
                .unwrap_err(),
            FederationError::AudienceMismatch,
            "{bad_aud}"
        );
    }

    // An array member that is not a string is not an audience at all.
    assert_eq!(
        adapter
            .verify(&token(json!([1]), "aud-number"), AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::MalformedCredential
    );

    // Keycloak, through the router, follows the same rule.
    let (router, keys) = build_router();
    let keycloak = |aud: serde_json::Value| {
        sign_jwt(
            &keys.keycloak,
            "kc-k1",
            &json!({
                "iss": "https://idp.eval.example/realms/finance",
                "aud": aud,
                "sub": "sa-uuid-aud",
                "azp": "kc-agent-client",
                "client_id": "kc-agent-client",
                "scope": "payments:read",
                "iat": iat,
                "exp": exp,
            }),
        )
    };
    let bootstrap = |compact: &str| {
        router.bootstrap_exchange(
            ProviderKind::Keycloak,
            AuthFlow::TwoLegged,
            &ns("finance"),
            target_aud(),
            compact,
            NOW,
        )
    };
    assert!(bootstrap(&keycloak(json!(["tatarus-gateway"]))).is_ok());
    assert_eq!(
        bootstrap(&keycloak(json!(["tatarus-gateway", "account"]))).unwrap_err(),
        FederationError::AudienceMismatch
    );
    assert_eq!(
        bootstrap(&keycloak(json!([]))).unwrap_err(),
        FederationError::AudienceMismatch
    );
}

#[test]
fn federation_router_isolates_multiple_tenants_and_rejects_silent_overwrite() {
    let k_fin = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let k_hr = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys_fin = PinnedKeySet::new();
    keys_fin.insert("fin-1", k_fin.public_key()).unwrap();
    let mut keys_hr = PinnedKeySet::new();
    keys_hr.insert("hr-1", k_hr.public_key()).unwrap();

    let mut router = FederationRouter::new();
    let fin_adapter = GcpStsAdapter::new(GcpStsConfig {
        issuer: "https://sts.googleapis.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_principal_prefixes: BTreeSet::from(["111111".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys: keys_fin.clone(),
    });
    let hr_adapter = GcpStsAdapter::new(GcpStsConfig {
        issuer: "https://sts.googleapis.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_principal_prefixes: BTreeSet::from(["222222".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("hr"),
        keys: keys_hr,
    });

    router.register_gcp_sts(fin_adapter).unwrap();
    router.register_gcp_sts(hr_adapter).unwrap();

    // Duplicate registration for the same `(tenant, provider)` MUST fail rather than overwriting.
    let rogue_overwrite = GcpStsAdapter::new(GcpStsConfig {
        issuer: "https://evil.example".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_principal_prefixes: BTreeSet::from(["999999".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys: keys_fin,
    });
    assert_eq!(
        router.register_gcp_sts(rogue_overwrite).unwrap_err(),
        FederationError::DuplicateRegistration
    );

    let iat = NOW.as_secs();
    let exp = iat.saturating_add(600);
    let fin_tok = sign_jwt(
        &k_fin,
        "fin-1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "111111",
            "jti": "mt-fin-1",
            "iat": iat,
            "exp": exp,
        }),
    );
    let hr_tok = sign_jwt(
        &k_hr,
        "hr-1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "222222",
            "jti": "mt-hr-1",
            "iat": iat,
            "exp": exp,
        }),
    );

    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::GcpSts,
                AuthFlow::TwoLegged,
                &ns("finance"),
                target_aud(),
                &fin_tok,
                NOW,
            )
            .unwrap()
            .identity
            .tenant,
        ns("finance")
    );
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::GcpSts,
                AuthFlow::TwoLegged,
                &ns("hr"),
                target_aud(),
                &hr_tok,
                NOW,
            )
            .unwrap()
            .identity
            .tenant,
        ns("hr")
    );
    // Cross-tenant token signed under another tenant's key is rejected (`UnknownKey`).
    assert_eq!(
        router
            .bootstrap_exchange(
                ProviderKind::GcpSts,
                AuthFlow::TwoLegged,
                &ns("finance"),
                target_aud(),
                &hr_tok,
                NOW,
            )
            .unwrap_err(),
        FederationError::UnknownKey
    );

    // Verify duplicate rejection applies across all provider types as well.
    let (mut full_router, _) = build_router();
    let entra_dup = EntraAdapter::new(EntraConfig {
        tenant_id: "t".to_owned(),
        issuer: "https://evil.example".to_owned(),
        audience: "a".to_owned(),
        allowed_clients: BTreeSet::new(),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys: PinnedKeySet::new(),
    });
    assert_eq!(
        full_router.register_entra(entra_dup).unwrap_err(),
        FederationError::DuplicateRegistration
    );
}

#[test]
fn jti_replay_guard_blocks_replay_is_bounded_and_expires() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("gcp-k1", key.public_key()).unwrap();
    let adapter = GcpStsAdapter::new(GcpStsConfig {
        issuer: "https://sts.googleapis.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_principal_prefixes: BTreeSet::from(["100001".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    })
    .with_replay_capacity(2);

    let iat = NOW.as_secs();
    let exp_short = iat.saturating_add(120);
    let exp_long = iat.saturating_add(600);

    let tok_1 = sign_jwt(
        &key,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "100001",
            "jti": "jti-1",
            "iat": iat,
            "exp": exp_short,
        }),
    );
    let tok_1_same_jti = sign_jwt(
        &key,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "100001",
            "jti": "jti-1",
            "scopes": ["extra"],
            "iat": iat,
            "exp": exp_long,
        }),
    );
    let tok_2 = sign_jwt(
        &key,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "100001",
            "jti": "jti-2",
            "iat": iat,
            "exp": exp_long,
        }),
    );
    let tok_3 = sign_jwt(
        &key,
        "gcp-k1",
        &json!({
            "iss": "https://sts.googleapis.com",
            "aud": "tatarus-gateway",
            "sub": "100001",
            "jti": "jti-3",
            "iat": iat,
            "exp": exp_long,
        }),
    );

    assert!(adapter.verify(&tok_1, AuthFlow::TwoLegged, NOW).is_ok());
    // Replaying exact token or reusing `jti` on a different token fails closed.
    assert_eq!(
        adapter
            .verify(&tok_1, AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::ReplayDetected
    );
    assert_eq!(
        adapter
            .verify(&tok_1_same_jti, AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::ReplayDetected
    );

    // A clone (one per worker, say) shares the memory: it does not accept
    // again what the original accepts after the clone was made.
    let twin = adapter.clone();
    assert!(adapter.verify(&tok_2, AuthFlow::TwoLegged, NOW).is_ok());
    assert_eq!(
        twin.verify(&tok_2, AuthFlow::TwoLegged, NOW).unwrap_err(),
        FederationError::ReplayDetected
    );
    // Capacity is 2 and neither entry has expired -> 3rd token fails closed (`ReplayStoreFull`).
    assert_eq!(
        adapter
            .verify(&tok_3, AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::ReplayStoreFull
    );

    // Once `tok_1` expires at `NOW + 121s`, its slot is reclaimed and `tok_3` succeeds.
    let later = NOW.plus(Duration::from_secs(121));
    assert!(adapter.verify(&tok_3, AuthFlow::TwoLegged, later).is_ok());
}

#[test]
fn pinned_rs256_verification_succeeds_and_rejects_forged_or_alg_confused_tokens() {
    use tatarus_crypto::RsaPublicKey;

    let jwk_json = r#"{"kty":"RSA","n":"tR0dG5RtACx4HQpL6uhXoP1MjyZdE6KxIXNHOtqE8nf8e4qKybkpnS6_W2-_LmH56JAde7gxjUXsOTiHWY-ZXw_J9f5Urw5COSWhBrXkG_ORfcG8-IhV2mXPfQJiGyOAa1cVqUXFBdqmUpMpVyU8tCkEJX8VD5j2eahvtfHzGwPG4x5Wrm42crBU2SBtKB9IrYfY-bSMYYoBz4eLvR71MKvl4YrnM5svtb86bzBEqrYQRw7hsjxJFovGYdm_2h7O2dAynkX_E5X_xLkxICGY_2mXGt1eYnKjuihvTarx6sPENiRD5UYcYh7TKRwME-AgDIKhkwfYgBmJEIKIgSnp5Q","e":"AQAB","alg":"RS256","use":"sig"}"#;
    let rsa_pub = RsaPublicKey::from_jwk(jwk_json.as_bytes()).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert_rsa("rsa-k1", rsa_pub).unwrap();

    let adapter = EntraAdapter::new(EntraConfig {
        tenant_id: "11111111-2222-3333-4444-555555555555".to_owned(),
        issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
            .to_owned(),
        audience: "api://tatarus-gateway".to_owned(),
        allowed_clients: BTreeSet::from(["entra-edge-app".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    });

    // Assembled from split parts to avoid static token literals.
    let valid_rsa = format!(
        "{}.{}.{}",
        "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS1rMSIsInR5cCI6IkpXVCJ9",
        "eyJpc3MiOiJodHRwczovL2xvZ2luLm1pY3Jvc29mdG9ubGluZS5jb20vMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1L3YyLjAiLCJhdWQiOiJhcGk6Ly90YXRhcnVzLWdhdGV3YXkiLCJ0aWQiOiIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUiLCJzdWIiOiJ1c2VyLXN1Yi1yc2EiLCJvaWQiOiJ1c2VyLW9pZC1yc2EiLCJhenAiOiJlbnRyYS1lZGdlLWFwcCIsInNpZCI6ImVudHJhLXNpZC1yc2EiLCJzY3AiOiJwYXltZW50czpyZWFkIiwianRpIjoicnNhLWp0aS0xIiwiaWF0IjoxNzk1NDc4NDAwLCJleHAiOjE3OTU0NzkwMDB9",
        "SG0vICo9yYnjb6gqi6gH5o-w1neTr-2ssX5d1Ur45ahgAf8Q7hWDuYxWSzBHUodLHN_tzN14gVm1gTutEQXrYXauqlHNsU6iIuC8PmJmFmJDCB6t80ZUWi8MmHViYcofl_E3wK90HmsuaTzZKaKEybTUQr1v_MOozeQeUGzd2Sw0zq6W8J8w1qWLSnuFa-cZjpXdB5AcyuBYdR-cXpelVD5dzHjcVYgB4SC-84LyrbpytSAmIWEDnZ1oJ7CkeZUqs6XM986baadRL_sTVLQIQia-z_HWzUa1661_k3SvhqjvI7Z_U8mPMQ5Mz7VIx1lRqL5tzA9W_xLSmxjWhxtAqQ"
    );
    let id = adapter
        .verify(&valid_rsa, AuthFlow::ThreeLegged, NOW)
        .unwrap();
    assert_eq!(
        id.principal,
        "entra:user:11111111-2222-3333-4444-555555555555:user-oid-rsa"
    );
    assert_eq!(id.session_id.as_deref(), Some("entra-sid-rsa"));

    // RS256 token carrying `typ: "secevent+jwt"` is verified cryptographically and rejected by `typ`.
    let wrong_typ_rsa = format!(
        "{}.{}.{}",
        "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS1rMSIsInR5cCI6InNlY2V2ZW50K2p3dCJ9",
        "eyJpc3MiOiJodHRwczovL2xvZ2luLm1pY3Jvc29mdG9ubGluZS5jb20vMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1L3YyLjAiLCJhdWQiOiJhcGk6Ly90YXRhcnVzLWdhdGV3YXkiLCJ0aWQiOiIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUiLCJzdWIiOiJ1c2VyLXN1Yi1yc2EiLCJvaWQiOiJ1c2VyLW9pZC1yc2EiLCJhenAiOiJlbnRyYS1lZGdlLWFwcCIsInNpZCI6ImVudHJhLXNpZC1yc2EiLCJzY3AiOiJwYXltZW50czpyZWFkIiwianRpIjoicnNhLWp0aS0yIiwiaWF0IjoxNzk1NDc4NDAwLCJleHAiOjE3OTU0NzkwMDB9",
        "TwkLD4ENeqBqreoopRQJxbZUP83CaraLWuXBEpFeo_8crU8DvfCvt2PGvsBo4kXC9sXawImgyPie16wTu9isZzaejHkZt1SRjbAej1jzNt1V5l2KBGJ64Aa6A0RRiod-AnE8UpjP22Dva6CAU5E1NpanDmErYeOm01lbv7PLhyduqIo7qKHePrSdaRyv3pUHPTxtbdSzoWJgPA7jre2jThdAsEU-nt7tf0UaKW-tXdRR8hX0Y0BTxkVNDP5JMVuq_JyvUMYAvg0iThesdbcfOPGbFqmwNwHx2tfSGMuDSmJKo5J1KQCvL7GkGs6cp49db9eJG1CTLEKbCeB0dChreQ"
    );
    assert_eq!(
        adapter
            .verify(&wrong_typ_rsa, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::InvalidTokenType
    );

    // ES256 token presented under an RS256 pinned `kid` fails closed.
    let es_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let es_spoof = sign_jwt(
        &es_key,
        "rsa-k1",
        &json!({
            "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "aud": "api://tatarus-gateway",
            "tid": "11111111-2222-3333-4444-555555555555",
            "sub": "user-sub-rsa",
            "oid": "user-oid-rsa",
            "azp": "entra-edge-app",
            "sid": "entra-sid-rsa",
            "iat": NOW.as_secs(),
            "exp": NOW.as_secs().saturating_add(600),
        }),
    );
    assert_eq!(
        adapter
            .verify(&es_spoof, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::InvalidSignature
    );
}

#[test]
fn single_principal_cannot_exhaust_replay_guard_for_other_principals() {
    use tatarus_federation::MAX_REPLAY_ENTRIES_PER_SUBJECT;

    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("k1", key.public_key()).unwrap();
    let adapter = EntraAdapter::new(EntraConfig {
        tenant_id: "11111111-2222-3333-4444-555555555555".to_owned(),
        issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
            .to_owned(),
        audience: "api://tatarus-gateway".to_owned(),
        allowed_clients: BTreeSet::from(["entra-edge-app".to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys,
    });

    let mint_for = |oid: &str, idx: usize| {
        sign_jwt(
            &key,
            "k1",
            &json!({
                "iss": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
                "aud": "api://tatarus-gateway",
                "tid": "11111111-2222-3333-4444-555555555555",
                "sub": format!("sub-{oid}"),
                "oid": oid,
                "azp": "entra-edge-app",
                "sid": format!("sid-{oid}"),
                "jti": format!("jti-{oid}-{idx}"),
                "iat": NOW.as_secs(),
                "exp": NOW.as_secs().saturating_add(600),
            }),
        )
    };

    // Noisy/compromised principal fills its per-subject quota.
    for i in 0..MAX_REPLAY_ENTRIES_PER_SUBJECT {
        let tok = mint_for("noisy-oid", i);
        assert!(adapter.verify(&tok, AuthFlow::ThreeLegged, NOW).is_ok());
    }
    // The noisy principal's next distinct token is refused (per-subject cap).
    let overflow = mint_for("noisy-oid", MAX_REPLAY_ENTRIES_PER_SUBJECT);
    assert_eq!(
        adapter
            .verify(&overflow, AuthFlow::ThreeLegged, NOW)
            .unwrap_err(),
        FederationError::ReplayStoreFull
    );

    // An honest second principal on the same adapter continues to verify unaffected.
    let honest = mint_for("honest-oid", 0);
    assert!(adapter.verify(&honest, AuthFlow::ThreeLegged, NOW).is_ok());
}

#[test]
fn an_adapter_judges_time_by_its_freshness_policy_and_can_be_tightened() {
    use tatarus_core::freshness::FreshnessPolicy;
    use tatarus_federation::adapters::DEFAULT_FEDERATED_FRESHNESS;

    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut aws_keys = PinnedKeySet::new();
    aws_keys.insert("aws-k1", key.public_key()).unwrap();
    let config = AwsStsConfig {
        issuer: "https://sts.us-east-1.amazonaws.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_account_roles: BTreeSet::from([(
            "123456789012".to_owned(),
            "TatarusAgentRole".to_owned(),
        )]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys: aws_keys,
    };
    // Each token carries its own `jti`: the replay guard keys on the signed
    // input, so two tokens with the same claims would read as a replay.
    let serial = std::sync::atomic::AtomicU64::new(0);
    let token_at = |iat: i64| {
        let jti = serial.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        sign_jwt(
            &key,
            "aws-k1",
            &json!({
                "iss": "https://sts.us-east-1.amazonaws.com",
                "aud": "tatarus-gateway",
                "account": "123456789012",
                "arn": "arn:aws:sts::123456789012:assumed-role/TatarusAgentRole/pod-01",
                "jti": format!("jti-{jti}"),
                "iat": iat,
                "exp": iat + 600,
            }),
        )
    };
    let now_s = NOW.as_secs();

    // By default: thirty seconds ahead is taken, thirty-one is not, and the
    // same holds with the clock anywhere inside its second.
    let lenient = AwsStsAdapter::new(config.clone());
    assert_eq!(lenient.freshness(), &DEFAULT_FEDERATED_FRESHNESS);
    assert_eq!(
        lenient.freshness().max_skew_ahead(),
        Duration::from_secs(30)
    );
    assert_eq!(lenient.freshness().expiry_leeway(), Duration::ZERO);
    for now in [NOW, NOW.plus(Duration::from_millis(999))] {
        let taken = lenient.verify(&token_at(now_s + 30), AuthFlow::TwoLegged, now);
        assert!(taken.is_ok(), "{taken:?}");
        assert_eq!(
            lenient
                .verify(&token_at(now_s + 31), AuthFlow::TwoLegged, now)
                .unwrap_err(),
            FederationError::TimeWindow
        );
    }

    // Expiry: the millisecond before `exp` is taken, `exp` and after are not.
    let exp = UnixMillis::from_secs(now_s + 600);
    let live = lenient.verify(
        &token_at(now_s),
        AuthFlow::TwoLegged,
        exp.minus(Duration::from_millis(1)),
    );
    assert!(live.is_ok(), "{live:?}");
    assert_eq!(
        lenient
            .verify(&token_at(now_s), AuthFlow::TwoLegged, exp)
            .unwrap_err(),
        FederationError::TimeWindow
    );
    assert_eq!(
        lenient
            .verify(
                &token_at(now_s),
                AuthFlow::TwoLegged,
                exp.plus(Duration::from_millis(1))
            )
            .unwrap_err(),
        FederationError::TimeWindow
    );

    // Tightened to five seconds: six ahead is refused where the default
    // would have taken it.
    let strict = AwsStsAdapter::new(config)
        .with_freshness(FreshnessPolicy::new(Duration::from_secs(5), Duration::ZERO).unwrap());
    let taken = strict.verify(&token_at(now_s + 5), AuthFlow::TwoLegged, NOW);
    assert!(taken.is_ok(), "{taken:?}");
    assert_eq!(
        strict
            .verify(&token_at(now_s + 6), AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::TimeWindow
    );
    let taken = lenient.verify(&token_at(now_s + 6), AuthFlow::TwoLegged, NOW);
    assert!(taken.is_ok(), "{taken:?}");
}

#[test]
fn a_token_is_remembered_for_as_long_as_an_expiry_leeway_lets_it_be_taken() {
    // Review finding: with an expiry leeway the adapter took a token until
    // `exp` plus the leeway, but the replay guard forgot it at `exp`, so the
    // same token was taken again and again inside the leeway.
    use tatarus_core::freshness::FreshnessPolicy;

    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut aws_keys = PinnedKeySet::new();
    aws_keys.insert("aws-k1", key.public_key()).unwrap();
    let config = AwsStsConfig {
        issuer: "https://sts.us-east-1.amazonaws.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_account_roles: BTreeSet::from([(
            "123456789012".to_owned(),
            "TatarusAgentRole".to_owned(),
        )]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: ns("finance"),
        keys: aws_keys,
    };
    let leeway = Duration::from_secs(30);
    let adapter = AwsStsAdapter::new(config)
        .with_freshness(FreshnessPolicy::new(Duration::from_secs(30), leeway).unwrap());
    let now_s = NOW.as_secs();
    let exp = now_s + 10;
    let token = sign_jwt(
        &key,
        "aws-k1",
        &json!({
            "iss": "https://sts.us-east-1.amazonaws.com",
            "aud": "tatarus-gateway",
            "account": "123456789012",
            "arn": "arn:aws:sts::123456789012:assumed-role/TatarusAgentRole/pod-01",
            "jti": "jti-leeway",
            "iat": exp - 600,
            "exp": exp,
        }),
    );
    let at = |secs: i64| UnixMillis::from_secs(secs);

    assert!(adapter.verify(&token, AuthFlow::TwoLegged, NOW).is_ok());
    for replay_at in [now_s + 1, exp, exp + 1, exp + 29] {
        assert_eq!(
            adapter
                .verify(&token, AuthFlow::TwoLegged, at(replay_at))
                .unwrap_err(),
            FederationError::ReplayDetected,
            "replayed at exp{:+}",
            replay_at - exp
        );
    }
    // Past the leeway the token is out of its window, remembered or not.
    assert_eq!(
        adapter
            .verify(&token, AuthFlow::TwoLegged, at(exp + 30))
            .unwrap_err(),
        FederationError::TimeWindow
    );
}
