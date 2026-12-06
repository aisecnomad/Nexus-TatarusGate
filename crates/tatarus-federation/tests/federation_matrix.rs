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
    router.register_entra(EntraAdapter::new(EntraConfig {
        tenant_id: "11111111-2222-3333-4444-555555555555".to_owned(),
        issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
            .to_owned(),
        audience: "api://tatarus-gateway".to_owned(),
        namespace: ns("finance"),
        keys: entra_keys,
    }));

    let mut okta_keys = PinnedKeySet::new();
    okta_keys.insert("okta-k1", keys.okta.public_key()).unwrap();
    router.register_okta(OktaAdapter::new(OktaConfig {
        issuer: "https://acme.okta.com/oauth2/default".to_owned(),
        audience: "api://tatarus-gateway".to_owned(),
        allowed_clients: BTreeSet::from(["okta-agent-client".to_owned()]),
        namespace: ns("finance"),
        keys: okta_keys,
    }));

    let mut kc_keys = PinnedKeySet::new();
    kc_keys.insert("kc-k1", keys.keycloak.public_key()).unwrap();
    router.register_keycloak(KeycloakAdapter::new(KeycloakConfig {
        issuer: "https://idp.eval.example/realms/finance".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_clients: BTreeSet::from(["kc-agent-client".to_owned()]),
        namespace: ns("finance"),
        keys: kc_keys,
    }));

    let mut aws_keys = PinnedKeySet::new();
    aws_keys.insert("aws-k1", keys.aws.public_key()).unwrap();
    router.register_aws_sts(AwsStsAdapter::new(AwsStsConfig {
        issuer: "https://sts.us-east-1.amazonaws.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_accounts: BTreeSet::from(["123456789012".to_owned()]),
        allowed_roles: BTreeSet::from(["TatarusAgentRole".to_owned()]),
        namespace: ns("finance"),
        keys: aws_keys,
    }));

    let mut gcp_keys = PinnedKeySet::new();
    gcp_keys.insert("gcp-k1", keys.gcp.public_key()).unwrap();
    router.register_gcp_sts(GcpStsAdapter::new(GcpStsConfig {
        issuer: "https://sts.googleapis.com".to_owned(),
        audience: "tatarus-gateway".to_owned(),
        allowed_principal_prefixes: BTreeSet::from([
            "principal://iam.googleapis.com/projects/999000111/locations/global/workloadIdentityPools/tatarus/subject/"
                .to_owned(),
        ]),
        namespace: ns("finance"),
        keys: gcp_keys,
    }));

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
            "azp": "kc-agent-client",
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
