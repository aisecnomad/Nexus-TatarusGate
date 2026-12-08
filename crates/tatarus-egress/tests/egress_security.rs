//! End-to-end security and conformance tests for `tatarus-egress`
//! (`RMP-055`, `SUP-056`, `OPS-030`, `IDN-139`, `IDN-140`, `IDN-142`,
//! `OBS-008`, `OBS-126`, `DEL-080`, `REV-032`, `DEP-035`, `REL-074`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tatarus_core::{Reason, SpiffeId, TrustTier, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, random};
use tatarus_egress::{
    DestinationClass, EgressDenyReason, EgressGateway, EgressOutcome, EgressPool, EgressRequest,
    EgressRoutePolicy, EgressTrafficKind, PartnerKeyRing, PartnerMessage, PartnerMessageSignature,
    PartnerMessageVerifier, PartnerSignatureError, PinnedEgressCredential, PinnedOrigin,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn spiffe(path: &str) -> SpiffeId {
    SpiffeId::parse(path).unwrap()
}

fn txn(id: &str) -> Txn {
    Txn::parse(id).unwrap()
}

fn public_ip() -> Vec<IpAddr> {
    vec!["93.184.216.34".parse().unwrap()]
}

fn fresh_nonce() -> String {
    let raw = random::random_array::<16>().unwrap();
    b64url_encode(&raw)
}

#[test]
fn partner_route_signs_outbound_and_verifies_inbound_with_anti_replay_and_tamper_rejection() {
    let partner_origin = PinnedOrigin::parse("https://partner.example.com").unwrap();
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let other_signer = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();

    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: partner_origin.clone(),
        class: DestinationClass::ExternalPartner,
        kind: EgressTrafficKind::AgentRoute,
        partner_id: Some("partner-acme".to_owned()),
    });

    let workload = spiffe("spiffe://corp.example/ns/agents/sa/billing-agent");
    gw.set_agentic_caller(workload.clone(), true);
    let tree = txn("del-00000000-0000-4000-8000-000000000001");
    let body = br#"{"action":"invoice.sync","amount":42}"#;
    let ips = public_ip();

    // 1. Outbound partner route attaches a verifiable Ed25519 signature (`RMP-055`).
    let nonce_one = fresh_nonce();
    let EgressOutcome::Allow(approved) = gw.prepare_outbound(
        &EgressRequest {
            tenant_id: "tenant-a",
            workload: &workload,
            txn: &tree,
            traffic_kind: EgressTrafficKind::AgentRoute,
            method: "POST",
            destination: &partner_origin,
            path_and_query: "/v1/partner/events?tenant=a",
            resolved_ips: &ips,
            inbound_headers: &[
                ("content-type".to_owned(), "application/json".to_owned()),
                ("baggage".to_owned(), "internal_user=alice".to_owned()),
            ],
            body,
            credential: None,
            partner_nonce: Some(&nonce_one),
            break_glass_bypass: false,
        },
        Some(&signer),
        T0,
    ) else {
        panic!("expected Allow for valid signed partner route");
    };

    // Baggage stripped toward external partner (`OBS-126`).
    assert_eq!(approved.stripped_baggage_count, 1);
    assert!(!approved.headers.iter().any(|(k, _)| k == "baggage"));

    let sig = PartnerMessageSignature::from_headers(&approved.headers).unwrap();
    assert_eq!(Some(&sig), approved.partner_signature.as_ref());
    let mut repeated = approved.headers.clone();
    repeated.push(("Signature".into(), "duplicate".into()));
    assert!(PartnerMessageSignature::from_headers(&repeated).is_err());

    // Reconstruct the HTTP signature base from its wire fields independently.
    let digest = tatarus_crypto::b64_encode(tatarus_crypto::sha256(body).as_bytes());
    let key = signer.key_id();
    let expected_base = format!(
        concat!(
            "\"@method\": POST\n",
            "\"@target-uri\": https://partner.example.com:443/v1/partner/events?tenant=a\n",
            "\"content-digest\": sha-256=:{digest}:\n",
            "\"@signature-params\": (\"@method\" \"@target-uri\" \"content-digest\");",
            "created=1800000000;expires=1800000060;nonce=\"{nonce}\";keyid=\"partner-acme/{key}\"",
        ),
        digest = digest,
        nonce = nonce_one,
        key = key,
    );
    signer
        .public_key()
        .verify(
            expected_base.as_bytes(),
            &tatarus_crypto::b64_decode_strict(&sig.signature_b64).unwrap(),
        )
        .unwrap();

    // 2. Receiver verifies the inbound partner message (`RMP-055`).
    let mut keyring = PartnerKeyRing::new();
    keyring.insert("partner-acme", signer.public_key().clone());
    let mut verifier = PartnerMessageVerifier::default();

    let inbound = PartnerMessage {
        method: "POST",
        origin: &partner_origin,
        path_and_query: "/v1/partner/events?tenant=a",
        body,
    };

    // Missing signature -> refused (`RMP-055`).
    assert_eq!(
        verifier.verify(&inbound, None, &keyring, T0.plus(Duration::from_secs(1))),
        Err(PartnerSignatureError::MissingSignature)
    );

    // Valid signature -> verified!
    let verified = verifier
        .verify(
            &inbound,
            Some(&sig),
            &keyring,
            T0.plus(Duration::from_secs(1)),
        )
        .expect("valid partner signature must verify");
    assert_eq!(verified.partner_id, "partner-acme");
    assert_eq!(verified.key_id, signer.key_id());

    // Exact replay within validity window -> refused (`ReplayDetected`).
    assert_eq!(
        verifier.verify(
            &inbound,
            Some(&sig),
            &keyring,
            T0.plus(Duration::from_secs(2))
        ),
        Err(PartnerSignatureError::ReplayDetected)
    );

    // Tampered body -> refused (`BodyDigestMismatch`).
    let tampered_body = PartnerMessage {
        method: "POST",
        origin: &partner_origin,
        path_and_query: "/v1/partner/events?tenant=a",
        body: br#"{"action":"invoice.sync","amount":999999}"#,
    };
    assert_eq!(
        verifier.verify(
            &tampered_body,
            Some(&sig),
            &keyring,
            T0.plus(Duration::from_secs(3))
        ),
        Err(PartnerSignatureError::BodyDigestMismatch)
    );

    // Tampered path -> refused (`InvalidSignature`).
    let tampered_path = PartnerMessage {
        method: "POST",
        origin: &partner_origin,
        path_and_query: "/v1/partner/admin",
        body,
    };
    assert_eq!(
        verifier.verify(
            &tampered_path,
            Some(&sig),
            &keyring,
            T0.plus(Duration::from_secs(3))
        ),
        Err(PartnerSignatureError::InvalidSignature)
    );

    // Expired signature -> refused (`ExpiredOrSkewed`).
    assert_eq!(
        verifier.verify(
            &inbound,
            Some(&sig),
            &keyring,
            T0.plus(Duration::from_secs(60))
        ),
        Err(PartnerSignatureError::ExpiredOrSkewed)
    );

    // Signature from untrusted key -> refused (`UnknownPartnerKey`).
    let mut untrusted_sig = sig.clone();
    untrusted_sig.key_id = other_signer.key_id().clone();
    assert_eq!(
        verifier.verify(
            &inbound,
            Some(&untrusted_sig),
            &keyring,
            T0.plus(Duration::from_secs(1))
        ),
        Err(PartnerSignatureError::UnknownPartnerKey)
    );

    // Outbound partner route without a signer fails closed.
    let nonce_two = fresh_nonce();
    assert!(matches!(
        gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::AgentRoute,
                method: "POST",
                destination: &partner_origin,
                path_and_query: "/v1/partner/events",
                resolved_ips: &ips,
                inbound_headers: &[],
                body,
                credential: None,
                partner_nonce: Some(&nonce_two),
                break_glass_bypass: false,
            },
            None,
            T0,
        ),
        EgressOutcome::Deny {
            detail: EgressDenyReason::PartnerSigningFailed(_),
            ..
        }
    ));
}

#[test]
fn pinned_origin_credential_injection_emits_exactly_one_receipt_and_bypass_cannot_widen_origin() {
    let saas_a = PinnedOrigin::parse("https://api.saas-a.example").unwrap();
    let saas_b = PinnedOrigin::parse("https://api.saas-b.example").unwrap();

    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: saas_a.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    });
    gw.register_route(EgressRoutePolicy {
        origin: saas_b.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    });

    let cred_for_a = PinnedEgressCredential::new(
        saas_a.clone(),
        "Authorization",
        "Bearer",
        "egress-demo-tok-001".to_owned(),
        T0.plus(Duration::from_secs(180)),
        T0,
    )
    .unwrap();

    // Debug output redacts the credential value.
    assert!(!format!("{cred_for_a:?}").contains("egress-demo-tok-001"));
    assert_eq!(
        cred_for_a.scrub_response_text("upstream error echoing egress-demo-tok-001"),
        "upstream error echoing [REDACTED_EGRESS_CREDENTIAL]"
    );

    let workload = spiffe("spiffe://corp.example/ns/agents/sa/crm-agent");
    let tree = txn("del-00000000-0000-4000-8000-000000000002");
    let ips = public_ip();

    // 1. Exact pinned origin succeeds, strips caller authorization & baggage, and writes EXACTLY ONE receipt (`SUP-056`, `IDN-139`, `IDN-142`, `OBS-008`, `OBS-126`).
    let EgressOutcome::Allow(approved) = gw.prepare_outbound(
        &EgressRequest {
            tenant_id: "tenant-a",
            workload: &workload,
            txn: &tree,
            traffic_kind: EgressTrafficKind::ToolCall,
            method: "GET",
            destination: &saas_a,
            path_and_query: "/v1/records",
            resolved_ips: &ips,
            inbound_headers: &[
                (
                    "authorization".to_owned(),
                    "Bearer caller-token-must-strip".to_owned(),
                ),
                ("Baggage".to_owned(), "trace_secret=do_not_leak".to_owned()),
                ("Host".into(), "caller.example".into()),
                ("X_Tatarus_Partner_Id".into(), "caller".into()),
                ("Signature_Input".into(), "caller".into()),
            ],
            body: b"",
            credential: Some(&cred_for_a),
            partner_nonce: None,
            break_glass_bypass: false,
        },
        None,
        T0,
    ) else {
        panic!("expected Allow for pinned origin");
    };

    assert_eq!(approved.stripped_baggage_count, 1);
    assert!(!approved.headers.iter().any(|(k, _)| k == "baggage"));
    assert!(!approved.headers.iter().any(|(_, value)| value == "caller"));
    assert_eq!(
        approved
            .headers
            .iter()
            .filter(|(k, _)| k == "host")
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>(),
        ["api.saas-a.example:443"]
    );
    let auth_headers: Vec<&str> = approved
        .headers
        .iter()
        .filter(|(k, _)| k == "authorization")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(auth_headers, vec!["Bearer egress-demo-tok-001"]);

    let receipt = approved
        .injection_receipt
        .as_ref()
        .expect("credential injection must emit a receipt");
    assert_eq!(receipt.pinned_origin, "https://api.saas-a.example:443");
    assert_eq!(receipt.provider_ttl_secs, 180);
    assert_eq!(gw.injection_receipts().len(), 1);

    // 2. Sending `cred_for_a` to `saas_b` is REFUSED — even with `break_glass_bypass: true` (`SUP-056`, `OPS-030`).
    assert!(matches!(
        gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::ToolCall,
                method: "GET",
                destination: &saas_b,
                path_and_query: "/v1/records",
                resolved_ips: &ips,
                inbound_headers: &[],
                body: b"",
                credential: Some(&cred_for_a),
                partner_nonce: None,
                break_glass_bypass: true,
            },
            None,
            T0,
        ),
        EgressOutcome::Deny {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: EgressDenyReason::CredentialOriginMismatch,
        }
    ));
    // Zero extra receipts written on refusal.
    assert_eq!(gw.injection_receipts().len(), 1);

    // 3. Cross-origin redirect with an injected credential is refused (`SUP-056`).
    assert_eq!(
        gw.validate_redirect_target(&saas_a, "https://api.saas-b.example", true),
        Err(EgressDenyReason::CrossOriginRedirectForbidden)
    );
    assert!(
        gw.validate_redirect_target(&saas_a, "https://api.saas-a.example", true)
            .is_ok()
    );
}

#[test]
fn enforces_kills_ssrf_untrusted_pool_isolation_and_agentic_registration() {
    let saas = PinnedOrigin::parse("https://api.tools.example").unwrap();
    let internal = PinnedOrigin::parse("https://ledger.corp.example").unwrap();

    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: saas.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    });
    gw.register_route(EgressRoutePolicy {
        origin: internal.clone(),
        class: DestinationClass::InternalBackend,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    });

    let workload = spiffe("spiffe://corp.example/ns/agents/sa/researcher");
    let tree = txn("del-00000000-0000-4000-8000-000000000003");
    let ips = public_ip();

    // 1. Untrusted-tier pool CANNOT reach an internal backend (`DEP-035`).
    let mut untrusted_gw =
        EgressGateway::new(EgressPool::from_trust_tier(TrustTier::new(3).unwrap()));
    untrusted_gw.register_route(EgressRoutePolicy {
        origin: internal.clone(),
        class: DestinationClass::InternalBackend,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    });
    assert!(matches!(
        untrusted_gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::ToolCall,
                method: "GET",
                destination: &internal,
                path_and_query: "/v1/accounts",
                resolved_ips: &ips,
                inbound_headers: &[],
                body: b"",
                credential: None,
                partner_nonce: None,
                break_glass_bypass: false,
            },
            None,
            T0,
        ),
        EgressOutcome::Deny {
            detail: EgressDenyReason::UntrustedPoolInternalBackendForbidden,
            ..
        }
    ));

    // 2. A caller without agentic registration cannot use a model route (`DEL-080`).
    assert!(matches!(
        gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::ModelRoute,
                method: "POST",
                destination: &saas,
                path_and_query: "/v1/chat/completions",
                resolved_ips: &ips,
                inbound_headers: &[],
                body: b"{}",
                credential: None,
                partner_nonce: None,
                break_glass_bypass: false,
            },
            None,
            T0,
        ),
        EgressOutcome::Deny {
            detail: EgressDenyReason::ServerNotRegisteredAsAgentic,
            ..
        }
    ));

    assert_eq!(
        gw.validate_redirect_target(&saas, &internal.to_string(), false),
        Err(EgressDenyReason::CrossOriginRedirectForbidden)
    );
    for path in [
        "relative",
        "//other.example",
        "/path with space",
        "/path#fragment",
    ] {
        let outcome = gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::ToolCall,
                method: "GET",
                destination: &saas,
                path_and_query: path,
                resolved_ips: &ips,
                inbound_headers: &[],
                body: &[],
                credential: None,
                partner_nonce: None,
                break_glass_bypass: false,
            },
            None,
            T0,
        );
        assert!(matches!(
            outcome,
            EgressOutcome::Deny {
                detail: EgressDenyReason::InvalidRequestTarget,
                ..
            }
        ));
    }
    for (name, prefix, secret) in [
        (" host ", "", "value"),
        ("host", "", "value"),
        ("authorization", "bad\r", "value"),
        ("authorization", "", "é"),
    ] {
        assert!(
            PinnedEgressCredential::new(
                saas.clone(),
                name,
                prefix,
                secret.into(),
                T0.plus(Duration::from_secs(30)),
                T0
            )
            .is_err()
        );
    }
    // 3. DNS rebinding to cloud metadata IP 169.254.169.254 is blocked (SSRF).
    let imds_ips: Vec<IpAddr> = vec!["169.254.169.254".parse().unwrap()];
    assert!(matches!(
        gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::ToolCall,
                method: "GET",
                destination: &saas,
                path_and_query: "/latest/meta-data/",
                resolved_ips: &imds_ips,
                inbound_headers: &[],
                body: b"",
                credential: None,
                partner_nonce: None,
                break_glass_bypass: false,
            },
            None,
            T0,
        ),
        EgressOutcome::Deny {
            detail: EgressDenyReason::SsrfBlocked(_),
            ..
        }
    ));

    // 4. Tree kill stops brokered credential use immediately even before expiry (`IDN-140`).
    let live_cred = PinnedEgressCredential::new(
        saas.clone(),
        "authorization",
        "Bearer",
        "egress-demo-tok-002".to_owned(),
        T0.plus(Duration::from_secs(300)),
        T0,
    )
    .unwrap();
    gw.kill_tree(&tree);
    assert!(matches!(
        gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::ToolCall,
                method: "GET",
                destination: &saas,
                path_and_query: "/v1/items",
                resolved_ips: &ips,
                inbound_headers: &[],
                body: b"",
                credential: Some(&live_cred),
                partner_nonce: None,
                break_glass_bypass: true,
            },
            None,
            T0.plus(Duration::from_secs(1)),
        ),
        EgressOutcome::Deny {
            http_status: 403,
            reason: Reason::Revoked,
            detail: EgressDenyReason::TreeKilled,
        }
    ));

    // 5. Workload kill blocks egress even without any token or credential (`REV-032`).
    let other_tree = txn("del-00000000-0000-4000-8000-000000000004");
    gw.kill_workload(&workload);
    assert!(matches!(
        gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &other_tree,
                traffic_kind: EgressTrafficKind::ToolCall,
                method: "GET",
                destination: &saas,
                path_and_query: "/v1/public",
                resolved_ips: &ips,
                inbound_headers: &[],
                body: b"",
                credential: None,
                partner_nonce: None,
                break_glass_bypass: true,
            },
            None,
            T0.plus(Duration::from_secs(2)),
        ),
        EgressOutcome::Deny {
            http_status: 403,
            reason: Reason::Revoked,
            detail: EgressDenyReason::WorkloadKilled,
        }
    ));
}

#[test]
fn partner_replay_cache_evicts_earliest_expiring_entry_without_head_of_line_blocking() {
    use tatarus_egress::sign_partner_message;

    let origin = PinnedOrigin::parse("https://partner.example.com").unwrap();
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut keyring = PartnerKeyRing::new();
    keyring.insert("partner-acme", signer.public_key().clone());

    let msg = PartnerMessage {
        method: "POST",
        origin: &origin,
        path_and_query: "/v1/events",
        body: b"{}",
    };
    let long_ttl = sign_partner_message(
        &signer,
        "partner-acme",
        &msg,
        &fresh_nonce(),
        T0,
        Duration::from_secs(60),
    )
    .unwrap();
    let short_ttl = sign_partner_message(
        &signer,
        "partner-acme",
        &msg,
        &fresh_nonce(),
        T0,
        Duration::from_secs(10),
    )
    .unwrap();
    let later = sign_partner_message(
        &signer,
        "partner-acme",
        &msg,
        &fresh_nonce(),
        T0.plus(Duration::from_secs(15)),
        Duration::from_secs(60),
    )
    .unwrap();

    let mut verifier =
        PartnerMessageVerifier::new(Duration::from_secs(300), Duration::from_secs(30), 2);
    assert!(verifier.verify(&msg, Some(&long_ttl), &keyring, T0).is_ok());
    assert!(
        verifier
            .verify(&msg, Some(&short_ttl), &keyring, T0)
            .is_ok()
    );
    // At T0 + 15s, `short_ttl` has expired even though `long_ttl` arrived first.
    // Earliest-expiry eviction must free capacity so `later` succeeds instead of HoL DoS.
    assert!(
        verifier
            .verify(
                &msg,
                Some(&later),
                &keyring,
                T0.plus(Duration::from_secs(15))
            )
            .is_ok()
    );
}

#[test]
fn gateway_rejects_crlf_inbound_headers_and_strips_spoofed_partner_headers() {
    let partner_origin = PinnedOrigin::parse("https://partner.example.com").unwrap();
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: partner_origin.clone(),
        class: DestinationClass::ExternalPartner,
        kind: EgressTrafficKind::AgentRoute,
        partner_id: Some("partner-acme".to_owned()),
    });

    let workload = spiffe("spiffe://corp.example/ns/agents/sa/hdr-agent");
    gw.set_agentic_caller(workload.clone(), true);
    let tree = txn("del-00000000-0000-4000-8000-000000000005");
    let ips = public_ip();

    // 1. CRLF injection in inbound headers fails closed (`InvalidInboundHeader`).
    assert!(matches!(
        gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::AgentRoute,
                method: "POST",
                destination: &partner_origin,
                path_and_query: "/v1/partner/events",
                resolved_ips: &ips,
                inbound_headers: &[("x-custom".to_owned(), "good\r\nX-Injected: evil".to_owned())],
                body: b"{}",
                credential: None,
                partner_nonce: Some(&fresh_nonce()),
                break_glass_bypass: false,
            },
            Some(&signer),
            T0,
        ),
        EgressOutcome::Deny {
            http_status: 403,
            reason: Reason::PolicyError,
            detail: EgressDenyReason::InvalidInboundHeader,
        }
    ));

    // 2. Spoofed `x-tatarus-partner-*` headers in inbound headers are stripped on partner routes.
    let EgressOutcome::Allow(approved) = gw.prepare_outbound(
        &EgressRequest {
            tenant_id: "tenant-a",
            workload: &workload,
            txn: &tree,
            traffic_kind: EgressTrafficKind::AgentRoute,
            method: "POST",
            destination: &partner_origin,
            path_and_query: "/v1/partner/events",
            resolved_ips: &ips,
            inbound_headers: &[
                (
                    "x-tatarus-partner-id".to_owned(),
                    "forged-partner".to_owned(),
                ),
                ("x-tatarus-partner-sig".to_owned(), "forged-sig".to_owned()),
            ],
            body: b"{}",
            credential: None,
            partner_nonce: Some(&fresh_nonce()),
            break_glass_bypass: false,
        },
        Some(&signer),
        T0,
    ) else {
        panic!("expected Allow with spoofed partner headers stripped");
    };
    assert!(
        !approved
            .headers
            .iter()
            .any(|(k, _)| k.starts_with("x-tatarus-partner-"))
    );
    for name in ["signature", "signature-input", "content-digest"] {
        assert_eq!(
            approved.headers.iter().filter(|(k, _)| k == name).count(),
            1
        );
    }
}

#[test]
fn uncredentialed_external_egress_strips_caller_auth_internal_headers_and_blocks_rebound_redirect()
{
    let origin = PinnedOrigin::parse("https://api.public-tool.example").unwrap();
    let mut gw = EgressGateway::new(EgressPool::UntrustedTier);
    gw.register_route(EgressRoutePolicy {
        origin: origin.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    });
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/uncred-caller");
    let tree = txn("del-00000000-0000-4000-8000-000000000099");
    let ips = public_ip();

    let EgressOutcome::Allow(approved) = gw.prepare_outbound(
        &EgressRequest {
            tenant_id: "tenant-a",
            workload: &workload,
            txn: &tree,
            traffic_kind: EgressTrafficKind::ToolCall,
            method: "GET",
            destination: &origin,
            path_and_query: "/v1/public/status",
            resolved_ips: &ips,
            inbound_headers: &[
                ("authorization".to_owned(), "Bearer leaked".to_owned()),
                ("authoriza_tion".to_owned(), "Bearer smuggled".to_owned()),
                (
                    "proxy-authorization".to_owned(),
                    "Basic c2VjcmV0".to_owned(),
                ),
                ("cookie".to_owned(), "session=secret-cookie".to_owned()),
                (
                    "x-tatarus-internal-actor".to_owned(),
                    "forged-admin".to_owned(),
                ),
                ("x-forwarded-for".to_owned(), "127.0.0.1".to_owned()),
                ("accept".to_owned(), "application/json".to_owned()),
            ],
            body: b"",
            credential: None,
            partner_nonce: None,
            break_glass_bypass: false,
        },
        None,
        T0,
    ) else {
        panic!("expected Allow with sanitized headers");
    };

    for forbidden in [
        "authorization",
        "authoriza_tion",
        "proxy-authorization",
        "cookie",
        "x-tatarus-internal-actor",
        "x-forwarded-for",
    ] {
        assert!(
            !approved.headers.iter().any(|(k, _)| k == forbidden),
            "forbidden inbound header {forbidden} leaked to external destination"
        );
    }
    assert!(
        approved
            .headers
            .iter()
            .any(|(k, v)| k == "accept" && v == "application/json")
    );
    assert!(
        approved
            .headers
            .iter()
            .any(|(k, v)| k == "host" && v == "api.public-tool.example:443")
    );

    let rebind_ip = [IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))];
    assert!(matches!(
        gw.validate_redirect_target_with_ips(
            &origin,
            "https://api.public-tool.example",
            &rebind_ip,
            false
        ),
        Err(EgressDenyReason::SsrfBlocked(_))
    ));
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &origin,
            "https://api.public-tool.example",
            &ips,
            false
        ),
        Ok(())
    );
}

#[test]
fn enforces_bounded_receipt_ring_route_downgrade_refusal_mcp_stripping_and_per_partner_replay_quota()
 {
    use tatarus_egress::{RouteRegistrationError, sign_partner_message};

    let partner_origin = PinnedOrigin::parse("https://partner.example.com").unwrap();
    let saas_origin = PinnedOrigin::parse("https://api.saas-bounded.example").unwrap();
    let mut gw = EgressGateway::new(EgressPool::Trusted).with_max_in_memory_receipts(3);

    // 1. `F104-2`: `ExternalPartner` without `partner_id` is refused, and attempting to downgrade
    //    an established `ExternalPartner` route to unsigned `ExternalRemoteSaas` fails closed!
    assert_eq!(
        gw.try_register_route(EgressRoutePolicy {
            origin: partner_origin.clone(),
            class: DestinationClass::ExternalPartner,
            kind: EgressTrafficKind::AgentRoute,
            partner_id: None,
        }),
        Err(RouteRegistrationError::MissingPartnerId)
    );
    assert_eq!(
        gw.try_register_route(EgressRoutePolicy {
            origin: partner_origin.clone(),
            class: DestinationClass::ExternalPartner,
            kind: EgressTrafficKind::AgentRoute,
            partner_id: Some("partner-acme".to_owned()),
        }),
        Ok(())
    );
    assert_eq!(
        gw.try_register_route(EgressRoutePolicy {
            origin: partner_origin.clone(),
            class: DestinationClass::ExternalRemoteSaas,
            kind: EgressTrafficKind::AgentRoute,
            partner_id: None,
        }),
        Err(RouteRegistrationError::SecurityClassDowngrade {
            existing: DestinationClass::ExternalPartner,
            attempted: DestinationClass::ExternalRemoteSaas,
        })
    );

    // 2. `TG-AUD-058` + `NTG-SWARM-006`: Bounded receipt ring evicts oldest entries beyond cap
    //    while preserving `total_injection_receipts_emitted`, and strips `mcp-*`, `x-envoy-*`,
    //    and `forwarded` headers on external routes.
    gw.register_route(EgressRoutePolicy {
        origin: saas_origin.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    });
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/egress-ring");
    let ips = public_ip();
    let cred = PinnedEgressCredential::new(
        saas_origin.clone(),
        "authorization",
        "Bearer",
        "short_lived_saas_tok".to_owned(),
        T0.plus(Duration::from_secs(60)),
        T0,
    )
    .unwrap();
    assert!(
        PinnedEgressCredential::new(
            saas_origin.clone(),
            "Mcp-Param-Secret",
            "",
            "bad".to_owned(),
            T0.plus(Duration::from_secs(60)),
            T0,
        )
        .is_err()
    );

    for idx in 1..=5_u8 {
        let tree = txn(&format!("del-00000000-0000-4000-8000-00000000000{idx}"));
        let EgressOutcome::Allow(approved) = gw.prepare_outbound(
            &EgressRequest {
                tenant_id: "tenant-a",
                workload: &workload,
                txn: &tree,
                traffic_kind: EgressTrafficKind::ToolCall,
                method: "POST",
                destination: &saas_origin,
                path_and_query: "/v1/invoke",
                resolved_ips: &ips,
                inbound_headers: &[
                    ("mcp-param-tenant".to_owned(), "smuggled".to_owned()),
                    ("mcp_method".to_owned(), "tools/call".to_owned()),
                    ("x-envoy-internal".to_owned(), "true".to_owned()),
                    ("forwarded".to_owned(), "for=10.0.0.1".to_owned()),
                    ("content-type".to_owned(), "application/json".to_owned()),
                ],
                body: b"{}",
                credential: Some(&cred),
                partner_nonce: None,
                break_glass_bypass: false,
            },
            None,
            T0.plus(Duration::from_secs(u64::from(idx))),
        ) else {
            panic!("expected Allow");
        };
        for stripped in [
            "mcp-param-tenant",
            "mcp_method",
            "x-envoy-internal",
            "forwarded",
        ] {
            assert!(
                !approved.headers.iter().any(|(k, _)| k == stripped),
                "header `{stripped}` must not leak to external destination"
            );
        }
    }
    assert_eq!(gw.total_injection_receipts_emitted(), 5);
    assert_eq!(gw.injection_receipts().len(), 3);
    assert_eq!(
        gw.injection_receipts()[0].txn.as_str(),
        "del-00000000-0000-4000-8000-000000000003"
    );
    let drained = gw.drain_injection_receipts();
    assert_eq!(drained.len(), 3);
    assert!(gw.injection_receipts().is_empty());

    // 3. `F104-6`: Per-partner replay quota prevents noisy `partner-noisy` from starving `partner-honest`!
    let noisy_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let honest_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut keyring = PartnerKeyRing::new();
    keyring.insert("partner-noisy", noisy_key.public_key().clone());
    keyring.insert("partner-honest", honest_key.public_key().clone());

    let mut verifier =
        PartnerMessageVerifier::new(Duration::from_secs(60), Duration::from_secs(30), 4)
            .with_max_entries_per_partner(2);

    let msg = PartnerMessage {
        method: "POST",
        origin: &partner_origin,
        path_and_query: "/v1/events",
        body: b"{}",
    };
    for _ in 0..2 {
        let s = sign_partner_message(
            &noisy_key,
            "partner-noisy",
            &msg,
            &fresh_nonce(),
            T0,
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(verifier.verify(&msg, Some(&s), &keyring, T0).is_ok());
    }
    // 3rd request from `partner-noisy` hits its per-partner quota (`PartnerReplayQuotaExceeded`),
    // NOT `ReplayCacheFull`, leaving capacity open for `partner-honest`!
    let s_over = sign_partner_message(
        &noisy_key,
        "partner-noisy",
        &msg,
        &fresh_nonce(),
        T0,
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(
        verifier.verify(&msg, Some(&s_over), &keyring, T0),
        Err(PartnerSignatureError::PartnerReplayQuotaExceeded)
    );

    // `partner-honest` still verifies cleanly without starvation!
    let s_honest = sign_partner_message(
        &honest_key,
        "partner-honest",
        &msg,
        &fresh_nonce(),
        T0,
        Duration::from_secs(60),
    )
    .unwrap();
    assert!(verifier.verify(&msg, Some(&s_honest), &keyring, T0).is_ok());
}

/// One outbound request with no credential, no partner nonce and no break-glass.
fn request<'a>(
    workload: &'a SpiffeId,
    tree: &'a Txn,
    traffic_kind: EgressTrafficKind,
    destination: &'a PinnedOrigin,
    resolved_ips: &'a [IpAddr],
) -> EgressRequest<'a> {
    EgressRequest {
        tenant_id: "tenant-a",
        workload,
        txn: tree,
        traffic_kind,
        method: "POST",
        destination,
        path_and_query: "/v1/invoke",
        resolved_ips,
        inbound_headers: &[],
        body: b"{}",
        credential: None,
        partner_nonce: None,
        break_glass_bypass: false,
    }
}

const EVERY_KIND: [EgressTrafficKind; 3] = [
    EgressTrafficKind::ToolCall,
    EgressTrafficKind::ModelRoute,
    EgressTrafficKind::AgentRoute,
];

fn refused_as_not_agentic(outcome: &EgressOutcome) -> bool {
    matches!(
        outcome,
        EgressOutcome::Deny {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: EgressDenyReason::ServerNotRegisteredAsAgentic,
        }
    )
}

/// `DEL-080`, `CC-SWARM-024`: whether a call needs a caller registered as agentic
/// follows what the Registry records the destination route to be. The kind the
/// request declares can add the check but never lift it.
#[test]
fn a_model_or_agent_route_refuses_a_non_agentic_caller_whatever_kind_the_request_declares() {
    let tool = PinnedOrigin::parse("https://api.tools.example").unwrap();
    let model = PinnedOrigin::parse("https://api.models.example").unwrap();
    let agent = PinnedOrigin::parse("https://agents.partner.example").unwrap();

    let mut gw = EgressGateway::new(EgressPool::Trusted);
    for (origin, kind) in [
        (&tool, EgressTrafficKind::ToolCall),
        (&model, EgressTrafficKind::ModelRoute),
        (&agent, EgressTrafficKind::AgentRoute),
    ] {
        gw.try_register_route(EgressRoutePolicy {
            origin: origin.clone(),
            class: DestinationClass::ExternalRemoteSaas,
            kind,
            partner_id: None,
        })
        .unwrap();
    }
    let plain = spiffe("spiffe://corp.example/ns/tools/sa/plain-tool-server");
    let agentic = spiffe("spiffe://corp.example/ns/tools/sa/agentic-tool-server");
    gw.set_agentic_caller(agentic.clone(), true);
    let tree = txn("del-00000000-0000-4000-8000-000000000080");
    let ips = public_ip();

    // 1. A server not registered as agentic is refused a model route and an agent
    //    route, however the request declares the call.
    for destination in [&model, &agent] {
        for kind in EVERY_KIND {
            let outcome =
                gw.prepare_outbound(&request(&plain, &tree, kind, destination, &ips), None, T0);
            assert!(
                refused_as_not_agentic(&outcome),
                "non-agentic caller reached {destination} declared as {kind:?}: {outcome:?}"
            );
        }
    }

    // 2. The declared kind can only add the check: declaring a model or agent call
    //    to a tool route is refused too, and a plain tool call is allowed.
    for kind in [EgressTrafficKind::ModelRoute, EgressTrafficKind::AgentRoute] {
        let outcome = gw.prepare_outbound(&request(&plain, &tree, kind, &tool, &ips), None, T0);
        assert!(refused_as_not_agentic(&outcome), "{kind:?}: {outcome:?}");
    }
    let outcome = gw.prepare_outbound(
        &request(&plain, &tree, EgressTrafficKind::ToolCall, &tool, &ips),
        None,
        T0,
    );
    assert!(matches!(outcome, EgressOutcome::Allow(_)), "{outcome:?}");

    // 3. A server registered agentic: true is allowed on every route.
    for destination in [&tool, &model, &agent] {
        for kind in EVERY_KIND {
            let outcome =
                gw.prepare_outbound(&request(&agentic, &tree, kind, destination, &ips), None, T0);
            assert!(
                matches!(outcome, EgressOutcome::Allow(_)),
                "agentic caller refused {destination} declared as {kind:?}: {outcome:?}"
            );
        }
    }

    // 4. Withdrawing the registration refuses the server again.
    gw.set_agentic_caller(agentic.clone(), false);
    let outcome = gw.prepare_outbound(
        &request(&agentic, &tree, EgressTrafficKind::ToolCall, &model, &ips),
        None,
        T0,
    );
    assert!(refused_as_not_agentic(&outcome), "{outcome:?}");
}

/// `DEL-080`, `F104-2`: registering an origin again cannot quietly change the
/// kind the Registry recorded for it; only an explicit `remove_route` can.
#[test]
fn registering_a_route_again_cannot_change_its_registered_kind() {
    use tatarus_egress::RouteRegistrationError;

    let model = PinnedOrigin::parse("https://api.models.example").unwrap();
    let route = |kind| EgressRoutePolicy {
        origin: model.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind,
        partner_id: None,
    };
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    let plain = spiffe("spiffe://corp.example/ns/tools/sa/plain-tool-server");
    let tree = txn("del-00000000-0000-4000-8000-000000000081");
    let ips = public_ip();

    assert_eq!(
        gw.try_register_route(route(EgressTrafficKind::ModelRoute)),
        Ok(())
    );
    assert_eq!(
        gw.try_register_route(route(EgressTrafficKind::ToolCall)),
        Err(RouteRegistrationError::RouteKindChange {
            existing: EgressTrafficKind::ModelRoute,
            attempted: EgressTrafficKind::ToolCall,
        })
    );
    // The infallible form drops the refusal as well: the route keeps its kind.
    gw.register_route(route(EgressTrafficKind::ToolCall));
    let outcome = gw.prepare_outbound(
        &request(&plain, &tree, EgressTrafficKind::ToolCall, &model, &ips),
        None,
        T0,
    );
    assert!(refused_as_not_agentic(&outcome), "{outcome:?}");

    // The same kind registers again, and only removing the route re-classifies it.
    assert_eq!(
        gw.try_register_route(route(EgressTrafficKind::ModelRoute)),
        Ok(())
    );
    assert_eq!(
        gw.remove_route(&model).map(|p| p.kind),
        Some(EgressTrafficKind::ModelRoute)
    );
    assert_eq!(
        gw.try_register_route(route(EgressTrafficKind::ToolCall)),
        Ok(())
    );
    let outcome = gw.prepare_outbound(
        &request(&plain, &tree, EgressTrafficKind::ToolCall, &model, &ips),
        None,
        T0,
    );
    assert!(matches!(outcome, EgressOutcome::Allow(_)), "{outcome:?}");
}

/// `DEP-035`, `CC-SWARM-024`: the pool tier belongs to the gateway and is fixed
/// when it is built. Nothing a request says lets an untrusted-tier gateway reach
/// an internal backend.
#[test]
fn an_untrusted_tier_gateway_refuses_every_request_to_an_internal_backend() {
    let internal = PinnedOrigin::parse("https://ledger.corp.example").unwrap();
    let external = PinnedOrigin::parse("https://api.tools.example").unwrap();
    let internal_ips = [IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))];
    let ips = public_ip();
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/untrusted-tier-agent");
    let tree = txn("del-00000000-0000-4000-8000-000000000035");
    let build = |pool| {
        let mut gw = EgressGateway::new(pool);
        gw.try_register_route(EgressRoutePolicy {
            origin: internal.clone(),
            class: DestinationClass::InternalBackend,
            kind: EgressTrafficKind::ToolCall,
            partner_id: None,
        })
        .unwrap();
        gw.try_register_route(EgressRoutePolicy {
            origin: external.clone(),
            class: DestinationClass::ExternalRemoteSaas,
            kind: EgressTrafficKind::ToolCall,
            partner_id: None,
        })
        .unwrap();
        // Agentic, so that `DEL-080` is not what refuses a model or agent call.
        gw.set_agentic_caller(workload.clone(), true);
        gw
    };

    // 1. Tier 3 builds an untrusted-tier gateway. It refuses every request to the
    //    internal backend, whatever the kind, and break-glass does not lift it.
    let mut untrusted = build(EgressPool::from_trust_tier(TrustTier::new(3).unwrap()));
    assert_eq!(untrusted.pool(), EgressPool::UntrustedTier);
    for kind in EVERY_KIND {
        for break_glass in [false, true] {
            let mut req = request(&workload, &tree, kind, &internal, &internal_ips);
            req.break_glass_bypass = break_glass;
            let outcome = untrusted.prepare_outbound(&req, None, T0);
            assert!(
                matches!(
                    outcome,
                    EgressOutcome::Deny {
                        http_status: 403,
                        reason: Reason::PolicyDenied,
                        detail: EgressDenyReason::UntrustedPoolInternalBackendForbidden,
                    }
                ),
                "untrusted-tier gateway reached an internal backend ({kind:?}, break-glass {break_glass}): {outcome:?}"
            );
        }
    }

    // 2. The isolation is about internal backends only: the same gateway still
    //    reaches an external destination.
    let outcome = untrusted.prepare_outbound(
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &external,
            &ips,
        ),
        None,
        T0,
    );
    assert!(matches!(outcome, EgressOutcome::Allow(_)), "{outcome:?}");

    // 3. Tier 2, the boundary, builds a trusted gateway, which reaches the internal backend.
    let mut trusted = build(EgressPool::from_trust_tier(TrustTier::new(2).unwrap()));
    assert_eq!(trusted.pool(), EgressPool::Trusted);
    let outcome = trusted.prepare_outbound(
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &internal,
            &internal_ips,
        ),
        None,
        T0,
    );
    assert!(matches!(outcome, EgressOutcome::Allow(_)), "{outcome:?}");
}
