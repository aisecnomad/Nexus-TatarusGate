//! End-to-end security and conformance tests for `tatarus-egress`
//! (`RMP-055`, `SUP-056`, `OPS-030`, `IDN-139`, `IDN-140`, `IDN-142`,
//! `OBS-008`, `OBS-126`, `DEL-080`, `REV-032`, `DEP-035`, `REL-074`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tatarus_core::{Reason, SpiffeId, TrustTier, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, b64url_encode, random, sha256};
use tatarus_egress::{
    ApprovedEgressRequest, DestinationClass, EgressDenyReason, EgressGateway, EgressOutcome,
    EgressPool, EgressRequest, EgressRoutePolicy, EgressTrafficKind, EgressTransport,
    ForwardBinding, PartnerKeyRing, PartnerMessage, PartnerMessageSignature,
    PartnerMessageVerifier, PartnerSignatureError, PinnedEgressCredential, PinnedOrigin,
    SendRefusal,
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

/// The binding the enforcement hook would make over `body`, under WAL record 1.
fn binding(body: &[u8]) -> ForwardBinding {
    ForwardBinding::new(sha256(body), 1)
}

/// A transport that records what it was asked to send and answers with the
/// number of bytes.
#[derive(Default)]
struct Recorder {
    sent: Vec<Vec<u8>>,
}

impl EgressTransport for Recorder {
    type Sent = usize;
    type Error = &'static str;

    fn send(
        &mut self,
        approved: &ApprovedEgressRequest,
        body: &[u8],
    ) -> Result<usize, &'static str> {
        assert_eq!(approved.forward().body_digest(), sha256(body));
        self.sent.push(body.to_vec());
        Ok(body.len())
    }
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
    })
    .unwrap();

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
            forward: binding(body),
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
    assert!(!approved.headers().iter().any(|(k, _)| k == "baggage"));

    let sig = PartnerMessageSignature::from_headers(approved.headers()).unwrap();
    assert_eq!(Some(&sig), approved.partner_signature.as_ref());
    let mut repeated = approved.headers().to_vec();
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
                forward: binding(body),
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
    })
    .unwrap();
    gw.register_route(EgressRoutePolicy {
        origin: saas_b.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();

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
            forward: binding(b""),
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
    assert!(!approved.headers().iter().any(|(k, _)| k == "baggage"));
    assert!(
        !approved
            .headers()
            .iter()
            .any(|(_, value)| value == "caller")
    );
    assert_eq!(
        approved
            .headers()
            .iter()
            .filter(|(k, _)| k == "host")
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>(),
        ["api.saas-a.example:443"]
    );
    let auth_headers: Vec<&str> = approved
        .headers()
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
                forward: binding(b""),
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
    // A credentialed request follows no redirect, not even to its own pinned
    // origin (`IDN-128`, `TG-AUD-090`). An uncredentialed one may stay on it.
    assert_eq!(
        gw.validate_redirect_target(&saas_a, "https://api.saas-a.example", true),
        Err(EgressDenyReason::RedirectAfterCredentialInjection)
    );
    assert!(
        gw.validate_redirect_target(&saas_a, "https://api.saas-a.example", false)
            .is_ok()
    );
    // The approval records the injection, so a transport that reports no
    // credential cannot have the redirect followed with it.
    assert!(approved.credential_injected());
    assert_eq!(
        gw.validate_redirect_target_with_ips(&approved, "https://api.saas-a.example", &ips, false)
            .map(|permit| permit.vetted_ips().to_vec()),
        Err(EgressDenyReason::RedirectAfterCredentialInjection)
    );
    assert_eq!(
        gw.validate_redirect_target_with_ips(&approved, "https://api.saas-b.example", &ips, false)
            .map(|permit| permit.vetted_ips().to_vec()),
        Err(EgressDenyReason::CrossOriginRedirectForbidden)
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
    })
    .unwrap();
    gw.register_route(EgressRoutePolicy {
        origin: internal.clone(),
        class: DestinationClass::InternalBackend,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();

    let workload = spiffe("spiffe://corp.example/ns/agents/sa/researcher");
    let tree = txn("del-00000000-0000-4000-8000-000000000003");
    let ips = public_ip();

    // 1. Untrusted-tier pool CANNOT reach an internal backend (`DEP-035`).
    let mut untrusted_gw =
        EgressGateway::new(EgressPool::from_trust_tier(TrustTier::new(3).unwrap()));
    untrusted_gw
        .register_route(EgressRoutePolicy {
            origin: internal.clone(),
            class: DestinationClass::InternalBackend,
            kind: EgressTrafficKind::ToolCall,
            partner_id: None,
        })
        .unwrap();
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
                forward: binding(b""),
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
                forward: binding(b"{}"),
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
                forward: binding(&[]),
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
                forward: binding(b""),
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
                forward: binding(b""),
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
                forward: binding(b""),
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
fn partner_clock_skew_is_the_outside_party_rule_and_is_capped_at_five_minutes() {
    use tatarus_core::freshness::FreshnessPolicy;
    use tatarus_egress::{DEFAULT_MAX_CLOCK_SKEW, sign_partner_message};

    // CR-18: the default is the one rule for a clock outside the cluster.
    assert_eq!(
        PartnerMessageVerifier::default().freshness(),
        FreshnessPolicy::OUTSIDE_PARTY
    );
    assert_eq!(DEFAULT_MAX_CLOCK_SKEW, Duration::from_secs(30));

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
    let created_ahead = |ahead: Duration| {
        sign_partner_message(
            &signer,
            "partner-acme",
            &msg,
            &fresh_nonce(),
            T0.plus(ahead),
            Duration::from_secs(60),
        )
        .unwrap()
    };

    // A day of skew asked for is five minutes given: a message created five
    // minutes ahead is taken, one created a second later is not (`created`
    // is whole seconds, RFC 9421).
    let mut verifier =
        PartnerMessageVerifier::new(Duration::from_secs(60), Duration::from_secs(86_400), 8);
    assert_eq!(
        verifier.freshness().max_skew_ahead(),
        FreshnessPolicy::MAX_SKEW_AHEAD
    );
    let at_cap = created_ahead(FreshnessPolicy::MAX_SKEW_AHEAD);
    assert!(verifier.verify(&msg, Some(&at_cap), &keyring, T0).is_ok());
    let past_cap = created_ahead(FreshnessPolicy::MAX_SKEW_AHEAD + Duration::from_secs(1));
    assert!(matches!(
        verifier.verify(&msg, Some(&past_cap), &keyring, T0),
        Err(PartnerSignatureError::ExpiredOrSkewed)
    ));

    // The default verifier: thirty seconds ahead is taken, a second more
    // is not, and a message is refused at the millisecond it expires.
    let mut verifier = PartnerMessageVerifier::default();
    let at_skew = created_ahead(DEFAULT_MAX_CLOCK_SKEW);
    assert!(verifier.verify(&msg, Some(&at_skew), &keyring, T0).is_ok());
    let past_skew = created_ahead(DEFAULT_MAX_CLOCK_SKEW + Duration::from_secs(1));
    assert!(matches!(
        verifier.verify(&msg, Some(&past_skew), &keyring, T0),
        Err(PartnerSignatureError::ExpiredOrSkewed)
    ));
    let now = created_ahead(Duration::ZERO);
    assert!(matches!(
        verifier.verify(&msg, Some(&now), &keyring, T0.plus(Duration::from_secs(60))),
        Err(PartnerSignatureError::ExpiredOrSkewed)
    ));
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
    })
    .unwrap();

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
                forward: binding(b"{}"),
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
            forward: binding(b"{}"),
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
            .headers()
            .iter()
            .any(|(k, _)| k.starts_with("x-tatarus-partner-"))
    );
    for name in ["signature", "signature-input", "content-digest"] {
        assert_eq!(
            approved.headers().iter().filter(|(k, _)| k == name).count(),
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
    })
    .unwrap();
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
            forward: binding(b""),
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
            !approved.headers().iter().any(|(k, _)| k == forbidden),
            "forbidden inbound header {forbidden} leaked to external destination"
        );
    }
    assert!(
        approved
            .headers()
            .iter()
            .any(|(k, v)| k == "accept" && v == "application/json")
    );
    assert!(
        approved
            .headers()
            .iter()
            .any(|(k, v)| k == "host" && v == "api.public-tool.example:443")
    );

    let rebind_ip = [IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))];
    assert!(matches!(
        gw.validate_redirect_target_with_ips(
            &approved,
            "https://api.public-tool.example",
            &rebind_ip,
            false
        ),
        Err(EgressDenyReason::SsrfBlocked(_))
    ));
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &approved,
            "https://api.public-tool.example",
            &ips,
            false
        )
        .map(|permit| permit.vetted_ips().to_vec()),
        Ok(ips.clone())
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
    })
    .unwrap();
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

    // The ring holds three receipts. The first three credentialed calls are
    // approved and recorded; the fourth and the fifth find the ring full and
    // are refused with the credential uninjected (CR-25): no record, no
    // action. Nothing is evicted, so the drained receipts are exactly the
    // ones of the calls that were approved.
    for idx in 1..=5_u8 {
        let tree = txn(&format!("del-00000000-0000-4000-8000-00000000000{idx}"));
        let outcome = gw.prepare_outbound(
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
                forward: binding(b"{}"),
                credential: Some(&cred),
                partner_nonce: None,
                break_glass_bypass: false,
            },
            None,
            T0.plus(Duration::from_secs(u64::from(idx))),
        );
        let approved = match outcome {
            EgressOutcome::Allow(approved) => approved,
            EgressOutcome::Deny {
                http_status,
                reason,
                detail,
            } => {
                assert!(idx > 3, "call {idx} refused: {detail:?}");
                assert_eq!(http_status, 503);
                assert_eq!(reason, Reason::RecordUnavailable);
                assert_eq!(detail, EgressDenyReason::ReceiptNotRecorded);
                assert_eq!(gw.total_injection_receipts_emitted(), 3);
                continue;
            }
        };
        assert!(idx <= 3, "call {idx} approved with the ring full");
        assert!(approved.credential_injected());
        assert_eq!(approved.injection_receipt.as_ref().unwrap().intent_seq, 1);
        for stripped in [
            "mcp-param-tenant",
            "mcp_method",
            "x-envoy-internal",
            "forwarded",
        ] {
            assert!(
                !approved.headers().iter().any(|(k, _)| k == stripped),
                "header `{stripped}` must not leak to external destination"
            );
        }
    }
    assert_eq!(gw.total_injection_receipts_emitted(), 3);
    assert_eq!(gw.injection_receipts().len(), 3);
    assert_eq!(
        gw.injection_receipts()[0].txn.as_str(),
        "del-00000000-0000-4000-8000-000000000001"
    );
    assert_eq!(
        gw.injection_receipts()[2].txn.as_str(),
        "del-00000000-0000-4000-8000-000000000003"
    );
    let drained = gw.drain_injection_receipts();
    assert_eq!(drained.len(), 3);
    assert!(gw.injection_receipts().is_empty());
    // With the ring drained the next credentialed call is recorded and approved again.
    let tree = txn("del-00000000-0000-4000-8000-000000000006");
    let again = EgressRequest {
        tenant_id: "tenant-a",
        workload: &workload,
        txn: &tree,
        traffic_kind: EgressTrafficKind::ToolCall,
        method: "POST",
        destination: &saas_origin,
        path_and_query: "/v1/invoke",
        resolved_ips: &ips,
        inbound_headers: &[],
        body: b"{}",
        forward: binding(b"{}"),
        credential: Some(&cred),
        partner_nonce: None,
        break_glass_bypass: false,
    };
    assert!(matches!(
        gw.prepare_outbound(&again, None, T0.plus(Duration::from_secs(6))),
        EgressOutcome::Allow(_)
    ));
    assert_eq!(gw.total_injection_receipts_emitted(), 4);
    assert_eq!(gw.injection_receipts().len(), 1);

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
        forward: binding(b"{}"),
        credential: None,
        partner_nonce: None,
        break_glass_bypass: false,
    }
}

/// The approval `gw` gives `req` with no partner signer at `T0`; panics on a refusal.
fn approve(gw: &mut EgressGateway, req: &EgressRequest<'_>) -> Box<ApprovedEgressRequest> {
    match gw.prepare_outbound(req, None, T0) {
        EgressOutcome::Allow(approved) => approved,
        outcome => panic!("expected Allow: {outcome:?}"),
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
    // `register_route` returns the same refusal (`CCA-016`), and the route keeps its kind.
    assert_eq!(
        gw.register_route(route(EgressTrafficKind::ToolCall)),
        Err(RouteRegistrationError::RouteKindChange {
            existing: EgressTrafficKind::ModelRoute,
            attempted: EgressTrafficKind::ToolCall,
        })
    );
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

/// `CCA-002`, `SUP-056`: an approval carries the addresses the SSRF check
/// passed, and they are the only ones a transport may dial. Another lookup of
/// the pinned host cannot take the pinned credential to an address the gateway
/// never saw.
#[test]
fn an_allowed_request_binds_its_vetted_addresses_and_refuses_any_other_dial() {
    use std::net::SocketAddr;
    use tatarus_egress::{EgressDialError, OriginError};

    let saas = PinnedOrigin::parse("https://api.saas-dial.example:8443").unwrap();
    let partner = PinnedOrigin::parse("https://partner.example.com").unwrap();
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: saas.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();
    gw.register_route(EgressRoutePolicy {
        origin: partner.clone(),
        class: DestinationClass::ExternalPartner,
        kind: EgressTrafficKind::ToolCall,
        partner_id: Some("partner-acme".to_owned()),
    })
    .unwrap();
    let cred = PinnedEgressCredential::new(
        saas.clone(),
        "authorization",
        "Bearer",
        "dial-bound-tok".to_owned(),
        T0.plus(Duration::from_secs(60)),
        T0,
    )
    .unwrap();
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/dial-agent");
    let tree = txn("del-00000000-0000-4000-8000-000000000200");
    let v4: IpAddr = "93.184.216.34".parse().unwrap();
    let v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
    let lookup = vec![v4, v6];

    let mut req = request(
        &workload,
        &tree,
        EgressTrafficKind::ToolCall,
        &saas,
        &lookup,
    );
    req.credential = Some(&cred);
    let outcome = gw.prepare_outbound(&req, None, T0);
    let EgressOutcome::Allow(approved) = outcome else {
        panic!("expected Allow: {outcome:?}");
    };

    // 1. The approval exposes exactly the list the SSRF check passed, in order,
    //    with the credential attached and SNI / Host still the pinned host.
    assert_eq!(approved.vetted_ips(), lookup.as_slice());
    assert_eq!(approved.destination(), &saas);
    assert_eq!(approved.pinned_origin(), &saas);
    assert_eq!(
        approved
            .headers()
            .iter()
            .filter(|(k, _)| k == "host")
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>(),
        ["api.saas-dial.example:8443"]
    );
    assert!(
        approved
            .headers()
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer dial-bound-tok")
    );
    assert!(format!("{approved:?}").contains("93.184.216.34"));

    // 2. Every vetted address may be dialed on the pinned port.
    for ip in &lookup {
        assert_eq!(approved.check_dial(SocketAddr::new(*ip, 8443)), Ok(()));
    }

    // 3. Any other address is refused: another answer for the pinned host, cloud
    //    metadata, loopback, a private address, and a vetted IPv4 address written
    //    as IPv4-mapped IPv6.
    for other in [
        "8.8.8.8",
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "::ffff:93.184.216.34",
    ] {
        let ip: IpAddr = other.parse().unwrap();
        assert_eq!(
            approved.check_dial(SocketAddr::new(ip, 8443)),
            Err(EgressDialError::AddressNotVetted(ip)),
            "{other}"
        );
    }

    // 4. A vetted address on another port than the pinned one is refused.
    assert_eq!(
        approved.check_dial(SocketAddr::new(v4, 443)),
        Err(EgressDialError::PortNotPinned {
            pinned: 8443,
            attempted: 443,
        })
    );

    // 5. Approvals from two different lookups differ, and each refuses the
    //    other's address.
    let other_lookup: Vec<IpAddr> = vec!["8.8.8.8".parse().unwrap()];
    let outcome = gw.prepare_outbound(
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &saas,
            &other_lookup,
        ),
        None,
        T0,
    );
    let EgressOutcome::Allow(other) = outcome else {
        panic!("expected Allow: {outcome:?}");
    };
    assert_eq!(other.vetted_ips(), other_lookup.as_slice());
    assert_eq!(
        other.check_dial(SocketAddr::new(v4, 8443)),
        Err(EgressDialError::AddressNotVetted(v4))
    );
    assert_eq!(
        approved.check_dial(SocketAddr::new(other_lookup[0], 8443)),
        Err(EgressDialError::AddressNotVetted(other_lookup[0]))
    );

    // The destination and the headers are read-only (the `compile_fail`
    // examples on `ApprovedEgressRequest` show that neither can be assigned),
    // so the `host` header, the pinned origin and the dial check agree.

    // 6. A partner route binds its vetted addresses the same way.
    let mut req = request(
        &workload,
        &tree,
        EgressTrafficKind::ToolCall,
        &partner,
        &lookup,
    );
    let nonce = fresh_nonce();
    req.partner_nonce = Some(&nonce);
    let outcome = gw.prepare_outbound(&req, Some(&signer), T0);
    let EgressOutcome::Allow(signed) = outcome else {
        panic!("expected Allow: {outcome:?}");
    };
    assert_eq!(signed.vetted_ips(), lookup.as_slice());
    assert_eq!(signed.check_dial(SocketAddr::new(v6, 443)), Ok(()));
    assert!(signed.check_dial(SocketAddr::new(v6, 8443)).is_err());

    // 7. Neither external class approves an empty set or a set with one
    //    non-global address, so an approval never carries an empty vetted set.
    let mixed: Vec<IpAddr> = vec![v4, "10.0.0.1".parse().unwrap()];
    for destination in [&saas, &partner] {
        for bad in [&[][..], mixed.as_slice()] {
            let mut req = request(
                &workload,
                &tree,
                EgressTrafficKind::ToolCall,
                destination,
                bad,
            );
            req.partner_nonce = Some(&nonce);
            let outcome = gw.prepare_outbound(&req, Some(&signer), T0);
            assert!(
                matches!(
                    outcome,
                    EgressOutcome::Deny {
                        http_status: 403,
                        reason: Reason::PolicyDenied,
                        detail: EgressDenyReason::SsrfBlocked(OriginError::NonGlobalResolvedIp),
                    }
                ),
                "{destination} with {bad:?}: {outcome:?}"
            );
        }
    }
}

/// `CCA-002`, `DEP-035`: an internal-backend route is not held to the
/// globally-routable check, since internal backends live on private addresses,
/// but its approval still names the only addresses a transport may dial, and
/// never none. An empty set is refused as on an external route, and so is any
/// set holding a loopback, unspecified, link-local, multicast or
/// cloud-metadata address, in whatever IP spelling (IPv4-mapped,
/// IPv4-compatible or NAT64), on the first hop and on a redirect.
#[test]
fn an_internal_backend_approval_binds_private_addresses_and_refuses_none_loopback_or_link_local() {
    use std::net::SocketAddr;
    use tatarus_egress::{EgressDialError, OriginError};

    let internal = PinnedOrigin::parse("https://ledger.corp.example").unwrap();
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: internal.clone(),
        class: DestinationClass::InternalBackend,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/ledger-reader");
    let tree = txn("del-00000000-0000-4000-8000-000000000201");
    let private: IpAddr = "10.20.30.40".parse().unwrap();
    let supplied: Vec<IpAddr> = vec![
        private,
        "192.168.7.8".parse().unwrap(),
        "fd12:3456:789a::10".parse().unwrap(),
    ];
    let tool = EgressTrafficKind::ToolCall;
    let refused = |outcome: &EgressOutcome, why: OriginError| {
        matches!(
            outcome,
            EgressOutcome::Deny {
                http_status: 403,
                reason: Reason::PolicyDenied,
                detail: EgressDenyReason::SsrfBlocked(got),
            } if *got == why
        )
    };

    // 1. Private addresses are allowed and bound unchanged, in order.
    let approved = approve(
        &mut gw,
        &request(&workload, &tree, tool, &internal, &supplied),
    );
    assert_eq!(approved.vetted_ips(), supplied.as_slice());
    for ip in &supplied {
        assert_eq!(approved.check_dial(SocketAddr::new(*ip, 443)), Ok(()));
    }
    for other in ["10.20.30.41", "93.184.216.34", "169.254.169.254"] {
        let ip: IpAddr = other.parse().unwrap();
        assert_eq!(
            approved.check_dial(SocketAddr::new(ip, 443)),
            Err(EgressDialError::AddressNotVetted(ip))
        );
    }

    // 2. A request that supplies no address is refused, as on an external route.
    let outcome = gw.prepare_outbound(&request(&workload, &tree, tool, &internal, &[]), None, T0);
    assert!(
        refused(&outcome, OriginError::NonGlobalResolvedIp),
        "{outcome:?}"
    );

    // 3. A loopback, unspecified, link-local or cloud-metadata address is
    //    refused, alone or next to a private one, however it is written.
    for local in [
        "127.0.0.1",
        "127.9.9.9",
        "0.0.0.0",
        "169.254.169.254",
        "169.254.1.1",
        "::1",
        "::",
        "fe80::1",
        "febf:ffff::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:0.0.0.0",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
        // The deprecated IPv4-compatible form names an IPv4 address too.
        "::127.0.0.1",
        "::169.254.169.254",
        "::10.0.0.1",
        // The NAT64 local-use prefix maps to an address this check cannot see.
        "64:ff9b:1::a00:1",
        // Multicast, reserved and broadcast are no unicast backend.
        "224.0.0.1",
        "239.255.255.250",
        "255.255.255.255",
        "240.0.0.1",
        "ff02::1",
        "ff05::1:3",
        // Alibaba Cloud's metadata address, in the shared address space.
        "100.100.100.200",
        "::ffff:100.100.100.200",
    ] {
        let ip: IpAddr = local.parse().unwrap();
        for set in [vec![ip], vec![private, ip]] {
            let outcome =
                gw.prepare_outbound(&request(&workload, &tree, tool, &internal, &set), None, T0);
            assert!(
                refused(&outcome, OriginError::LocalOrMetadataResolvedIp),
                "{set:?}: {outcome:?}"
            );
            assert_eq!(
                gw.validate_redirect_target_with_ips(
                    &approved,
                    "https://ledger.corp.example",
                    &set,
                    false
                ),
                Err(EgressDenyReason::SsrfBlocked(
                    OriginError::LocalOrMetadataResolvedIp
                )),
                "redirect to {set:?}"
            );
        }
    }

    // 4. A redirect to no address is refused too, and one to private
    //    addresses gets its permit.
    assert_eq!(
        gw.validate_redirect_target_with_ips(&approved, "https://ledger.corp.example", &[], false),
        Err(EgressDenyReason::SsrfBlocked(
            OriginError::NonGlobalResolvedIp
        ))
    );
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &approved,
            "https://ledger.corp.example",
            &supplied,
            false
        )
        .map(|permit| permit.vetted_ips().to_vec()),
        Ok(supplied.clone())
    );
}

/// `CCA-002`, `SUP-056`: a same-origin redirect whose host is resolved again
/// goes through the same rule. The fresh addresses are checked, and the permit
/// returned names the only ones the redirect hop may dial.
#[test]
fn a_redirect_resolved_again_binds_its_own_vetted_addresses() {
    use std::net::SocketAddr;
    use tatarus_egress::{EgressDialError, OriginError};

    let saas = PinnedOrigin::parse("https://api.saas-dial.example:8443").unwrap();
    let internal = PinnedOrigin::parse("https://ledger.corp.example").unwrap();
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: saas.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();
    gw.register_route(EgressRoutePolicy {
        origin: internal.clone(),
        class: DestinationClass::InternalBackend,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();
    let first: IpAddr = "93.184.216.34".parse().unwrap();
    let fresh: Vec<IpAddr> = vec!["93.184.216.35".parse().unwrap()];
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/redirect-agent");
    let tree = txn("del-00000000-0000-4000-8000-000000000300");
    let first_lookup = vec![first];
    let original = approve(
        &mut gw,
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &saas,
            &first_lookup,
        ),
    );

    let permit = gw
        .validate_redirect_target_with_ips(
            &original,
            "https://API.saas-dial.example:8443",
            &fresh,
            false,
        )
        .unwrap();
    assert_eq!(permit.pinned_origin(), &saas);
    // No credential went into the first hop, so the redirect may stay on its
    // origin. A transport that reports one gets no permit (`IDN-128`).
    assert!(!original.credential_injected());
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &original,
            "https://api.saas-dial.example:8443",
            &fresh,
            true,
        )
        .map(|permit| permit.vetted_ips().to_vec()),
        Err(EgressDenyReason::RedirectAfterCredentialInjection)
    );
    assert_eq!(permit.vetted_ips(), fresh.as_slice());
    assert_eq!(permit.check_dial(SocketAddr::new(fresh[0], 8443)), Ok(()));
    assert_eq!(
        permit.check_dial(SocketAddr::new(first, 8443)),
        Err(EgressDialError::AddressNotVetted(first))
    );
    assert_eq!(
        permit.check_dial(SocketAddr::new(fresh[0], 443)),
        Err(EgressDialError::PortNotPinned {
            pinned: 8443,
            attempted: 443,
        })
    );

    // An empty, rebound or partly private answer is refused, and so is another origin.
    let rebound: Vec<IpAddr> = vec!["169.254.169.254".parse().unwrap()];
    let mixed: Vec<IpAddr> = vec![fresh[0], "127.0.0.1".parse().unwrap()];
    for bad in [&[][..], rebound.as_slice(), mixed.as_slice()] {
        assert_eq!(
            gw.validate_redirect_target_with_ips(
                &original,
                "https://api.saas-dial.example:8443",
                bad,
                false
            ),
            Err(EgressDenyReason::SsrfBlocked(
                OriginError::NonGlobalResolvedIp
            )),
            "{bad:?}"
        );
    }
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &original,
            "https://api.saas-dial.example",
            &fresh,
            false
        ),
        Err(EgressDenyReason::CrossOriginRedirectForbidden)
    );

    // An internal-backend redirect binds the supplied addresses unchecked, as
    // `prepare_outbound` does.
    let private: Vec<IpAddr> = vec!["10.20.30.40".parse().unwrap()];
    let original_internal = approve(
        &mut gw,
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &internal,
            &private,
        ),
    );
    let permit = gw
        .validate_redirect_target_with_ips(
            &original_internal,
            "https://ledger.corp.example",
            &private,
            false,
        )
        .unwrap();
    assert_eq!(permit.vetted_ips(), private.as_slice());
    assert_eq!(permit.check_dial(SocketAddr::new(private[0], 443)), Ok(()));

    // The redirect is a new hop: an untrusted-tier gateway gives no permit to
    // an internal backend, even for a redirect of another gateway's approval.
    let mut untrusted = EgressGateway::new(EgressPool::UntrustedTier);
    untrusted
        .register_route(EgressRoutePolicy {
            origin: internal.clone(),
            class: DestinationClass::InternalBackend,
            kind: EgressTrafficKind::ToolCall,
            partner_id: None,
        })
        .unwrap();
    let rebound: Vec<IpAddr> = vec!["169.254.169.254".parse().unwrap()];
    assert_eq!(
        untrusted.validate_redirect_target_with_ips(
            &original_internal,
            "https://ledger.corp.example",
            &rebound,
            false,
        ),
        Err(EgressDenyReason::UntrustedPoolInternalBackendForbidden)
    );

    // A model route needs an agentic caller on the redirect hop too: a
    // registration withdrawn between the hops refuses the redirect.
    let model = PinnedOrigin::parse("https://api.models.example").unwrap();
    gw.register_route(EgressRoutePolicy {
        origin: model.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ModelRoute,
        partner_id: None,
    })
    .unwrap();
    gw.set_agentic_caller(workload.clone(), true);
    let to_model = approve(
        &mut gw,
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &model,
            &fresh,
        ),
    );
    gw.set_agentic_caller(workload.clone(), false);
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &to_model,
            "https://api.models.example",
            &fresh,
            false
        ),
        Err(EgressDenyReason::ServerNotRegisteredAsAgentic)
    );

    // A tree or workload killed between the hops gets no permit.
    let other_tree = txn("del-00000000-0000-4000-8000-000000000301");
    let on_other_tree = approve(
        &mut gw,
        &request(
            &workload,
            &other_tree,
            EgressTrafficKind::ToolCall,
            &saas,
            &first_lookup,
        ),
    );
    gw.kill_tree(&tree);
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &original,
            "https://api.saas-dial.example:8443",
            &fresh,
            false
        ),
        Err(EgressDenyReason::TreeKilled)
    );
    assert!(
        gw.validate_redirect_target_with_ips(
            &on_other_tree,
            "https://api.saas-dial.example:8443",
            &fresh,
            false
        )
        .is_ok()
    );
    gw.kill_workload(&workload);
    assert_eq!(
        gw.validate_redirect_target_with_ips(
            &on_other_tree,
            "https://api.saas-dial.example:8443",
            &fresh,
            false
        ),
        Err(EgressDenyReason::WorkloadKilled)
    );
}

/// `CCA-002`, `REV-032`, `IDN-140`, `DEL-080`: a redirect hop is admitted for
/// the identity its first hop was approved for, read from the approval. The
/// redirect takes no request, so no other workload, tree or traffic kind can be
/// put in its place, and a kill or a withdrawn registration between the hops
/// refuses it.
#[test]
fn a_redirect_is_admitted_for_the_identity_its_approval_was_given_for() {
    let saas = PinnedOrigin::parse("https://api.saas-redirect.example").unwrap();
    let same_origin = "https://api.saas-redirect.example";
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: saas.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();
    let killed = spiffe("spiffe://corp.example/ns/agents/sa/killed");
    let other = spiffe("spiffe://corp.example/ns/agents/sa/other");
    let agentic = spiffe("spiffe://corp.example/ns/agents/sa/agentic");
    let tree = txn("del-00000000-0000-4000-8000-000000000302");
    let killed_tree = txn("del-00000000-0000-4000-8000-000000000303");
    let ips = public_ip();
    let tool = EgressTrafficKind::ToolCall;

    // 1. Workload: an approval whose workload is killed after the first hop
    //    gets no permit. Another workload's approval still does, and its permit
    //    names that workload, tree, kind and origin.
    let for_killed = approve(&mut gw, &request(&killed, &tree, tool, &saas, &ips));
    let for_other = approve(&mut gw, &request(&other, &tree, tool, &saas, &ips));
    gw.kill_workload(&killed);
    assert_eq!(
        gw.validate_redirect_target_with_ips(&for_killed, same_origin, &ips, false),
        Err(EgressDenyReason::WorkloadKilled)
    );
    let permit = gw
        .validate_redirect_target_with_ips(&for_other, same_origin, &ips, false)
        .unwrap();
    assert_eq!(permit.workload(), &other);
    assert_eq!(permit.txn(), &tree);
    assert_eq!(permit.traffic_kind(), tool);
    assert_eq!(permit.pinned_origin(), &saas);
    assert_eq!(permit.vetted_ips(), ips.as_slice());

    // 2. Tree: an approval whose tree is killed after the first hop gets no
    //    permit; the other tree is not affected.
    let on_killed_tree = approve(&mut gw, &request(&other, &killed_tree, tool, &saas, &ips));
    gw.kill_tree(&killed_tree);
    assert_eq!(
        gw.validate_redirect_target_with_ips(&on_killed_tree, same_origin, &ips, false),
        Err(EgressDenyReason::TreeKilled)
    );
    assert!(
        gw.validate_redirect_target_with_ips(&for_other, same_origin, &ips, false)
            .is_ok()
    );

    // 3. Traffic kind: the kind the first hop declared still applies. Once the
    //    caller's agentic registration is withdrawn, the redirect of its model
    //    call to a tool route is refused, and that of its tool call is not.
    gw.set_agentic_caller(agentic.clone(), true);
    let as_model = approve(
        &mut gw,
        &request(&agentic, &tree, EgressTrafficKind::ModelRoute, &saas, &ips),
    );
    let as_tool = approve(&mut gw, &request(&agentic, &tree, tool, &saas, &ips));
    gw.set_agentic_caller(agentic.clone(), false);
    assert_eq!(
        gw.validate_redirect_target_with_ips(&as_model, same_origin, &ips, false),
        Err(EgressDenyReason::ServerNotRegisteredAsAgentic)
    );
    let permit = gw
        .validate_redirect_target_with_ips(&as_tool, same_origin, &ips, false)
        .unwrap();
    assert_eq!(permit.workload(), &agentic);
    assert_eq!(permit.traffic_kind(), tool);
}

/// `CCA-016`, `F104-2`: `register_route` returns its refusal to the caller.
/// Registering an origin again with another destination class is refused in
/// every direction, tightening included, and the registered class keeps
/// applying until the route is removed.
#[test]
fn register_route_returns_the_refusal_to_change_an_existing_origins_class() {
    use tatarus_egress::RouteRegistrationError;

    const EVERY_CLASS: [DestinationClass; 3] = [
        DestinationClass::ExternalRemoteSaas,
        DestinationClass::ExternalPartner,
        DestinationClass::InternalBackend,
    ];
    let origin = PinnedOrigin::parse("https://ledger.partner-saas.example").unwrap();
    let policy = |class| EgressRoutePolicy {
        origin: origin.clone(),
        class,
        kind: EgressTrafficKind::ToolCall,
        partner_id: match class {
            DestinationClass::ExternalPartner => Some("partner-acme".to_owned()),
            DestinationClass::ExternalRemoteSaas | DestinationClass::InternalBackend => None,
        },
    };

    // 1. Every change of class on a registered origin is returned as an error.
    for existing in EVERY_CLASS {
        for attempted in EVERY_CLASS {
            let mut gw = EgressGateway::new(EgressPool::Trusted);
            assert_eq!(gw.register_route(policy(existing)), Ok(()));
            let expected = if existing == attempted {
                Ok(())
            } else {
                Err(RouteRegistrationError::SecurityClassDowngrade {
                    existing,
                    attempted,
                })
            };
            assert_eq!(
                gw.register_route(policy(attempted)),
                expected,
                "{existing:?} -> {attempted:?}"
            );
        }
    }

    // 2. An origin registered as internal by mistake stays internal after a
    //    refused re-registration, so the globally-routable check still does not
    //    apply and a private address is allowed, and the caller is told.
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/reclassify");
    let tree = txn("del-00000000-0000-4000-8000-000000000016");
    let private: Vec<IpAddr> = vec!["10.20.30.40".parse().unwrap()];
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(policy(DestinationClass::InternalBackend))
        .unwrap();
    assert_eq!(
        gw.register_route(policy(DestinationClass::ExternalRemoteSaas)),
        Err(RouteRegistrationError::SecurityClassDowngrade {
            existing: DestinationClass::InternalBackend,
            attempted: DestinationClass::ExternalRemoteSaas,
        })
    );
    let outcome = gw.prepare_outbound(
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &origin,
            &private,
        ),
        None,
        T0,
    );
    assert!(matches!(outcome, EgressOutcome::Allow(_)), "{outcome:?}");

    // 3. Removing the route first is how an origin is re-classified; the SSRF
    //    check then applies.
    assert_eq!(
        gw.remove_route(&origin).map(|p| p.class),
        Some(DestinationClass::InternalBackend)
    );
    assert_eq!(
        gw.register_route(policy(DestinationClass::ExternalRemoteSaas)),
        Ok(())
    );
    let outcome = gw.prepare_outbound(
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &origin,
            &private,
        ),
        None,
        T0,
    );
    assert!(
        matches!(
            outcome,
            EgressOutcome::Deny {
                detail: EgressDenyReason::SsrfBlocked(_),
                ..
            }
        ),
        "{outcome:?}"
    );

    // 4. Malformed partner policies are returned too, and register nothing.
    let fresh = PinnedOrigin::parse("https://new.partner.example").unwrap();
    assert_eq!(
        gw.register_route(EgressRoutePolicy {
            origin: fresh.clone(),
            class: DestinationClass::ExternalPartner,
            kind: EgressTrafficKind::ToolCall,
            partner_id: None,
        }),
        Err(RouteRegistrationError::MissingPartnerId)
    );
    assert_eq!(
        gw.register_route(EgressRoutePolicy {
            origin: fresh.clone(),
            class: DestinationClass::ExternalRemoteSaas,
            kind: EgressTrafficKind::ToolCall,
            partner_id: Some("partner-acme".to_owned()),
        }),
        Err(RouteRegistrationError::UnexpectedPartnerId)
    );
    let outcome = gw.prepare_outbound(
        &request(
            &workload,
            &tree,
            EgressTrafficKind::ToolCall,
            &fresh,
            &public_ip(),
        ),
        None,
        T0,
    );
    assert!(
        matches!(
            outcome,
            EgressOutcome::Deny {
                detail: EgressDenyReason::DestinationNotAllowlisted,
                ..
            }
        ),
        "{outcome:?}"
    );
}

/// `RMP-055`, `F104-2`: registering a partner origin again cannot change the
/// partner it signs as. `register_route` returns the refusal, the route keeps
/// signing as the registered partner, and an exact duplicate is still accepted.
#[test]
fn register_route_returns_the_refusal_to_change_an_existing_partner_routes_partner_id() {
    use tatarus_egress::RouteRegistrationError;

    let origin = PinnedOrigin::parse("https://p.partner.example").unwrap();
    let policy = |partner_id: &str| EgressRoutePolicy {
        origin: origin.clone(),
        class: DestinationClass::ExternalPartner,
        kind: EgressTrafficKind::ToolCall,
        partner_id: Some(partner_id.to_owned()),
    };
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/partner-caller");
    let tree = txn("del-00000000-0000-4000-8000-000000000017");
    let ips = public_ip();
    let signs_as = |gw: &mut EgressGateway| {
        let nonce = fresh_nonce();
        let mut req = request(&workload, &tree, EgressTrafficKind::ToolCall, &origin, &ips);
        req.partner_nonce = Some(&nonce);
        let outcome = gw.prepare_outbound(&req, Some(&signer), T0);
        let EgressOutcome::Allow(approved) = outcome else {
            panic!("expected Allow: {outcome:?}");
        };
        approved
            .partner_signature
            .as_ref()
            .unwrap()
            .partner_id
            .clone()
    };

    let mut gw = EgressGateway::new(EgressPool::Trusted);
    assert_eq!(gw.register_route(policy("partner-a")), Ok(()));

    // 1. An exact duplicate registration is accepted.
    assert_eq!(gw.register_route(policy("partner-a")), Ok(()));
    assert_eq!(gw.try_register_route(policy("partner-a")), Ok(()));

    // 2. Another partner_id with the same class and kind is refused by both
    //    entry points, and the route keeps signing as the registered partner.
    let refused = Err(RouteRegistrationError::PartnerIdChange {
        existing: "partner-a".to_owned(),
        attempted: "partner-evil".to_owned(),
    });
    assert_eq!(gw.register_route(policy("partner-evil")), refused);
    assert_eq!(gw.try_register_route(policy("partner-evil")), refused);
    assert_eq!(signs_as(&mut gw), "partner-a");

    // 3. Removing the route first is how an origin changes partner.
    assert_eq!(
        gw.remove_route(&origin).and_then(|p| p.partner_id),
        Some("partner-a".to_owned())
    );
    assert_eq!(gw.register_route(policy("partner-b")), Ok(()));
    assert_eq!(signs_as(&mut gw), "partner-b");
}

// ---- CR-13: forward by construction ------------------------------------------

/// A gateway with one external SaaS route and the workload registered for it.
fn saas_gateway() -> (EgressGateway, PinnedOrigin, SpiffeId, Txn) {
    let origin = PinnedOrigin::parse("https://api.bound.example").unwrap();
    let mut gw = EgressGateway::new(EgressPool::Trusted);
    gw.register_route(EgressRoutePolicy {
        origin: origin.clone(),
        class: DestinationClass::ExternalRemoteSaas,
        kind: EgressTrafficKind::ToolCall,
        partner_id: None,
    })
    .unwrap();
    let workload = spiffe("spiffe://corp.example/ns/agents/sa/bound");
    let tree = txn("del-00000000-0000-4000-8000-0000000000aa");
    (gw, origin, workload, tree)
}

const AUTHORISED: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"q":"a"},"name":"lookup"}}"#;

/// `AUTHORISED` with one bit of one byte flipped: the same length, one byte apart.
fn flipped() -> Vec<u8> {
    let mut bytes = AUTHORISED.to_vec();
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x01;
    }
    bytes
}

#[test]
fn identical_bytes_are_sent_once_and_the_approval_carries_the_binding() {
    let (mut gw, origin, workload, tree) = saas_gateway();
    let ips = public_ip();
    let mut req = request(&workload, &tree, EgressTrafficKind::ToolCall, &origin, &ips);
    req.body = AUTHORISED;
    req.forward = ForwardBinding::new(sha256(AUTHORISED), 42);
    let approved = approve(&mut gw, &req);
    assert_eq!(approved.forward(), req.forward);
    assert_eq!(approved.forward().intent_seq(), 42);

    let mut transport = Recorder::default();
    let sent = approved.send(AUTHORISED, &mut transport);
    assert_eq!(sent, Ok(AUTHORISED.len()));
    assert_eq!(transport.sent, vec![AUTHORISED.to_vec()]);
}

#[test]
fn a_single_flipped_byte_is_refused_with_nothing_sent() {
    let (mut gw, origin, workload, tree) = saas_gateway();
    let ips = public_ip();
    let mut req = request(&workload, &tree, EgressTrafficKind::ToolCall, &origin, &ips);
    req.body = AUTHORISED;
    req.forward = ForwardBinding::new(sha256(AUTHORISED), 42);
    let approved = approve(&mut gw, &req);

    let mut transport = Recorder::default();
    let flipped = flipped();
    assert_ne!(flipped, AUTHORISED);
    assert_eq!(
        approved.send(&flipped, &mut transport),
        Err(SendRefusal::BodyNotAuthorised)
    );
    assert_eq!(
        approved.send(b"", &mut transport),
        Err(SendRefusal::BodyNotAuthorised)
    );
    let mut longer = AUTHORISED.to_vec();
    longer.push(b' ');
    assert_eq!(
        approved.send(&longer, &mut transport),
        Err(SendRefusal::BodyNotAuthorised)
    );
    assert!(
        transport.sent.is_empty(),
        "the transport was called with a body that was not authorised"
    );

    // The authorised bytes still go, and a transport failure is passed back as such.
    struct Down;
    impl EgressTransport for Down {
        type Sent = ();
        type Error = &'static str;
        fn send(&mut self, _: &ApprovedEgressRequest, _: &[u8]) -> Result<(), &'static str> {
            Err("connection refused")
        }
    }
    assert_eq!(
        approved.send(AUTHORISED, &mut Down),
        Err(SendRefusal::Transport("connection refused"))
    );
}

#[test]
fn a_body_that_is_not_the_bound_body_is_refused_before_approval() {
    let (mut gw, origin, workload, tree) = saas_gateway();
    let ips = public_ip();
    let flipped = flipped();
    let mut req = request(&workload, &tree, EgressTrafficKind::ToolCall, &origin, &ips);
    req.body = &flipped;
    // The hook bound the authorised body; the adapter is about to send another.
    req.forward = ForwardBinding::new(sha256(AUTHORISED), 42);
    match gw.prepare_outbound(&req, None, T0) {
        EgressOutcome::Deny {
            http_status,
            reason,
            detail,
        } => {
            assert_eq!(http_status, 403);
            assert_eq!(reason, Reason::PolicyError);
            assert_eq!(detail, EgressDenyReason::BodyNotAuthorised);
        }
        EgressOutcome::Allow(approved) => {
            panic!("approved a body the hook did not bind: {approved:?}")
        }
    }
    // A credentialed call that is refused this way emits no receipt.
    let cred = PinnedEgressCredential::new(
        origin.clone(),
        "authorization",
        "Bearer",
        "short_lived_bound_tok".to_owned(),
        T0.plus(Duration::from_secs(60)),
        T0,
    )
    .unwrap();
    req.credential = Some(&cred);
    assert!(matches!(
        gw.prepare_outbound(&req, None, T0),
        EgressOutcome::Deny {
            detail: EgressDenyReason::BodyNotAuthorised,
            ..
        }
    ));
    assert_eq!(gw.total_injection_receipts_emitted(), 0);
    assert!(gw.injection_receipts().is_empty());
}

#[test]
fn the_injection_receipt_carries_the_body_digest_and_the_decision_record() {
    let (mut gw, origin, workload, tree) = saas_gateway();
    let ips = public_ip();
    let cred = PinnedEgressCredential::new(
        origin.clone(),
        "authorization",
        "Bearer",
        "short_lived_bound_tok".to_owned(),
        T0.plus(Duration::from_secs(60)),
        T0,
    )
    .unwrap();
    let mut req = request(&workload, &tree, EgressTrafficKind::ToolCall, &origin, &ips);
    req.body = AUTHORISED;
    req.forward = ForwardBinding::new(sha256(AUTHORISED), 42);
    req.credential = Some(&cred);
    let approved = approve(&mut gw, &req);
    let receipt = approved.injection_receipt.as_ref().unwrap();
    assert_eq!(receipt.body_digest, sha256(AUTHORISED));
    assert_eq!(receipt.intent_seq, 42);
    assert_eq!(gw.injection_receipts(), std::slice::from_ref(receipt));
    // The digest has one spelling, so a verifier can compare the receipt as
    // text with the hook's record.
    assert_eq!(
        receipt.body_digest.to_prefixed(),
        format!("sha256:{}", sha256(AUTHORISED).to_hex())
    );
    // And what is sent is what the receipt names.
    let mut transport = Recorder::default();
    assert_eq!(
        approved.send(AUTHORISED, &mut transport),
        Ok(AUTHORISED.len())
    );
    assert_eq!(sha256(&transport.sent[0]), receipt.body_digest);
}

#[test]
fn a_credentialed_call_with_the_receipt_ring_full_is_refused_and_an_uncredentialed_one_is_not() {
    let (mut gw, origin, workload, tree) = saas_gateway();
    let mut gw = std::mem::replace(&mut gw, EgressGateway::new(EgressPool::Trusted))
        .with_max_in_memory_receipts(1);
    let ips = public_ip();
    let cred = PinnedEgressCredential::new(
        origin.clone(),
        "authorization",
        "Bearer",
        "short_lived_bound_tok".to_owned(),
        T0.plus(Duration::from_secs(60)),
        T0,
    )
    .unwrap();
    let mut req = request(&workload, &tree, EgressTrafficKind::ToolCall, &origin, &ips);
    req.credential = Some(&cred);

    // Present: the first receipt is recorded and the call approved.
    let first = approve(&mut gw, &req);
    assert!(first.credential_injected());
    assert_eq!(gw.injection_receipts().len(), 1);

    // Full: the next credentialed call is refused, the credential is not
    // injected, and no receipt is written or evicted.
    match gw.prepare_outbound(&req, None, T0) {
        EgressOutcome::Deny {
            http_status,
            reason,
            detail,
        } => {
            assert_eq!(http_status, 503);
            assert_eq!(reason, Reason::RecordUnavailable);
            assert_eq!(detail, EgressDenyReason::ReceiptNotRecorded);
        }
        EgressOutcome::Allow(approved) => {
            panic!("approved with no room for its receipt: {approved:?}")
        }
    }
    assert_eq!(gw.total_injection_receipts_emitted(), 1);
    assert_eq!(gw.injection_receipts().len(), 1);

    // A call that injects no credential needs no receipt and is not held up.
    req.credential = None;
    let plain = approve(&mut gw, &req);
    assert!(!plain.credential_injected());
    assert!(plain.injection_receipt.is_none());

    // Draining the ring to the durable spool makes room again.
    assert_eq!(gw.drain_injection_receipts().len(), 1);
    req.credential = Some(&cred);
    assert!(approve(&mut gw, &req).credential_injected());
    assert_eq!(gw.total_injection_receipts_emitted(), 2);
}
