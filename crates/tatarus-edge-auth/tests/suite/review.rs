//! The adversarial review of this crate (ADR 0025, Review): each finding as
//! a regression test of its fix, and the attacks that held.

use serde_json::json;
use tatarus_edge_auth::{
    Admitted, EdgeConfig, EdgeRequest, Gate, HttpsUri, MemoryDpopSessions, MemoryProofReplay,
    ProofRefusal, ProofRequest, Reason, Refusal, SessionId, TokenRefusal, metadata_document,
    verify_access_token,
};

use crate::common::*;

fn reason(result: Result<Admitted, Refusal>) -> Reason {
    result.unwrap_err().reason()
}

/// R1: a proof that a lost replay store could have accepted is refused by
/// the rebuilt one, even when the proof is dated ahead of the clock.
#[test]
fn r1_a_proof_the_lost_store_could_have_seen_is_refused_after_a_rebuild() {
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let mut ahead = client.proof_claims("POST", RESOURCE, &token);
    ahead["iat"] = json!(NOW_SECS + 10);
    let proof = client.sign(&client.proof_header(), &ahead);
    let before = Gate::new(
        config(),
        MemoryProofReplay::new(100, secs(-3600)),
        MemoryDpopSessions::new(100),
    );
    assert!(
        Req::dpop(&token, &proof)
            .admit(&before, &open_route(), now())
            .is_ok()
    );

    // The store is lost; the rebuilt one remembers from now + 1 s.
    let after = Gate::new(
        config(),
        MemoryProofReplay::new(100, secs(1)),
        MemoryDpopSessions::new(100),
    );
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&after, &open_route(), secs(2))),
        Reason::ProofPredatesMemory
    );
    // A proof more than 10 s ahead was never acceptable at all.
    let mut further = client.proof_claims("POST", RESOURCE, &token);
    further["iat"] = json!(NOW_SECS + 11);
    let further = client.sign(&client.proof_header(), &further);
    assert_eq!(
        reason(Req::dpop(&token, &further).admit(&before, &open_route(), now())),
        Reason::Proof(ProofRefusal::OutOfWindow)
    );
    // A proof made 10 s after the rebuild is accepted.
    let mut fresh = client.proof_claims("POST", RESOURCE, &token);
    fresh["iat"] = json!(NOW_SECS + 11);
    let fresh = client.sign(&client.proof_header(), &fresh);
    assert!(
        Req::dpop(&token, &fresh)
            .admit(&after, &open_route(), secs(11))
            .is_ok()
    );
}

/// R2: one client cannot fill the replay store for everyone: its key gets
/// its share, then `429`, while other keys are admitted.
#[test]
fn r2_one_client_cannot_exhaust_the_replay_store() {
    let gate = Gate::new(
        config(),
        MemoryProofReplay::new(100, secs(-3600)).with_per_key_limit(4),
        MemoryDpopSessions::new(100),
    );
    let attacker = Client::es256();
    let mut attacker_claims = bound(claims(OKTA), &attacker);
    attacker_claims["sub"] = json!("attacker");
    attacker_claims["sid"] = json!("sid-attacker");
    let attacker_token = okta_token(&attacker_claims);
    for _ in 0..4 {
        let proof = attacker.proof("POST", RESOURCE, &attacker_token);
        assert!(
            Req::dpop(&attacker_token, &proof)
                .admit(&gate, &open_route(), now())
                .is_ok()
        );
    }
    let proof = attacker.proof("POST", RESOURCE, &attacker_token);
    let refusal = Req::dpop(&attacker_token, &proof)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::ProofQuotaExceeded);
    assert_eq!(refusal.status(), 429);
    assert_eq!(refusal.retry_after_secs(), Some(1));
    assert!(refusal.www_authenticate(gate.config()).is_empty());

    let victim = Client::es256();
    let victim_token = okta_token(&bound(claims(OKTA), &victim));
    let proof = victim.proof("POST", RESOURCE, &victim_token);
    assert!(
        Req::dpop(&victim_token, &proof)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
}

/// R3: a hold covers the user and the client whether or not a token names
/// its session.
#[test]
fn r3_the_hold_cannot_be_stepped_around_by_the_sid() {
    let route = open_route();
    let client = Client::es256();

    let first = gate();
    let token = okta_token(&bound(claims(OKTA), &client)); // sid-1
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&first, &route, now())
            .is_ok()
    );
    let mut no_sid = claims(OKTA);
    no_sid.as_object_mut().unwrap().remove("sid");
    assert_eq!(
        reason(Req::bearer(&okta_token(&no_sid)).admit(&first, &route, secs(1))),
        Reason::SessionHeldToDpop
    );
    let mut other_sid = claims(OKTA);
    other_sid["sid"] = json!("sid-2");
    assert_eq!(
        reason(Req::bearer(&okta_token(&other_sid)).admit(&first, &route, secs(1))),
        Reason::SessionHeldToDpop
    );

    let second = gate();
    let mut bound_no_sid = bound(claims(OKTA), &client);
    bound_no_sid.as_object_mut().unwrap().remove("sid");
    let token = okta_token(&bound_no_sid);
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&second, &route, now())
            .is_ok()
    );
    assert_eq!(
        reason(Req::bearer(&okta_token(&claims(OKTA))).admit(&second, &route, secs(1))),
        Reason::SessionHeldToDpop
    );
}

/// R5: a resource without a path can be configured, and is compared and
/// published exactly as written.
#[test]
fn r5_a_resource_without_a_path_is_configured_as_written() {
    let mut spec = spec();
    spec.resource = "https://gate.example".to_owned();
    let config = EdgeConfig::new(spec).unwrap();
    assert_eq!(config.resource_id(), "https://gate.example");
    let mut exact = claims(OKTA);
    exact["aud"] = json!("https://gate.example");
    assert!(verify_access_token(&okta_token(&exact), &config, now()).is_ok());
    let mut slashed = claims(OKTA);
    slashed["aud"] = json!("https://gate.example/");
    assert_eq!(
        verify_access_token(&okta_token(&slashed), &config, now()).map(|_| ()),
        Err(TokenRefusal::WrongAudience)
    );
    assert!(
        metadata_document(&config, false).starts_with(r#"{"resource":"https://gate.example","#)
    );
    assert_eq!(
        tatarus_edge_auth::metadata_url(config.resource()),
        "https://gate.example/.well-known/oauth-protected-resource"
    );
    // Only the missing `/` is let through: other spellings are refused.
    for resource in ["https://GATE.example", "https://gate.example:443"] {
        let mut spec = crate::common::spec();
        spec.resource = resource.to_owned();
        assert!(EdgeConfig::new(spec).is_err(), "{resource}");
    }
}

/// R6 and R7: nothing printed for a log names the user or carries the
/// token.
#[test]
fn r6_r7_debug_output_names_no_user_and_carries_no_credential() {
    let gate = gate();
    let mut claims = claims(OKTA);
    claims.as_object_mut().unwrap().remove("sid");
    claims["sub"] = json!("alice@acme.example");
    let token = okta_token(&claims);
    let admitted = Req::bearer(&token)
        .admit(&gate, &open_route(), now())
        .unwrap();
    let logged = format!("{admitted:?}");
    assert!(!logged.contains("alice"));
    assert!(!logged.contains("SessionId"));
    let digest = format!(
        "{}",
        SessionId::of_subject(OKTA, "alice@acme.example", "mcp-desktop").digest()
    );
    assert!(!logged.contains(&digest));

    let endpoint = HttpsUri::parse(RESOURCE).unwrap();
    let ask = ProofRequest {
        method: "POST",
        endpoint: &endpoint,
        access_token: &token,
    };
    let printed = format!("{ask:?}");
    assert!(!printed.contains(&token));
    assert!(printed.contains(&format!("access_token_len: {}", token.len())));

    let header = format!("Bearer {token}");
    let authorization = [header.as_bytes()];
    let request = EdgeRequest {
        method: "POST",
        authorization: &authorization,
        dpop: &[],
    };
    assert_eq!(
        format!("{request:?}"),
        format!(
            r#"EdgeRequest {{ method: "POST", authorization_lens: [{}], dpop_lens: [] }}"#,
            header.len()
        )
    );
    let printed_gate = format!("{gate:?}");
    assert!(printed_gate.starts_with("Gate { config: EdgeConfig"));
}

#[test]
fn held_escaped_duplicate_claims_and_header_members() {
    let k = &keys().okta_1;
    let header = br#"{"alg":"RS256","typ":"at+jwt","kid":"okta-1"}"#;
    let c = claims(OKTA);
    // A second iss spelled with an escape.
    let mut text = c.to_string();
    text.insert_str(1, "\"\\u0069ss\":\"https://evil.example\",");
    assert_eq!(
        verify_access_token(&sign_raw(header, text.as_bytes(), k), &config(), now()).map(|_| ()),
        Err(TokenRefusal::MalformedClaims)
    );
    // Escaped second kid.
    let h2 = br#"{"alg":"RS256","typ":"at+jwt","kid":"okta-1","\u006bid":"okta-2"}"#;
    assert_eq!(
        verify_access_token(&sign_raw(h2, c.to_string().as_bytes(), k), &config(), now())
            .map(|_| ()),
        Err(TokenRefusal::MalformedHeader)
    );
    // Escaped second typ (one says at+jwt, one says JWT).
    let h3 = br#"{"alg":"RS256","typ":"JWT","kid":"okta-1","\u0074yp":"at+jwt"}"#;
    assert!(
        verify_access_token(&sign_raw(h3, c.to_string().as_bytes(), k), &config(), now()).is_err()
    );
    // Escaped second alg.
    let h4 = br#"{"alg":"RS256","typ":"at+jwt","kid":"okta-1","\u0061lg":"none"}"#;
    assert!(
        verify_access_token(&sign_raw(h4, c.to_string().as_bytes(), k), &config(), now()).is_err()
    );
    // cnf with escaped jkt twice.
    let mut d = claims(OKTA);
    d["cnf"] = json!({"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"});
    let mut t = d.to_string();
    let at = t.find("\"jkt\"").unwrap();
    t.insert_str(
        at,
        "\"\\u006akt\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",",
    );
    assert!(verify_access_token(&sign_raw(header, t.as_bytes(), k), &config(), now()).is_err());
}

#[test]
fn held_bom_trailing_data_and_numeric_dates() {
    let k = &keys().okta_1;
    let header = br#"{"alg":"RS256","typ":"at+jwt","kid":"okta-1"}"#;
    let c = claims(OKTA).to_string();
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(c.as_bytes());
    assert!(verify_access_token(&sign_raw(header, &bom, k), &config(), now()).is_err());
    let trailing = format!("{c}{{}}");
    assert!(
        verify_access_token(&sign_raw(header, trailing.as_bytes(), k), &config(), now()).is_err()
    );
    // Floats and exponents are read as NumericDates, toward the past.
    let mut f = claims(OKTA);
    f["exp"] = json!(1.80000029e9);
    assert!(verify_access_token(&okta_token(&f), &config(), now()).is_ok());
    let mut z = claims(OKTA);
    z["nbf"] = json!(-0.0);
    assert!(verify_access_token(&okta_token(&z), &config(), now()).is_ok());
    let raw = c.replace(&format!("\"exp\":{}", NOW_SECS + 290), "\"exp\":1e400");
    assert!(verify_access_token(&sign_raw(header, raw.as_bytes(), k), &config(), now()).is_err());
    let raw = c.replace(
        &format!("\"exp\":{}", NOW_SECS + 290),
        "\"exp\":9223372036854775807",
    );
    assert!(verify_access_token(&sign_raw(header, raw.as_bytes(), k), &config(), now()).is_err());
    // Deep nesting in an unknown member is skipped iteratively by serde_json
    // (no recursion, no stack overflow) and the token is accepted.
    let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    let raw = c.replacen('{', &format!("{{\"x\":{deep},"), 1);
    assert!(verify_access_token(&sign_raw(header, raw.as_bytes(), k), &config(), now()).is_ok());
    // Deep nesting inside cnf (read as serde_json::Value) hits the recursion
    // limit and is refused, without a stack overflow.
    let deep = format!("{}1{}", "[".repeat(3000), "]".repeat(3000));
    let raw = c.replacen('{', &format!("{{\"cnf\":{{\"jkt\":{deep}}},"), 1);
    assert!(verify_access_token(&sign_raw(header, raw.as_bytes(), k), &config(), now()).is_err());
}

#[test]
fn held_htu_spellings_and_header_forms() {
    let gate = gate();
    let route = open_route();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let with_htu = |htu: &str| {
        let mut c = client.proof_claims("POST", htu, &token);
        c["htu"] = json!(htu);
        client.sign(&client.proof_header(), &c)
    };
    for good in [
        "HTTPS://GATE.example:0443/x/%2E%2E/m%63p?q=1#f",
        "https://gate.example:443/./mcp",
    ] {
        assert!(
            Req::dpop(&token, &with_htu(good))
                .admit(&gate, &route, now())
                .is_ok(),
            "{good}"
        );
    }
    for bad in [
        "https://gate.example./mcp",
        "https://gate.example/mcp/",
        "https://gate.example/MCP",
        "https://gate.example/mcp%2F",
        "https://gate.example%2F/mcp",
        "https://a@gate.example/mcp",
        "http://gate.example/mcp",
        "https://gate.example:80/mcp",
        "https://gate.example/mcp/payments/..",
        "https://[::1]/mcp",
    ] {
        assert_eq!(
            reason(Req::dpop(&token, &with_htu(bad)).admit(&gate, &route, now())),
            Reason::Proof(ProofRefusal::WrongUri),
            "{bad}"
        );
    }
    // Comma-joined DPoP headers.
    let p1 = client.proof("POST", RESOURCE, &token);
    let p2 = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &format!("{p1},{p2}"))
            .admit(&gate, &route, now())
            .is_err()
    );
    assert!(
        Req::dpop(&token, &format!("{p1}, {p2}"))
            .admit(&gate, &route, now())
            .is_err()
    );
    // Lower-case method in the proof.
    let proof = client.proof("post", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &route, now())),
        Reason::Proof(ProofRefusal::WrongMethod)
    );
    // iat one second outside the window either way.
    for offset in [61, -61] {
        let mut c = client.proof_claims("POST", RESOURCE, &token);
        c["iat"] = json!(NOW_SECS + offset);
        let proof = client.sign(&client.proof_header(), &c);
        assert_eq!(
            reason(Req::dpop(&token, &proof).admit(&gate, &route, now())),
            Reason::Proof(ProofRefusal::OutOfWindow)
        );
    }
    // A proof dated ahead is remembered until its own window closes.
    let mut c = client.proof_claims("POST", RESOURCE, &token);
    c["iat"] = json!(NOW_SECS + 10);
    let proof = client.sign(&client.proof_header(), &c);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_ok()
    );
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &route, secs(70))),
        Reason::ProofReplayed
    );
}

#[test]
fn held_binding_downgrades() {
    let gate = gate();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    // Bound token as bearer with a DPoP header too.
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::bearer(&token)
            .proof(&proof)
            .admit(&gate, &open_route(), now())
            .is_err()
    );
    // Proof whose jwk carries the private key.
    let mut header = client.proof_header();
    header["jwk"]["d"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let proof = client.sign(&header, &client.proof_claims("POST", RESOURCE, &token));
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &open_route(), now())),
        Reason::Proof(ProofRefusal::MalformedHeader)
    );
    // ath of another token.
    let other = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &other);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &open_route(), now())),
        Reason::Proof(ProofRefusal::WrongTokenHash)
    );
    // ID-token-shaped (typ JWT, aud = client) and JWE-shaped tokens.
    let mut id = claims(OKTA);
    id["aud"] = json!("mcp-desktop");
    let mut h = header_for(&keys().okta_1);
    h["typ"] = json!("JWT");
    assert!(
        Req::bearer(&sign_jwt(&h, &id, &keys().okta_1))
            .admit(&gate, &open_route(), now())
            .is_err()
    );
    assert!(
        Req::bearer("eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d")
            .admit(&gate, &open_route(), now())
            .is_err()
    );
    // A token signed by an unpinned key with a pinned kid.
    let forged = sign_jwt(&header_for(stranger()), &claims(OKTA), stranger());
    assert!(
        Req::bearer(&forged)
            .admit(&gate, &open_route(), now())
            .is_err()
    );
}
