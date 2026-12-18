//! SVID-bound exchange conformance and release-profile cost measurements.

#![cfg(test)]

mod postgres;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::Method;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer};
use serde_json::{Value, json};
use tatarus_core::{Jti, ManualClock, PodUid, ResourceUri, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::jws::{sign_compact, split_compact, verify_compact_pinned};
use tatarus_crypto::sig::{PublicKey, SignatureAlgorithm, SigningKey};
use tatarus_devpki::{DevCa, ExtendedKeyUsage, IssuedIdentity, LeafTemplate};
use tatarus_exchange_proof::{
    ExchangeRequest, MAX_PROOF_BYTES, ProofError, ReplayError, ReplayStore, sign,
    verify_and_consume,
};
use tatarus_net::{IdentitySource, WorkloadIdentity};

const NOW: UnixMillis = UnixMillis::from_secs(1_800_000_000);
const BODY: &[u8] = br#"{"method":"tools/list"}"#;
const TOKEN: &str = "opaque-test-parent";

/// This fixture has one process and one shared store. Replica and persistence
/// properties are responsibilities of the deployed replay authority.
#[derive(Default)]
struct Nonces(Mutex<BTreeSet<(SpiffeId, Jti)>>);

impl ReplayStore for Nonces {
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        _expires: UnixMillis,
    ) -> Result<(), ReplayError> {
        if self
            .0
            .lock()
            .unwrap()
            .insert((actor.clone(), nonce.clone()))
        {
            Ok(())
        } else {
            Err(ReplayError::AlreadyUsed)
        }
    }
}

fn key(identity: &IssuedIdentity) -> SigningKey {
    let der = PrivatePkcs8KeyDer::from_pem_slice(identity.private_key_pem().as_bytes()).unwrap();
    SigningKey::from_pkcs8(SignatureAlgorithm::Es256, der.secret_pkcs8_der()).unwrap()
}

struct Lab {
    ca: DevCa,
    actor: SpiffeId,
    pod: PodUid,
    clock: Arc<ManualClock>,
    service: Arc<IdentitySource>,
    leaf: CertificateDer<'static>,
    signer: SigningKey,
    target: ResourceUri,
    method: Method,
}

impl Lab {
    fn new() -> Self {
        let domain = TrustDomain::parse("proof.test").unwrap();
        let ca = DevCa::generate(&domain).unwrap();
        let actor = SpiffeId::parse("spiffe://proof.test/ns/finance/sa/agent").unwrap();
        let pod = PodUid::parse("7adca999-f6f4-45dc-846e-9ce753bd5615").unwrap();
        let token_service = SpiffeId::parse("spiffe://proof.test/ns/trust/sa/exchange").unwrap();
        let valid_for = Duration::from_secs(3600);
        let agent = ca
            .issue_workload(&actor, Some(&pod), valid_for, NOW)
            .unwrap();
        let server = ca
            .issue_workload(&token_service, None, valid_for, NOW)
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            server.cert_chain_pem().as_bytes(),
            server.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        Self {
            ca,
            actor,
            pod,
            service: IdentitySource::fixed(identity, clock.clone()),
            clock,
            signer: key(&agent),
            leaf: CertificateDer::from(agent.certificate_der().to_vec()),
            target: ResourceUri::parse("https://tools.proof.test/catalog").unwrap(),
            method: Method::POST,
        }
    }

    fn request(&self) -> ExchangeRequest<'_> {
        ExchangeRequest::new(&self.target, &self.method, BODY, TOKEN).unwrap()
    }

    fn proof(&self) -> String {
        sign(&self.signer, &self.leaf, &self.request(), NOW).unwrap()
    }

    fn check(
        &self,
        proof: &str,
        request: &ExchangeRequest<'_>,
        store: &impl ReplayStore,
    ) -> Result<(), ProofError> {
        verify_and_consume(
            &self.service,
            &self.actor,
            &self.pod,
            std::slice::from_ref(&self.leaf),
            proof,
            request,
            store,
        )
    }

    fn documents(&self) -> (Value, Value) {
        let parts = split_compact(&self.proof(), MAX_PROOF_BYTES).unwrap();
        (
            serde_json::from_slice(parts.unverified_header()).unwrap(),
            serde_json::from_slice(parts.unverified_payload()).unwrap(),
        )
    }

    fn sign_documents(&self, header: &Value, claims: &Value) -> String {
        sign_compact(
            &serde_json::to_vec(header).unwrap(),
            &serde_json::to_vec(claims).unwrap(),
            &self.signer,
        )
        .unwrap()
    }
}

#[test]
fn fresh_proofs_work_and_concurrent_reuse_has_one_winner() {
    let lab = Lab::new();
    let nonces = Nonces::default();
    let proof = lab.proof();
    let successes = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| match lab.check(&proof, &lab.request(), &nonces) {
                Ok(()) => {
                    successes.fetch_add(1, Ordering::Relaxed);
                }
                Err(ProofError::Replay(ReplayError::AlreadyUsed)) => {}
                result => panic!("unexpected proof result {result:?}"),
            });
        }
    });
    assert_eq!(successes.load(Ordering::Relaxed), 1);
    assert_eq!(lab.check(&lab.proof(), &lab.request(), &nonces), Ok(()));
    assert_eq!(nonces.0.lock().unwrap().len(), 2);
}

#[test]
fn changed_request_components_are_refused_before_nonce_consumption() {
    let lab = Lab::new();
    let nonces = Nonces::default();
    let proof = lab.proof();
    let other = ResourceUri::parse("https://tools.proof.test/other").unwrap();
    let get = Method::GET;
    assert!(ExchangeRequest::new(&lab.target, &lab.method, BODY, "").is_err());
    assert!(ExchangeRequest::new(&lab.target, &lab.method, BODY, &"a".repeat(8193)).is_err());
    for request in [
        ExchangeRequest::new(&other, &lab.method, BODY, TOKEN).unwrap(),
        ExchangeRequest::new(&lab.target, &get, BODY, TOKEN).unwrap(),
        ExchangeRequest::new(&lab.target, &lab.method, b"{}", TOKEN).unwrap(),
        ExchangeRequest::new(&lab.target, &lab.method, BODY, "other-parent").unwrap(),
    ] {
        assert_eq!(
            lab.check(&proof, &request, &nonces),
            Err(ProofError::Binding)
        );
    }
    assert_eq!(lab.check(&proof, &lab.request(), &nonces), Ok(()));
}

#[test]
fn service_checks_its_roots_certificate_key_actor_and_pod() {
    let lab = Lab::new();
    let untrusted = Lab::new();
    let nonces = Nonces::default();
    let proof = lab.proof();
    let other = SpiffeId::parse("spiffe://proof.test/ns/finance/sa/other").unwrap();
    let other_pod = PodUid::parse("bf493426-ad7e-45b3-b15c-2255644fb7b4").unwrap();
    let no_pod = lab
        .ca
        .issue_workload(&lab.actor, None, Duration::from_secs(120), NOW)
        .unwrap();
    let other_key = lab
        .ca
        .issue_workload(&lab.actor, Some(&lab.pod), Duration::from_secs(120), NOW)
        .unwrap();
    for (actor, pod, certs, compact) in [
        (&other, &lab.pod, vec![lab.leaf.clone()], proof.clone()),
        (
            &lab.actor,
            &other_pod,
            vec![lab.leaf.clone()],
            proof.clone(),
        ),
        (
            &lab.actor,
            &lab.pod,
            vec![untrusted.leaf.clone()],
            untrusted.proof(),
        ),
        (
            &lab.actor,
            &lab.pod,
            vec![CertificateDer::from(no_pod.certificate_der())],
            proof.clone(),
        ),
        (
            &lab.actor,
            &lab.pod,
            vec![CertificateDer::from(other_key.certificate_der())],
            proof.clone(),
        ),
        (&lab.actor, &lab.pod, vec![], proof.clone()),
        (
            &lab.actor,
            &lab.pod,
            vec![lab.leaf.clone(); 9],
            proof.clone(),
        ),
        (
            &lab.actor,
            &lab.pod,
            vec![CertificateDer::from(vec![0; 1024 * 1024 + 1])],
            proof,
        ),
    ] {
        assert!(
            verify_and_consume(
                &lab.service,
                actor,
                pod,
                &certs,
                &compact,
                &lab.request(),
                &nonces
            )
            .is_err()
        );
    }
    assert!(nonces.0.lock().unwrap().is_empty());
}

#[test]
fn expired_not_yet_valid_and_server_only_svids_cannot_prove_an_exchange() {
    let lab = Lab::new();
    let nonces = Nonces::default();
    let mut server_only =
        LeafTemplate::workload(&lab.actor, Some(&lab.pod), Duration::from_secs(60), NOW);
    server_only.extended_key_usages = vec![ExtendedKeyUsage::ServerAuth];
    let mut future = server_only.clone();
    future.not_before = NOW.plus(Duration::from_secs(2));
    future.not_after = NOW.plus(Duration::from_secs(65));
    future.extended_key_usages = vec![ExtendedKeyUsage::ClientAuth];
    let mut expired = future.clone();
    expired.not_before = NOW.minus(Duration::from_secs(61));
    expired.not_after = NOW.minus(Duration::from_secs(1));
    let mut foreign = future.clone();
    foreign.not_before = NOW.minus(Duration::from_secs(1));
    let foreign_actor = SpiffeId::parse("spiffe://other.test/ns/finance/sa/agent").unwrap();
    foreign.uri_names = vec![foreign_actor.as_str().to_owned()];
    for (template, actor) in [
        (&server_only, &lab.actor),
        (&future, &lab.actor),
        (&expired, &lab.actor),
        (&foreign, &foreign_actor),
    ] {
        let identity = lab.ca.issue_unchecked(template).unwrap();
        let leaf = CertificateDer::from(identity.certificate_der());
        let proof = sign(&key(&identity), &leaf, &lab.request(), NOW).unwrap();
        assert!(
            verify_and_consume(
                &lab.service,
                actor,
                &lab.pod,
                &[leaf],
                &proof,
                &lab.request(),
                &nonces
            )
            .is_err()
        );
    }
    assert!(nonces.0.lock().unwrap().is_empty());
}

#[test]
fn replacing_the_trust_bundle_during_nonce_admission_refuses_the_exchange() {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use tatarus_net::IdentityPaths;

    let lab = Lab::new();
    let dir = tempfile::tempdir().unwrap();
    let paths = IdentityPaths {
        certificate_chain: dir.path().join("service.pem"),
        private_key: dir.path().join("service.key"),
        trust_bundle: dir.path().join("bundle.pem"),
    };
    let server = lab
        .ca
        .issue_workload(
            lab.service.current().spiffe_id(),
            None,
            Duration::from_secs(60),
            NOW,
        )
        .unwrap();
    fs::write(&paths.certificate_chain, server.cert_chain_pem()).unwrap();
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&paths.private_key)
        .unwrap()
        .write_all(server.private_key_pem().as_bytes())
        .unwrap();
    fs::write(&paths.trust_bundle, lab.ca.bundle_pem()).unwrap();
    let source = IdentitySource::from_files(paths.clone(), lab.clock.clone()).unwrap();
    let other = Lab::new();
    fs::write(&paths.trust_bundle, other.ca.bundle_pem()).unwrap();

    struct Rotate<'a>(&'a IdentitySource, &'a Nonces);
    impl ReplayStore for Rotate<'_> {
        fn consume(
            &self,
            actor: &SpiffeId,
            nonce: &Jti,
            expiry: UnixMillis,
        ) -> Result<(), ReplayError> {
            self.1.consume(actor, nonce, expiry)?;
            self.0.reload().unwrap();
            Ok(())
        }
    }
    let store = Nonces::default();
    let proof = lab.proof();
    assert_eq!(
        verify_and_consume(
            &source,
            &lab.actor,
            &lab.pod,
            std::slice::from_ref(&lab.leaf),
            &proof,
            &lab.request(),
            &Rotate(&source, &store)
        ),
        Err(ProofError::Binding)
    );
    assert_eq!(store.0.lock().unwrap().len(), 1);
    assert_eq!(
        verify_and_consume(
            &source,
            &lab.actor,
            &lab.pod,
            std::slice::from_ref(&lab.leaf),
            &lab.proof(),
            &lab.request(),
            &store
        ),
        Err(ProofError::Binding)
    );
}

#[test]
fn authenticate_all_claims_and_the_closed_header_profile() {
    let lab = Lab::new();
    let nonces = Nonces::default();
    let (header, claims) = lab.documents();
    for required in ["htu", "htm", "ath", "body_hash", "iat", "jti"] {
        let mut missing = claims.clone();
        missing.as_object_mut().unwrap().remove(required);
        assert!(
            lab.check(
                &lab.sign_documents(&header, &missing),
                &lab.request(),
                &nonces
            )
            .is_err(),
            "{required}"
        );
    }
    for (member, replacement) in [
        ("typ", json!("at+jwt")),
        ("alg", json!("Ed25519")),
        ("x5t#S256", json!("wrong")),
        ("jku", json!("https://untrusted.invalid/keys")),
        ("crit", json!(["new"])),
        ("jwk", json!({"kty":"EC"})),
    ] {
        let mut changed = header.clone();
        changed[member] = replacement;
        assert!(
            lab.check(
                &lab.sign_documents(&changed, &claims),
                &lab.request(),
                &nonces
            )
            .is_err(),
            "{member}"
        );
    }
    let mut private = header.clone();
    private["jwk"]["d"] = json!("unexpected");
    let mut wrong_key = header.clone();
    wrong_key["jwk"]["x"] = json!("other");
    for changed in [private, wrong_key] {
        assert!(
            lab.check(
                &lab.sign_documents(&changed, &claims),
                &lab.request(),
                &nonces
            )
            .is_err()
        );
    }
    let text = serde_json::to_string(&claims)
        .unwrap()
        .replacen('{', "{\"htm\":\"POST\",", 1);
    let duplicate = sign_compact(
        &serde_json::to_vec(&header).unwrap(),
        text.as_bytes(),
        &lab.signer,
    )
    .unwrap();
    assert_eq!(
        lab.check(&duplicate, &lab.request(), &nonces),
        Err(ProofError::Invalid)
    );
    let huge = "x".repeat(MAX_PROOF_BYTES + 1);
    assert_eq!(
        lab.check(&huge, &lab.request(), &nonces),
        Err(ProofError::Invalid)
    );
    assert!(nonces.0.lock().unwrap().is_empty());
}

#[test]
fn issue_time_and_expiry_are_enforced_before_and_after_storage() {
    let lab = Lab::new();
    let nonces = Nonces::default();
    let proof = lab.proof();
    lab.clock.set(NOW.minus(Duration::from_secs(1)));
    assert_eq!(
        lab.check(&proof, &lab.request(), &nonces),
        Err(ProofError::Time)
    );
    lab.clock.set(NOW.plus(Duration::from_secs(60)));
    assert_eq!(
        lab.check(&proof, &lab.request(), &nonces),
        Err(ProofError::Time)
    );
    lab.clock.set(NOW.plus(Duration::from_millis(59_999)));
    assert_eq!(lab.check(&proof, &lab.request(), &nonces), Ok(()));

    struct SlowStore<'a>(&'a ManualClock, UnixMillis);
    impl ReplayStore for SlowStore<'_> {
        fn consume(&self, _: &SpiffeId, _: &Jti, _: UnixMillis) -> Result<(), ReplayError> {
            self.0.set(self.1);
            Ok(())
        }
    }
    for after in [
        NOW.minus(Duration::from_millis(1)),
        NOW.plus(Duration::from_secs(60)),
    ] {
        lab.clock.set(NOW);
        assert_eq!(
            lab.check(&lab.proof(), &lab.request(), &SlowStore(&lab.clock, after)),
            Err(ProofError::Time)
        );
    }
    struct Unavailable;
    impl ReplayStore for Unavailable {
        fn consume(&self, _: &SpiffeId, _: &Jti, _: UnixMillis) -> Result<(), ReplayError> {
            Err(ReplayError::Unavailable)
        }
    }
    lab.clock.set(NOW);
    assert_eq!(
        lab.check(&lab.proof(), &lab.request(), &Unavailable),
        Err(ProofError::Replay(ReplayError::Unavailable))
    );
}

#[test]
fn bounded_future_clock_skew_within_500ms_is_admitted_and_over_bound_is_rejected() {
    let domain = TrustDomain::parse("proof.test").unwrap();
    let ca = DevCa::generate(&domain).unwrap();
    let actor = SpiffeId::parse("spiffe://proof.test/ns/finance/sa/agent").unwrap();
    let pod = PodUid::parse("7adca999-f6f4-45dc-846e-9ce753bd5615").unwrap();
    let token_service = SpiffeId::parse("spiffe://proof.test/ns/trust/sa/exchange").unwrap();
    // Issue SVIDs starting 10s earlier so sub-second negative offsets stay within SVID validity.
    let svid_start = NOW.minus(Duration::from_secs(10));
    let agent = ca
        .issue_workload(&actor, Some(&pod), Duration::from_secs(3600), svid_start)
        .unwrap();
    let server = ca
        .issue_workload(&token_service, None, Duration::from_secs(3600), svid_start)
        .unwrap();
    let identity = WorkloadIdentity::from_pem(
        server.cert_chain_pem().as_bytes(),
        server.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    let clock = Arc::new(ManualClock::new(NOW));
    let service = IdentitySource::fixed(identity, clock.clone());
    let target = ResourceUri::parse("https://tools.proof.test/catalog").unwrap();
    let method = Method::POST;
    let request = ExchangeRequest::new(&target, &method, BODY, TOKEN).unwrap();
    let leaf = CertificateDer::from(agent.certificate_der().to_vec());
    let signer = key(&agent);
    let nonces = Nonces::default();

    // Proof issued at NOW (claims.iat = 1_800_000_000): 400ms skew <= 500ms succeeds.
    let proof_within = sign(&signer, &leaf, &request, NOW).unwrap();
    clock.set(NOW.minus(Duration::from_millis(400)));
    assert_eq!(
        verify_and_consume(
            &service,
            &actor,
            &pod,
            std::slice::from_ref(&leaf),
            &proof_within,
            &request,
            &nonces
        ),
        Ok(())
    );

    // 501ms ahead of verifier clock exceeds MAX_CLOCK_SKEW (500ms) -> ProofError::Time.
    let proof_over = sign(&signer, &leaf, &request, NOW).unwrap();
    clock.set(NOW.minus(Duration::from_millis(501)));
    assert_eq!(
        verify_and_consume(
            &service,
            &actor,
            &pod,
            std::slice::from_ref(&leaf),
            &proof_over,
            &request,
            &nonces
        ),
        Err(ProofError::Time)
    );
}

#[test]
#[ignore = "release-only measurement of agent signing and Token Service verification"]
#[allow(clippy::print_stdout)]
fn high_assurance_cost() {
    let lab = Lab::new();
    let nonces = Nonces::default();
    let body = vec![b'x'; 2048];
    // Use the signed P-256 parent from the shared conformance fixture. Key
    // parsing and verification of that token are outside the incremental cost.
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../conformance/vectors/token-profile.json"
    ))
    .unwrap();
    let sample = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "valid-es256-opaque-subject" && v["expected_http"] == 200)
        .unwrap();
    let parent = ["protected", "payload", "signature"]
        .map(|field| sample["jws"][field].as_str().unwrap())
        .join(".");
    let spki = SubjectPublicKeyInfoDer::from_pem_slice(
        vectors["issuer_pin"]["public_key_pem"]
            .as_str()
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let issuer = PublicKey::from_spki_der(spki.as_ref()).unwrap();
    verify_compact_pinned(&split_compact(&parent, 8192).unwrap(), &issuer).unwrap();
    println!(
        "timed body {} bytes, parent access token {} bytes",
        body.len(),
        parent.len()
    );
    let mut signing = Vec::new();
    let mut verification = Vec::new();
    for i in 0..22_000 {
        let start = Instant::now();
        let agent_request = ExchangeRequest::new(&lab.target, &lab.method, &body, &parent).unwrap();
        let proof = sign(&lab.signer, &lab.leaf, &agent_request, NOW).unwrap();
        let agent_time = start.elapsed();
        let start = Instant::now();
        let received = ExchangeRequest::new(&lab.target, &lab.method, &body, &parent).unwrap();
        lab.check(&proof, &received, &nonces).unwrap();
        let service_time = start.elapsed();
        if i >= 2_000 {
            signing.push(agent_time);
            verification.push(service_time);
        }
    }
    for (name, mut samples) in [
        ("agent signature", signing),
        ("service verification", verification),
    ] {
        samples.sort_unstable();
        let micros = |n: usize| samples.get(n).unwrap().as_secs_f64() * 1e6;
        println!(
            "{name} (20000 samples, µs) p50 {:.2} p95 {:.2} p99 {:.2}",
            micros(9_999),
            micros(18_999),
            micros(19_799)
        );
    }
}

#[test]
fn positional_json_arrays_in_header_jwk_or_claims_are_rejected() {
    let lab = Lab::new();
    let nonces = Nonces::default();
    let req = lab.request();

    // Baseline valid proof verifies.
    let valid = sign(&lab.signer, &lab.leaf, &req, NOW).unwrap();
    assert_eq!(lab.check(&valid, &req, &nonces), Ok(()));

    let jwk_val: Value = serde_json::from_str(&lab.signer.public_key().to_jwk()).unwrap();
    let leaf_b64 =
        tatarus_crypto::jws::b64url_encode(tatarus_crypto::sha256(lab.leaf.as_ref()).as_bytes());
    let valid_header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": jwk_val,
        "x5t#S256": leaf_b64,
    });
    let valid_claims = serde_json::json!({
        "htu": lab.target.as_str(),
        "htm": lab.method.as_str(),
        "ath": tatarus_crypto::jws::b64url_encode(tatarus_crypto::sha256(TOKEN.as_bytes()).as_bytes()),
        "body_hash": tatarus_crypto::jws::b64url_encode(tatarus_crypto::sha256(BODY).as_bytes()),
        "iat": NOW.as_secs(),
        "jti": Jti::from_random([42; 16]).as_str(),
    });

    // 1. Header serialized as a positional JSON array -> rejected.
    let array_header = serde_json::json!(["dpop+jwt", "ES256", jwk_val, leaf_b64,]);
    let forged_hdr = tatarus_crypto::jws::sign_compact(
        &serde_json::to_vec(&array_header).unwrap(),
        &serde_json::to_vec(&valid_claims).unwrap(),
        &lab.signer,
    )
    .unwrap();
    assert_eq!(
        lab.check(&forged_hdr, &req, &nonces),
        Err(ProofError::Binding)
    );

    // 2. Nested `header.jwk` serialized as a positional JSON array -> rejected.
    let mut array_jwk_hdr = valid_header.clone();
    array_jwk_hdr["jwk"] =
        serde_json::json!([jwk_val["kty"], jwk_val["crv"], jwk_val["x"], jwk_val["y"],]);
    let forged_jwk = tatarus_crypto::jws::sign_compact(
        &serde_json::to_vec(&array_jwk_hdr).unwrap(),
        &serde_json::to_vec(&valid_claims).unwrap(),
        &lab.signer,
    )
    .unwrap();
    assert_eq!(
        lab.check(&forged_jwk, &req, &nonces),
        Err(ProofError::Invalid)
    );

    // 3. Claims payload serialized as a positional JSON array -> rejected.
    let array_claims = serde_json::json!([
        valid_claims["htu"],
        valid_claims["htm"],
        valid_claims["ath"],
        valid_claims["body_hash"],
        valid_claims["iat"],
        Jti::from_random([43; 16]).as_str(),
    ]);
    let forged_claims = tatarus_crypto::jws::sign_compact(
        &serde_json::to_vec(&valid_header).unwrap(),
        &serde_json::to_vec(&array_claims).unwrap(),
        &lab.signer,
    )
    .unwrap();
    assert_eq!(
        lab.check(&forged_claims, &req, &nonces),
        Err(ProofError::Invalid)
    );
}

#[test]
fn sql_migrations_enforce_non_blank_standbys_and_federation_commit_trigger() {
    const REPLAY_SQL: &str = include_str!("../sql/replay.sql");
    const FEDERATION_SQL: &str = include_str!("../sql/federation.sql");
    const CUMULATIVE_SQL: &str = include_str!("../sql/cumulative.sql");

    // Every `remote_apply` check in replay.sql, federation.sql, and cumulative.sql
    // must guard against blank/whitespace `synchronous_standby_names`.
    assert_eq!(
        REPLAY_SQL
            .matches("btrim(current_setting('synchronous_standby_names'), E' \\t\\r\\n') = ''")
            .count(),
        3
    );
    assert_eq!(
        FEDERATION_SQL
            .matches("btrim(current_setting('synchronous_standby_names'), E' \\t\\r\\n') = ''")
            .count(),
        2
    );
    assert!(
        FEDERATION_SQL.contains("CREATE CONSTRAINT TRIGGER enforce_federation_commit_durability")
    );
    assert!(FEDERATION_SQL.contains("DEFERRABLE INITIALLY DEFERRED"));
    assert_eq!(
        CUMULATIVE_SQL
            .matches("btrim(current_setting('synchronous_standby_names'), E' \\t\\r\\n') = ''")
            .count(),
        2
    );
}
