//! Start-up refuses what does not verify, with a fixed error naming the
//! part: a policy bundle whose payload was changed after signing, or that
//! people outside the trust roots signed; trust roots that do not match
//! their pin; a declared Envoy configuration that fails the audit; a
//! gateway X.509-SVID that names no pod instance or is not the egress
//! certificate the configuration declares, either of which would refuse
//! every token exchange; and a node chain without the custody attestation
//! enrolment issued it with, when the Registry lists a high-impact tool
//! (`CR-23`). A genuine part passes its step and start-up stops at the next
//! one, which shows each refusal is that part's.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use support::world::{Keys, bundle, gateway_id, keys, keys_with, registry};
use support::{DOMAIN, gateway_pod};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{PodUid, Sha256Digest, TrustDomain};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_gateway::config::{GatewayConfig, StartupError};
use tatarus_gateway::startup::assemble;

const GATEWAY_JSON: &str = include_str!("../../../examples/gateway/gateway.json");

/// Writes the gateway's X.509-SVID, on `pod` when given, its key and its
/// trust bundle into `dir`, and returns the certificate's thumbprint.
fn write_identity(dir: &Path, pod: Option<&PodUid>) -> Sha256Digest {
    let ca = tatarus_devpki::DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap();
    let issued = ca
        .issue_workload(
            &gateway_id(),
            pod,
            Duration::from_secs(3_600),
            support::now().minus(Duration::from_secs(60)),
        )
        .unwrap();
    std::fs::write(dir.join("svid.pem"), issued.cert_chain_pem()).unwrap();
    let key = dir.join("svid-key.pem");
    std::fs::write(&key, issued.private_key_pem()).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(dir.join("bundle.pem"), ca.bundle_pem()).unwrap();
    sha256(issued.certificate_der())
}

/// A configuration whose files, up to the policy bundle, are real, and the
/// Registry and the node audit key and chain too when `registry` is given.
/// The gateway's SVID names its pod and is the declared egress certificate.
/// The revocation keys are absent, so a start that passes the WAL stops at
/// the revocation step.
fn config_for(
    dir: &Path,
    keys: &Keys,
    envelope: &Envelope,
    registry: Option<&Envelope>,
) -> GatewayConfig {
    let egress = write_identity(dir, Some(&gateway_pod()));
    std::fs::write(dir.join("roots.json"), &keys.pki.roots_bytes).unwrap();
    std::fs::write(
        dir.join("policy.json"),
        canonical_bytes_of(envelope).unwrap(),
    )
    .unwrap();

    let mut value: serde_json::Value = serde_json::from_str(GATEWAY_JSON).unwrap();
    let path = |name: &str| serde_json::json!(dir.join(name).display().to_string());
    value["listen"] = serde_json::json!("127.0.0.1:0");
    value["tls"]["certificate_chain"] = path("svid.pem");
    value["tls"]["private_key"] = path("svid-key.pem");
    value["tls"]["trust_bundle"] = path("bundle.pem");
    value["envoy"]["egress_certificate_sha256"] = serde_json::json!(egress.to_hex());
    value["trust_roots"]["path"] = path("roots.json");
    value["trust_roots"]["sha256"] = serde_json::json!(sha256(&keys.pki.roots_bytes).to_hex());
    value["policy_bundle"]["path"] = path("policy.json");
    value["policy_bundle"]["version_state"] = path("policy-version.json");
    value["registry"]["path"] = path("registry-absent.json");
    value["registry"]["version_state"] = path("registry-version.json");
    if let Some(registry) = registry {
        std::fs::write(
            dir.join("registry.json"),
            canonical_bytes_of(registry).unwrap(),
        )
        .unwrap();
        value["registry"]["path"] = path("registry.json");
        let key = dir.join("audit-key.p8");
        std::fs::write(&key, keys.pki.key.to_pkcs8().unwrap().as_slice()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(
            dir.join("audit-chain.json"),
            serde_json::to_vec(&keys.pki.chain).unwrap(),
        )
        .unwrap();
        value["wal"]["directory"] = path("wal");
        value["wal"]["node_key_pkcs8"] = path("audit-key.p8");
        value["wal"]["node_chain"] = path("audit-chain.json");
        value["revocation"]["entry_key_jwk"] = path("revocation-entry-absent.jwk");
        value["revocation"]["freshness_key_jwk"] = path("revocation-freshness-absent.jwk");
    }
    GatewayConfig::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}

async fn start(keys: &Keys, envelope: &Envelope) -> StartupError {
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path(), keys, envelope, None);
    assemble(&config).await.unwrap_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_genuine_policy_bundle_passes_and_startup_stops_at_the_absent_registry() {
    let keys = keys();
    let genuine = bundle(&keys, &[&keys.alice, &keys.bob]);
    assert_eq!(start(&keys, &genuine).await, StartupError::Registry);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_bundle_changed_after_signing_refuses_to_start() {
    let keys = keys();
    let mut tampered = bundle(&keys, &[&keys.alice, &keys.bob]);
    let text = String::from_utf8(tampered.payload.clone()).unwrap();
    assert!(text.contains("1000.0000"));
    tampered.payload = text.replace("1000.0000", "9000.0000").into_bytes();
    assert_eq!(start(&keys, &tampered).await, StartupError::PolicyBundle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_bundle_signed_outside_the_trust_roots_refuses_to_start() {
    let keys = keys();
    let genuine = bundle(&keys, &[&keys.alice, &keys.bob]);
    // The same statement, signed by two people the roots do not name.
    let mallory = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let trudy = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let strangers: [&dyn Signer; 2] = [&mallory, &trudy];
    let forged =
        tatarus_trust::sign_statement(&genuine.payload_type, &genuine.payload, &strangers).unwrap();
    assert_eq!(start(&keys, &forged).await, StartupError::PolicyBundle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trust_roots_that_miss_their_pin_or_a_failing_envoy_declaration_refuse_to_start() {
    let keys = keys();
    let genuine = bundle(&keys, &[&keys.alice, &keys.bob]);

    let dir = tempfile::tempdir().unwrap();
    let mut config = config_for(dir.path(), &keys, &genuine, None);
    config.trust_roots.sha256 = "ab".repeat(32);
    assert_eq!(
        assemble(&config).await.unwrap_err(),
        StartupError::TrustRoots
    );

    let dir = tempfile::tempdir().unwrap();
    let mut config = config_for(dir.path(), &keys, &genuine, None);
    config.envoy.runtime.ext_proc.failure_mode_allow = true;
    assert_eq!(
        assemble(&config).await.unwrap_err(),
        StartupError::EnvoyConfig
    );

    let dir = tempfile::tempdir().unwrap();
    let mut config = config_for(dir.path(), &keys, &genuine, None);
    config.limits.decision_deadline_ms = 5_000;
    assert_eq!(assemble(&config).await.unwrap_err(), StartupError::Value);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_svid_without_a_pod_or_not_the_egress_certificate_refuses_to_start() {
    let keys = keys();
    let genuine = bundle(&keys, &[&keys.alice, &keys.bob]);

    // No pod instance: the Token Service admits no forwarder without one.
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_for(dir.path(), &keys, &genuine, None);
    let podless = write_identity(dir.path(), None);
    config.envoy.egress_certificate_sha256 = podless.to_hex();
    assert_eq!(assemble(&config).await.unwrap_err(), StartupError::Identity);

    // A pod instance, and an egress certificate that is another one: every
    // credential would be bound to a certificate Envoy does not present.
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_for(dir.path(), &keys, &genuine, None);
    config.envoy.egress_certificate_sha256 = "ab".repeat(32);
    assert_eq!(assemble(&config).await.unwrap_err(), StartupError::Identity);

    // Both right: start-up passes the identity and stops at the absent
    // Registry.
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path(), &keys, &genuine, None);
    assert_eq!(assemble(&config).await.unwrap_err(), StartupError::Registry);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_chain_without_its_custody_attestation_refuses_to_start_for_high_impact_tools() {
    // The chain as enrolment issued it, attestation included: the WAL step
    // passes and start-up stops at the absent revocation keys.
    let keys = keys_with(true);
    assert!(keys.pki.signer.custody().permits_high_impact());
    let genuine = bundle(&keys, &[&keys.alice, &keys.bob]);
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path(), &keys, &genuine, Some(&registry(&keys)));
    assert_eq!(
        assemble(&config).await.unwrap_err(),
        StartupError::Revocation
    );

    // The same chain without the attestation: the node key reads as
    // evaluation custody, which may not sign the refund tool's high-impact
    // dispatch intents, and the gateway does not start.
    let keys = keys_with(false);
    assert!(!keys.pki.signer.custody().permits_high_impact());
    let genuine = bundle(&keys, &[&keys.alice, &keys.bob]);
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(dir.path(), &keys, &genuine, Some(&registry(&keys)));
    let refused = assemble(&config).await.unwrap_err();
    assert_eq!(refused, StartupError::WalCustody);
    assert_eq!(
        refused.to_string(),
        "the dispatch-intent WAL key is not attested hardware custody"
    );
}
