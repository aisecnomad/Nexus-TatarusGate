//! `tatarusctl policy verify --version-state PATH --advance-version-state` records a standalone team bundle's
//! version only when two distinct policy signers signed it (`POL-131`;
//! `CC-SWARM-022`, independent audit of the closed PRs).
//!
//! Before the fix, one `PolicySigner` alone could sign a team bundle for any
//! namespace at a very high version. `verify --version-state` accepted it and
//! moved `team:<namespace>` to that version, so the team's own bundles were
//! refused as rollbacks from then on.

#![cfg(test)]

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, Namespace, PersonId, TrustDomain, UnixMillis};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_pap::{POLICY_BUNDLE_SCHEMA, PolicyBundleDocument, PolicyBundleKind};
use tatarus_policy::{ANNOTATION_SEMANTICS, base_schema};
use tatarus_trust::{
    Role, TrustRoot, TrustRootsDocument, TrustSigner, payload_type, sign_statement,
};

const NOW_MS: i64 = 1_800_000_000_000;

const FINANCE_CEDAR: &str = "@id(\"allow-finance\") permit (principal, action, resource) when { principal.namespace == \"finance\" && resource.namespace == \"finance\" };";

fn write_private(path: &Path, bytes: &[u8]) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

fn person(subject: &str, key: &SigningKey, not_after: UnixMillis) -> TrustSigner {
    TrustSigner {
        subject: PersonId::parse(subject).unwrap(),
        key: key.public_key().clone(),
        roles: BTreeSet::from([Role::PolicySigner]),
        not_after,
    }
}

fn verify(roots: &Path, digest: &str, bundle: &Path, state: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots.to_str().unwrap(),
            "--trust-roots-digest",
            digest,
            "--bundle",
            bundle.to_str().unwrap(),
            "--version-state",
            state.to_str().unwrap(),
            "--advance-version-state",
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap()
}

#[test]
fn one_policy_signer_cannot_move_a_teams_version_watermark() {
    let dir = tempfile::tempdir().unwrap();
    let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let alice = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let bob = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let not_before = UnixMillis(NOW_MS.saturating_sub(86_400_000));
    let not_after = UnixMillis(NOW_MS.saturating_add(86_400_000));

    let roots_bytes = TrustRootsDocument::new(
        trust_domain.clone(),
        1,
        KeyCustody::Hardware,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: root_key.public_key().clone(),
            not_before,
            not_after,
        }],
        vec![
            person("person:alice01", &alice, not_after),
            person("person:bob0002", &bob, not_after),
        ],
    )
    .to_canonical_bytes()
    .unwrap();
    let digest = sha256(&roots_bytes).to_hex();
    let roots_path = dir.path().join("trust-roots.json");
    write_private(&roots_path, &roots_bytes);

    let schema = base_schema().unwrap();
    let team_bundle = |version: u64, signers: &[&dyn Signer], name: &str| {
        let doc = PolicyBundleDocument {
            schema: POLICY_BUNDLE_SCHEMA.to_owned(),
            trust_domain: trust_domain.clone(),
            version,
            annotation_semantics: ANNOTATION_SEMANTICS,
            policy_schema: schema.text().to_owned(),
            is_rollback: false,
            kind: PolicyBundleKind::Team {
                namespace: Namespace::parse("finance").unwrap(),
                cedar: FINANCE_CEDAR.to_owned(),
            },
        };
        let envelope = sign_statement(
            payload_type::POLICY_BUNDLE,
            &canonical_bytes_of(&doc).unwrap(),
            signers,
        )
        .unwrap();
        let path = dir.path().join(name);
        write_private(&path, &canonical_bytes_of(&envelope).unwrap());
        path
    };
    let state = dir.path().join("version-state.json");

    // One signer, a version far ahead: refused, and the state file is untouched.
    let one: [&dyn Signer; 1] = [&bob];
    let hijack = team_bundle(1_000_000, &one, "team-one-signer.json");
    let out = verify(&roots_path, &digest, &hijack, &state);
    assert!(
        !out.status.success(),
        "a one-signer team bundle verified: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !state.exists(),
        "a refused bundle must not create or move the version state"
    );

    // The team's own bundle, signed by two people, still records its version.
    let two: [&dyn Signer; 2] = [&alice, &bob];
    let own = team_bundle(5, &two, "team-two-signers.json");
    let out = verify(&roots_path, &digest, &own, &state);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"bundle_kind\":\"team\""), "{stdout}");
    assert!(!stdout.contains("floor_sha256"), "{stdout}");
    assert!(state.exists());
}
