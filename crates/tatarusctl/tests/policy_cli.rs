//! End-to-end CLI tests for `tatarusctl policy rollback` and `tatarusctl policy verify`
//! (`POL-139`, `POL-140`, `MODE-158`, `MODE-170`).

#![cfg(test)]

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::Command;

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, Namespace, PersonId, TrustDomain, UnixMillis};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_pap::{
    TeamBundleEntry, TeamInventory, bundle::SignPlatformRequest, sign_platform_bundle,
};
use tatarus_policy::{BundleVersion, base_schema};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner};

const NOW_MS: i64 = 1_800_000_000_000;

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

#[test]
fn tatarusctl_policy_rollback_resigns_v4_as_v6_and_verify_blocks_downgrade() {
    let dir = tempfile::tempdir().unwrap();
    let seed_alice = [0x22_u8; 32];
    let seed_bob = [0x33_u8; 32];

    let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let alice = signing_key_from_seed(&seed_alice).unwrap();
    let bob = signing_key_from_seed(&seed_bob).unwrap();

    let alice_path = dir.path().join("alice.seed");
    let bob_path = dir.path().join("bob.seed");
    write_private(&alice_path, &seed_alice);
    write_private(&bob_path, &seed_bob);

    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let not_before = UnixMillis(NOW_MS.saturating_sub(86_400_000));
    let not_after = UnixMillis(NOW_MS.saturating_add(86_400_000));

    let roots_doc = TrustRootsDocument::new(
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
            TrustSigner {
                subject: PersonId::parse("person:alice01").unwrap(),
                key: alice.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:bob0002").unwrap(),
                key: bob.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
        ],
    );
    let roots_bytes = roots_doc.to_canonical_bytes().unwrap();
    let roots_digest = sha256(&roots_bytes);
    let roots = TrustRoots::load(&roots_bytes, &roots_digest).unwrap();

    let roots_path = dir.path().join("trust-roots.json");
    write_private(&roots_path, &roots_bytes);

    let schema = base_schema().unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let team_cedar = r#"
        @id("allow-finance")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;
    let two_signers: [&dyn Signer; 2] = [&alice, &bob];
    let as_of = UnixMillis(NOW_MS);

    let (env_v4, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: trust_domain.clone(),
        version: BundleVersion(4),
        schema: &schema,
        floor_cedar: String::new(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &TeamInventory::default(),
        recorded_corpus: &[],
        roots: &roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let (env_v5, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain,
        version: BundleVersion(5),
        schema: &schema,
        floor_cedar:
            "@id(\"bad-floor\") forbid (principal, action, resource) when { resource.agentic };"
                .to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: Some(("", &schema)),
        floor_exceptions: Vec::new(),
        inventory: &TeamInventory::default(),
        recorded_corpus: &[],
        roots: &roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();

    let v4_path = dir.path().join("bundle-v4.json");
    let v5_path = dir.path().join("bundle-v5.json");
    let v6_path = dir.path().join("bundle-v6-rollback.json");
    let state_path = dir.path().join("engine-version.json");
    write_private(&v4_path, &canonical_bytes_of(&env_v4).unwrap());
    write_private(&v5_path, &canonical_bytes_of(&env_v5).unwrap());

    let bin = env!("CARGO_BIN_EXE_tatarusctl");
    let digest_hex = roots_digest.to_hex();

    // 1. Load v5 into engine `VersionGuard` state via `tatarusctl policy verify`.
    let out_v5 = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v5_path.to_str().unwrap(),
            "--version-state",
            state_path.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        out_v5.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_v5.stderr)
    );

    // 2. Attempting to apply v4 directly fails anti-rollback (`POL-140`, `MODE-154`)!
    let out_v4_downgrade = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v4_path.to_str().unwrap(),
            "--version-state",
            state_path.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(!out_v4_downgrade.status.success());

    // 3. `tatarusctl policy rollback` re-signs v4 on top of v5 as v6 (`POL-139`, `MODE-158`)!
    let out_rb = Command::new(bin)
        .args([
            "policy",
            "rollback",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--last-good",
            v4_path.to_str().unwrap(),
            "--current",
            v5_path.to_str().unwrap(),
            "--signer-key",
            alice_path.to_str().unwrap(),
            "--cosigner-key",
            bob_path.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
            "--output",
            v6_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_rb.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_rb.stderr)
    );
    let rb_json: serde_json::Value = serde_json::from_slice(&out_rb.stdout).unwrap();
    assert_eq!(rb_json["version"], 6);
    assert_eq!(rb_json["is_rollback"], true);

    // 4. Engine `VersionGuard` accepts v6 cleanly!
    let out_v6 = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v6_path.to_str().unwrap(),
            "--version-state",
            state_path.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        out_v6.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_v6.stderr)
    );
    let v6_json: serde_json::Value = serde_json::from_slice(&out_v6.stdout).unwrap();
    assert_eq!(v6_json["version"], 6);
    assert_eq!(v6_json["is_rollback"], true);
}

#[test]
fn tatarusctl_policy_verify_validates_cedar_without_version_state_and_supports_read_only_version_state()
 {
    let dir = tempfile::tempdir().unwrap();
    let seed_alice = [0x44_u8; 32];
    let seed_bob = [0x55_u8; 32];

    let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let alice = signing_key_from_seed(&seed_alice).unwrap();
    let bob = signing_key_from_seed(&seed_bob).unwrap();

    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let not_before = UnixMillis(NOW_MS.saturating_sub(86_400_000));
    let not_after = UnixMillis(NOW_MS.saturating_add(86_400_000));

    let roots_doc = TrustRootsDocument::new(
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
            TrustSigner {
                subject: PersonId::parse("person:alice01").unwrap(),
                key: alice.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:bob0002").unwrap(),
                key: bob.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
        ],
    );
    let roots_bytes = roots_doc.to_canonical_bytes().unwrap();
    let roots_digest = sha256(&roots_bytes);
    let roots = TrustRoots::load(&roots_bytes, &roots_digest).unwrap();
    let roots_path = dir.path().join("trust-roots.json");
    write_private(&roots_path, &roots_bytes);

    let schema = base_schema().unwrap();
    let two_signers: [&dyn Signer; 2] = [&alice, &bob];
    let as_of = UnixMillis(NOW_MS);

    // 1. Hand-sign a DSSE envelope with broken Cedar syntax (`TG-AUD-055`, `AG-AUD-029`).
    // `tatarusctl policy verify` WITHOUT `--version-state` MUST reject it!
    let bad_doc = tatarus_pap::PolicyBundleDocument {
        schema: tatarus_pap::POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain: trust_domain.clone(),
        version: 1,
        annotation_semantics: tatarus_policy::ANNOTATION_SEMANTICS,
        policy_schema: schema.text().to_owned(),
        is_rollback: false,
        kind: tatarus_pap::PolicyBundleKind::Platform {
            floor_cedar: "NOT VALID CEDAR SYNTAX ;;;".to_owned(),
            teams: Vec::new(),
            floor_exceptions: Vec::new(),
        },
    };
    let bad_env = tatarus_trust::sign_statement(
        tatarus_trust::payload_type::POLICY_BUNDLE,
        &canonical_bytes_of(&bad_doc).unwrap(),
        &two_signers,
    )
    .unwrap();
    let bad_path = dir.path().join("bundle-broken-cedar.json");
    write_private(&bad_path, &canonical_bytes_of(&bad_env).unwrap());

    let bin = env!("CARGO_BIN_EXE_tatarusctl");
    let digest_hex = roots_digest.to_hex();

    let out_bad = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            bad_path.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_bad.status.success(),
        "verify without --version-state must reject broken Cedar"
    );

    // 2. `--read-only-version-state` never creates the state file (`AG-AUD-029`), and refuses a
    // state path that does not exist (`CCA-041`).
    let finance = Namespace::parse("finance").unwrap();
    let (env_v2, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain,
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: String::new(),
        teams: vec![TeamBundleEntry {
            namespace: finance,
            cedar: "@id(\"allow-finance\") permit (principal, action, resource) when { principal.namespace == \"finance\" && resource.namespace == \"finance\" };".to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &TeamInventory::default(),
        recorded_corpus: &[],
        roots: &roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();
    let v2_path = dir.path().join("bundle-v2.json");
    write_private(&v2_path, &canonical_bytes_of(&env_v2).unwrap());
    let ro_state_path = dir.path().join("ro-version-state.json");

    let out_ro = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v2_path.to_str().unwrap(),
            "--version-state",
            ro_state_path.to_str().unwrap(),
            "--read-only-version-state",
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    // A state file that is not there is not a checked pass (`CCA-041`).
    assert!(
        !out_ro.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&out_ro.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out_ro.stderr).contains("the version guard was not checked"),
        "stderr: {}",
        String::from_utf8_lossy(&out_ro.stderr)
    );
    assert!(
        !ro_state_path.exists(),
        "--read-only-version-state must not create or mutate the state file on disk"
    );

    // 3. `--read-only-version-state` works even when `--version-state` lives inside a `0500`
    // read-only directory (scratch copy lives in private tempdir, `AG-AUD-029`).
    use std::os::unix::fs::PermissionsExt as _;
    let ro_dir = dir.path().join("readonly-dir");
    std::fs::create_dir(&ro_dir).unwrap();
    let existing_state = ro_dir.join("guard.json");
    let out_seed = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v2_path.to_str().unwrap(),
            "--version-state",
            existing_state.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        out_seed.status.success(),
        "seed stderr: {}",
        String::from_utf8_lossy(&out_seed.stderr)
    );
    let before_bytes = std::fs::read(&existing_state).unwrap();
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

    let out_ro_dir = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v2_path.to_str().unwrap(),
            "--version-state",
            existing_state.to_str().unwrap(),
            "--read-only-version-state",
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    // Restore write permission so TempDir cleanup always succeeds.
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        out_ro_dir.status.success(),
        "read-only dir verify failed: {}",
        String::from_utf8_lossy(&out_ro_dir.stderr)
    );
    assert_eq!(std::fs::read(&existing_state).unwrap(), before_bytes);
}

#[test]
fn tatarusctl_policy_fail_closed_flags_for_rollback_read_only_state_and_team_signers() {
    let dir = tempfile::tempdir().unwrap();
    let seed_alice = [0x66_u8; 32];
    let seed_bob = [0x77_u8; 32];

    let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let alice = signing_key_from_seed(&seed_alice).unwrap();
    let bob = signing_key_from_seed(&seed_bob).unwrap();

    let alice_path = dir.path().join("alice.seed");
    let bob_path = dir.path().join("bob.seed");
    write_private(&alice_path, &seed_alice);
    write_private(&bob_path, &seed_bob);

    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let not_before = UnixMillis(NOW_MS.saturating_sub(86_400_000));
    let not_after = UnixMillis(NOW_MS.saturating_add(86_400_000));
    let roots_doc = TrustRootsDocument::new(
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
            TrustSigner {
                subject: PersonId::parse("person:alice01").unwrap(),
                key: alice.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:bob0002").unwrap(),
                key: bob.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
        ],
    );
    let roots_bytes = roots_doc.to_canonical_bytes().unwrap();
    let roots_digest = sha256(&roots_bytes);
    let roots = TrustRoots::load(&roots_bytes, &roots_digest).unwrap();
    let roots_path = dir.path().join("trust-roots.json");
    write_private(&roots_path, &roots_bytes);

    let schema = base_schema().unwrap();
    let finance = Namespace::parse("finance").unwrap();
    let team_cedar = r#"
        @id("allow-finance")
        permit (principal, action, resource)
        when {
            principal.namespace == "finance" &&
            resource.namespace == "finance"
        };
    "#;
    let one_signer: [&dyn Signer; 1] = [&alice];
    let two_signers: [&dyn Signer; 2] = [&alice, &bob];
    let as_of = UnixMillis(NOW_MS);

    let (env_v1, _, _) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: trust_domain.clone(),
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: String::new(),
        teams: vec![TeamBundleEntry {
            namespace: finance.clone(),
            cedar: team_cedar.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &TeamInventory::default(),
        recorded_corpus: &[],
        roots: &roots,
        signers: &two_signers,
        as_of,
    })
    .unwrap();
    let v1_path = dir.path().join("platform-v1.json");
    write_private(&v1_path, &canonical_bytes_of(&env_v1).unwrap());

    let (team_env, _, _) = tatarus_pap::sign_team_bundle(
        trust_domain,
        finance,
        BundleVersion(1),
        &schema,
        team_cedar.to_owned(),
        &TeamInventory::default(),
        &roots,
        &one_signer,
        as_of,
    )
    .unwrap();
    let team_path = dir.path().join("team-finance-v1.json");
    write_private(&team_path, &canonical_bytes_of(&team_env).unwrap());

    let bin = env!("CARGO_BIN_EXE_tatarusctl");
    let digest_hex = roots_digest.to_hex();

    // 1. CCA-040: `rollback` without `--current` MUST fail closed unless `--allow-empty-exceptions` is passed.
    let rb_out_path = dir.path().join("rb-v2.json");
    let rb_no_current = Command::new(bin)
        .args([
            "policy",
            "rollback",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--last-good",
            v1_path.to_str().unwrap(),
            "--version",
            "2",
            "--signer-key",
            alice_path.to_str().unwrap(),
            "--cosigner-key",
            bob_path.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
            "--output",
            rb_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !rb_no_current.status.success(),
        "rollback without --current must fail closed without --allow-empty-exceptions"
    );

    let rb_explicit = Command::new(bin)
        .args([
            "policy",
            "rollback",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--last-good",
            v1_path.to_str().unwrap(),
            "--version",
            "2",
            "--allow-empty-exceptions",
            "--signer-key",
            alice_path.to_str().unwrap(),
            "--cosigner-key",
            bob_path.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
            "--output",
            rb_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rb_explicit.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rb_explicit.stderr)
    );
    let rb_explicit_json: serde_json::Value = serde_json::from_slice(&rb_explicit.stdout).unwrap();
    assert_eq!(rb_explicit_json["exceptions_computed"], false);

    // 2. CCA-041: `--read-only-version-state` against missing path sets `guard_checked: false`
    // and fails closed when `--require-existing-version-state` is supplied.
    let missing_state = dir.path().join("nonexistent-guard.json");
    let ro_missing = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v1_path.to_str().unwrap(),
            "--version-state",
            missing_state.to_str().unwrap(),
            "--read-only-version-state",
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(ro_missing.status.success());
    let ro_missing_json: serde_json::Value = serde_json::from_slice(&ro_missing.stdout).unwrap();
    assert_eq!(ro_missing_json["guard_checked"], false);

    let ro_required_missing = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            v1_path.to_str().unwrap(),
            "--version-state",
            missing_state.to_str().unwrap(),
            "--read-only-version-state",
            "--require-existing-version-state",
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !ro_required_missing.status.success(),
        "--require-existing-version-state must fail when state file is missing"
    );

    // 3. CC-SWARM-022: Team bundle verification against `--version-state` requires an authorized
    // `--authorized-team-signer` matching the team's verifying signer.
    let team_state = dir.path().join("team-guard.json");
    let team_no_auth = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            team_path.to_str().unwrap(),
            "--version-state",
            team_state.to_str().unwrap(),
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !team_no_auth.status.success(),
        "team bundle --version-state must fail without --authorized-team-signer"
    );

    let team_wrong_signer = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            team_path.to_str().unwrap(),
            "--version-state",
            team_state.to_str().unwrap(),
            "--authorized-team-signer",
            "person:bob0002",
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !team_wrong_signer.status.success(),
        "team bundle signed by alice must fail when only bob is authorized"
    );

    let team_right_signer = Command::new(bin)
        .args([
            "policy",
            "verify",
            "--trust-roots",
            roots_path.to_str().unwrap(),
            "--trust-roots-digest",
            &digest_hex,
            "--bundle",
            team_path.to_str().unwrap(),
            "--version-state",
            team_state.to_str().unwrap(),
            "--authorized-team-signer",
            "person:alice01",
            "--as-of-ms",
            &NOW_MS.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        team_right_signer.status.success(),
        "team bundle signed by authorized alice should succeed, stderr: {}",
        String::from_utf8_lossy(&team_right_signer.stderr)
    );
}
