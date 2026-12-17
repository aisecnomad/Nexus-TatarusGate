//! The Engine keeps the floor of the platform bundle it accepted last in a record
//! beside its `VersionGuard` state, so the first bundle after a restart is held to
//! that floor like every other one (`TG-AUD-054`; `CCA-039`, independent audit).
//!
//! Before the fix the active floor lived in memory only. After a restart the first
//! bundle was loaded without a floor check, so a higher version could drop a floor
//! rule with no two-signer exception. The rollback signer also reports whether it
//! computed `floor_exceptions` against the active floor (`CCA-040`).

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};

use common::{NOW_MS, PapKeyring, make_keyring, make_payments_backend};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, RuleId, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_pap::bundle::{
    CosignRollbackRequest, FLOOR_RECORD_SUFFIX, SignPlatformRequest,
    cosign_rollback_platform_bundle, engine_floor_record_path, propose_rollback_platform_bundle,
    sign_rollback_platform_bundle,
};
use tatarus_pap::{
    BundleLoadError, BundleSignError, EngineBundleLoader, PLATFORM_VERSION_SCOPE,
    POLICY_BUNDLE_SCHEMA, POLICY_VERSION_KIND, PolicyBundleDocument, PolicyBundleKind, ProofError,
    TeamBundleEntry, TeamInventory, generate_policy_schema_from_backends, sign_platform_bundle,
    verify_policy_bundle_envelope,
};
use tatarus_policy::{ANNOTATION_SEMANTICS, BundleVersion, PolicySchema};
use tatarus_trust::{
    MAX_STATEMENT_BYTES, RollbackError, VersionGuard, payload_type, sign_statement,
};

const TEAM: &str = r#"
    @id("allow-refund")
    permit (principal, action, resource)
    when {
        principal.namespace == "finance" &&
        resource.namespace == "finance"
    };
"#;

const OVER_500: &str = r#"
    @id("block-over-500")
    forbid (principal, action, resource)
    when {
        if context.input has amount_usd then
            context.input.amount_usd.greaterThan(decimal("500.0000"))
        else
            true
    };
"#;

const OVER_1000: &str = r#"
    @id("block-over-1000")
    forbid (principal, action, resource)
    when {
        if context.input has amount_usd then
            context.input.amount_usd.greaterThan(decimal("1000.0000"))
        else
            true
    };
"#;

const UNTRUSTED: &str = r#"
    @id("block-untrusted-taint")
    forbid (principal, action, resource)
    when { context.tree.untrusted_content };
"#;

struct Fixture {
    keyring: PapKeyring,
    schema: PolicySchema,
    inventory: TeamInventory,
    as_of: UnixMillis,
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let backend = make_payments_backend(true);
        let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
        let inventory =
            TeamInventory::from_owned_backends([(Namespace::parse("finance").unwrap(), backend)]);
        Self {
            keyring: make_keyring(),
            schema,
            inventory,
            as_of: UnixMillis(NOW_MS),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("engine-version.json")
    }

    fn record(&self) -> PathBuf {
        engine_floor_record_path(&self.state()).unwrap()
    }

    fn open(&self) -> Result<EngineBundleLoader, BundleLoadError> {
        EngineBundleLoader::open(
            self.keyring.trust_domain.clone(),
            self.keyring.roots.clone(),
            &self.state(),
        )
    }

    /// Signs a platform bundle through the publish-time proofs. `previous` is the
    /// floor it replaces at the publisher, which `exceptions` refer to.
    fn sign(&self, version: u64, floor: &str, previous: &str, exceptions: &[&str]) -> Envelope {
        let two: [&dyn Signer; 2] = [&self.keyring.alice, &self.keyring.bob];
        sign_platform_bundle(SignPlatformRequest {
            trust_domain: self.keyring.trust_domain.clone(),
            version: BundleVersion(version),
            schema: &self.schema,
            floor_cedar: floor.to_owned(),
            teams: vec![TeamBundleEntry {
                namespace: Namespace::parse("finance").unwrap(),
                cedar: TEAM.to_owned(),
            }],
            previous_floor: Some((previous, &self.schema)),
            floor_exceptions: exceptions
                .iter()
                .map(|rule| RuleId::parse(rule).unwrap())
                .collect(),
            inventory: &self.inventory,
            recorded_corpus: &[],
            roots: &self.keyring.roots,
            signers: &two,
            as_of: self.as_of,
        })
        .unwrap()
        .0
    }

    /// Signs a platform document directly, as two signers can without the proofs.
    fn sign_raw(&self, version: u64, floor: &str) -> Envelope {
        let doc = PolicyBundleDocument {
            schema: POLICY_BUNDLE_SCHEMA.to_owned(),
            trust_domain: self.keyring.trust_domain.clone(),
            version,
            annotation_semantics: ANNOTATION_SEMANTICS,
            policy_schema: self.schema.text().to_owned(),
            is_rollback: false,
            kind: PolicyBundleKind::Platform {
                floor_cedar: floor.to_owned(),
                teams: vec![TeamBundleEntry {
                    namespace: Namespace::parse("finance").unwrap(),
                    cedar: TEAM.to_owned(),
                }],
                floor_exceptions: Vec::new(),
            },
        };
        let two: [&dyn Signer; 2] = [&self.keyring.alice, &self.keyring.bob];
        sign_statement(
            payload_type::POLICY_BUNDLE,
            &canonical_bytes_of(&doc).unwrap(),
            &two,
        )
        .unwrap()
    }

    /// The signed payload of `envelope`: what the loader writes as its floor record.
    fn payload(&self, envelope: &Envelope) -> Vec<u8> {
        verify_policy_bundle_envelope(envelope, &self.keyring.roots, self.as_of)
            .unwrap()
            .1
            .payload()
            .to_vec()
    }

    fn digest(&self, envelope: &Envelope) -> tatarus_core::Sha256Digest {
        verify_policy_bundle_envelope(envelope, &self.keyring.roots, self.as_of)
            .unwrap()
            .1
            .payload_digest()
    }
}

fn floor(rules: &[&str]) -> String {
    rules.concat()
}

fn is_floor_monotonicity(result: &Result<BundleVersion, BundleLoadError>) -> bool {
    matches!(result, Err(BundleLoadError::FloorMonotonicity(_)))
}

fn mismatch(
    result: &Result<BundleVersion, BundleLoadError>,
    accepted: Option<u64>,
    recorded: Option<u64>,
) -> bool {
    matches!(
        result,
        Err(BundleLoadError::FloorRecordMismatch { accepted: a, recorded: r })
            if *a == accepted && *r == recorded
    )
}

fn rewrite_record(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    edit(&mut value);
    std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
}

#[test]
fn the_first_bundle_after_a_restart_is_checked_against_the_floor_record() {
    let fx = Fixture::new();
    let v5 = fx.sign(5, &floor(&[OVER_500, UNTRUSTED]), "", &[]);
    // v6 drops `block-over-500` with no exception.
    let v6_drops = fx.sign_raw(6, UNTRUSTED);
    // v6 drops it with a two-signer exception.
    let v6_excepted = fx.sign(
        6,
        UNTRUSTED,
        &floor(&[OVER_500, UNTRUSTED]),
        &["platform::block-over-500"],
    );

    {
        let mut loader = fx.open().unwrap();
        assert_eq!(
            loader.apply_envelope(&v5, fx.as_of).unwrap(),
            BundleVersion(5)
        );
    }
    assert!(
        fx.record().exists(),
        "the loader keeps a floor record beside its state"
    );
    assert_eq!(
        fx.record().file_name().unwrap().to_str().unwrap(),
        format!("engine-version.json{FLOOR_RECORD_SUFFIX}")
    );

    // Restart: the first bundle is checked against v5's floor.
    let mut restarted = fx.open().unwrap();
    let dropped = restarted.apply_envelope(&v6_drops, fx.as_of);
    assert!(
        is_floor_monotonicity(&dropped),
        "the first bundle after a restart dropped a floor rule: {dropped:?}"
    );
    assert_eq!(restarted.running_version(), None);
    let guard_highest = {
        drop(restarted);
        let guard = VersionGuard::open(&fx.state()).unwrap();
        guard
            .highest(POLICY_VERSION_KIND, PLATFORM_VERSION_SCOPE)
            .unwrap()
    };
    assert_eq!(
        guard_highest.map(|(v, _)| v),
        Some(5),
        "a refused bundle never reaches the guard"
    );

    let mut restarted = fx.open().unwrap();
    assert_eq!(
        restarted.apply_envelope(&v6_excepted, fx.as_of).unwrap(),
        BundleVersion(6)
    );
}

#[test]
fn a_lagging_engine_refuses_a_skipped_version_and_catches_up_in_order() {
    let fx = Fixture::new();
    let floor_v5 = floor(&[OVER_500, UNTRUSTED]);

    // v6 drops `block-over-500` with an exception against v5; v7 changes nothing
    // more, so it carries no exception.
    let v5 = fx.sign(5, &floor_v5, "", &[]);
    let v6 = fx.sign(6, UNTRUSTED, &floor_v5, &["platform::block-over-500"]);
    let v7 = fx.sign(7, UNTRUSTED, UNTRUSTED, &[]);

    let mut loader = fx.open().unwrap();
    loader.apply_envelope(&v5, fx.as_of).unwrap();
    let skipped = loader.apply_envelope(&v7, fx.as_of);
    assert!(is_floor_monotonicity(&skipped), "{skipped:?}");
    assert!(
        skipped
            .unwrap_err()
            .to_string()
            .contains("an Engine that missed a bundle must load it first"),
        "the refusal says why"
    );
    assert_eq!(loader.running_version(), Some(BundleVersion(5)));

    // An exception for a rule this Engine's floor never had excuses nothing here:
    // this v7 still drops `block-over-500`.
    let v7_unrelated = fx.sign(
        7,
        UNTRUSTED,
        &floor(&[OVER_1000, UNTRUSTED]),
        &["platform::block-over-1000"],
    );
    let unrelated = loader.apply_envelope(&v7_unrelated, fx.as_of);
    assert!(
        matches!(
            &unrelated,
            Err(BundleLoadError::FloorMonotonicity(
                ProofError::FloorMonotonicityViolation(_)
            ))
        ),
        "{unrelated:?}"
    );
    assert_eq!(loader.running_version(), Some(BundleVersion(5)));

    // Given in order, both load.
    assert_eq!(
        loader.apply_envelope(&v6, fx.as_of).unwrap(),
        BundleVersion(6)
    );
    assert_eq!(
        loader.apply_envelope(&v7, fx.as_of).unwrap(),
        BundleVersion(7)
    );
}

/// A rollback carries exceptions computed against the floor of the bad bundle it
/// replaces. An Engine that never loaded the bad bundle must still load the
/// rollback: an exception for a rule its floor never had licenses nothing there,
/// so the Engine leaves it out of the check.
#[test]
fn an_engine_that_skipped_a_bad_bundle_loads_its_rollback() {
    let fx = Fixture::new();
    let two: [&dyn Signer; 2] = [&fx.keyring.alice, &fx.keyring.bob];
    let v5 = fx.sign(5, OVER_1000, "", &[]);
    // The bad v6 adds the stricter `block-over-500`; the rollback v7 re-signs v5,
    // which loosens v6's floor, so it carries an exception for that rule.
    let v6 = fx.sign(6, &floor(&[OVER_1000, OVER_500]), OVER_1000, &[]);
    let rollback = sign_rollback_platform_bundle(
        &v5,
        Some(&v6),
        Some(BundleVersion(7)),
        &fx.inventory,
        &fx.keyring.roots,
        &two,
        fx.as_of,
    )
    .unwrap();
    assert!(rollback.floor_exceptions_computed);
    let PolicyBundleKind::Platform {
        floor_exceptions, ..
    } = &rollback.document.kind
    else {
        panic!("a rollback is a platform bundle");
    };
    assert_eq!(
        floor_exceptions,
        &vec![RuleId::parse("platform::block-over-500").unwrap()]
    );

    let mut skipped = fx.open().unwrap();
    skipped.apply_envelope(&v5, fx.as_of).unwrap();
    assert_eq!(
        skipped
            .apply_envelope(&rollback.envelope, fx.as_of)
            .unwrap(),
        BundleVersion(7),
        "an Engine that skipped the bad bundle loads its rollback"
    );
    drop(skipped);

    let mut followed = EngineBundleLoader::open(
        fx.keyring.trust_domain.clone(),
        fx.keyring.roots.clone(),
        &fx.dir.path().join("followed-version.json"),
    )
    .unwrap();
    followed.apply_envelope(&v5, fx.as_of).unwrap();
    followed.apply_envelope(&v6, fx.as_of).unwrap();
    assert_eq!(
        followed
            .apply_envelope(&rollback.envelope, fx.as_of)
            .unwrap(),
        BundleVersion(7),
        "an Engine that loaded the bad bundle loads its rollback"
    );
}

/// The floor record is written before the guard accepts the bundle, so a write
/// that fails leaves both as they were.
#[test]
fn a_floor_record_that_cannot_be_written_leaves_the_guard_where_it_was() {
    let fx = Fixture::new();
    let v5 = fx.sign(5, OVER_500, "", &[]);
    let v6 = fx.sign(6, OVER_500, OVER_500, &[]);
    let mut loader = fx.open().unwrap();
    loader.apply_envelope(&v5, fx.as_of).unwrap();

    // A directory at the temporary name makes the write fail.
    let temporary = temporary_record(&fx);
    std::fs::create_dir(&temporary).unwrap();
    let refused = loader.apply_envelope(&v6, fx.as_of);
    assert!(
        matches!(refused, Err(BundleLoadError::FloorRecordIo { .. })),
        "{refused:?}"
    );
    assert_eq!(loader.running_version(), Some(BundleVersion(5)));
    drop(loader);
    {
        let guard = VersionGuard::open(&fx.state()).unwrap();
        assert_eq!(
            guard
                .highest(POLICY_VERSION_KIND, PLATFORM_VERSION_SCOPE)
                .unwrap()
                .map(|(version, _)| version),
            Some(5),
            "the guard did not advance"
        );
    }
    assert_eq!(std::fs::read(fx.record()).unwrap(), fx.payload(&v5));

    std::fs::remove_dir(&temporary).unwrap();
    let mut loader = fx.open().unwrap();
    assert_eq!(
        loader.apply_envelope(&v6, fx.as_of).unwrap(),
        BundleVersion(6)
    );
    assert_eq!(std::fs::read(fx.record()).unwrap(), fx.payload(&v6));
}

#[test]
fn a_crash_between_the_guard_accept_and_the_record_write_fails_closed() {
    let fx = Fixture::new();
    let floor_v5 = floor(&[OVER_500, UNTRUSTED]);
    let v5 = fx.sign(5, &floor_v5, "", &[]);
    let v6 = fx.sign(6, &floor_v5, &floor_v5, &[]);
    let v7_drops = fx.sign_raw(7, UNTRUSTED);
    let v7 = fx.sign(7, &floor_v5, &floor_v5, &[]);

    fx.open().unwrap().apply_envelope(&v5, fx.as_of).unwrap();
    // The guard accepts v6, and the process dies before the record is written.
    {
        let guard = VersionGuard::open(&fx.state()).unwrap();
        guard
            .accept(
                POLICY_VERSION_KIND,
                PLATFORM_VERSION_SCOPE,
                6,
                &fx.digest(&v6),
            )
            .unwrap();
    }

    let mut loader = fx.open().unwrap();
    // No new bundle loads: the record (v5) does not name what the guard accepted (v6).
    let refused = loader.apply_envelope(&v7_drops, fx.as_of);
    assert!(mismatch(&refused, Some(6), Some(5)), "{refused:?}");
    let refused = loader.apply_envelope(&v7, fx.as_of);
    assert!(mismatch(&refused, Some(6), Some(5)), "{refused:?}");
    assert!(
        refused
            .unwrap_err()
            .to_string()
            .contains("load that exact bundle first")
    );

    // The bundle the guard accepted last loads and writes the record again.
    assert_eq!(
        loader.apply_envelope(&v6, fx.as_of).unwrap(),
        BundleVersion(6)
    );
    drop(loader);
    let mut loader = fx.open().unwrap();
    assert!(is_floor_monotonicity(
        &loader.apply_envelope(&v7_drops, fx.as_of)
    ));
    assert_eq!(
        loader.apply_envelope(&v7, fx.as_of).unwrap(),
        BundleVersion(7)
    );
}

#[test]
fn a_missing_floor_record_refuses_every_bundle_but_the_one_the_guard_accepted_last() {
    let fx = Fixture::new();
    let floor_v5 = floor(&[OVER_500, UNTRUSTED]);
    let v5 = fx.sign(5, &floor_v5, "", &[]);
    let v5_other = fx.sign(5, &floor(&[OVER_500, UNTRUSTED, OVER_1000]), "", &[]);
    let v6 = fx.sign(6, &floor_v5, &floor_v5, &[]);

    fx.open().unwrap().apply_envelope(&v5, fx.as_of).unwrap();
    std::fs::remove_file(fx.record()).unwrap();

    let mut loader = fx.open().unwrap();
    let refused = loader.apply_envelope(&v6, fx.as_of);
    assert!(mismatch(&refused, Some(5), None), "{refused:?}");
    // The same version with other content is not the bundle the guard accepted.
    let refused = loader.apply_envelope(&v5_other, fx.as_of);
    assert!(mismatch(&refused, Some(5), None), "{refused:?}");
    assert!(!fx.record().exists());

    assert_eq!(
        loader.apply_envelope(&v5, fx.as_of).unwrap(),
        BundleVersion(5)
    );
    assert!(fx.record().exists());
    assert_eq!(
        loader.apply_envelope(&v6, fx.as_of).unwrap(),
        BundleVersion(6)
    );
}

#[test]
fn a_floor_record_for_another_bundle_of_the_same_version_is_refused() {
    let fx = Fixture::new();
    let v5 = fx.sign(5, OVER_500, "", &[]);
    let v6 = fx.sign(6, OVER_500, OVER_500, &[]);
    fx.open().unwrap().apply_envelope(&v5, fx.as_of).unwrap();
    // A genuine, signed v5 payload, but not the one the guard accepted.
    std::fs::write(fx.record(), fx.payload(&fx.sign_raw(5, ""))).unwrap();

    let mut loader = fx.open().unwrap();
    let refused = loader.apply_envelope(&v6, fx.as_of);
    assert!(mismatch(&refused, Some(5), Some(5)), "{refused:?}");
    assert_eq!(
        loader.apply_envelope(&v5, fx.as_of).unwrap(),
        BundleVersion(5)
    );
    assert_eq!(
        loader.apply_envelope(&v6, fx.as_of).unwrap(),
        BundleVersion(6)
    );
}

#[test]
fn a_floor_record_without_guard_state_is_refused() {
    let fx = Fixture::new();
    let floor_v5 = floor(&[OVER_500, UNTRUSTED]);
    let v5 = fx.sign(5, &floor_v5, "", &[]);
    let v6 = fx.sign(6, &floor_v5, &floor_v5, &[]);

    fx.open().unwrap().apply_envelope(&v5, fx.as_of).unwrap();
    std::fs::remove_file(fx.state()).unwrap();

    let mut loader = fx.open().unwrap();
    let refused = loader.apply_envelope(&v6, fx.as_of);
    assert!(mismatch(&refused, None, Some(5)), "{refused:?}");
    let refused = loader.apply_envelope(&v5, fx.as_of);
    assert!(mismatch(&refused, None, Some(5)), "{refused:?}");
    assert_eq!(loader.running_version(), None);
}

#[test]
fn a_corrupt_floor_record_stops_the_loader_from_opening() {
    let fx = Fixture::new();
    let v5 = fx.sign(5, OVER_500, "", &[]);
    fx.open().unwrap().apply_envelope(&v5, fx.as_of).unwrap();
    let good = std::fs::read(fx.record()).unwrap();
    assert!(fx.open().is_ok());

    let corrupt = |reason: &str, fx: &Fixture| match fx.open() {
        Err(BundleLoadError::FloorRecordCorrupt { reason: found }) => {
            assert_eq!(found, reason);
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a corrupt floor record ({reason}) was read"),
    };

    assert_eq!(good, fx.payload(&v5), "the record is the signed payload");

    std::fs::write(fx.record(), b"not json").unwrap();
    corrupt("the file is not a policy bundle payload", &fx);

    let pretty: serde_json::Value = serde_json::from_slice(&good).unwrap();
    std::fs::write(fx.record(), serde_json::to_vec_pretty(&pretty).unwrap()).unwrap();
    corrupt("the file is not canonical", &fx);

    std::fs::write(fx.record(), &good).unwrap();
    rewrite_record(&fx.record(), |v| {
        v["schema"] = "tatarusgate/policy-bundle/v0".into()
    });
    corrupt("the bundle schema is unknown", &fx);

    std::fs::write(fx.record(), &good).unwrap();
    rewrite_record(&fx.record(), |v| {
        // Members in canonical order, so only the kind is wrong.
        v["kind"] = serde_json::json!({
            "bundle_kind": "team",
            "cedar": TEAM,
            "namespace": "finance",
        })
    });
    corrupt("the payload is not a platform bundle", &fx);

    std::fs::write(fx.record(), &good).unwrap();
    rewrite_record(&fx.record(), |v| v["version"] = 0.into());
    corrupt("the version is impossible", &fx);

    // Above 2^53 - 1 the canonical parser refuses the number itself.
    std::fs::write(fx.record(), &good).unwrap();
    rewrite_record(&fx.record(), |v| {
        v["version"] = 9_007_199_254_740_992_u64.into()
    });
    corrupt("the file is not a policy bundle payload", &fx);

    std::fs::write(fx.record(), &good).unwrap();
    rewrite_record(&fx.record(), |v| v["policy_schema"] = "entity ;;;".into());
    corrupt("the policy schema does not parse", &fx);

    std::fs::write(fx.record(), &good).unwrap();
    rewrite_record(&fx.record(), |v| v["extra"] = true.into());
    corrupt("the file is not a policy bundle payload", &fx);

    std::fs::write(
        fx.record(),
        vec![b' '; MAX_STATEMENT_BYTES.checked_add(1).unwrap()],
    )
    .unwrap();
    corrupt("the file is too large", &fx);

    std::fs::remove_file(fx.record()).unwrap();
    std::fs::create_dir(fx.record()).unwrap();
    corrupt("the path is not a regular file", &fx);
    std::fs::remove_dir(fx.record()).unwrap();

    // A link to a good record is still a link: the loader reads the record at
    // its own path or nothing.
    let mut elsewhere = fx.record().into_os_string();
    elsewhere.push(".elsewhere");
    std::fs::write(&elsewhere, &good).unwrap();
    std::os::unix::fs::symlink(&elsewhere, fx.record()).unwrap();
    corrupt("the path is not a regular file", &fx);
    std::fs::remove_file(fx.record()).unwrap();

    // A FIFO with no writer is refused at once rather than left to block the
    // loader.
    rustix::fs::mknodat(
        rustix::fs::CWD,
        fx.record(),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    corrupt("the path is not a regular file", &fx);
    std::fs::remove_file(fx.record()).unwrap();

    std::fs::write(fx.record(), &good).unwrap();
    assert!(fx.open().is_ok(), "the record the loader wrote reads back");
}

fn temporary_record(fx: &Fixture) -> PathBuf {
    let mut temporary = fx.record().into_os_string();
    temporary.push(".tmp");
    PathBuf::from(temporary)
}

#[test]
fn a_stale_temporary_record_does_not_block_the_next_write() {
    let fx = Fixture::new();
    let v5 = fx.sign(5, OVER_500, "", &[]);
    let temporary = temporary_record(&fx);
    std::fs::write(&temporary, b"half-written").unwrap();

    let mut loader = fx.open().unwrap();
    assert_eq!(
        loader.apply_envelope(&v5, fx.as_of).unwrap(),
        BundleVersion(5)
    );
    assert!(!temporary.exists());
    drop(loader);
    let mut reopened = fx.open().unwrap();
    assert!(is_floor_monotonicity(
        &reopened.apply_envelope(&fx.sign_raw(6, ""), fx.as_of)
    ));
}

#[test]
fn a_bundle_the_guard_refuses_never_reaches_the_floor_record() {
    let fx = Fixture::new();
    let v5 = fx.sign(5, OVER_500, "", &[]);
    // The same version with other content: no floor check (not a higher version),
    // and the guard refuses it.
    let v5_conflict = fx.sign_raw(5, "");
    let v6 = fx.sign(6, OVER_500, OVER_500, &[]);

    let mut loader = fx.open().unwrap();
    loader.apply_envelope(&v5, fx.as_of).unwrap();
    assert!(matches!(
        loader.apply_envelope(&v5_conflict, fx.as_of),
        Err(BundleLoadError::Rollback(
            RollbackError::ConflictingDigest { version: 5 }
        ))
    ));
    assert!(
        !temporary_record(&fx).exists(),
        "the refused bundle's staged record is removed"
    );
    assert_eq!(std::fs::read(fx.record()).unwrap(), fx.payload(&v5));
    drop(loader);
    let mut loader = fx.open().unwrap();
    assert_eq!(
        loader.apply_envelope(&v6, fx.as_of).unwrap(),
        BundleVersion(6)
    );
}

#[test]
fn a_fresh_install_loads_its_first_bundle_without_a_floor_record() {
    let fx = Fixture::new();
    assert!(!fx.state().exists() && !fx.record().exists());
    let mut loader = fx.open().unwrap();
    assert_eq!(
        loader
            .apply_envelope(&fx.sign_raw(3, ""), fx.as_of)
            .unwrap(),
        BundleVersion(3)
    );
    assert!(fx.record().exists());
}

#[test]
fn a_rollback_reports_whether_floor_exceptions_were_computed() {
    let fx = Fixture::new();
    let two: [&dyn Signer; 2] = [&fx.keyring.alice, &fx.keyring.bob];
    let v4 = fx.sign(4, "", "", &[]);
    let v5 = fx.sign(5, OVER_500, "", &[]);
    let corrupt_v5 = fx.sign_raw(5, "NOT VALID CEDAR ;;;");
    let rollback = |current: Option<&Envelope>| {
        sign_rollback_platform_bundle(
            &v4,
            current,
            Some(BundleVersion(6)),
            &fx.inventory,
            &fx.keyring.roots,
            &two,
            fx.as_of,
        )
        .unwrap()
    };
    let exceptions = |doc: &PolicyBundleDocument| match &doc.kind {
        PolicyBundleKind::Platform {
            floor_exceptions, ..
        } => floor_exceptions.clone(),
        PolicyBundleKind::Team { .. } => panic!("a rollback is a platform bundle"),
    };

    let with_current = rollback(Some(&v5));
    assert!(with_current.floor_exceptions_computed);
    assert_eq!(
        exceptions(&with_current.document),
        vec![RuleId::parse("platform::block-over-500").unwrap()]
    );
    let without_current = rollback(None);
    assert!(!without_current.floor_exceptions_computed);
    assert!(exceptions(&without_current.document).is_empty());
    let corrupt_current = rollback(Some(&corrupt_v5));
    assert!(!corrupt_current.floor_exceptions_computed);
    assert!(exceptions(&corrupt_current.document).is_empty());

    // An Engine running v5 refuses the rollback signed without the current floor,
    // and accepts the one whose exceptions were computed.
    let mut loader = fx.open().unwrap();
    loader.apply_envelope(&v5, fx.as_of).unwrap();
    assert!(is_floor_monotonicity(
        &loader.apply_envelope(&without_current.envelope, fx.as_of)
    ));
    assert_eq!(
        loader
            .apply_envelope(&with_current.envelope, fx.as_of)
            .unwrap(),
        BundleVersion(6)
    );
}

#[test]
fn a_floor_record_edited_by_hand_cannot_weaken_the_floor() {
    let fx = Fixture::new();
    let floor_v5 = floor(&[OVER_500, UNTRUSTED]);
    let v5 = fx.sign(5, &floor_v5, "", &[]);
    fx.open().unwrap().apply_envelope(&v5, fx.as_of).unwrap();

    // Only the record is edited, to drop a rule; the guard's state is untouched.
    // The edited payload still parses, but it is no longer the bundle the guard
    // accepted, so it is no baseline.
    rewrite_record(&fx.record(), |v| {
        v["kind"]["floor_cedar"] = UNTRUSTED.into()
    });
    let weakened = fx.sign_raw(6, UNTRUSTED);
    let mut loader = fx.open().unwrap();
    let refused = loader.apply_envelope(&weakened, fx.as_of);
    assert!(mismatch(&refused, Some(5), Some(5)), "{refused:?}");

    // Reloading v5 writes the true record, and the weakened bundle is then
    // refused on its floor.
    assert_eq!(
        loader.apply_envelope(&v5, fx.as_of).unwrap(),
        BundleVersion(5)
    );
    assert_eq!(std::fs::read(fx.record()).unwrap(), fx.payload(&v5));
    assert!(is_floor_monotonicity(
        &loader.apply_envelope(&weakened, fx.as_of)
    ));
}

/// The version of a rollback is the co-signer's to derive, like every other field. A
/// proposer who names the highest version a bundle may carry would otherwise decide alone
/// that no later bundle can replace this one, and get a second signature for it from a
/// co-signer whose bundles are the right ones.
#[test]
fn a_co_signer_does_not_take_the_version_from_the_proposal() {
    const HIGHEST_A_BUNDLE_MAY_CARRY: u64 = 9_007_199_254_740_991;
    let fx = Fixture::new();
    let v5 = fx.sign(5, OVER_1000, "", &[]);
    let v6 = fx.sign(6, &floor(&[OVER_1000, OVER_500]), OVER_1000, &[]);
    let propose = |version: Option<u64>| {
        propose_rollback_platform_bundle(
            &v5,
            Some(&v6),
            version.map(BundleVersion),
            &fx.inventory,
            &fx.keyring.roots,
            &fx.keyring.alice,
            fx.as_of,
        )
        .unwrap()
        .envelope
    };
    let cosign = |proposal: &Envelope, version: Option<u64>| {
        cosign_rollback_platform_bundle(
            &CosignRollbackRequest {
                proposal,
                last_good: &v5,
                current: Some(&v6),
                new_version: version.map(BundleVersion),
                inventory: &fx.inventory,
            },
            &fx.keyring.roots,
            &fx.keyring.bob,
            fx.as_of,
        )
    };

    for proposed in [8, HIGHEST_A_BUNDLE_MAY_CARRY] {
        let proposal = propose(Some(proposed));
        // The same bundles, the same rules, the same exceptions: only the version is not
        // the one the co-signer's inputs give, and that alone refuses the signature.
        let Err(BundleSignError::RollbackProposalVersion {
            proposed: named,
            expected,
        }) = cosign(&proposal, None)
        else {
            panic!("a proposal at version {proposed} was co-signed unasked");
        };
        assert_eq!((named, expected), (proposed, 7));
        // Naming another version does not help the proposal either.
        assert!(matches!(
            cosign(&proposal, Some(7)),
            Err(BundleSignError::RollbackProposalVersion { expected: 7, .. })
        ));
    }

    // A version both signers agreed on is signed when the co-signer names it themselves.
    let agreed = cosign(&propose(Some(8)), Some(8)).unwrap();
    assert_eq!(agreed.document.version, 8);
    assert_eq!(agreed.signers.len(), 2);
    // And the default, one above the highest, needs naming by neither.
    assert_eq!(cosign(&propose(None), None).unwrap().document.version, 7);
}

/// Two policy signers roll back without either holding the other's key. The first proposes
/// and signs. The second builds the rollback again from their own copies of the bundles and
/// signs only the same bytes, so the second signature is a second derivation and not an
/// approval of a file.
#[test]
fn two_signers_roll_back_without_sharing_a_key() {
    let fx = Fixture::new();
    let v5 = fx.sign(5, OVER_1000, "", &[]);
    let v6 = fx.sign(6, &floor(&[OVER_1000, OVER_500]), OVER_1000, &[]);
    let propose = |signer: &dyn Signer| {
        propose_rollback_platform_bundle(
            &v5,
            Some(&v6),
            None,
            &fx.inventory,
            &fx.keyring.roots,
            signer,
            fx.as_of,
        )
    };
    let cosign = |proposal: &Envelope,
                  last_good: &Envelope,
                  current: Option<&Envelope>,
                  signer: &dyn Signer| {
        cosign_rollback_platform_bundle(
            &CosignRollbackRequest {
                proposal,
                last_good,
                current,
                new_version: None,
                inventory: &fx.inventory,
            },
            &fx.keyring.roots,
            signer,
            fx.as_of,
        )
    };

    let proposal = propose(&fx.keyring.alice).unwrap();
    assert_eq!(proposal.document.version, 7);
    assert!(proposal.document.is_rollback);
    assert!(proposal.floor_exceptions_computed);
    assert_eq!(proposal.envelope.signatures.len(), 1);
    // One signature is a proposal and not a bundle: nothing loads it.
    let mut engine = fx.open().unwrap();
    engine.apply_envelope(&v5, fx.as_of).unwrap();
    engine.apply_envelope(&v6, fx.as_of).unwrap();
    assert!(engine.apply_envelope(&proposal.envelope, fx.as_of).is_err());

    let rollback = cosign(&proposal.envelope, &v5, Some(&v6), &fx.keyring.bob).unwrap();
    assert_eq!(rollback.signers.len(), 2);
    assert!(rollback.floor_exceptions_computed);
    // The same bytes the one-host form signs.
    let two: [&dyn Signer; 2] = [&fx.keyring.alice, &fx.keyring.bob];
    let one_host = sign_rollback_platform_bundle(
        &v5,
        Some(&v6),
        Some(BundleVersion(7)),
        &fx.inventory,
        &fx.keyring.roots,
        &two,
        fx.as_of,
    )
    .unwrap();
    assert_eq!(rollback.envelope.payload, one_host.envelope.payload);
    assert_eq!(
        engine.apply_envelope(&rollback.envelope, fx.as_of).unwrap(),
        BundleVersion(7)
    );

    // The proposer cannot be their own second signer, with the same key or another of theirs.
    for same_person in [&fx.keyring.alice, &fx.keyring.alice_second_key] {
        assert!(matches!(
            cosign(&proposal.envelope, &v5, Some(&v6), same_person),
            Err(BundleSignError::Statement(_))
        ));
    }
    // Nor can someone who is not a policy signer be either half.
    assert!(propose(&fx.keyring.eve_kill_only).is_err());
    assert!(matches!(
        cosign(
            &proposal.envelope,
            &v5,
            Some(&v6),
            &fx.keyring.eve_kill_only
        ),
        Err(BundleSignError::Statement(_))
    ));

    // A co-signer whose own bundles give another rollback refuses the proposal: another
    // last good bundle, or no current bundle and so no floor exceptions.
    let other_good = fx.sign(4, &floor(&[OVER_1000, UNTRUSTED]), "", &[]);
    assert!(matches!(
        cosign(&proposal.envelope, &other_good, Some(&v6), &fx.keyring.bob),
        Err(BundleSignError::RollbackProposalMismatch)
    ));
    assert!(matches!(
        cosign(&proposal.envelope, &v5, None, &fx.keyring.bob),
        Err(BundleSignError::RollbackProposalVersion {
            proposed: 7,
            expected: 6
        })
    ));
    // A proposal that is not a rollback at all, though a policy signer signed it.
    let not_a_rollback = {
        let mut doc = proposal.document.clone();
        doc.is_rollback = false;
        let one: [&dyn Signer; 1] = [&fx.keyring.alice];
        sign_statement(
            payload_type::POLICY_BUNDLE,
            &canonical_bytes_of(&doc).unwrap(),
            &one,
        )
        .unwrap()
    };
    assert!(matches!(
        cosign(&not_a_rollback, &v5, Some(&v6), &fx.keyring.bob),
        Err(BundleSignError::RollbackProposalMismatch)
    ));
    // A proposal whose payload was changed after it was signed has no signer.
    let mut tampered = proposal.envelope.clone();
    tampered.payload = not_a_rollback.payload;
    assert!(matches!(
        cosign(&tampered, &v5, Some(&v6), &fx.keyring.bob),
        Err(BundleSignError::Statement(_))
    ));
}
