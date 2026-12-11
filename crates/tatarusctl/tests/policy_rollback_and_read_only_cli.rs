//! `tatarusctl policy rollback` needs `--current`, or an explicit `--no-current`,
//! and says whether it computed floor exceptions; `policy verify
//! --read-only-version-state` leaves the state directory as it found it and fails
//! when the state file is not there (`MODE-158`, `AG-AUD-029`; `CCA-040`, `CCA-041`,
//! independent audit).
//!
//! Before the fix a rollback without `--current` exited 0 with no floor exceptions,
//! so an Engine running the bad bundle refused it. A read-only verify left a
//! `.tmp.lock` file in the state directory, and a mistyped state path skipped the
//! version check and still printed the normal summary with exit 0.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, Namespace, PersonId, TrustDomain, UnixMillis};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_pap::bundle::engine_floor_record_path;
use tatarus_pap::{
    TeamBundleEntry, TeamInventory, bundle::SignPlatformRequest, sign_platform_bundle,
};
use tatarus_policy::{BundleVersion, base_schema};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner};

const NOW_MS: i64 = 1_800_000_000_000;
const STRICT_FLOOR: &str =
    "@id(\"no-agentic\") forbid (principal, action, resource) when { resource.agentic };";
const TEAM: &str = "@id(\"allow-finance\") permit (principal, action, resource) when { principal.namespace == \"finance\" && resource.namespace == \"finance\" };";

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

fn listing(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    entries.sort();
    entries
}

struct Cli {
    dir: tempfile::TempDir,
    roots: TrustRoots,
    roots_path: PathBuf,
    digest_hex: String,
    alice: SigningKey,
    bob: SigningKey,
    alice_path: PathBuf,
    bob_path: PathBuf,
    /// The directory the CLI gets as `TMPDIR`.
    tmp: PathBuf,
}

impl Cli {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let seed_alice = [0x66_u8; 32];
        let seed_bob = [0x77_u8; 32];
        let alice = signing_key_from_seed(&seed_alice).unwrap();
        let bob = signing_key_from_seed(&seed_bob).unwrap();
        let alice_path = dir.path().join("alice.seed");
        let bob_path = dir.path().join("bob.seed");
        write_private(&alice_path, &seed_alice);
        write_private(&bob_path, &seed_bob);

        let not_before = UnixMillis(NOW_MS.saturating_sub(86_400_000));
        let not_after = UnixMillis(NOW_MS.saturating_add(86_400_000));
        let signer = |subject: &str, key: &SigningKey| TrustSigner {
            subject: PersonId::parse(subject).unwrap(),
            key: key.public_key().clone(),
            roles: BTreeSet::from([Role::PolicySigner]),
            not_after,
        };
        let roots_bytes = TrustRootsDocument::new(
            TrustDomain::parse("prod.tatarus.internal").unwrap(),
            1,
            KeyCustody::Hardware,
            vec![TrustRoot {
                class: RootKeyClass::Issuer,
                key: SigningKey::generate(SignatureAlgorithm::Es256)
                    .unwrap()
                    .public_key()
                    .clone(),
                not_before,
                not_after,
            }],
            vec![
                signer("person:alice01", &alice),
                signer("person:bob0002", &bob),
            ],
        )
        .to_canonical_bytes()
        .unwrap();
        let digest = sha256(&roots_bytes);
        let roots = TrustRoots::load(&roots_bytes, &digest).unwrap();
        let roots_path = dir.path().join("trust-roots.json");
        write_private(&roots_path, &roots_bytes);
        let tmp = dir.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        // Private whatever the umask: the read-only verify refuses a temporary
        // directory that other accounts can rename entries in.
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::fs::create_dir(dir.path().join("state")).unwrap();
        Self {
            dir,
            roots,
            roots_path,
            digest_hex: digest.to_hex(),
            alice,
            bob,
            alice_path,
            bob_path,
            tmp,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn state(&self) -> PathBuf {
        self.path("state").join("engine-version.json")
    }

    fn bundle(&self, version: u64, floor: &str, previous: &str) -> PathBuf {
        let two: [&dyn Signer; 2] = [&self.alice, &self.bob];
        let schema = base_schema().unwrap();
        let (envelope, _, _) = sign_platform_bundle(SignPlatformRequest {
            trust_domain: self.roots.trust_domain().clone(),
            version: BundleVersion(version),
            schema: &schema,
            floor_cedar: floor.to_owned(),
            teams: vec![TeamBundleEntry {
                namespace: Namespace::parse("finance").unwrap(),
                cedar: TEAM.to_owned(),
            }],
            previous_floor: Some((previous, &schema)),
            floor_exceptions: Vec::new(),
            inventory: &TeamInventory::default(),
            recorded_corpus: &[],
            roots: &self.roots,
            signers: &two,
            as_of: UnixMillis(NOW_MS),
        })
        .unwrap();
        let path = self.path(&format!("bundle-v{version}.json"));
        write_private(&path, &canonical_bytes_of(&envelope).unwrap());
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with_tmpdir(&self.tmp, args)
    }

    fn run_with_tmpdir(&self, tmpdir: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tatarusctl"))
            .env("TMPDIR", tmpdir)
            .arg("policy")
            .args(args)
            .args([
                "--trust-roots",
                self.roots_path.to_str().unwrap(),
                "--trust-roots-digest",
                &self.digest_hex,
                "--as-of-ms",
                &NOW_MS.to_string(),
            ])
            .output()
            .unwrap()
    }

    fn rollback(
        &self,
        last_good: &Path,
        current: Option<&Path>,
        extra: &[&str],
        out: &Path,
    ) -> Output {
        let mut args = vec![
            "rollback",
            "--last-good",
            last_good.to_str().unwrap(),
            "--signer-key",
            self.alice_path.to_str().unwrap(),
            "--cosigner-key",
            self.bob_path.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ];
        if let Some(current) = current {
            args.extend(["--current", current.to_str().unwrap()]);
        }
        args.extend_from_slice(extra);
        self.run(&args)
    }

    fn verify(&self, bundle: &Path, state: &Path, read_only: bool) -> Output {
        let mut args = vec![
            "verify",
            "--bundle",
            bundle.to_str().unwrap(),
            "--version-state",
            state.to_str().unwrap(),
        ];
        if read_only {
            args.push("--read-only-version-state");
        } else {
            args.push("--advance-version-state");
        }
        self.run(&args)
    }
}

fn assert_success(out: &Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn assert_failure(out: &Output, message: &str) {
    assert!(
        !out.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(out.stdout.is_empty(), "a refusal prints no summary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(message), "stderr: {stderr}");
}

#[test]
fn rollback_needs_exactly_one_of_current_and_no_current() {
    let cli = Cli::new();
    let v4 = cli.bundle(4, "", "");
    let v5 = cli.bundle(5, STRICT_FLOOR, "");
    let out = cli.path("rollback.json");

    let neither = cli.rollback(&v4, None, &[], &out);
    assert_failure(
        &neither,
        "needs exactly one of --current <active bundle> or --no-current",
    );
    let both = cli.rollback(&v4, Some(&v5), &["--no-current"], &out);
    assert_failure(
        &both,
        "needs exactly one of --current <active bundle> or --no-current",
    );
    assert!(!out.exists(), "a refused rollback writes no bundle");
}

#[test]
fn a_rollback_with_current_computes_exceptions_and_the_active_engine_loads_it() {
    let cli = Cli::new();
    let v4 = cli.bundle(4, "", "");
    let v5 = cli.bundle(5, STRICT_FLOOR, "");
    assert_success(&cli.verify(&v5, &cli.state(), false));

    let out = cli.path("rollback.json");
    let rollback = cli.rollback(&v4, Some(&v5), &[], &out);
    let summary = assert_success(&rollback);
    assert_eq!(summary["version"], 6);
    assert_eq!(summary["is_rollback"], true);
    assert_eq!(summary["exceptions_computed"], true);
    assert!(
        rollback.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&rollback.stderr)
    );

    let loaded = assert_success(&cli.verify(&out, &cli.state(), false));
    assert_eq!(loaded["version"], 6);
    assert!(loaded.get("exceptions_computed").is_none());
}

#[test]
fn a_rollback_with_no_current_says_no_exceptions_were_computed() {
    let cli = Cli::new();
    let v4 = cli.bundle(4, "", "");
    let v5 = cli.bundle(5, STRICT_FLOOR, "");
    assert_success(&cli.verify(&v5, &cli.state(), false));

    let out = cli.path("rollback.json");
    let rollback = cli.rollback(&v4, None, &["--no-current", "--version", "6"], &out);
    let summary = assert_success(&rollback);
    assert_eq!(summary["exceptions_computed"], false);
    assert!(
        String::from_utf8_lossy(&rollback.stderr).contains("floor_exceptions were not computed"),
        "{}",
        String::from_utf8_lossy(&rollback.stderr)
    );

    // As acknowledged: the Engine running v5 refuses it, and keeps v5.
    assert_failure(
        &cli.verify(&out, &cli.state(), false),
        "floor monotonicity check against the Engine's active floor failed",
    );
}

#[test]
fn a_read_only_verify_leaves_the_state_directory_as_it_found_it() {
    let cli = Cli::new();
    let v4 = cli.bundle(4, "", "");
    let v5 = cli.bundle(5, STRICT_FLOOR, "");
    assert_success(&cli.verify(&v5, &cli.state(), false));
    assert!(engine_floor_record_path(&cli.state()).unwrap().exists());

    let kept = cli.path("rollback-kept.json");
    let dropped = cli.path("rollback-dropped.json");
    assert_success(&cli.rollback(&v4, Some(&v5), &[], &kept));
    assert_success(&cli.rollback(&v4, None, &["--no-current", "--version", "6"], &dropped));

    let state_dir = cli.path("state");
    let before = listing(&state_dir);
    // Omitting both flags must leave the engine's watermark unchanged.
    let verify_default = cli.run(&[
        "verify",
        "--bundle",
        kept.to_str().unwrap(),
        "--version-state",
        cli.state().to_str().unwrap(),
    ]);
    assert_eq!(assert_success(&verify_default)["version"], 6);
    assert_eq!(listing(&state_dir), before);
    assert_success(&cli.verify(&v5, &cli.state(), true));
    // Checked against the copied floor record: the rollback with exceptions passes,
    // the one without is refused.
    assert_eq!(
        assert_success(&cli.verify(&kept, &cli.state(), true))["version"],
        6
    );
    assert_failure(
        &cli.verify(&dropped, &cli.state(), true),
        "floor monotonicity check against the Engine's active floor failed",
    );
    assert_eq!(listing(&state_dir), before, "the state directory changed");
    assert_eq!(
        listing(&cli.tmp),
        Vec::new(),
        "the private copy was not removed"
    );

    // The durable state did not move: v5 still reloads, and a lower version is refused.
    assert_success(&cli.verify(&v5, &cli.state(), true));
    assert_failure(
        &cli.verify(&v4, &cli.state(), true),
        "anti-rollback check failed",
    );
    assert_eq!(listing(&state_dir), before);
    assert_eq!(listing(&cli.tmp), Vec::new());

    // The private copy lives under the temporary directory, not in the state directory:
    // with no usable temporary directory the check cannot run.
    let no_tmpdir = cli.path("no-such-tmp");
    assert_failure(
        &cli.run_with_tmpdir(
            &no_tmpdir,
            &[
                "verify",
                "--bundle",
                kept.to_str().unwrap(),
                "--version-state",
                cli.state().to_str().unwrap(),
                "--read-only-version-state",
            ],
        ),
        "create private directory for the read-only VersionGuard copy",
    );
    assert_eq!(listing(&state_dir), before);
}

#[test]
fn a_read_only_verify_refuses_a_temporary_directory_other_accounts_can_rename_in() {
    use std::os::unix::fs::PermissionsExt as _;

    let cli = Cli::new();
    let v5 = cli.bundle(5, STRICT_FLOOR, "");
    assert_success(&cli.verify(&v5, &cli.state(), false));
    let state_dir = cli.path("state");
    let before = listing(&state_dir);
    let verify_in = |tmpdir: &Path| {
        cli.run_with_tmpdir(
            tmpdir,
            &[
                "verify",
                "--bundle",
                v5.to_str().unwrap(),
                "--version-state",
                cli.state().to_str().unwrap(),
                "--read-only-version-state",
            ],
        )
    };

    // Anyone may write here, and nothing stops them renaming the private copy.
    let shared = cli.path("shared-tmp");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_failure(
        &verify_in(&shared),
        "lets other accounts rename entries in it",
    );
    assert_eq!(
        listing(&shared),
        Vec::new(),
        "the private copy was left behind"
    );
    assert_eq!(listing(&state_dir), before);

    // Sticky, like /tmp: only the owner of an entry may rename it.
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(assert_success(&verify_in(&shared))["version"], 5);
    assert_eq!(
        listing(&shared),
        Vec::new(),
        "the private copy was not removed"
    );
    assert_eq!(listing(&state_dir), before);
}

#[test]
fn a_read_only_verify_of_a_missing_state_file_fails() {
    let cli = Cli::new();
    let v4 = cli.bundle(4, "", "");
    let missing = cli.path("state").join("typo-version.json");
    assert_failure(
        &cli.verify(&v4, &missing, true),
        "the version guard was not checked",
    );
    assert_eq!(listing(&cli.path("state")), Vec::new());
    assert_eq!(listing(&cli.tmp), Vec::new());
}
