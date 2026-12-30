//! `tatarusctl policy` subcommands: `rollback` (`POL-139`, `MODE-158`, `MODE-170`) and verification, including the isolated floor exercise.

mod publication;

use std::io::Read as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use clap::Subcommand;
use serde::Serialize;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{Signer, sha256};
use tatarus_pap::bundle::{
    CosignRollbackRequest, cosign_rollback_platform_bundle, engine_floor_record_path,
    propose_rollback_platform_bundle, sign_rollback_platform_bundle,
};
use tatarus_pap::{
    EngineBundleLoader, PolicyBundleDocument, PolicyBundleKind, TeamInventory,
    verify_policy_bundle_envelope,
};
use tatarus_policy::BundleVersion;
use tatarus_revocation_state::local_file;
use tatarus_revocation_state::revocation::unix_ms;
use tatarus_trust::{MAX_STATEMENT_BYTES, StatementSigner, TrustRoots, VersionGuard};

use crate::{signing_key, write_new};

const MAX_ROOTS_BYTES: u64 = 1024 * 1024;
const ENVELOPE_LIMITS: Limits = Limits::new(MAX_STATEMENT_BYTES, 64, 1_000_000);

#[derive(Subcommand)]
pub(crate) enum PolicyCommand {
    /// Recheck the commissioned floor against recorded test decisions. Never installs a bundle.
    TestPublication(publication::Options),
    /// Re-sign the last good platform bundle's policy content under a strictly higher version
    /// (`POL-139`, `MODE-158`), with both signers' keys on this host. Two people who each keep
    /// their own key use `rollback-propose` and `rollback-cosign` instead.
    Rollback {
        /// Path to the pinned trust-roots JSON file.
        #[arg(long)]
        trust_roots: PathBuf,
        /// Pinned SHA-256 hex digest (`64` hex chars or `sha256:...`) of `--trust-roots`.
        #[arg(long)]
        trust_roots_digest: String,
        /// Path to the verified last-good DSSE platform policy bundle JSON.
        #[arg(long)]
        last_good: PathBuf,
        /// Path to the currently active (bad) DSSE platform policy bundle JSON. Required unless `--no-current`.
        /// Its version must be exceeded, and every floor rule of it that the last-good content removes or
        /// weakens is listed in the rollback's two-signer `floor_exceptions`. Without those, an Engine
        /// running this bundle refuses the rollback (`FloorMonotonicity`) and keeps the bad bundle.
        #[arg(long)]
        current: Option<PathBuf>,
        /// Sign without `--current`, accepting that the rollback carries no `floor_exceptions`: an Engine
        /// whose active floor is stricter than the last-good floor refuses it. The summary then reports
        /// `"exceptions_computed": false`. Exactly one of `--current` and `--no-current` is required.
        #[arg(long, default_value_t = false)]
        no_current: bool,
        /// Optional explicit target version (must exceed both `--last-good` and `--current`; defaults to `highest + 1`).
        #[arg(long)]
        version: Option<u64>,
        /// Private 0600 32-byte Ed25519 key file of the first `policy_signer`.
        #[arg(long)]
        signer_key: PathBuf,
        /// Private 0600 32-byte Ed25519 key file of the second distinct `policy_signer`.
        #[arg(long)]
        cosigner_key: PathBuf,
        /// Optional explicit evaluation timestamp in Unix milliseconds (defaults to system wall clock).
        #[arg(long)]
        as_of_ms: Option<u64>,
        /// Destination path for the newly signed rollback DSSE envelope (must not already exist).
        #[arg(long)]
        output: PathBuf,
    },
    /// First half of a rollback by two people: build the rollback of `--last-good` over
    /// `--current`, prove it, and sign it with one `policy_signer` key. The output is a proposal
    /// with one signature, which no Engine loads, for the second signer's `rollback-cosign`.
    RollbackPropose {
        /// Path to the pinned trust-roots JSON file.
        #[arg(long)]
        trust_roots: PathBuf,
        /// Pinned SHA-256 hex digest (`64` hex chars or `sha256:...`) of `--trust-roots`.
        #[arg(long)]
        trust_roots_digest: String,
        /// Path to the verified last-good DSSE platform policy bundle JSON.
        #[arg(long)]
        last_good: PathBuf,
        /// Path to the currently active (bad) DSSE platform policy bundle JSON. Required unless `--no-current`.
        #[arg(long)]
        current: Option<PathBuf>,
        /// Propose without `--current`, accepting that the rollback carries no `floor_exceptions`.
        #[arg(long, default_value_t = false)]
        no_current: bool,
        /// Optional explicit target version (defaults to `highest + 1`).
        #[arg(long)]
        version: Option<u64>,
        /// Private 0600 32-byte Ed25519 key file of the proposing `policy_signer`.
        #[arg(long)]
        signer_key: PathBuf,
        /// Optional explicit evaluation timestamp in Unix milliseconds (defaults to system wall clock).
        #[arg(long)]
        as_of_ms: Option<u64>,
        /// Destination path for the proposal (must not already exist).
        #[arg(long)]
        output: PathBuf,
    },
    /// Second half of a rollback by two people: build the rollback again from this signer's
    /// own copies of `--last-good` and `--current`, at one version above the highest of the
    /// two, and add a second `policy_signer` signature only if the result is byte for byte the
    /// proposal. Get the bundles from where the fleet gets them, not from the proposer.
    RollbackCosign {
        /// Path to the pinned trust-roots JSON file.
        #[arg(long)]
        trust_roots: PathBuf,
        /// Pinned SHA-256 hex digest (`64` hex chars or `sha256:...`) of `--trust-roots`.
        #[arg(long)]
        trust_roots_digest: String,
        /// Path to the proposal written by `rollback-propose`.
        #[arg(long)]
        proposal: PathBuf,
        /// Path to this signer's copy of the last-good DSSE platform policy bundle JSON.
        #[arg(long)]
        last_good: PathBuf,
        /// Path to this signer's copy of the currently active (bad) bundle. Required unless
        /// `--no-current`, and must be given exactly when the proposer gave it.
        #[arg(long)]
        current: Option<PathBuf>,
        /// Co-sign a proposal that was made with `--no-current`.
        #[arg(long, default_value_t = false)]
        no_current: bool,
        /// The version to co-sign, when the proposer named one with `--version`. Without it a
        /// proposal at any version but `highest + 1` is refused: agree a higher version with
        /// the proposer out of band, and give it here yourself.
        #[arg(long)]
        version: Option<u64>,
        /// Private 0600 32-byte Ed25519 key file of the second, different `policy_signer`.
        #[arg(long)]
        cosigner_key: PathBuf,
        /// Optional explicit evaluation timestamp in Unix milliseconds (defaults to system wall clock).
        #[arg(long)]
        as_of_ms: Option<u64>,
        /// Destination path for the signed rollback DSSE envelope (must not already exist).
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify a DSSE policy bundle against pinned trust roots and an optional durable `VersionGuard` state file.
    Verify {
        /// Path to the pinned trust-roots JSON file.
        #[arg(long)]
        trust_roots: PathBuf,
        /// Pinned SHA-256 hex digest (`64` hex chars or `sha256:...`) of `--trust-roots`.
        #[arg(long)]
        trust_roots_digest: String,
        /// Path to the DSSE policy bundle JSON to verify.
        #[arg(long)]
        bundle: PathBuf,
        /// Also require this SHA-256 of the canonical signed DSSE envelope.
        #[arg(long)]
        bundle_digest: Option<String>,
        /// Optional `VersionGuard` state file path. Checked against a temporary copy unless
        /// `--advance-version-state` is set (`TG-AUD-055`).
        #[arg(long)]
        version_state: Option<PathBuf>,
        /// Check `--version-state` against a temporary copy, in a private directory outside the
        /// state directory, without changing anything there (`AG-AUD-029`). This is the default.
        /// The state file must exist.
        #[arg(long, default_value_t = false)]
        read_only_version_state: bool,
        /// Advance `--version-state` after a successful verify. Without this flag, verify
        /// does not move the anti-rollback guard.
        #[arg(long, default_value_t = false)]
        advance_version_state: bool,
        /// Optional explicit verification timestamp in Unix milliseconds.
        #[arg(long)]
        as_of_ms: Option<u64>,
    },
}

#[derive(Serialize)]
struct PolicySummary {
    trust_domain: String,
    version: u64,
    is_rollback: bool,
    bundle_kind: &'static str,
    signers: Vec<String>,
    /// `rollback` only: whether `floor_exceptions` were computed against `--current` (`CCA-040`).
    #[serde(skip_serializing_if = "Option::is_none")]
    exceptions_computed: Option<bool>,
    /// `verify` of a platform bundle only: SHA-256 of the Cedar text of its floor, as signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    floor_sha256: Option<String>,
}

// CCA-040: without `--current` the rollback carries no floor exceptions, and an Engine on a
// stricter floor refuses it. Signing that needs an explicit choice.
const CURRENT_OR_NOT: &str = "policy rollback needs exactly one of --current <active bundle> or \
    --no-current: without --current the rollback carries no floor_exceptions, and an Engine \
    whose active floor is stricter than --last-good refuses it";

fn write_rollback(output: &Path, envelope: &Envelope, what: &'static str) -> Result<()> {
    let bytes = canonical_bytes_of(envelope).context("encode DSSE envelope")?;
    write_new(output, &bytes).context(what)
}

/// The summary of a rollback or a proposal on stdout, and the warning that goes with a
/// rollback whose floor exceptions were not computed.
fn report_rollback(
    doc: &PolicyBundleDocument,
    signers: Vec<StatementSigner>,
    exceptions_computed: bool,
) -> Result<()> {
    let summary = PolicySummary {
        trust_domain: doc.trust_domain.as_str().to_owned(),
        version: doc.version,
        is_rollback: doc.is_rollback,
        bundle_kind: "platform",
        signers: signers
            .into_iter()
            .map(|s| s.subject.as_str().to_owned())
            .collect(),
        exceptions_computed: Some(exceptions_computed),
        floor_sha256: None,
    };
    if !exceptions_computed {
        #[expect(
            clippy::print_stderr,
            reason = "operator warning next to the structured JSON summary on stdout"
        )]
        {
            eprintln!(
                "warning: floor_exceptions were not computed against an active platform \
                 floor; an Engine whose active floor is stricter than --last-good will \
                 refuse this rollback"
            );
        }
    }
    #[expect(
        clippy::print_stdout,
        reason = "CLI subcommand writes structured JSON output on stdout"
    )]
    {
        println!("{}", serde_json::to_string(&summary)?);
    }
    Ok(())
}

pub(crate) fn run(cmd: PolicyCommand) -> Result<()> {
    match cmd {
        PolicyCommand::TestPublication(options) => publication::run(options),
        PolicyCommand::Rollback {
            trust_roots,
            trust_roots_digest,
            last_good,
            current,
            no_current,
            version,
            signer_key,
            cosigner_key,
            as_of_ms,
            output,
        } => {
            ensure!(current.is_some() != no_current, CURRENT_OR_NOT);
            ensure!(
                !output.exists(),
                "output path already exists; refusing to overwrite"
            );
            ensure!(
                signer_key != cosigner_key,
                "signer and cosigner key paths must be distinct"
            );

            let roots = load_trust_roots(&trust_roots, &trust_roots_digest)?;
            let last_good_env = read_envelope(&last_good)?;
            let current_env = current.as_deref().map(read_envelope).transpose()?;
            let key_a = signing_key(&signer_key).context("load first policy_signer key")?;
            let key_b = signing_key(&cosigner_key).context("load second policy_signer key")?;
            let signers: [&dyn Signer; 2] = [&key_a, &key_b];
            let as_of = resolve_time(as_of_ms)?;

            let signed = sign_rollback_platform_bundle(
                &last_good_env,
                current_env.as_ref(),
                version.map(BundleVersion),
                &TeamInventory::default(),
                &roots,
                &signers,
                as_of,
            )
            .context("rollback platform policy bundle")?;

            write_rollback(&output, &signed.envelope, "write rollback policy bundle")?;
            report_rollback(
                &signed.document,
                signed.signers,
                signed.floor_exceptions_computed,
            )
        }
        PolicyCommand::RollbackPropose {
            trust_roots,
            trust_roots_digest,
            last_good,
            current,
            no_current,
            version,
            signer_key,
            as_of_ms,
            output,
        } => {
            ensure!(current.is_some() != no_current, CURRENT_OR_NOT);
            ensure!(
                !output.exists(),
                "output path already exists; refusing to overwrite"
            );
            let roots = load_trust_roots(&trust_roots, &trust_roots_digest)?;
            let last_good_env = read_envelope(&last_good)?;
            let current_env = current.as_deref().map(read_envelope).transpose()?;
            let key = signing_key(&signer_key).context("load the proposing policy_signer key")?;
            let proposal = propose_rollback_platform_bundle(
                &last_good_env,
                current_env.as_ref(),
                version.map(BundleVersion),
                &TeamInventory::default(),
                &roots,
                &key,
                resolve_time(as_of_ms)?,
            )
            .context("propose the rollback of the platform policy bundle")?;
            write_rollback(&output, &proposal.envelope, "write rollback proposal")?;
            report_rollback(
                &proposal.document,
                proposal.signers,
                proposal.floor_exceptions_computed,
            )
        }
        PolicyCommand::RollbackCosign {
            trust_roots,
            trust_roots_digest,
            proposal,
            last_good,
            current,
            no_current,
            version,
            cosigner_key,
            as_of_ms,
            output,
        } => {
            ensure!(current.is_some() != no_current, CURRENT_OR_NOT);
            ensure!(
                !output.exists(),
                "output path already exists; refusing to overwrite"
            );
            let roots = load_trust_roots(&trust_roots, &trust_roots_digest)?;
            let proposal_env = read_envelope(&proposal)?;
            let last_good_env = read_envelope(&last_good)?;
            let current_env = current.as_deref().map(read_envelope).transpose()?;
            let key =
                signing_key(&cosigner_key).context("load the co-signing policy_signer key")?;
            let signed = cosign_rollback_platform_bundle(
                &CosignRollbackRequest {
                    proposal: &proposal_env,
                    last_good: &last_good_env,
                    current: current_env.as_ref(),
                    new_version: version.map(BundleVersion),
                    inventory: &TeamInventory::default(),
                },
                &roots,
                &key,
                resolve_time(as_of_ms)?,
            )
            .context("co-sign the rollback of the platform policy bundle")?;
            write_rollback(&output, &signed.envelope, "write rollback policy bundle")?;
            report_rollback(
                &signed.document,
                signed.signers,
                signed.floor_exceptions_computed,
            )
        }
        PolicyCommand::Verify {
            trust_roots,
            trust_roots_digest,
            bundle,
            bundle_digest,
            version_state,
            read_only_version_state,
            advance_version_state,
            as_of_ms,
        } => {
            let roots = load_trust_roots(&trust_roots, &trust_roots_digest)?;
            let env = read_envelope(&bundle)?;
            if let Some(expected) = bundle_digest {
                ensure!(
                    sha256(&canonical_bytes_of(&env)?) == Sha256Digest::from_hex(&expected)?,
                    "the signed bundle differs from the expected publication predecessor"
                );
            }
            let as_of = resolve_time(as_of_ms)?;
            let (doc, verified) = verify_policy_bundle_envelope(&env, &roots, as_of)
                .context("verify policy bundle signature and schema")?;

            // TG-AUD-055: Always validate annotationSemantics, Cedar PolicySchema, and
            // PlatformFloor/TeamPolicy loadability even when `--version-state` is omitted!
            ensure!(
                doc.annotation_semantics == tatarus_policy::ANNOTATION_SEMANTICS,
                "bundle requires annotationSemantics {}; engine implements {}",
                doc.annotation_semantics,
                tatarus_policy::ANNOTATION_SEMANTICS
            );
            let parsed_schema = tatarus_policy::PolicySchema::parse(&doc.policy_schema)
                .context("parse policy_schema in verified bundle")?;
            let bundle_ver = BundleVersion(doc.version);
            match &doc.kind {
                PolicyBundleKind::Platform {
                    floor_cedar, teams, ..
                } => {
                    let floor =
                        tatarus_policy::PlatformFloor::load(&tatarus_policy::BundleSource {
                            annotation_semantics: doc.annotation_semantics,
                            version: bundle_ver,
                            schema: &parsed_schema,
                            policies: floor_cedar,
                        })
                        .context("load platform floor Cedar policies")?;
                    let mut loaded_teams = Vec::with_capacity(teams.len());
                    for entry in teams {
                        let loaded = tatarus_policy::TeamPolicy::load(
                            entry.namespace.clone(),
                            &tatarus_policy::BundleSource {
                                annotation_semantics: doc.annotation_semantics,
                                version: bundle_ver,
                                schema: &parsed_schema,
                                policies: &entry.cedar,
                            },
                        )
                        .with_context(|| {
                            format!("load team Cedar policy for `{}`", entry.namespace)
                        })?;
                        loaded_teams.push(loaded);
                    }
                    let _store = tatarus_policy::PolicyStore::new(
                        doc.trust_domain.clone(),
                        floor,
                        loaded_teams,
                    )
                    .context("assemble PolicyStore")?;
                }
                PolicyBundleKind::Team { namespace, cedar } => {
                    let _team = tatarus_policy::TeamPolicy::load(
                        namespace.clone(),
                        &tatarus_policy::BundleSource {
                            annotation_semantics: doc.annotation_semantics,
                            version: bundle_ver,
                            schema: &parsed_schema,
                            policies: cedar,
                        },
                    )
                    .with_context(|| {
                        format!("load standalone team Cedar policy for `{namespace}`")
                    })?;
                }
            }

            if let Some(state_path) = version_state {
                if advance_version_state && read_only_version_state {
                    bail!(
                        "--advance-version-state and --read-only-version-state cannot be combined"
                    );
                }
                if advance_version_state {
                    check_bundle_against_guard(&doc, &verified, &roots, &env, &state_path, as_of)?;
                } else {
                    check_read_only_copy(&state_path, &doc, &verified, &roots, &env, as_of)?;
                }
            }

            let (kind_label, floor_sha256) = match &doc.kind {
                PolicyBundleKind::Platform { floor_cedar, .. } => {
                    ("platform", Some(sha256(floor_cedar.as_bytes()).to_hex()))
                }
                PolicyBundleKind::Team { .. } => ("team", None),
            };
            let summary = PolicySummary {
                trust_domain: doc.trust_domain.as_str().to_owned(),
                version: doc.version,
                is_rollback: doc.is_rollback,
                bundle_kind: kind_label,
                signers: verified
                    .signers()
                    .iter()
                    .map(|s| s.subject.as_str().to_owned())
                    .collect(),
                exceptions_computed: None,
                floor_sha256,
            };
            #[expect(
                clippy::print_stdout,
                reason = "CLI subcommand writes structured JSON output on stdout"
            )]
            {
                println!("{}", serde_json::to_string(&summary)?);
            }
            Ok(())
        }
    }
}

/// Copies the `VersionGuard` state file at `state_path`, and the Engine floor record beside
/// it when there is one, into a private directory outside the state directory, checks the
/// bundle against the copy, and removes the directory with everything the check created
/// in it (`AG-AUD-029`, `CCA-041`). A state file that is not there is an error: the
/// version guard would not be checked.
///
/// The private directory is made under the temporary directory (`TMPDIR`), which must be
/// one no other account can rename entries in: owned by this account and closed to group
/// and other writes, or sticky like `/tmp`. Otherwise another account could swap the copy
/// for state of its own choosing and decide the check's answer. A process killed during
/// the check leaves its directory, named `tatarusctl-verify-ro-<pid>-<nonce>`, behind; no
/// later run reads it, and it holds only the copied state, which is not secret.
fn check_read_only_copy(
    state_path: &Path,
    doc: &tatarus_pap::PolicyBundleDocument,
    verified: &tatarus_trust::VerifiedStatement,
    roots: &TrustRoots,
    env: &Envelope,
    as_of: UnixMillis,
) -> Result<()> {
    let state_bytes = read_private_copy_source(state_path).with_context(|| {
        format!(
            "--read-only-version-state needs an existing --version-state file; the version \
             guard was not checked ({})",
            state_path.display()
        )
    })?;
    let floor_path =
        engine_floor_record_path(state_path).context("--version-state has no file name")?;
    let floor_bytes = match std::fs::symlink_metadata(&floor_path) {
        Ok(_) => Some(read_private_copy_source(&floor_path).context("read Engine floor record")?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("inspect Engine floor record"),
    };
    let state_name = state_path
        .file_name()
        .context("--version-state has no file name")?;
    let floor_name = floor_path
        .file_name()
        .context("--version-state has no file name")?;

    let nonce = u64::from_be_bytes(
        tatarus_crypto::random::random_array::<8>()
            .context("generate temporary read-only state nonce")?,
    );
    let temporary = std::env::temp_dir();
    let copy_dir = temporary.join(format!(
        "tatarusctl-verify-ro-{}-{nonce:016x}",
        std::process::id()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&copy_dir)
        .context("create private directory for the read-only VersionGuard copy")?;
    if let Err(error) = require_private_copy_dir(&temporary, &copy_dir) {
        // Removing it is best effort: the directory may not be the one made above.
        let _ignored = std::fs::remove_dir(&copy_dir);
        return Err(error);
    }
    let check_res = (|| -> Result<()> {
        let copy_state = copy_dir.join(state_name);
        write_new(&copy_state, &state_bytes)
            .context("create temporary read-only VersionGuard copy")?;
        if let Some(bytes) = &floor_bytes {
            write_new(&copy_dir.join(floor_name), bytes)
                .context("create temporary read-only Engine floor record copy")?;
        }
        check_bundle_against_guard(doc, verified, roots, env, &copy_state, as_of)
    })();
    let cleanup_res = std::fs::remove_dir_all(&copy_dir)
        .context("remove private directory of the read-only VersionGuard copy");
    check_res?;
    cleanup_res
}

/// Checks that no other account can replace `copy_dir`, a directory just made in
/// `temporary`, before anything is copied into it.
fn require_private_copy_dir(temporary: &Path, copy_dir: &Path) -> Result<()> {
    const STICKY: u32 = 0o1000;
    const GROUP_OR_OTHER_WRITE: u32 = 0o022;
    let euid = rustix::process::geteuid().as_raw();
    let parent = std::fs::metadata(temporary)
        .context("inspect the temporary directory for the read-only VersionGuard copy")?;
    ensure!(
        parent.is_dir()
            && (parent.mode() & STICKY != 0
                || (parent.uid() == euid && parent.mode() & GROUP_OR_OTHER_WRITE == 0)),
        "the temporary directory {} lets other accounts rename entries in it; set TMPDIR to a \
         directory owned by this account, or a sticky one like /tmp, for the read-only \
         VersionGuard copy",
        temporary.display()
    );
    let made = std::fs::symlink_metadata(copy_dir)
        .context("inspect private directory for the read-only VersionGuard copy")?;
    ensure!(
        made.is_dir() && made.uid() == euid && made.mode() & 0o077 == 0,
        "the private directory for the read-only VersionGuard copy is not private to this \
         account ({})",
        copy_dir.display()
    );
    Ok(())
}

fn read_private_copy_source(path: &Path) -> Result<Vec<u8>> {
    let limit = u64::try_from(MAX_STATEMENT_BYTES).unwrap_or(u64::MAX);
    let file = local_file::open_trusted_read(path)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= limit,
        "file exceeds {MAX_STATEMENT_BYTES} bytes"
    );
    Ok(bytes)
}

fn check_bundle_against_guard(
    doc: &tatarus_pap::PolicyBundleDocument,
    verified: &tatarus_trust::VerifiedStatement,
    roots: &TrustRoots,
    env: &Envelope,
    state_path: &Path,
    as_of: UnixMillis,
) -> Result<()> {
    match &doc.kind {
        PolicyBundleKind::Platform { .. } => {
            let mut loader =
                EngineBundleLoader::open(roots.trust_domain().clone(), roots.clone(), state_path)
                    .context("open VersionGuard state and Engine floor record")?;
            let _loaded_ver = loader
                .apply_envelope(env, as_of)
                .context("load bundle into EngineBundleLoader")?;
        }
        PolicyBundleKind::Team { namespace, .. } => {
            let guard = VersionGuard::open(state_path).context("open VersionGuard state")?;
            let scope = tatarus_pap::bundle::team_version_scope(namespace);
            let digest = verified.payload_digest();
            let _accepted = guard
                .accept(
                    tatarus_pap::POLICY_VERSION_KIND,
                    &scope,
                    doc.version,
                    &digest,
                )
                .context("check standalone team bundle VersionGuard anti-rollback")?;
        }
    }
    Ok(())
}

fn load_trust_roots(path: &Path, raw_digest: &str) -> Result<TrustRoots> {
    let expected = if raw_digest.starts_with("sha256:") {
        Sha256Digest::from_prefixed(raw_digest).context("parse --trust-roots-digest")?
    } else {
        Sha256Digest::from_hex(raw_digest).context("parse --trust-roots-digest")?
    };
    let file = local_file::open_trusted_read(path).context("open trust-roots file")?;
    let mut bytes = Vec::new();
    file.take(MAX_ROOTS_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_ROOTS_BYTES,
        "trust-roots file exceeds 1 MiB"
    );
    Ok(TrustRoots::load(&bytes, &expected)?)
}

fn read_envelope(path: &Path) -> Result<Envelope> {
    let file = local_file::open_trusted_read(path).context("open bundle envelope")?;
    let max_u64 = u64::try_from(MAX_STATEMENT_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_STATEMENT_BYTES,
        "bundle envelope exceeds maximum statement size"
    );
    parse_as(&bytes, &ENVELOPE_LIMITS).context("parse strict DSSE envelope JSON")
}

fn resolve_time(as_of_ms: Option<u64>) -> Result<UnixMillis> {
    let millis = match as_of_ms {
        Some(ms) => ms,
        None => unix_ms()?,
    };
    let signed = i64::try_from(millis).context("timestamp overflows i64")?;
    Ok(UnixMillis(signed))
}
