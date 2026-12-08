//! `tatarusctl policy` subcommands: `rollback` (`POL-139`, `MODE-158`, `MODE-170`) and `verify`.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use clap::Subcommand;
use serde::Serialize;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_pap::{
    EngineBundleLoader, PolicyBundleKind, rollback_platform_bundle, verify_policy_bundle_envelope,
};
use tatarus_policy::BundleVersion;
use tatarus_revocation_state::local_file;
use tatarus_revocation_state::revocation::unix_ms;
use tatarus_trust::{MAX_STATEMENT_BYTES, TrustRoots, VersionGuard};

use crate::{signing_key, write_new};

const MAX_ROOTS_BYTES: u64 = 1024 * 1024;
const ENVELOPE_LIMITS: Limits = Limits::new(MAX_STATEMENT_BYTES, 64, 1_000_000);

#[derive(Subcommand)]
pub(crate) enum PolicyCommand {
    /// Re-sign the last good platform bundle's policy content under a strictly higher version (`POL-139`, `MODE-158`).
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
        /// Optional path to the currently active (bad) DSSE platform policy bundle JSON whose version must be exceeded.
        #[arg(long)]
        current: Option<PathBuf>,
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
        /// Optional `VersionGuard` state file path to check (and by default advance) monotonic bundle state (`POL-140`).
        #[arg(long)]
        version_state: Option<PathBuf>,
        /// Check `--version-state` against a temporary copy without mutating the durable state file (`AG-AUD-029`).
        #[arg(long, default_value_t = false)]
        read_only_version_state: bool,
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
}

pub(crate) fn run(cmd: PolicyCommand) -> Result<()> {
    match cmd {
        PolicyCommand::Rollback {
            trust_roots,
            trust_roots_digest,
            last_good,
            current,
            version,
            signer_key,
            cosigner_key,
            as_of_ms,
            output,
        } => {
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

            let (envelope, doc, verified_signers) = rollback_platform_bundle(
                &last_good_env,
                current_env.as_ref(),
                version.map(BundleVersion),
                &roots,
                &signers,
                as_of,
            )
            .context("rollback platform policy bundle")?;

            let out_bytes = canonical_bytes_of(&envelope).context("encode DSSE envelope")?;
            write_new(&output, &out_bytes).context("write rollback policy bundle")?;

            let summary = PolicySummary {
                trust_domain: doc.trust_domain.as_str().to_owned(),
                version: doc.version,
                is_rollback: doc.is_rollback,
                bundle_kind: "platform",
                signers: verified_signers
                    .into_iter()
                    .map(|s| s.subject.as_str().to_owned())
                    .collect(),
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
        PolicyCommand::Verify {
            trust_roots,
            trust_roots_digest,
            bundle,
            version_state,
            read_only_version_state,
            as_of_ms,
        } => {
            let roots = load_trust_roots(&trust_roots, &trust_roots_digest)?;
            let env = read_envelope(&bundle)?;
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
                if read_only_version_state {
                    use std::os::unix::fs::DirBuilderExt as _;

                    let nonce = u64::from_be_bytes(
                        tatarus_crypto::random::random_array::<8>()
                            .context("generate temporary read-only state nonce")?,
                    );
                    let temp_dir = std::env::temp_dir().join(format!(
                        "tatarusctl-verify-ro-{}-{nonce:016x}",
                        std::process::id()
                    ));
                    std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&temp_dir)
                        .context("create private temporary directory for read-only VersionGuard")?;
                    let temp_state = temp_dir.join("version-state.json");
                    let check_res = (|| -> Result<()> {
                        if state_path.exists() {
                            let file = local_file::open_trusted_read(&state_path)
                                .context("open existing VersionGuard state")?;
                            let mut state_bytes = Vec::new();
                            file.take(MAX_ROOTS_BYTES.saturating_add(1))
                                .read_to_end(&mut state_bytes)?;
                            ensure!(
                                u64::try_from(state_bytes.len()).unwrap_or(u64::MAX)
                                    <= MAX_ROOTS_BYTES,
                                "VersionGuard state exceeds maximum allowed size"
                            );
                            write_new(&temp_state, &state_bytes)
                                .context("copy existing VersionGuard state to scratch file")?;
                        }
                        let guard = VersionGuard::open(&temp_state)
                            .context("open read-only VersionGuard copy")?;
                        check_bundle_against_guard(&doc, &verified, &roots, &env, guard, as_of)
                    })();
                    let cleanup_res = std::fs::remove_dir_all(&temp_dir)
                        .context("remove temporary read-only VersionGuard directory");
                    check_res?;
                    cleanup_res?;
                } else {
                    let guard =
                        VersionGuard::open(&state_path).context("open VersionGuard state")?;
                    check_bundle_against_guard(&doc, &verified, &roots, &env, guard, as_of)?;
                }
            }

            let kind_label = match doc.kind {
                PolicyBundleKind::Platform { .. } => "platform",
                PolicyBundleKind::Team { .. } => "team",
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

fn check_bundle_against_guard(
    doc: &tatarus_pap::PolicyBundleDocument,
    verified: &tatarus_trust::VerifiedStatement,
    roots: &TrustRoots,
    env: &Envelope,
    guard: VersionGuard,
    as_of: UnixMillis,
) -> Result<()> {
    match &doc.kind {
        PolicyBundleKind::Platform { .. } => {
            let mut loader =
                EngineBundleLoader::new(roots.trust_domain().clone(), roots.clone(), guard);
            let _loaded_ver = loader
                .apply_envelope(env, as_of)
                .context("load bundle into EngineBundleLoader")?;
        }
        PolicyBundleKind::Team { namespace, .. } => {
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
