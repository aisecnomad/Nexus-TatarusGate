//! Deployment-owned inputs. Remote requests can neither enrol a node nor select custody.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use tatarus_audit_ledger::chain::journal::{DurableAuditLedger, JournalConfig, JournalHead};
use tatarus_audit_ledger::{NodeInstanceId, ReplicaLimits};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, KeyCustody, Namespace, Sha256Digest, SpiffeId, SystemClock, UnixMillis};
use tatarus_crypto::{KeyManager, RootKeyClass, Secret, SignatureAlgorithm, sha256};
use tatarus_keymanager_pkcs11::Pkcs11CheckpointKey;
use tatarus_net::{IdentityPaths, IdentitySource};
use tatarus_trust::{NodeChain, TrustRoots, WorkingKeyClass, verify_node_chain};

use super::directories::{Access, Directory};
use crate::files::{read_private, read_seed};

const LIMITS: Limits = Limits::new(4 * 1024 * 1024, 24, 65_536);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct File {
    schema: String,
    pub(super) socket: PathBuf,
    pub(super) processor_uid: u32,
    identity: SpiffeId,
    partition: Namespace,
    data_dir: PathBuf,
    head_dir: PathBuf,
    sealing_key: PathBuf,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    pub(super) minimum_head: Option<JournalHead>,
    pub(super) max_journal_bytes: u64,
    memory_budget_bytes: u64,
    max_receipts: usize,
    max_checkpoints: usize,
    members: Vec<NodeInstanceId>,
    #[serde(default)]
    enrolments: Vec<Enrolment>,
    #[serde(default)]
    checkpoint_key: Option<HardwareKey>,
    #[serde(default)]
    workload_identity: Option<PemIdentity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrolment {
    stream: NodeInstanceId,
    chain: NodeChain,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HardwareKey {
    module: PathBuf,
    token_label: String,
    pin_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PemIdentity {
    certificate_chain: PathBuf,
    private_key: PathBuf,
    trust_bundle: PathBuf,
    #[serde(default)]
    trust_bundle_sha256: Option<Sha256Digest>,
}

struct Anchor {
    der: rustls::pki_types::CertificateDer<'static>,
    not_before: UnixMillis,
    not_after: UnixMillis,
}

#[derive(Clone, Copy)]
struct VerifiedChainCache {
    leaf_thumbprint: Sha256Digest,
    chain_digest: Sha256Digest,
    valid_from: UnixMillis,
    valid_until: UnixMillis,
}

/// Read a public certificate chain or trust bundle PEM file, permitting symlinked
/// Kubernetes Secret projections while verifying the opened target is a regular
/// file owned by root or the receiver without group/other write permissions.
fn read_identity_pem(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;

    let file = std::fs::File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    let meta = file.metadata()?;
    let uid = rustix::process::geteuid().as_raw();
    ensure!(
        meta.is_file() && (meta.uid() == 0 || meta.uid() == uid) && meta.mode() & 0o022 == 0,
        "audit identity PEM target must be a regular root/receiver-owned file protected from group/other writes"
    );
    let expected = usize::try_from(meta.len())?;
    ensure!(
        expected > 0 && expected <= max_bytes,
        "audit identity PEM is empty or exceeds its size limit"
    );
    let mut bytes = Vec::with_capacity(expected);
    file.take(u64::try_from(expected)?.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() == expected,
        "audit identity PEM changed while being read"
    );
    Ok(bytes)
}

/// A file-backed key holder whose current certificate is separately checked
/// against deployment-pinned CA bytes. IdentitySource alone does not verify
/// the issuer of its own configured certificate.
pub(super) struct LiveIdentity {
    source: Arc<IdentitySource>,
    expected: SpiffeId,
    certificate_chain: PathBuf,
    trust_bundle: PathBuf,
    bundle_pin: Sha256Digest,
    anchors: Vec<Anchor>,
    verified_cache: std::sync::Mutex<Option<VerifiedChainCache>>,
}

fn pem_certificates(
    bytes: &[u8],
    max: usize,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let mut rest = bytes.trim_ascii();
    let mut certificates = Vec::new();
    while !rest.is_empty() {
        ensure!(
            certificates.len() < max && rest.starts_with(b"-----BEGIN CERTIFICATE-----"),
            "audit certificate PEM is malformed or oversized"
        );
        let (tail, pem) = x509_parser::pem::parse_x509_pem(rest)
            .map_err(|_| anyhow::anyhow!("audit certificate PEM is malformed"))?;
        ensure!(
            pem.label == "CERTIFICATE",
            "audit PEM contains a non-certificate item"
        );
        certificates.push(pem.contents.into());
        rest = tail.trim_ascii();
    }
    ensure!(!certificates.is_empty(), "audit certificate PEM is empty");
    Ok(certificates)
}

impl LiveIdentity {
    fn load(pem: &PemIdentity, expected: &SpiffeId, clock: Arc<dyn Clock>) -> Result<Arc<Self>> {
        use x509_parser::extensions::GeneralName;
        use x509_parser::prelude::{FromDer as _, X509Certificate};
        let bundle_pin = pem
            .trust_bundle_sha256
            .context("live audit identity requires trust_bundle_sha256")?;
        let bundle = read_identity_pem(&pem.trust_bundle, 1024 * 1024)?;
        ensure!(
            sha256(&bundle) == bundle_pin,
            "audit SVID trust bundle differs from its configured digest"
        );
        let mut anchors = Vec::new();
        for der in pem_certificates(&bundle, tatarus_net::identity::MAX_BUNDLE_CERTIFICATES)? {
            let (rest, certificate) = X509Certificate::from_der(der.as_ref())
                .map_err(|_| anyhow::anyhow!("audit trust anchor is malformed"))?;
            ensure!(rest.is_empty(), "audit trust anchor has trailing bytes");
            let san = certificate.subject_alternative_name().map_err(|_| {
                anyhow::anyhow!(
                    "audit trust anchor has ambiguous or malformed subject alternative names"
                )
            })?;
            let uris: Vec<_> = san
                .as_ref()
                .map(|extension| {
                    extension
                        .value
                        .general_names
                        .iter()
                        .filter_map(|name| match name {
                            GeneralName::URI(uri) => Some(*uri),
                            GeneralName::OtherName(..)
                            | GeneralName::RFC822Name(_)
                            | GeneralName::DNSName(_)
                            | GeneralName::X400Address(_)
                            | GeneralName::DirectoryName(_)
                            | GeneralName::EDIPartyName(_)
                            | GeneralName::IPAddress(_)
                            | GeneralName::RegisteredID(_)
                            | GeneralName::Invalid(..) => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            // This receiver has no federation use case. Unlabelled anchors
            // are explicit own-domain pins; a SPIFFE label must be one exact
            // canonical trust-domain URI and must not carry another domain.
            if uris.iter().any(|uri| {
                uri.as_bytes()
                    .get(..6)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"spiffe"))
            }) {
                let [uri] = uris.as_slice() else {
                    anyhow::bail!("audit trust anchor has ambiguous SPIFFE URI labels");
                };
                let raw_domain = uri
                    .strip_prefix("spiffe://")
                    .context("audit trust anchor has a malformed SPIFFE URI label")?;
                let domain = tatarus_core::TrustDomain::parse(raw_domain).context(
                    "audit trust anchor SPIFFE label must contain only a canonical trust domain",
                )?;
                ensure!(
                    domain.as_str() == expected.trust_domain(),
                    "audit trust anchor names a foreign SPIFFE trust domain"
                );
            }
            let not_before = UnixMillis(
                certificate
                    .validity()
                    .not_before
                    .timestamp()
                    .checked_mul(1000)
                    .context("audit anchor time overflow")?,
            );
            let not_after = UnixMillis(
                certificate
                    .validity()
                    .not_after
                    .timestamp()
                    .checked_mul(1000)
                    .context("audit anchor time overflow")?,
            );
            anchors.push(Anchor {
                der,
                not_before,
                not_after,
            });
        }
        let source = IdentitySource::from_files_pinned(
            IdentityPaths {
                certificate_chain: pem.certificate_chain.clone(),
                private_key: pem.private_key.clone(),
                trust_bundle: pem.trust_bundle.clone(),
            },
            clock.clone(),
        )?;
        let identity = Arc::new(Self {
            source,
            expected: expected.clone(),
            certificate_chain: pem.certificate_chain.clone(),
            trust_bundle: pem.trust_bundle.clone(),
            bundle_pin,
            anchors,
            verified_cache: std::sync::Mutex::new(None),
        });
        identity.check_at(clock.now())?;
        Ok(identity)
    }

    pub(super) fn source(&self) -> &Arc<IdentitySource> {
        &self.source
    }

    pub(super) fn valid_at(&self, now: UnixMillis) -> bool {
        self.check_at(now).is_ok()
    }

    fn check_at(&self, now: UnixMillis) -> Result<()> {
        use rustls::pki_types::UnixTime;
        let current = self.source.current();
        ensure!(
            current.spiffe_id() == &self.expected
                && current.not_before() <= now
                && now < current.not_after(),
            "audit workload identity is not currently valid for the configured caller"
        );
        // The independently pinned bundle authorizes issuers. The reloader's
        // own mutable bundle is never treated as a new authority implicitly.
        let bundle = read_identity_pem(&self.trust_bundle, 1024 * 1024)?;
        ensure!(
            sha256(&bundle) == self.bundle_pin,
            "audit SVID trust bundle changed without a reviewed pin update"
        );
        let bytes = read_identity_pem(&self.certificate_chain, 1024 * 1024)?;
        let chain_digest = sha256(&bytes);
        let leaf_thumbprint = *current.certificate_thumbprint();
        if let Ok(guard) = self.verified_cache.lock()
            && let Some(cached) = *guard
            && cached.leaf_thumbprint == leaf_thumbprint
            && cached.chain_digest == chain_digest
            && cached.valid_from <= now
            && now < cached.valid_until
        {
            return Ok(());
        }
        let chain = pem_certificates(&bytes, tatarus_net::identity::MAX_CHAIN_CERTIFICATES)?;
        let (leaf, intermediates) = chain.split_first().context("audit SVID chain is empty")?;
        ensure!(
            sha256(leaf.as_ref()) == leaf_thumbprint,
            "audit PEM chain differs from the installed key-holding generation"
        );
        let mut roots = rustls::RootCertStore::empty();
        let mut earliest_anchor_expiry = current.not_after();
        let mut latest_anchor_start = current.not_before();
        for anchor in &self.anchors {
            if anchor.not_before <= now && now < anchor.not_after {
                roots
                    .add(anchor.der.clone())
                    .context("audit trust anchor is unusable")?;
                earliest_anchor_expiry = earliest_anchor_expiry.min(anchor.not_after);
                latest_anchor_start = latest_anchor_start.max(anchor.not_before);
            }
        }
        ensure!(
            !roots.is_empty(),
            "audit SVID has no currently valid pinned trust anchor"
        );
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .context("audit SVID verifier cannot be built")?;
        let seconds =
            u64::try_from(now.as_secs()).context("audit SVID clock predates the epoch")?;
        verifier
            .verify_client_cert(
                leaf,
                intermediates,
                UnixTime::since_unix_epoch(std::time::Duration::from_secs(seconds)),
            )
            .context("audit SVID is not issued by the pinned trust bundle")?;
        if let Ok(mut guard) = self.verified_cache.lock() {
            *guard = Some(VerifiedChainCache {
                leaf_thumbprint,
                chain_digest,
                valid_from: latest_anchor_start,
                valid_until: earliest_anchor_expiry,
            });
        }
        Ok(())
    }
}

pub(super) struct Loaded {
    pub(super) file: File,
    pub(super) members: BTreeSet<NodeInstanceId>,
    pub(super) manager: Option<Pkcs11CheckpointKey>,
    pub(super) identity: Option<Arc<LiveIdentity>>,
    pub(super) directories: Arc<Directories>,
    roots: TrustRoots,
    key: Secret<32>,
    limits: ReplicaLimits,
}

pub(super) struct Directories(Vec<Directory>);

impl Directories {
    pub(super) fn check(&self) -> Result<()> {
        for directory in &self.0 {
            directory.check()?;
        }
        Ok(())
    }
}

fn absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|part| !matches!(part, Component::ParentDir | Component::CurDir))
        && !path.as_os_str().as_encoded_bytes().contains(&0)
}

fn validate_enrolments(
    enrolments: &[Enrolment],
    members: &BTreeSet<NodeInstanceId>,
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<()> {
    let mut current = BTreeSet::new();
    for entry in enrolments {
        ensure!(
            members.contains(&entry.stream) && current.insert(entry.stream.clone()),
            "current audit enrolments must name distinct roster members"
        );
        let key = verify_node_chain(&entry.chain, roots, now)?;
        ensure!(
            key.class() == WorkingKeyClass::NodeAudit
                && key.public_key().algorithm() == SignatureAlgorithm::Ed25519,
            "audit enrolment requires an Ed25519 NodeAudit key"
        );
        ensure!(
            key.subject() == &entry.stream.node_id
                && key.pod_uid() == entry.stream.pod_uid.as_ref(),
            "audit enrolment does not name its configured stream"
        );
    }
    Ok(())
}

impl Loaded {
    pub(super) fn load(path: &Path, live: bool) -> Result<Self> {
        Self::load_at(path, live, SystemClock.now())
    }

    /// Reload and validate only updated `enrolments` from `path` against the
    /// receiver's immutable startup `identity`, `partition`, `members`, and `roots`
    /// (invoked on `SIGHUP`).
    pub(super) fn reload_enrolments(&self, path: &Path, now: UnixMillis) -> Result<Vec<NodeChain>> {
        self.directories.check()?;
        ensure!(
            absolute(path),
            "audit configuration requires an absolute path"
        );
        let reloaded: File = parse_as(&read_private(path, 4 * 1024 * 1024)?, &LIMITS)?;
        ensure!(
            reloaded.schema == "tatarusgate/audit-receiver/v1"
                && reloaded.identity == self.file.identity
                && reloaded.partition == self.file.partition
                && reloaded.trust_roots_sha256 == self.file.trust_roots_sha256
                && reloaded.enrolments.len() <= self.members.len(),
            "SIGHUP reload cannot change receiver identity, partition, or trust roots"
        );
        let reloaded_members: BTreeSet<_> = reloaded.members.iter().cloned().collect();
        ensure!(
            reloaded_members == self.members && reloaded_members.len() == reloaded.members.len(),
            "SIGHUP reload cannot alter the partition member roster"
        );
        validate_enrolments(&reloaded.enrolments, &self.members, &self.roots, now)?;
        Ok(reloaded
            .enrolments
            .into_iter()
            .map(|entry| entry.chain)
            .collect())
    }

    pub(super) fn load_at(path: &Path, live: bool, now: UnixMillis) -> Result<Self> {
        ensure!(
            absolute(path),
            "audit configuration requires an absolute path"
        );
        let file: File = parse_as(&read_private(path, 4 * 1024 * 1024)?, &LIMITS)?;
        ensure!(
            file.schema == "tatarusgate/audit-receiver/v1",
            "unsupported audit receiver schema"
        );
        let uid = rustix::process::geteuid().as_raw();
        ensure!(
            uid != 0 && uid != 65_534,
            "audit receiver requires a dedicated non-root UID"
        );
        ensure!(
            file.processor_uid != 0 && file.processor_uid != 65_534 && file.processor_uid != uid,
            "processor and audit receiver require distinct dedicated UIDs"
        );
        ensure!(
            !file.members.is_empty()
                && file.members.len() <= 64
                && file.enrolments.len() <= file.members.len(),
            "audit roster requires 1..64 distinct streams"
        );
        ensure!(
            (256 * 1024 * 1024..=1024 * 1024 * 1024).contains(&file.max_journal_bytes),
            "audit journal byte budget must be between 256 MiB and 1 GiB"
        );
        ensure!(
            file.max_receipts > 0
                && file.max_receipts <= 100_000
                && file.max_checkpoints > 0
                && file.max_checkpoints <= 100_000,
            "audit per-stream record ceilings must be between 1 and 100,000"
        );
        // The journal is not an RSS limit: the ledger also retains decoded
        // receipts, Merkle leaves, checkpoint metadata and enrolment indexes.
        // Reserve a conservative encoded-data multiplier plus per-record index
        // space. Deployments must provision this budget in addition to runtime
        // headroom; capacity planning is explicit, never inferred from disk size.
        let indexed = u64::try_from(
            file.max_receipts
                .checked_add(file.max_checkpoints)
                .context("audit record count overflow")?,
        )?
        .checked_mul(u64::try_from(file.members.len())?)
        .and_then(|n| n.checked_mul(1024))
        .context("audit index budget overflow")?;
        let required = file
            .max_journal_bytes
            .checked_mul(8)
            .and_then(|n| n.checked_add(indexed))
            .context("audit memory budget overflow")?;
        ensure!(
            file.memory_budget_bytes >= required
                && file.memory_budget_bytes <= 8 * 1024 * 1024 * 1024,
            "audit memory budget must reserve encoded-data and index capacity within 8 GiB"
        );
        for path in [
            &file.socket,
            &file.data_dir,
            &file.head_dir,
            &file.sealing_key,
            &file.trust_roots,
        ] {
            ensure!(
                absolute(path),
                "audit input and state paths must be absolute without traversal"
            );
        }
        if let Some(hardware) = &file.checkpoint_key {
            ensure!(
                absolute(&hardware.module) && absolute(&hardware.pin_file),
                "hardware paths must be absolute without traversal"
            );
        }
        let data_dir = Directory::open(&file.data_dir, Access::Private)?;
        let head_dir = Directory::open(&file.head_dir, Access::Private)?;
        data_dir.ensure_disjoint(&head_dir)?;
        // Enforce the declared input ceiling through the held directory fd before
        // journal replay allocates decoded state, including offline export and a
        // reduced capacity plan.
        if let Some(stat) = data_dir.stat_optional_entry("audit.log")? {
            let is_regular = rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::RegularFile;
            let len = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
            ensure!(
                is_regular
                    && stat.st_uid == uid
                    && stat.st_nlink == 1
                    && stat.st_mode & 0o077 == 0
                    && len <= file.max_journal_bytes,
                "audit journal file is unsafe or exceeds its configured byte ceiling"
            );
        }
        let mut directories = vec![data_dir, head_dir];
        let parent = file.socket.parent().context("audit socket has no parent")?;
        directories.push(Directory::open(parent, Access::Socket)?);
        let directories = Arc::new(Directories(directories));
        let roots = TrustRoots::load(
            &read_private(&file.trust_roots, 1024 * 1024)?,
            &file.trust_roots_sha256,
        )?;
        ensure!(
            roots.custody() == KeyCustody::Hardware,
            "audit receiver requires hardware-custody trust roots"
        );
        ensure!(
            file.identity.trust_domain() == roots.trust_domain().as_str(),
            "audit identity is outside the pinned trust domain"
        );
        // The exact-width reader also refuses hard links and wipes its buffer.
        let raw = read_seed(&file.sealing_key)?;
        let key = Secret::<32>::from_slice(raw.as_slice())
            .context("audit sealing key must be exactly 32 bytes")?;
        let members: BTreeSet<_> = file.members.iter().cloned().collect();
        ensure!(
            members.len() == file.members.len(),
            "audit roster repeats a stream"
        );
        ensure!(
            members
                .iter()
                .all(|stream| stream.node_id.trust_domain() == roots.trust_domain().as_str()),
            "audit roster contains another trust domain"
        );
        let identity = if live {
            let pem = file
                .workload_identity
                .as_ref()
                .context("live audit receiver requires its authenticated workload identity")?;
            ensure!(
                absolute(&pem.certificate_chain)
                    && absolute(&pem.private_key)
                    && absolute(&pem.trust_bundle),
                "workload identity paths must be absolute without traversal"
            );
            Some(LiveIdentity::load(
                pem,
                &file.identity,
                Arc::new(SystemClock),
            )?)
        } else {
            None
        };
        let manager = if live {
            validate_enrolments(&file.enrolments, &members, &roots, now)?;
            let hardware = file
                .checkpoint_key
                .as_ref()
                .context("live audit receiver requires hardware custody")?;
            let manager = Pkcs11CheckpointKey::open(
                &hardware.module,
                &hardware.token_label,
                &hardware.pin_file,
                file.identity.clone(),
            )?;
            let public = manager.root_public_key(RootKeyClass::LedgerCheckpoint)?;
            ensure!(
                roots
                    .roots_for(RootKeyClass::LedgerCheckpoint, now)
                    .any(|root| root.key == public),
                "hardware checkpoint key is absent from the active pinned roots"
            );
            Some(manager)
        } else {
            // Offline recovery re-verifies the journal's original admissions and
            // countersignatures at their recorded instants. It must not require a
            // currently live pod certificate or access to a retired HSM key.
            None
        };
        let limits = ReplicaLimits::new(file.max_receipts, file.max_checkpoints, 3, 65_536)?;
        directories.check()?;
        Ok(Self {
            file,
            members,
            manager,
            identity,
            directories,
            roots,
            key,
            limits,
        })
    }

    pub(super) fn journal_config(&self) -> JournalConfig<'_> {
        JournalConfig {
            data_dir: &self.file.data_dir,
            head_dir: &self.file.head_dir,
            identity: self.file.identity.clone(),
            partition: self.file.partition.clone(),
            key: &self.key,
            roots: &self.roots,
            members: &self.members,
            limits: self.limits,
        }
    }

    pub(super) fn register(
        &self,
        journal: &mut DurableAuditLedger<'_>,
        clock: &dyn Clock,
    ) -> Result<()> {
        let chains: Vec<_> = self
            .file
            .enrolments
            .iter()
            .map(|entry| entry.chain.clone())
            .collect();
        self.register_chains(journal, &chains, clock.now())
    }

    pub(super) fn register_chains(
        &self,
        journal: &mut DurableAuditLedger<'_>,
        chains: &[NodeChain],
        now: UnixMillis,
    ) -> Result<()> {
        self.directories.check()?;
        ensure!(
            journal.head()?.bytes <= self.file.max_journal_bytes,
            "audit journal exceeds its configured byte budget"
        );
        for chain in chains {
            self.directories.check()?;
            // An identical active chain is a no-op write. Reserving another
            // frame for it would refuse restart or SIGHUP reload while pending retries still fit.
            let writes = !journal.records_active_chain(chain)?;
            let frames = super::pending_checkpoint_count(journal, &self.members)?
                .checked_add(usize::from(writes))
                .context("audit enrolment frame count overflow")?;
            super::ensure_journal_frame_capacity(journal, self.file.max_journal_bytes, frames)
                .context(
                    "audit enrolment lacks journal capacity including pending retry headroom",
                )?;
            journal.register_node_chain(chain.clone(), now)?;
        }
        self.directories.check()?;
        ensure!(
            journal.head()?.bytes <= self.file.max_journal_bytes,
            "audit enrolment exceeds journal budget"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::fs::{self, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::time::Duration;

    use tatarus_canon::canonical_bytes_of;
    use tatarus_core::{ManualClock, TrustDomain};
    use tatarus_devpki::{DevCa, IssuedIdentity};
    use tempfile::TempDir;

    use super::*;

    struct Files {
        directory: TempDir,
        ca: DevCa,
        expected: SpiffeId,
        clock: Arc<ManualClock>,
        pem: PemIdentity,
    }

    fn private_directory() -> TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    impl Files {
        fn new() -> Self {
            let directory = private_directory();
            let domain = TrustDomain::parse("receiver.test").unwrap();
            let ca = DevCa::generate(&domain).unwrap();
            let expected =
                SpiffeId::parse("spiffe://receiver.test/ns/security/sa/audit-ledger").unwrap();
            let clock = Arc::new(ManualClock::new(UnixMillis(1_800_000_000_000)));
            let pem = PemIdentity {
                certificate_chain: directory.path().join("identity.crt"),
                private_key: directory.path().join("identity.key"),
                trust_bundle: directory.path().join("bundle.pem"),
                trust_bundle_sha256: Some(sha256(ca.bundle_pem().as_bytes())),
            };
            write_private(&pem.trust_bundle, ca.bundle_pem().as_bytes());
            let files = Self {
                directory,
                ca,
                expected,
                clock,
                pem,
            };
            files.replace(
                &files
                    .ca
                    .issue_workload(
                        &files.expected,
                        None,
                        Duration::from_secs(600),
                        files.clock.now(),
                    )
                    .unwrap(),
            );
            files
        }

        fn replace(&self, identity: &IssuedIdentity) {
            write_private(
                &self.pem.certificate_chain,
                identity.cert_chain_pem().as_bytes(),
            );
            write_private(&self.pem.private_key, identity.private_key_pem().as_bytes());
        }

        fn load(&self) -> Result<Arc<LiveIdentity>> {
            LiveIdentity::load(&self.pem, &self.expected, self.clock.clone())
        }
    }

    #[test]
    fn a_matching_name_and_key_from_an_untrusted_issuer_never_authenticates_the_receiver() {
        let files = Files::new();
        let rogue = DevCa::generate(&TrustDomain::parse("receiver.test").unwrap()).unwrap();
        files.replace(
            &rogue
                .issue_workload(
                    &files.expected,
                    None,
                    Duration::from_secs(600),
                    files.clock.now(),
                )
                .unwrap(),
        );
        // The file-backed source itself accepts this matching leaf and key;
        // independent issuer authentication must be what rejects it.
        let source = IdentitySource::from_files_pinned(
            IdentityPaths {
                certificate_chain: files.pem.certificate_chain.clone(),
                private_key: files.pem.private_key.clone(),
                trust_bundle: files.pem.trust_bundle.clone(),
            },
            files.clock.clone(),
        )
        .unwrap();
        assert_eq!(source.current().spiffe_id(), &files.expected);
        assert!(files.load().is_err());
    }

    #[test]
    fn trusted_renewals_authenticate_but_untrusted_reloaded_generations_do_not() {
        let files = Files::new();
        let authenticated = files.load().unwrap();
        assert!(authenticated.valid_at(files.clock.now()));
        files.clock.advance(Duration::from_secs(30));
        let renewal = files
            .ca
            .issue_workload(
                &files.expected,
                None,
                Duration::from_secs(600),
                files.clock.now(),
            )
            .unwrap();
        files.replace(&renewal);
        // A new file is not yet the installed key-holding generation.
        assert!(!authenticated.valid_at(files.clock.now()));
        authenticated.source().reload().unwrap();
        assert!(authenticated.valid_at(files.clock.now()));
        let rogue = DevCa::generate(&TrustDomain::parse("receiver.test").unwrap()).unwrap();
        files.replace(
            &rogue
                .issue_workload(
                    &files.expected,
                    None,
                    Duration::from_secs(600),
                    files.clock.now(),
                )
                .unwrap(),
        );
        authenticated.source().reload().unwrap();
        assert!(!authenticated.valid_at(files.clock.now()));
    }

    #[test]
    fn a_mixed_bundle_cannot_authorize_a_foreign_ca_to_issue_the_receivers_name() {
        let mut files = Files::new();
        let foreign = DevCa::generate_with_anchor_uri_names(
            &TrustDomain::parse("foreign.test").unwrap(),
            &["spiffe://foreign.test".to_owned()],
        )
        .unwrap();
        let bundle = format!("{}{}", files.ca.bundle_pem(), foreign.bundle_pem());
        write_private(&files.pem.trust_bundle, bundle.as_bytes());
        files.pem.trust_bundle_sha256 = Some(sha256(bundle.as_bytes()));
        let impostor = foreign
            .issue_unchecked(&tatarus_devpki::LeafTemplate::workload(
                &files.expected,
                None,
                Duration::from_secs(600),
                files.clock.now(),
            ))
            .unwrap();
        files.replace(&impostor);
        // A flat verifier would trust this certificate through the foreign
        // anchor even though its claimed workload belongs to our domain.
        let source = IdentitySource::from_files_pinned(
            IdentityPaths {
                certificate_chain: files.pem.certificate_chain.clone(),
                private_key: files.pem.private_key.clone(),
                trust_bundle: files.pem.trust_bundle.clone(),
            },
            files.clock.clone(),
        )
        .unwrap();
        assert_eq!(source.current().spiffe_id(), &files.expected);
        let error = files.load().err().unwrap().to_string();
        assert!(error.contains("foreign SPIFFE trust domain"));
    }

    #[test]
    fn anchor_spiffe_labels_are_single_canonical_own_domain_names() {
        let mut files = Files::new();
        assert!(
            files.load().is_ok(),
            "an unlabelled anchor is an explicit own-domain pin"
        );
        for (labels, accepted) in [
            (vec!["spiffe://receiver.test"], true),
            (vec!["SPIFFE://receiver.test"], false),
            (vec!["spiffe:/receiver.test"], false),
            (vec!["spiffe://RECEIVER.test"], false),
            (vec!["spiffe://receiver.test/path"], false),
            (vec!["spiffe://receiver.test?issuer=1"], false),
            (
                vec!["spiffe://receiver.test", "spiffe://receiver.test"],
                false,
            ),
            (vec!["spiffe://receiver.test", "https://issuer.test"], false),
        ] {
            let labels: Vec<_> = labels.into_iter().map(str::to_owned).collect();
            let ca = DevCa::generate_with_anchor_uri_names(
                &TrustDomain::parse("receiver.test").unwrap(),
                &labels,
            )
            .unwrap();
            let issued = ca
                .issue_workload(
                    &files.expected,
                    None,
                    Duration::from_secs(600),
                    files.clock.now(),
                )
                .unwrap();
            files.replace(&issued);
            write_private(&files.pem.trust_bundle, ca.bundle_pem().as_bytes());
            files.pem.trust_bundle_sha256 = Some(sha256(ca.bundle_pem().as_bytes()));
            assert_eq!(files.load().is_ok(), accepted, "anchor labels: {labels:?}");
        }
    }

    #[test]
    fn expiry_and_unreviewed_bundle_changes_withhold_receiver_authority() {
        let mut files = Files::new();
        let authenticated = files.load().unwrap();
        files
            .clock
            .set(authenticated.source().current().not_after());
        assert!(!authenticated.valid_at(files.clock.now()));
        files.clock.set(UnixMillis(1_800_000_000_000));
        assert!(authenticated.valid_at(files.clock.now()));
        let rogue = DevCa::generate(&TrustDomain::parse("receiver.test").unwrap()).unwrap();
        write_private(&files.pem.trust_bundle, rogue.bundle_pem().as_bytes());
        assert!(!authenticated.valid_at(files.clock.now()));
        assert!(files.load().is_err());
        files.pem.trust_bundle_sha256 = None;
        assert!(files.load().is_err());
    }

    #[test]
    fn live_preflight_refuses_a_non_ed25519_node_before_opening_hardware_or_journal() {
        use super::super::test_world::{AuditTestWorld, T0, default_pod_uid, spiffe};
        use tatarus_crypto::SigningKey;
        use tatarus_trust::{NodeCertificateRequest, TrustRootsDocument, issue_node_certificate};

        let files = Files::new();
        let world = AuditTestWorld::new();
        let data = private_directory();
        let head = private_directory();
        let wrong_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let stream = NodeInstanceId::new(spiffe("processor"), Some(default_pod_uid()));
        let chain = issue_node_certificate(
            &world.enrolment_signing_key,
            &world.enrolment_cert,
            NodeCertificateRequest {
                key: wrong_key.public_key(),
                subject: stream.node_id.clone(),
                pod_uid: stream.pod_uid.clone(),
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(Duration::from_secs(3600)),
            },
        )
        .unwrap();
        let roots = TrustRootsDocument::new(
            world.roots.trust_domain().clone(),
            world.roots.version(),
            world.roots.custody(),
            world.roots.roots().to_vec(),
            world.roots.signers().to_vec(),
        )
        .to_canonical_bytes()
        .unwrap();
        let roots_file = data.path().join("roots.json");
        let key_file = data.path().join("journal.key");
        write_private(&roots_file, &roots);
        write_private(&key_file, &[7; 32]);
        // Use a real currently valid SVID so the key-algorithm refusal is
        // reached before the deliberately absent PKCS#11 module.
        let live = DevCa::generate(world.roots.trust_domain()).unwrap();
        let issued = live
            .issue_workload(
                &world.ledger_id,
                None,
                Duration::from_secs(600),
                SystemClock.now(),
            )
            .unwrap();
        files.replace(&issued);
        write_private(&files.pem.trust_bundle, live.bundle_pem().as_bytes());
        let config = serde_json::json!({
            "schema":"tatarusgate/audit-receiver/v1", "socket":data.path().join("receiver.sock"),
            "processor_uid":rustix::process::geteuid().as_raw().saturating_add(1),
            "identity":world.ledger_id, "partition":"receipts", "data_dir":data.path(), "head_dir":head.path(),
            "sealing_key":key_file, "trust_roots":roots_file, "trust_roots_sha256":sha256(&roots),
            "minimum_head":null, "max_journal_bytes":256 * 1024 * 1024_u64,
            "memory_budget_bytes":3 * 1024 * 1024 * 1024_u64, "max_receipts":1000, "max_checkpoints":1000,
            "members":[stream.clone()], "enrolments":[{"stream":stream, "chain":chain}],
            "workload_identity":{"certificate_chain":files.pem.certificate_chain, "private_key":files.pem.private_key,
                "trust_bundle":files.pem.trust_bundle, "trust_bundle_sha256":sha256(live.bundle_pem().as_bytes())},
            "checkpoint_key":{"module":"/missing/module.so", "token_label":"absent", "pin_file":"/missing/pin"}
        });
        let path = files.directory.path().join("receiver.json");
        write_private(&path, &canonical_bytes_of(&config).unwrap());
        let error = Loaded::load_at(&path, true, T0).err().unwrap().to_string();
        assert!(error.contains("Ed25519"));
        assert!(!data.path().join("audit.log").exists());
        assert!(!head.path().join("audit-head").exists());
        assert!(fs::metadata(path).unwrap().is_file());
    }

    #[test]
    fn symlinked_secret_identity_projections_verify_target_safety_and_cache_renewals() {
        use std::os::unix::fs::symlink;

        let files = Files::new();
        let projected = private_directory();
        let target_cert = projected.path().join("..data-identity.crt");
        let target_bundle = projected.path().join("..data-bundle.pem");
        let cert_bytes = fs::read(&files.pem.certificate_chain).unwrap();
        let bundle_bytes = fs::read(&files.pem.trust_bundle).unwrap();
        write_private(&target_cert, &cert_bytes);
        write_private(&target_bundle, &bundle_bytes);
        fs::remove_file(&files.pem.certificate_chain).unwrap();
        fs::remove_file(&files.pem.trust_bundle).unwrap();
        symlink(&target_cert, &files.pem.certificate_chain).unwrap();
        symlink(&target_bundle, &files.pem.trust_bundle).unwrap();

        let authenticated = files.load().unwrap();
        // Repeated validity checks hit the verified-chain cache cleanly.
        assert!(authenticated.valid_at(files.clock.now()));
        assert!(authenticated.valid_at(files.clock.now()));

        // Group/world-writable symlink target must immediately fail closed.
        fs::set_permissions(&target_cert, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(!authenticated.valid_at(files.clock.now()));
        assert!(files.load().is_err());
        fs::set_permissions(&target_cert, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(authenticated.valid_at(files.clock.now()));
    }

    #[test]
    fn reload_enrolments_admits_rotated_node_chain_and_refuses_roster_or_partition_tampering() {
        use super::super::test_world::{AuditTestWorld, T0, default_pod_uid, spiffe};
        use tatarus_trust::TrustRootsDocument;

        let world = AuditTestWorld::new();
        let data = private_directory();
        let head = private_directory();
        let stream = NodeInstanceId::new(spiffe("processor"), Some(default_pod_uid()));
        let (_, _, first_enrolled) = world.enrol_node("processor", T0);
        let roots = TrustRootsDocument::new(
            world.roots.trust_domain().clone(),
            world.roots.version(),
            world.roots.custody(),
            world.roots.roots().to_vec(),
            world.roots.signers().to_vec(),
        )
        .to_canonical_bytes()
        .unwrap();
        let roots_file = data.path().join("roots.json");
        let key_file = data.path().join("journal.key");
        write_private(&roots_file, &roots);
        write_private(&key_file, &[9; 32]);

        let make_config = |partition: &str,
                           members: Vec<NodeInstanceId>,
                           chain: NodeChain|
         -> serde_json::Value {
            serde_json::json!({
                "schema":"tatarusgate/audit-receiver/v1",
                "socket":data.path().join("receiver.sock"),
                "processor_uid":rustix::process::geteuid().as_raw().saturating_add(1),
                "identity":world.ledger_id,
                "partition":partition,
                "data_dir":data.path(),
                "head_dir":head.path(),
                "sealing_key":key_file,
                "trust_roots":roots_file,
                "trust_roots_sha256":sha256(&roots),
                "minimum_head":null,
                "max_journal_bytes":256 * 1024 * 1024_u64,
                "memory_budget_bytes":3 * 1024 * 1024 * 1024_u64,
                "max_receipts":1000,
                "max_checkpoints":1000,
                "members":members,
                "enrolments":[{"stream":stream, "chain":chain}]
            })
        };

        let cfg_path = data.path().join("receiver.json");
        write_private(
            &cfg_path,
            &canonical_bytes_of(&make_config(
                "receipts",
                vec![stream.clone()],
                first_enrolled.chain,
            ))
            .unwrap(),
        );
        let loaded = Loaded::load_at(&cfg_path, false, T0).unwrap();
        let mut journal = DurableAuditLedger::create(loaded.journal_config()).unwrap();
        loaded
            .register_chains(
                &mut journal,
                &[loaded.file.enrolments.first().unwrap().chain.clone()],
                T0,
            )
            .unwrap();

        // Rotate the NodeAudit key on the same stream and reload via SIGHUP path.
        let t1 = T0.plus(Duration::from_secs(30));
        let (_, rotated_signer, rotated_enrolled) = world.enrol_node("processor", t1);
        write_private(
            &cfg_path,
            &canonical_bytes_of(&make_config(
                "receipts",
                vec![stream.clone()],
                rotated_enrolled.chain.clone(),
            ))
            .unwrap(),
        );
        let chains = loaded.reload_enrolments(&cfg_path, t1).unwrap();
        assert_eq!(chains.len(), 1);
        loaded.register_chains(&mut journal, &chains, t1).unwrap();
        let receipt = tatarus_audit_ledger::SignedReceipt::sign(
            super::super::test_world::sample_receipt_body(&spiffe("processor"), 1, t1, None, None),
            None,
            &rotated_signer,
        )
        .unwrap()
        .0;
        journal.append_receipt(receipt, t1).unwrap();

        // Partition tampering on SIGHUP must be refused.
        write_private(
            &cfg_path,
            &canonical_bytes_of(&make_config(
                "other-partition",
                vec![stream.clone()],
                rotated_enrolled.chain.clone(),
            ))
            .unwrap(),
        );
        assert!(loaded.reload_enrolments(&cfg_path, t1).is_err());

        // Roster expansion on SIGHUP must be refused.
        let extra = NodeInstanceId::new(spiffe("second"), Some(default_pod_uid()));
        write_private(
            &cfg_path,
            &canonical_bytes_of(&make_config(
                "receipts",
                vec![stream.clone(), extra],
                rotated_enrolled.chain,
            ))
            .unwrap(),
        );
        assert!(loaded.reload_enrolments(&cfg_path, t1).is_err());
    }
}
