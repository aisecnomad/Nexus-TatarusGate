//! Shared hardware audit signing boundary for the token and processing services.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{KeyCustody, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, Signer};
use tatarus_keymanager_pkcs11::{Pkcs11WalConfig, Pkcs11WalSigner};
use tatarus_trust::{NodeChain, TrustRoots, verify_node_chain};
use tatarus_wal::NodeSigner;

use super::{MAX_CONFIG_BYTES, MAX_POLICY_FILE_BYTES, read_policy_file};

/// Open the certified token object once. The WAL and receipt spool must
/// use that same object even if configuration changes between reads.
///
/// # Errors
/// Refuses untrusted input, wrong custody, algorithm or key, and token
/// failures. Callers must also check the workload and any bound Pod
/// against their authenticated identity before using either signer.
pub fn load_hardware_node_signer(
    config: &Path,
    chain: &Path,
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<(NodeSigner, Arc<dyn Signer>)> {
    let chain: NodeChain = parse_as(
        &read_policy_file(chain, "node chain")?,
        &Limits {
            max_bytes: usize::try_from(MAX_POLICY_FILE_BYTES)?,
            ..Limits::DEFAULT
        },
    )
    .context("parse the node chain")?;
    let certified =
        verify_node_chain(&chain, roots, now).context("verify the WAL node certificate")?;
    ensure!(
        roots.custody() == KeyCustody::Hardware
            && certified.custody() == KeyCustody::Hardware
            && certified.public_key().algorithm() == SignatureAlgorithm::Ed25519,
        "node_pkcs11 requires hardware roots and an Ed25519 node with hardware custody"
    );
    let settings: Pkcs11WalConfig = parse_as(
        &read_policy_file(config, "WAL PKCS#11 configuration")?,
        &Limits::new(usize::try_from(MAX_CONFIG_BYTES)?, 2, 16),
    )
    .context("parse the WAL PKCS#11 configuration")?;
    let key = Pkcs11WalSigner::open(&settings, certified.public_key())
        .context("open the certified WAL signing key on the hardware token")?;
    let custody = key.custody();
    ensure!(
        custody == KeyCustody::Hardware,
        "hardware WAL signer required"
    );
    let audit: Arc<dyn Signer> = Arc::new(key);
    let node = NodeSigner::new(Arc::clone(&audit), custody, chain, roots, now)?;
    Ok((node, audit))
}
