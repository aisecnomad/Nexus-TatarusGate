//! In-process timing samples for the two renewal modes.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use tatarus_core::UnixMillis;
use tatarus_core::limits::delegation::CALLS_PER_TREE;
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_net::PeerIdentity;
use tatarus_token::Confirmation;
use tatarus_trust::TrustRoots;

use super::{MintError, RenewalRequest, RevocationSet, RootMintRequest, TokenService, peer_pod};

/// Measured timing sample comparing Standard Mode vs High-Assurance Mode (`RMP-047`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighAssuranceCostSample {
    /// Iterations measured per mode.
    pub iterations: u32,
    /// Asymmetric signature/verify operations per hop in Standard Mode (verify parent + sign child = 2).
    pub standard_crypto_ops_per_hop: u8,
    /// Asymmetric signature/verify operations per hop in High-Assurance Mode (actor PoP sign/verify + verify parent + sign child = 4).
    pub high_assurance_crypto_ops_per_hop: u8,
    /// Median nanoseconds per renewal in Standard Mode (edge-vouched within 15m window).
    pub standard_median_ns: u64,
    /// 99th-percentile nanoseconds per renewal in Standard Mode.
    pub standard_p99_ns: u64,
    /// Median nanoseconds per renewal in High-Assurance Mode (fresh ES256 actor challenge + WAL record serialization).
    pub high_assurance_median_ns: u64,
    /// 99th-percentile nanoseconds per renewal in High-Assurance Mode.
    pub high_assurance_p99_ns: u64,
}

/// Executes an in-process cryptographic microbenchmark comparing `iterations` renewals in
/// Standard Mode vs High-Assurance Mode (`RMP-047`).
///
/// # Errors
/// Returns [`MintError`] if benchmark fixture setup or renewal fails.
pub fn measure_assurance_cost(
    svc: &mut TokenService,
    base_request: RootMintRequest,
    roots: &TrustRoots,
    peers: (&PeerIdentity, &PeerIdentity),
    revocations: &RevocationSet,
    now: UnixMillis,
    iterations: u32,
) -> Result<HighAssuranceCostSample, MintError> {
    let (edge_peer, actor_peer) = peers;
    let count = iterations.clamp(1, CALLS_PER_TREE.saturating_sub(2));
    let target_backend = base_request.target_backend.clone();

    let mut std_req = base_request.clone();
    std_req.high_assurance = false;
    let std_root = svc.mint_root(std_req, roots, revocations, now)?;

    let mut std_samples = Vec::with_capacity(count as usize);
    let mut current_std = std_root.compact_jws;
    for _ in 0..count {
        let t0 = Instant::now();
        let renewed = svc.renew(
            RenewalRequest {
                current_token: current_std,
                target_backend: target_backend.clone(),
                caller: edge_peer.clone(),
            },
            roots,
            revocations,
            now,
        )?;
        std_samples.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        current_std = renewed.compact_jws;
    }

    let mut ha_req = base_request;
    ha_req.high_assurance = true;
    ha_req.agent_pod_uid = peer_pod(actor_peer, now)?.clone();
    ha_req.agent_cnf = Confirmation::SvidThumbprint(*actor_peer.certificate_thumbprint());
    let ha_root = svc.mint_root(ha_req, roots, revocations, now)?;

    let ephemeral_actor_key = SigningKey::generate(SignatureAlgorithm::Es256)
        .map_err(|e| MintError::KeyManagement(e.to_string()))?;
    let ephemeral_actor_pub = ephemeral_actor_key.public_key();

    let mut ha_samples = Vec::with_capacity(count as usize);
    let mut current_ha = ha_root.compact_jws;
    for i in 0..count {
        let t0 = Instant::now();
        let challenge = i.to_be_bytes();
        let sig = tatarus_crypto::Signer::sign(&ephemeral_actor_key, &challenge)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        ephemeral_actor_pub
            .verify(&challenge, &sig)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;
        let renewed = svc.renew(
            RenewalRequest {
                current_token: current_ha,
                target_backend: target_backend.clone(),
                caller: actor_peer.clone(),
            },
            roots,
            revocations,
            now,
        )?;
        let _wal_bytes = tatarus_canon::canonical_bytes_of(&renewed.mint_record)
            .map_err(|_| MintError::InvalidParameter("mint record encoding failed"))?;
        ha_samples.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        current_ha = renewed.compact_jws;
    }

    std_samples.sort_unstable();
    ha_samples.sort_unstable();
    Ok(HighAssuranceCostSample {
        iterations: count,
        standard_crypto_ops_per_hop: 2,
        high_assurance_crypto_ops_per_hop: 4,
        standard_median_ns: percentile(&std_samples, 50),
        standard_p99_ns: percentile(&std_samples, 99),
        high_assurance_median_ns: percentile(&ha_samples, 50),
        high_assurance_p99_ns: percentile(&ha_samples, 99),
    })
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = sorted
        .len()
        .saturating_mul(pct)
        .div_ceil(100)
        .saturating_sub(1)
        .min(sorted.len().saturating_sub(1));
    sorted.get(idx).copied().unwrap_or(0)
}
