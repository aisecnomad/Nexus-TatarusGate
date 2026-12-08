//! Compromised node-key revocation and active-tree re-signing drill (`RMP-046`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use tatarus_core::{KeyId, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_trust::TrustRoots;

use crate::state::{
    MAX_NODE_STATE_TTL, NodeKeyRevocationList, NodeStateError, NodeStateSigner, SignedNodeState,
    TreeSecurityState, verify_node_state,
};

/// Authoritative delegation-tree record read from the uncompromised Token Service
/// / Receipt WAL state store when rebuilding node state after a node-key
/// compromise (`TG-AUD-003`, `RMP-046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeTreeRecord {
    /// Delegation tree identifier.
    pub txn: Txn,
    /// Authoritative originating principal from the Token Service database.
    pub sub: Subject,
    /// Minimum revocation journal sequence number enforced across the cluster.
    pub min_revocation_seq: u64,
    /// Authoritative tree expiry ceiling from the Token Service database.
    pub max_expires_at: UnixMillis,
    /// Authoritative taint status (any compromised-node tree is forced `tainted = true`
    /// unless already independently proven and re-derived).
    pub tainted: bool,
    /// Optional authoritative payload digest; when `None`, recomputed canonically
    /// via [`TreeSecurityState::compute_binding_digest`].
    pub state_digest: Option<Sha256Digest>,
}

/// Ledger-observed receipt metadata and authoritative node epoch for production
/// post-compromise recovery (`CCA-055`, `RMP-046`).
///
/// Unlike attacker-signed state payloads, `ledger_observed_at` and
/// `authoritative_prior_epoch` come from the uncompromised cluster ledger and
/// epoch registry, preventing a compromised key from backdating `signed_at` or
/// inflating `key_epoch` to DoS or poison verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeCompromiseContext {
    /// Authoritative delegation-tree records from the Token Service database.
    pub trees: BTreeMap<Txn, AuthoritativeTreeRecord>,
    /// Ledger-observed receipt timestamps per delegation tree (`Txn`).
    /// Any tree absent from this map or observed at/after `suspected_compromise_since`
    /// is refused with [`NodeStateError::CompromiseWindow`].
    pub ledger_observed_at: BTreeMap<Txn, UnixMillis>,
    /// Authoritative prior `key_epoch` recorded for the compromised node before the
    /// incident; replacement states advance strictly to `authoritative_prior_epoch + 1`
    /// regardless of any attacker-inflated epoch in the compromised states.
    pub authoritative_prior_epoch: u64,
    /// Start of the suspected compromise window.
    pub suspected_compromise_since: UnixMillis,
}

/// Measured outcome of revoking a compromised node key and re-signing all its
/// active delegation trees under a fresh certified node key (`RMP-046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResignDrillReport {
    /// Node whose compromised key was revoked.
    pub compromised_node: SpiffeId,
    /// Revoked compromised key ID.
    pub revoked_key_id: KeyId,
    /// Replacement certified key ID used to re-sign the active trees.
    pub replacement_key_id: KeyId,
    /// Number of active delegation trees re-signed.
    pub trees_resigned: usize,
    /// Number of pre-revocation tree states verified to be rejected after revocation.
    pub verified_old_rejected: usize,
    /// Number of re-signed tree states verified to be accepted under the replacement key.
    pub verified_new_accepted: usize,
    /// Monotonic wall-clock duration of the revoke + re-sign + verify drill in microseconds.
    pub elapsed_micros: u64,
}

/// Executes the Phase 1 synthetic exit compromise drill (`RMP-046`), forcing `tainted = true`
/// on every re-signed tree and clamping `expires_at` to [`MAX_NODE_STATE_TTL`] so
/// an attacker holding the compromised key cannot launder untainted standing or
/// mint multi-year lifetimes (`TG-AUD-003`).
///
/// This helper is strictly for synthetic Phase 1 drills where no cluster ledger exists.
/// Production recovery MUST use [`execute_compromise_resign_from_cluster_authority`],
/// which judges the compromise window by ledger-observed timestamps, derives `key_epoch`
/// strictly from the cluster epoch registry, and rebuilds every field exclusively from
/// [`AuthoritativeTreeRecord`]s (`CCA-055`).
///
/// # Errors
/// Fails closed if `compromised_states` is empty, contains duplicate `Txn`s,
/// states come from multiple keys, `replacement_signer` reuses the compromised
/// key or belongs to a different node, or any verification/re-signing step fails.
pub fn execute_compromise_resign_drill(
    compromised_states: &[SignedNodeState],
    replacement_signer: &NodeStateSigner,
    roots: &TrustRoots,
    revocations: &mut NodeKeyRevocationList,
    now: UnixMillis,
) -> Result<(Vec<SignedNodeState>, ResignDrillReport), NodeStateError> {
    resign_compromised_internal(
        compromised_states,
        None,
        None,
        None,
        None,
        None,
        replacement_signer,
        roots,
        revocations,
        now,
    )
}

/// Rebuilds and re-signs active trees after a node-key compromise exclusively from
/// uncompromised [`AuthoritativeTreeRecord`]s (`TG-AUD-003`, `RMP-046`).
///
/// For production recovery where the compromised key holder may also backdate `signed_at`
/// or inflate `key_epoch`, prefer [`execute_compromise_resign_from_cluster_authority`]
/// (`CCA-055`).
///
/// - Refuses any state whose `signed_at` or certificate `issued_at` falls at/after
///   `suspected_compromise_since` (`CompromiseWindow`).
/// - Refuses any `Txn` absent from `authoritative_trees` or duplicated in `compromised_states`.
/// - Refuses any forged `key_epoch` at or above the canonical safe-integer ceiling (`TG-AUD-003`).
/// - Derives `sub`, `revocation_seq`, `expires_at` (`<= min(authoritative.max_expires_at, now + MAX_NODE_STATE_TTL)`),
///   and `state_digest` strictly from `authoritative_trees`, never from compromised-key claims,
///   and forces `tainted = true` on every re-signed tree.
///
/// # Errors
/// Fails closed if any compromised state falls inside `suspected_compromise_since`,
/// references an unknown/unauthoritative `Txn`, overflows `key_epoch`, or violates drill preconditions.
pub fn execute_compromise_resign_from_authority(
    compromised_states: &[SignedNodeState],
    authoritative_trees: &BTreeMap<Txn, AuthoritativeTreeRecord>,
    suspected_compromise_since: Option<UnixMillis>,
    replacement_signer: &NodeStateSigner,
    roots: &TrustRoots,
    revocations: &mut NodeKeyRevocationList,
    now: UnixMillis,
) -> Result<(Vec<SignedNodeState>, ResignDrillReport), NodeStateError> {
    resign_compromised_internal(
        compromised_states,
        Some(authoritative_trees),
        None,
        suspected_compromise_since,
        None,
        None,
        replacement_signer,
        roots,
        revocations,
        now,
    )
}

/// Variant of [`execute_compromise_resign_from_authority`] accepting an authoritative
/// minimum replacement `new_key_epoch` floor (e.g. from the cluster key-epoch registry),
/// failing closed if `new_key_epoch` does not strictly exceed every prior state's `key_epoch`
/// (`TG-AUD-003`).
///
/// # Errors
/// As [`execute_compromise_resign_from_authority`], plus [`NodeStateError::DrillPrecondition`]
/// if `new_key_epoch <= prior.key_epoch` for any compromised state.
#[allow(clippy::too_many_arguments)]
pub fn execute_compromise_resign_from_authority_with_epoch(
    compromised_states: &[SignedNodeState],
    authoritative_trees: &BTreeMap<Txn, AuthoritativeTreeRecord>,
    suspected_compromise_since: Option<UnixMillis>,
    new_key_epoch: u64,
    replacement_signer: &NodeStateSigner,
    roots: &TrustRoots,
    revocations: &mut NodeKeyRevocationList,
    now: UnixMillis,
) -> Result<(Vec<SignedNodeState>, ResignDrillReport), NodeStateError> {
    resign_compromised_internal(
        compromised_states,
        Some(authoritative_trees),
        None,
        suspected_compromise_since,
        Some(new_key_epoch),
        None,
        replacement_signer,
        roots,
        revocations,
        now,
    )
}

/// Production post-compromise tree recovery backed by uncompromised cluster ledger
/// observations and the authoritative cluster key-epoch registry (`CCA-055`, `RMP-046`).
///
/// - Refuses any state whose ledger-observed timestamp is missing or `>= suspected_compromise_since`,
///   or whose `signed_at` or signing certificate `issued_at` is `>= suspected_compromise_since`.
/// - Derives the replacement `key_epoch` strictly as `authoritative_prior_epoch + 1`,
///   ignoring any attacker-inflated `key_epoch` inside compromised states so an adversary
///   cannot DoS recovery or poison `NodeStateVerifier` high-water marks.
/// - Rebuilds every security field strictly from `context.trees` with `tainted = true`.
///
/// # Errors
/// Fails closed on any missing or post-compromise ledger observation (`CompromiseWindow`),
/// unauthoritative `Txn`, epoch overflow, or invalid replacement signer without mutating
/// `revocations`.
pub fn execute_compromise_resign_from_cluster_authority(
    compromised_states: &[SignedNodeState],
    context: &AuthoritativeCompromiseContext,
    replacement_signer: &NodeStateSigner,
    roots: &TrustRoots,
    revocations: &mut NodeKeyRevocationList,
    now: UnixMillis,
) -> Result<(Vec<SignedNodeState>, ResignDrillReport), NodeStateError> {
    resign_compromised_internal(
        compromised_states,
        Some(&context.trees),
        Some(&context.ledger_observed_at),
        Some(context.suspected_compromise_since),
        None,
        Some(context.authoritative_prior_epoch),
        replacement_signer,
        roots,
        revocations,
        now,
    )
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn resign_compromised_internal(
    compromised_states: &[SignedNodeState],
    authoritative_trees: Option<&BTreeMap<Txn, AuthoritativeTreeRecord>>,
    ledger_observed_at: Option<&BTreeMap<Txn, UnixMillis>>,
    suspected_compromise_since: Option<UnixMillis>,
    explicit_new_key_epoch: Option<u64>,
    authoritative_prior_epoch: Option<u64>,
    replacement_signer: &NodeStateSigner,
    roots: &TrustRoots,
    revocations: &mut NodeKeyRevocationList,
    now: UnixMillis,
) -> Result<(Vec<SignedNodeState>, ResignDrillReport), NodeStateError> {
    if compromised_states.is_empty() {
        return Err(NodeStateError::DrillPrecondition(
            "at least one active tree state is required",
        ));
    }

    let started = Instant::now();

    // 1. Verify pre-compromise envelopes share one compromised node key, have unique Txns,
    //    do not fall inside `suspected_compromise_since` (judged by ledger-observed time,
    //    certificate issue time, and signed_at), and exist in `authoritative_trees`.
    let mut verified_before = Vec::with_capacity(compromised_states.len());
    let mut seen_txns = BTreeSet::new();
    let mut target_key_id: Option<KeyId> = None;
    let mut target_serial = None;
    let mut target_node: Option<SpiffeId> = None;
    for signed in compromised_states {
        let verified = verify_node_state(signed, None, roots, revocations, now)?;
        let prior_cert = tatarus_trust::verify_node_chain(&signed.chain, roots, now)?;
        if let Some(window_start) = suspected_compromise_since {
            if verified.state.signed_at >= window_start || prior_cert.issued_at() >= window_start {
                return Err(NodeStateError::CompromiseWindow);
            }
            if let Some(observed_map) = ledger_observed_at {
                let Some(&observed_at) = observed_map.get(&verified.state.txn) else {
                    return Err(NodeStateError::CompromiseWindow);
                };
                if observed_at >= window_start {
                    return Err(NodeStateError::CompromiseWindow);
                }
            }
        }
        if !seen_txns.insert(verified.state.txn.clone()) {
            return Err(NodeStateError::DrillPrecondition(
                "duplicate delegation tree in compromised states",
            ));
        }
        if let Some(auth_map) = authoritative_trees
            && !auth_map.contains_key(&verified.state.txn)
        {
            return Err(NodeStateError::DrillPrecondition(
                "compromised state references unauthoritative delegation tree",
            ));
        }
        if let Some(prev_key) = &target_key_id {
            if *prev_key != verified.key_id {
                return Err(NodeStateError::DrillPrecondition(
                    "compromised states were signed by more than one key",
                ));
            }
        } else {
            target_key_id = Some(verified.key_id.clone());
            target_serial = Some(verified.serial);
            target_node = Some(verified.state.node_id.clone());
        }
        verified_before.push(verified);
    }

    let revoked_key_id =
        target_key_id.ok_or(NodeStateError::DrillPrecondition("missing compromised key"))?;
    let revoked_serial = target_serial.ok_or(NodeStateError::DrillPrecondition(
        "missing compromised serial",
    ))?;
    let compromised_node = target_node.ok_or(NodeStateError::DrillPrecondition(
        "missing compromised node",
    ))?;

    if replacement_signer.subject() != &compromised_node {
        return Err(NodeStateError::DrillPrecondition(
            "replacement signer belongs to a different node",
        ));
    }
    if replacement_signer.key_id() == revoked_key_id {
        return Err(NodeStateError::DrillPrecondition(
            "replacement signer cannot reuse the compromised key",
        ));
    }

    let repl_cert = tatarus_trust::verify_node_chain(replacement_signer.chain(), roots, now)?;
    if !repl_cert.is_valid_at(now) {
        return Err(NodeStateError::KeyNotInForce);
    }
    if revocations.is_revoked(&repl_cert.key_id(), repl_cert.serial()) {
        return Err(NodeStateError::KeyRevoked {
            key_id: repl_cert.key_id(),
        });
    }
    let (Some(repl_enrol_kid), Some(repl_enrol_serial)) =
        (repl_cert.enrolment_key_id(), repl_cert.enrolment_serial())
    else {
        return Err(NodeStateError::Signature);
    };
    if revocations.is_revoked(repl_enrol_kid, repl_enrol_serial) {
        return Err(NodeStateError::KeyRevoked {
            key_id: repl_enrol_kid.clone(),
        });
    }
    if verified_before
        .iter()
        .any(|prior| prior.state.pod_uid.as_ref() != replacement_signer.pod_uid())
    {
        return Err(NodeStateError::DrillPrecondition(
            "replacement signer pod_uid does not match prior state",
        ));
    }

    const MAX_SAFE_KEY_EPOCH: u64 = (1_u64 << 53) - 1;
    let max_allowed_expiry = now.plus(MAX_NODE_STATE_TTL);
    let mut rebuilt_states = Vec::with_capacity(verified_before.len());
    for prior in verified_before {
        let key_epoch = if let Some(auth_prior) = authoritative_prior_epoch {
            // CCA-055: derive replacement epoch strictly from the authoritative cluster epoch
            // registry rather than trusting attacker-inflated epochs in compromised states.
            auth_prior
                .checked_add(1)
                .filter(|&e| e <= MAX_SAFE_KEY_EPOCH)
                .ok_or(NodeStateError::DrillPrecondition(
                    "authoritative prior key_epoch reached maximum canonical safe integer",
                ))?
        } else {
            let next_epoch = prior
                .state
                .key_epoch
                .checked_add(1)
                .filter(|&e| e <= MAX_SAFE_KEY_EPOCH)
                .ok_or(NodeStateError::DrillPrecondition(
                    "prior key_epoch reached maximum canonical safe integer and cannot strictly advance",
                ))?;
            match explicit_new_key_epoch {
                Some(explicit) if explicit < next_epoch || explicit > MAX_SAFE_KEY_EPOCH => {
                    return Err(NodeStateError::DrillPrecondition(
                        "explicit replacement key_epoch must strictly exceed prior key_epoch and fit canonical safe integers",
                    ));
                }
                Some(explicit) => explicit,
                None => next_epoch,
            }
        };
        let mut updated = if let Some(auth_map) = authoritative_trees {
            let auth = auth_map
                .get(&prior.state.txn)
                .ok_or(NodeStateError::DrillPrecondition(
                    "compromised state references unauthoritative delegation tree",
                ))?;
            let expires_at = auth.max_expires_at.min(max_allowed_expiry);
            if expires_at <= now {
                return Err(NodeStateError::TimeWindow);
            }
            let mut candidate = TreeSecurityState {
                txn: auth.txn.clone(),
                sub: auth.sub.clone(),
                node_id: replacement_signer.subject().clone(),
                pod_uid: replacement_signer.pod_uid().cloned(),
                key_epoch,
                revocation_seq: auth.min_revocation_seq,
                signed_at: now,
                expires_at,
                // TG-AUD-003: force tainted = true on every tree touched by a compromised node.
                tainted: true,
                state_digest: Sha256Digest::from_bytes([0u8; 32]),
            };
            candidate.state_digest = match &auth.state_digest {
                Some(d) => *d,
                None => candidate.compute_binding_digest()?,
            };
            candidate
        } else {
            let expires_at = prior.state.expires_at.min(max_allowed_expiry);
            if expires_at <= now {
                return Err(NodeStateError::TimeWindow);
            }
            TreeSecurityState {
                txn: prior.state.txn,
                sub: prior.state.sub,
                node_id: replacement_signer.subject().clone(),
                pod_uid: replacement_signer.pod_uid().cloned(),
                key_epoch,
                revocation_seq: prior.state.revocation_seq,
                signed_at: now,
                expires_at,
                // TG-AUD-003: never carry `tainted: false` forward from a compromised key.
                tainted: true,
                state_digest: prior.state.state_digest,
            }
        };
        if authoritative_trees.is_none() {
            updated.state_digest = updated.compute_binding_digest()?;
        }
        rebuilt_states.push(updated);
    }

    // 2. Revoke the compromised node key only after all preconditions and authoritative rebuilds pass.
    revocations.revoke(revoked_key_id.clone(), revoked_serial);

    // 3. Prove every pre-revocation state is immediately rejected after revocation.
    let mut verified_old_rejected: usize = 0;
    for old_signed in compromised_states {
        match verify_node_state(old_signed, Some(&compromised_node), roots, revocations, now) {
            Err(NodeStateError::KeyRevoked { .. }) => {
                verified_old_rejected = verified_old_rejected.saturating_add(1);
            }
            Ok(_) | Err(_) => {
                return Err(NodeStateError::DrillPrecondition(
                    "pre-revocation state was not rejected with KeyRevoked",
                ));
            }
        }
    }

    // 4. Sign every rebuilt tree under the replacement certified node key at key_epoch + 1.
    let mut resigned = Vec::with_capacity(rebuilt_states.len());
    for updated in &rebuilt_states {
        let re_signed = replacement_signer.sign_tree_state(updated, now)?;
        resigned.push(re_signed);
    }

    // 5. Verify every re-signed state under roots + updated revocations.
    let mut verified_new_accepted: usize = 0;
    for new_signed in &resigned {
        let check =
            verify_node_state(new_signed, Some(&compromised_node), roots, revocations, now)?;
        if check.key_id != replacement_signer.key_id() || !check.state.tainted {
            return Err(NodeStateError::DrillPrecondition(
                "re-signed state did not verify under replacement key with taint enforced",
            ));
        }
        verified_new_accepted = verified_new_accepted.saturating_add(1);
    }

    let elapsed_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let report = ResignDrillReport {
        compromised_node,
        revoked_key_id,
        replacement_key_id: replacement_signer.key_id(),
        trees_resigned: resigned.len(),
        verified_old_rejected,
        verified_new_accepted,
        elapsed_micros,
    };
    Ok((resigned, report))
}
