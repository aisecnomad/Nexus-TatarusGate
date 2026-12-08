//! Compromised node-key revocation and active-tree re-signing drill (`RMP-046`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use tatarus_core::{KeyId, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_trust::TrustRoots;

use crate::state::{
    MAX_KEY_EPOCH, MAX_NODE_STATE_TTL, NodeKeyRevocationList, NodeStateError, NodeStateSigner,
    SignedNodeState, TreeSecurityState, verify_node_state,
};

/// Authoritative delegation-tree record read from the uncompromised Token Service
/// / Receipt WAL state store when rebuilding node state after a node-key
/// compromise (`TG-AUD-003`, `CCA-055`, `RMP-046`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeTreeRecord {
    /// Delegation tree identifier.
    pub txn: Txn,
    /// Authoritative originating principal from the Token Service database.
    pub sub: Subject,
    /// Authoritative pre-compromise node/tree key epoch (`< MAX_KEY_EPOCH`);
    /// replacement state derives `authoritative_key_epoch + 1` rather than
    /// inheriting an attacker-controlled `key_epoch` (`CCA-055`).
    pub authoritative_key_epoch: u64,
    /// Independent Audit-Ledger / Receipt-WAL observation timestamp for this tree
    /// (`CCA-055`). Required whenever `suspected_compromise_since` is supplied so
    /// an attacker holding the compromised key cannot bypass the window check by
    /// backdating `signed_at`.
    pub ledger_observed_at: Option<UnixMillis>,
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

/// Executes the Phase 1 exit compromise drill (`RMP-046`), forcing `tainted = true`
/// on every re-signed tree, bounding `key_epoch < MAX_KEY_EPOCH` (`CCA-055`), and
/// clamping `expires_at` to [`MAX_NODE_STATE_TTL`] so an attacker holding the
/// compromised key cannot launder untainted standing, inflate `key_epoch` to
/// `u64::MAX`, or mint multi-year lifetimes (`TG-AUD-003`).
///
/// For production recovery backed by the Token Service / Receipt WAL state store,
/// use [`execute_compromise_resign_from_authority`], which rebuilds every field
/// exclusively from [`AuthoritativeTreeRecord`]s and evaluates the compromise
/// window against ledger-observed timestamps.
///
/// # Errors
/// Fails closed if `compromised_states` is empty, contains duplicate `Txn`s,
/// carries `key_epoch >= MAX_KEY_EPOCH`, states come from multiple keys,
/// `replacement_signer` reuses the compromised key or belongs to a different
/// node, or any verification/re-signing step fails.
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
        replacement_signer,
        roots,
        revocations,
        now,
    )
}

/// Rebuilds and re-signs active trees after a node-key compromise exclusively from
/// uncompromised [`AuthoritativeTreeRecord`]s (`TG-AUD-003`, `CCA-055`, `RMP-046`).
///
/// - Refuses any state whose ledger-observed timestamp (`ledger_observed_at`, required
///   when `suspected_compromise_since` is `Some`) or `signed_at` is `>= suspected_compromise_since`
///   (`CompromiseWindow`), defeating backdated `signed_at` forgery (`CCA-055`).
/// - Refuses any `Txn` absent from `authoritative_trees`, duplicated in `compromised_states`,
///   or carrying `authoritative_key_epoch >= MAX_KEY_EPOCH`.
/// - Derives `sub`, `key_epoch` (`authoritative_key_epoch + 1`), `revocation_seq`,
///   `expires_at` (`<= min(authoritative.max_expires_at, now + MAX_NODE_STATE_TTL)`),
///   and `state_digest` strictly from `authoritative_trees`, never from compromised-key claims,
///   and forces `tainted = true` on every re-signed tree.
///
/// # Errors
/// Fails closed if any compromised state falls inside `suspected_compromise_since`,
/// lacks `ledger_observed_at` when a compromise window is specified, references an
/// unknown/unauthoritative `Txn`, or violates drill preconditions.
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
        suspected_compromise_since,
        replacement_signer,
        roots,
        revocations,
        now,
    )
}

#[allow(clippy::too_many_lines)]
fn resign_compromised_internal(
    compromised_states: &[SignedNodeState],
    authoritative_trees: Option<&BTreeMap<Txn, AuthoritativeTreeRecord>>,
    suspected_compromise_since: Option<UnixMillis>,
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
    //    do not fall inside `suspected_compromise_since` (judged against ledger_observed_at
    //    as well as signed_at; CCA-055), and exist in `authoritative_trees`.
    let mut verified_before = Vec::with_capacity(compromised_states.len());
    let mut seen_txns = BTreeSet::new();
    let mut target_key_id: Option<KeyId> = None;
    let mut target_serial = None;
    let mut target_node: Option<SpiffeId> = None;
    for signed in compromised_states {
        let verified = verify_node_state(signed, None, roots, revocations, now)?;
        if !seen_txns.insert(verified.state.txn.clone()) {
            return Err(NodeStateError::DrillPrecondition(
                "duplicate delegation tree in compromised states",
            ));
        }
        let auth_record = if let Some(auth_map) = authoritative_trees {
            let rec =
                auth_map
                    .get(&verified.state.txn)
                    .ok_or(NodeStateError::DrillPrecondition(
                        "compromised state references unauthoritative delegation tree",
                    ))?;
            if rec.authoritative_key_epoch >= MAX_KEY_EPOCH {
                return Err(NodeStateError::DrillPrecondition(
                    "authoritative key_epoch exceeds MAX_KEY_EPOCH",
                ));
            }
            Some(rec)
        } else {
            if verified.state.key_epoch >= MAX_KEY_EPOCH {
                return Err(NodeStateError::DrillPrecondition(
                    "compromised state key_epoch exceeds MAX_KEY_EPOCH",
                ));
            }
            None
        };
        if let Some(window_start) = suspected_compromise_since {
            if verified.state.signed_at >= window_start {
                return Err(NodeStateError::CompromiseWindow);
            }
            if let Some(auth) = auth_record {
                let observed = auth
                    .ledger_observed_at
                    .ok_or(NodeStateError::CompromiseWindow)?;
                if observed >= window_start {
                    return Err(NodeStateError::CompromiseWindow);
                }
            }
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
    let repl_enrol = tatarus_trust::verify_key_certificate(
        &replacement_signer.chain().enrolment_certificate,
        roots,
        tatarus_trust::WorkingKeyClass::EnrolmentSigning,
        repl_cert.issued_at(),
    )?;
    if revocations.is_revoked(&repl_cert.key_id(), repl_cert.serial()) {
        return Err(NodeStateError::KeyRevoked {
            key_id: repl_cert.key_id(),
        });
    }
    if revocations.is_revoked(&repl_enrol.key_id(), repl_enrol.serial()) {
        return Err(NodeStateError::KeyRevoked {
            key_id: repl_enrol.key_id(),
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

    let max_allowed_expiry = now.plus(MAX_NODE_STATE_TTL);
    let mut rebuilt_states = Vec::with_capacity(verified_before.len());
    for prior in verified_before {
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
                // CCA-055: derive replacement epoch strictly from authoritative record,
                // never inheriting an inflated epoch from compromised-key input.
                key_epoch: auth.authoritative_key_epoch.saturating_add(1),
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
                key_epoch: prior.state.key_epoch.saturating_add(1),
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
    revocations.revoke(revoked_key_id.clone(), revoked_serial)?;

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
