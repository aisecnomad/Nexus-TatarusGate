//! Compromised node-key revocation and active-tree re-signing drill (`RMP-046`).

use std::time::Instant;

use tatarus_core::{KeyId, SpiffeId, UnixMillis};
use tatarus_trust::TrustRoots;

use crate::state::{
    NodeKeyRevocationList, NodeStateError, NodeStateSigner, SignedNodeState, TreeSecurityState,
    verify_node_state,
};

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

/// Executes the Phase 1 exit compromise drill (`RMP-046`):
///
/// 1. Validates every pre-compromise [`SignedNodeState`] under `roots`, ensuring
///    they all belong to one compromised node key distinct from `replacement_signer`.
/// 2. Revokes the compromised node key (`KeyId` + `CertificateSerial`) in `revocations`.
/// 3. Confirms every pre-revocation state is immediately rejected with
///    [`NodeStateError::KeyRevoked`].
/// 4. Re-signs every active tree state with `key_epoch = old.key_epoch + 1` under
///    `replacement_signer`.
/// 5. Confirms every re-signed state verifies cleanly under `roots` + `revocations`.
/// 6. Returns the re-signed states and a monotonic [`ResignDrillReport`].
///
/// # Errors
/// Fails closed if `compromised_states` is empty, states come from multiple keys,
/// `replacement_signer` reuses the compromised key or belongs to a different node,
/// or any verification/re-signing step fails.
pub fn execute_compromise_resign_drill(
    compromised_states: &[SignedNodeState],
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

    // 1. Verify all pre-compromise states and confirm they share one compromised key.
    let mut verified_before = Vec::with_capacity(compromised_states.len());
    let mut target_key_id: Option<KeyId> = None;
    let mut target_serial = None;
    let mut target_node: Option<SpiffeId> = None;
    for signed in compromised_states {
        let verified = verify_node_state(signed, None, roots, revocations, now)?;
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
    if verified_before
        .iter()
        .any(|prior| prior.state.expires_at <= now)
    {
        return Err(NodeStateError::TimeWindow);
    }

    // 2. Revoke the compromised node key.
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

    // 4. Re-sign every active tree under the replacement certified node key at key_epoch + 1.
    let mut resigned = Vec::with_capacity(verified_before.len());
    for prior in verified_before {
        let updated = TreeSecurityState {
            txn: prior.state.txn,
            sub: prior.state.sub,
            node_id: replacement_signer.subject().clone(),
            pod_uid: replacement_signer.pod_uid().cloned(),
            key_epoch: prior.state.key_epoch.saturating_add(1),
            revocation_seq: prior.state.revocation_seq,
            signed_at: now,
            expires_at: prior.state.expires_at,
            tainted: prior.state.tainted,
            state_digest: prior.state.state_digest,
        };
        let re_signed = replacement_signer.sign_tree_state(&updated, now)?;
        resigned.push(re_signed);
    }

    // 5. Verify every re-signed state under roots + updated revocations.
    let mut verified_new_accepted: usize = 0;
    for new_signed in &resigned {
        let check =
            verify_node_state(new_signed, Some(&compromised_node), roots, revocations, now)?;
        if check.key_id != replacement_signer.key_id() {
            return Err(NodeStateError::DrillPrecondition(
                "re-signed state did not verify under replacement key",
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
