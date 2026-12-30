//! Two-person publication of an ordinary floor update (RC-8).

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{RuleId, UnixMillis};
use tatarus_crypto::{Signer, dsse::Envelope};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleSource, BundleVersion, DecisionInput, PlatformFloor, PolicySchema,
};
use tatarus_trust::{
    Role, StatementError, StatementSigner, TrustRoots, VerifiedStatement, payload_type,
    sign_statement, verify_and_parse,
};

use super::{
    BundleSignError, MIN_PLATFORM_SIGNERS, PolicyBundleDocument, PolicyBundleKind,
    sign_and_self_verify, validate_version, verify_policy_bundle_envelope,
};
use crate::proofs::{
    PlatformProofInput, ProofError, ProofReport, TeamInventory, prove_platform_bundle,
};

/// Each participant supplies independent inputs. Only the floor text and the
/// next version can change. Rollbacks and exceptions use a separate process.
///
/// The standard policy envelope signs the successor. It does not contain the
/// predecessor digest, inventory or corpus. Pin those inputs independently
/// for all participants and verify the current deployment before publishing.
#[derive(Clone, Copy)]
pub struct FloorPublication<'a> {
    /// Signed, installed platform bundle.
    pub current: &'a Envelope,
    /// Exact proposed Cedar text as reviewed by this participant.
    pub floor_cedar: &'a str,
    /// Nonempty set of policy decisions to replay against both floors.
    pub recorded_corpus: &'a [DecisionInput],
    /// Registry-backed proof inputs.
    pub inventory: &'a TeamInventory,
    /// Independently pinned roots for the deployment.
    pub roots: &'a TrustRoots,
    /// Verification time for both bundles and all signing keys.
    pub as_of: UnixMillis,
}

/// A verified publication step. A one-signature proposal cannot be installed.
#[derive(Debug)]
pub struct SignedFloorPublication {
    /// DSSE policy envelope for the next participant or the receiver.
    pub envelope: Envelope,
    /// Exact document signed by the participants.
    pub document: PolicyBundleDocument,
    /// Distinct people whose signatures verified against the pinned roots.
    pub signers: Vec<StatementSigner>,
    /// Proofs independently recomputed at this step.
    pub proof: ProofReport,
}

impl FloorPublication<'_> {
    /// Run all publication proofs without access to a signing key.
    ///
    /// # Errors
    /// Returns the original [`ProofError::FloorMonotonicityViolation`] inside
    /// [`BundleSignError::Proof`] for a detected weakening. Other failures,
    /// including an unjudged recorded input, provide no such evidence.
    pub fn check(&self) -> Result<ProofReport, BundleSignError> {
        self.proved_successor().map(|(_, proof)| proof)
    }

    /// Prove and sign a one-person proposal.
    ///
    /// # Errors
    /// Refuses an invalid predecessor, proof failure or unauthorized signature.
    pub fn propose(
        &self,
        proposer: &dyn Signer,
    ) -> Result<SignedFloorPublication, BundleSignError> {
        self.require_signer(proposer, None)?;
        let (document, proof) = self.proved_successor()?;
        let (envelope, verified) =
            sign_and_self_verify(&document, self.roots, &[proposer], 1, self.as_of)?;
        Ok(SignedFloorPublication {
            envelope,
            document,
            signers: verified.signers().to_vec(),
            proof,
        })
    }

    /// Verify the sole proposer, derive the successor again, and add the
    /// second signature only after the exact bytes and all proofs agree.
    ///
    /// # Errors
    /// Refuses any mismatch, proof failure or missing, invalid or duplicate signer.
    pub fn cosign(
        &self,
        proposal: &Envelope,
        cosigner: &dyn Signer,
    ) -> Result<SignedFloorPublication, BundleSignError> {
        if proposal.signatures.len() != 1 {
            return Err(BundleSignError::InvalidFloorPublication(
                "expected a single signature on the proposal",
            ));
        }
        let (_, first): (PolicyBundleDocument, VerifiedStatement) = verify_and_parse(
            proposal,
            self.roots,
            payload_type::POLICY_BUNDLE,
            Role::PolicySigner,
            1,
            self.as_of,
        )?;
        self.require_signer(cosigner, first.signers().first())?;
        let (document, proof) = self.match_successor(proposal)?;
        let added = sign_statement(payload_type::POLICY_BUNDLE, &proposal.payload, &[cosigner])?;
        let mut envelope = proposal.clone();
        envelope.signatures.extend(added.signatures);
        let (_, verified) = verify_policy_bundle_envelope(&envelope, self.roots, self.as_of)?;
        Ok(SignedFloorPublication {
            envelope,
            document,
            signers: verified.signers().to_vec(),
            proof,
        })
    }

    /// Independently verify both bundles and replay all proofs without a key.
    ///
    /// # Errors
    /// Refuses an invalid signature, mismatched successor or failed proof.
    pub fn review(&self, successor: &Envelope) -> Result<SignedFloorPublication, BundleSignError> {
        if successor.signatures.len() != MIN_PLATFORM_SIGNERS {
            return Err(BundleSignError::InvalidFloorPublication(
                "expected two signatures on the successor",
            ));
        }
        let (_, verified) = verify_policy_bundle_envelope(successor, self.roots, self.as_of)?;
        let (document, proof) = self.match_successor(successor)?;
        Ok(SignedFloorPublication {
            envelope: successor.clone(),
            document,
            signers: verified.signers().to_vec(),
            proof,
        })
    }

    // Reject an unauthorized or duplicate person before calling a signing device.
    // Verification of the combined envelope remains the authoritative role check.
    fn require_signer(
        &self,
        signer: &dyn Signer,
        first: Option<&StatementSigner>,
    ) -> Result<(), BundleSignError> {
        let authorized = self
            .roots
            .signer_by_key(&signer.key_id(), self.as_of)
            .is_some_and(|entry| {
                entry.has_role(Role::PolicySigner)
                    && !first.is_some_and(|other| {
                        entry
                            .subject
                            .as_str()
                            .eq_ignore_ascii_case(other.subject.as_str())
                    })
            });
        if !authorized {
            return Err(StatementError::InsufficientSigners {
                required: if first.is_some() {
                    MIN_PLATFORM_SIGNERS
                } else {
                    1
                },
                found: usize::from(first.is_some()),
            }
            .into());
        }
        Ok(())
    }

    fn match_successor(
        &self,
        supplied: &Envelope,
    ) -> Result<(PolicyBundleDocument, ProofReport), BundleSignError> {
        let (document, proof) = self.proved_successor()?;
        let expected =
            canonical_bytes_of(&document).map_err(|e| BundleSignError::Canonical(e.to_string()))?;
        if expected != supplied.payload {
            return Err(BundleSignError::FloorPublicationMismatch);
        }
        Ok((document, proof))
    }

    fn proved_successor(&self) -> Result<(PolicyBundleDocument, ProofReport), BundleSignError> {
        if self.recorded_corpus.is_empty() {
            return Err(BundleSignError::InvalidFloorPublication(
                "a recorded corpus is required",
            ));
        }
        let (mut document, _) =
            verify_policy_bundle_envelope(self.current, self.roots, self.as_of)?;
        let PolicyBundleKind::Platform {
            floor_cedar,
            teams,
            floor_exceptions,
        } = &mut document.kind
        else {
            return Err(BundleSignError::InvalidFloorPublication(
                "expected a platform predecessor",
            ));
        };
        if document.is_rollback
            || !floor_exceptions.is_empty()
            || document.annotation_semantics != ANNOTATION_SEMANTICS
            || !teams.is_sorted_by(|a, b| a.namespace < b.namespace)
        {
            return Err(BundleSignError::InvalidFloorPublication(
                "expected an ordinary platform predecessor with sorted unique teams",
            ));
        }
        let next = document
            .version
            .checked_add(1)
            .ok_or(BundleSignError::InvalidVersion(u64::MAX))?;
        validate_version(next)?;
        let schema = PolicySchema::parse(&document.policy_schema)?;
        // The comparison proof tolerates dead rules for diagnosing a weakened
        // candidate. An ordinary publication still needs a loadable predecessor.
        PlatformFloor::load(&BundleSource {
            annotation_semantics: document.annotation_semantics,
            version: BundleVersion(document.version),
            schema: &schema,
            policies: floor_cedar,
        })
        .map_err(|error| ProofError::EngineLoad {
            owner: RuleId::PLATFORM.to_owned(),
            error,
        })?;
        let team_pairs: Vec<_> = teams
            .iter()
            .map(|team| (team.namespace.clone(), team.cedar.clone()))
            .collect();
        let (_, proof) = prove_platform_bundle(&PlatformProofInput {
            trust_domain: &document.trust_domain,
            version: BundleVersion(next),
            schema: &schema,
            floor_cedar: self.floor_cedar,
            teams: &team_pairs,
            previous_floor: Some((floor_cedar, &schema)),
            floor_exceptions: &[],
            distinct_signer_count: 0,
            inventory: self.inventory,
            recorded_corpus: self.recorded_corpus,
        })?;
        document.version = next;
        self.floor_cedar.clone_into(floor_cedar);
        Ok((document, proof))
    }
}
