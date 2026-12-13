//! Independently reviewed task-grant issuers (ADR 0030). An issuer has a
//! dedicated identity and key and no agent entry. The record system attests
//! each source field under a different key.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_core::{
    BackendName, FieldOrigin, GrantBound, PersonId, Sha256Digest, SpiffeId, TaskGrant, ToolName,
};
use tatarus_crypto::PublicKey;

use crate::{RegistryFile, ValidationError};

/// A reviewed mapping from a structured source field to a tool argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowInput {
    /// Only this backend may be named.
    pub backend: BackendName,
    /// The tool name within this backend.
    pub tool: ToolName,
    /// Exact destination argument.
    pub argument: String,
    /// Structured field of the reviewed record system.
    pub field: String,
    /// Permitted source of that field's value.
    pub origin: FieldOrigin,
}

/// Authority explicitly delegated to a trusted workflow by Registry reviewers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowEntry {
    /// Workflow identity, distinct from every agent and enforcement point.
    pub spiffe_id: SpiffeId,
    /// Dedicated verification key for the workflow's grants.
    pub public_key: PublicKey,
    /// Independent verification key of the reviewed system of record.
    pub provenance_key: PublicKey,
    /// Digest of the review of this implementation and its input provenance.
    pub review_digest: Sha256Digest,
    /// Authors and operators, excluded from signing this Registry.
    pub authors: Vec<PersonId>,
    /// Only these mappings have been reviewed.
    pub may_issue_task_grants: Vec<WorkflowInput>,
}

pub(crate) fn validate_workflows(file: &RegistryFile) -> Result<(), ValidationError> {
    let mut keys: BTreeSet<_> = file
        .approvers
        .iter()
        .flat_map(|entry| &entry.credentials)
        .map(|credential| credential.public_key.key_id())
        .collect();
    for workflow in &file.workflows {
        if !keys.insert(workflow.public_key.key_id()) {
            return Err(ValidationError::InvalidWorkflow);
        }
    }
    for workflow in &file.workflows {
        if workflow.authors.is_empty()
            || workflow.review_digest == Sha256Digest::from_bytes([0; 32])
            || workflow.may_issue_task_grants.is_empty()
            || keys.contains(&workflow.provenance_key.key_id())
        {
            return Err(ValidationError::InvalidWorkflow);
        }
        for input in &workflow.may_issue_task_grants {
            let valid_name = |name: &str| {
                !name.is_empty() && name.len() <= 256 && name.bytes().all(|b| b.is_ascii_graphic())
            };
            if !valid_name(&input.argument)
                || !valid_name(&input.field)
                || !file.backends.iter().any(|backend| {
                    backend.name == input.backend
                        && backend.tools.iter().any(|t| t.name == input.tool)
                })
            {
                return Err(ValidationError::InvalidWorkflow);
            }
        }
    }
    Ok(())
}

/// Warning for the operator reviewing a proposed task grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantWarning {
    /// No write can be covered.
    Empty,
    /// The zero-based clause index with deliberately unrestricted values.
    Unbounded(usize),
}

/// Flag broad and empty grants before issuing a signature.
#[must_use]
pub fn lint_task_grant(grant: &TaskGrant) -> Vec<GrantWarning> {
    if grant.clauses.is_empty() {
        return vec![GrantWarning::Empty];
    }
    grant
        .clauses
        .iter()
        .enumerate()
        .filter_map(|(index, clause)| {
            (clause.bound == GrantBound::Unbounded).then_some(GrantWarning::Unbounded(index))
        })
        .collect()
}
