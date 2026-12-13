//! Independent review and identity checks at Registry load.
use tatarus_core::{FieldOrigin, Sha256Digest};
use tatarus_crypto::sha256;
use tatarus_registry::{RegistryError, ValidationError, WorkflowEntry, WorkflowInput, validate};

use crate::common::{
    World, backend_name, fresh_es256_key, person, spiffe, tool_mut, tool_name, valid_file,
};

fn workflow() -> WorkflowEntry {
    WorkflowEntry {
        spiffe_id: spiffe("finance", "reviewed-workflow"),
        public_key: fresh_es256_key(),
        provenance_key: fresh_es256_key(),
        review_digest: sha256(b"workflow and field origin review"),
        authors: vec![person("person:workflow-author")],
        may_issue_task_grants: vec![WorkflowInput {
            backend: backend_name("ledger"),
            tool: tool_name("transfer_funds"),
            argument: "destination".to_owned(),
            field: "original_account".to_owned(),
            origin: FieldOrigin::SystemOfRecord,
        }],
    }
}

#[test]
fn workflow_author_may_not_be_among_the_registry_signers() {
    let world = World::new();
    let mut file = valid_file();
    let mut entry = workflow();
    entry.authors.push(world.alice.id.clone());
    file.workflows.push(entry.clone());
    assert!(matches!(
        world.load_file(&file),
        Err(RegistryError::Invalid(ValidationError::WorkflowSelfReview))
    ));
    let signed = world.sign(&file, &[&world.bob, &world.carol]);
    let registry = world.load(&signed).unwrap();
    assert_eq!(registry.workflow(&entry.spiffe_id), Some(&entry));
}

#[test]
fn no_self_issued_provenance_unreviewed_fields_or_agent_issuers() {
    let mut file = valid_file();
    let mut entry = workflow();
    entry.spiffe_id = file.agents[0].spiffe_id.clone();
    file.workflows.push(entry);
    assert!(matches!(
        validate(&file),
        Err(ValidationError::SpiffeIdShared { .. })
    ));
    for change in [
        |w: &mut WorkflowEntry| w.authors.clear(),
        |w: &mut WorkflowEntry| w.provenance_key = w.public_key.clone(),
        |w: &mut WorkflowEntry| w.review_digest = Sha256Digest::from_bytes([0; 32]),
        |w: &mut WorkflowEntry| w.may_issue_task_grants.clear(),
        |w: &mut WorkflowEntry| w.may_issue_task_grants[0].field.clear(),
        |w: &mut WorkflowEntry| w.may_issue_task_grants[0].tool = tool_name("missing"),
    ] {
        let mut entry = workflow();
        change(&mut entry);
        file.workflows = vec![entry];
        assert_eq!(validate(&file), Err(ValidationError::InvalidWorkflow));
    }
}

#[test]
fn record_argument_is_checked_and_signed_with_the_tool() {
    let world = World::new();
    let mut file = valid_file();
    tool_mut(&mut file, "ledger", "transfer_funds").record_argument = Some(String::new());
    assert!(validate(&file).is_err());
    tool_mut(&mut file, "ledger", "transfer_funds").record_argument = Some("order".to_owned());
    let registry = world.load_file(&file).unwrap();
    let tool = registry
        .tool(&backend_name("ledger"), &tool_name("transfer_funds"))
        .unwrap();
    assert_eq!(tool.record_argument.as_deref(), Some("order"));
}
