//! Negative cases for the signed pre-mint assurance admission (#240, #241).

use tatarus_core::{ActionClass, Effect, PostKillExecution, RevocationCheck, Sha256Digest};
use tatarus_registry::{
    AssuranceDeny, AssuranceProfile, CommitAuthorization, FindingCode, RemoteSaasMcpEntry,
    ReviewPolicy, RouteEntry, UndoEvidence, lint, validate, validate_assurance_migration,
};

use crate::common::{
    HOUR, T0, World, backend_mut, backend_name, bare_tool, namespace, person, resource, route_id,
    tool_mut, tool_name, valid_file,
};

fn proof() -> CommitAuthorization {
    CommitAuthorization {
        verifies_approval: true,
        checks_version: true,
        records_operation_and_approval: true,
        conformance_report: Sha256Digest::from_bytes([0xA1; 32]),
        image_digest: Sha256Digest::from_bytes([0xB2; 32]),
        review_due_at: T0.plus(HOUR),
    }
}

fn reversal_proof(file: &mut tatarus_registry::RegistryFile) -> UndoEvidence {
    UndoEvidence {
        conformance_report: Sha256Digest::from_bytes([0xD4; 32]),
        forward_pin: tool_mut(file, "ledger", "add_note").pin.clone(),
        undo_pin: tool_mut(file, "ledger", "undo_note").pin.clone(),
        image_digest: proof().image_digest,
        review_due_at: proof().review_due_at,
    }
}

fn fully_reviewed() -> tatarus_registry::RegistryFile {
    valid_file()
}

fn decision(file: &tatarus_registry::RegistryFile, name: &str) -> Result<(), AssuranceDeny> {
    let world = World::new();
    let registry = world.load_file(file).unwrap();
    registry.assure_tool_call(&route_id("ledger-route"), &tool_name(name), T0)
}

#[test]
fn missing_profile_is_highest_and_missing_commitment_denies_only_irreversible_calls() {
    let mut file = valid_file();
    let backend = backend_mut(&mut file, "ledger");
    *backend = backend.clone().without_commit_authorization();
    backend.image_repository = None;
    backend.image_digest = None;
    backend.review = None;
    assert_eq!(
        file.routes[0].assurance_profile(),
        AssuranceProfile::Highest
    );
    assert_eq!(decision(&file, "get_balance"), Ok(()));
    assert_eq!(
        decision(&file, "add_note"),
        Err(AssuranceDeny::MissingCommitment)
    );
    assert_eq!(
        decision(&file, "transfer_funds"),
        Err(AssuranceDeny::MissingCommitment)
    );
    assert!(lint(&file, T0).iter().any(|finding| finding.code
        == FindingCode::AssuranceGap(AssuranceDeny::MissingCommitment)
        && finding.subject == "reconciler/ledger-route/ledger/transfer_funds"));
}

#[test]
fn next_release_validation_reports_and_refuses_unmigrated_grants() {
    let mut file = valid_file();
    let backend = backend_mut(&mut file, "ledger");
    *backend = backend.clone().without_commit_authorization();
    backend.image_repository = None;
    backend.image_digest = None;
    backend.review = None;
    assert_eq!(validate(&file), Ok(()));
    assert_eq!(
        validate_assurance_migration(&file, T0),
        Err(tatarus_registry::ValidationError::AssuranceGrant {
            subject: "reconciler/ledger-route/ledger/add_note".to_owned(),
            reason: AssuranceDeny::MissingCommitment,
        })
    );
    file.agents[0].grants[0]
        .scopes
        .retain(|scope| scope.as_str() == "ledger:read");
    assert_eq!(validate_assurance_migration(&file, T0), Ok(()));
}

#[test]
fn standard_route_never_admits_irreversible_tool_even_with_all_commitments() {
    let mut file = fully_reviewed();
    file.routes[0] = file.routes[0]
        .clone()
        .with_assurance_profile(AssuranceProfile::Standard);
    assert_eq!(decision(&file, "get_balance"), Ok(()));
    assert_eq!(
        decision(&file, "transfer_funds"),
        Err(AssuranceDeny::StandardRoute)
    );
    assert_eq!(
        decision(&file, "add_note"),
        Err(AssuranceDeny::StandardRoute)
    );
}

#[test]
fn release_and_review_change_each_invalidate_previous_conformance() {
    let mut file = fully_reviewed();
    assert_eq!(decision(&file, "transfer_funds"), Ok(()));
    backend_mut(&mut file, "ledger").image_digest = Some(Sha256Digest::from_bytes([0xC3; 32]));
    assert_eq!(
        decision(&file, "transfer_funds"),
        Err(AssuranceDeny::ReleaseNotProven)
    );

    let mut file = fully_reviewed();
    backend_mut(&mut file, "ledger").image_repository = None;
    assert_eq!(
        decision(&file, "transfer_funds"),
        Err(AssuranceDeny::ReleaseNotProven)
    );

    let mut file = fully_reviewed();
    backend_mut(&mut file, "ledger").review = Some(ReviewPolicy::new(
        person("person:owner-1"),
        T0.plus(HOUR * 2),
    ));
    assert_eq!(
        decision(&file, "transfer_funds"),
        Err(AssuranceDeny::ReviewNotProven)
    );
    let world = World::new();
    let registry = world.load_file(&fully_reviewed()).unwrap();
    assert_eq!(
        registry.assure_tool_call(
            &route_id("ledger-route"),
            &tool_name("transfer_funds"),
            T0.plus(HOUR)
        ),
        Err(AssuranceDeny::ReviewNotProven)
    );
}

#[test]
fn each_commitment_and_tool_digest_check_is_required() {
    enum Change {
        Approval,
        Version,
        Operation,
        Revocation,
        PreviewDigest,
    }
    for (change, expected) in [
        (Change::Approval, AssuranceDeny::ApprovalNotVerified),
        (Change::Version, AssuranceDeny::VersionNotChecked),
        (
            Change::Operation,
            AssuranceDeny::OperationOrApprovalNotRecorded,
        ),
        (Change::Revocation, AssuranceDeny::RevocationNotOrdered),
        (Change::PreviewDigest, AssuranceDeny::VersionNotChecked),
    ] {
        let mut file = fully_reviewed();
        let backend = backend_mut(&mut file, "ledger");
        match change {
            Change::Approval => {
                let mut p = proof();
                p.verifies_approval = false;
                *backend = backend.clone().with_commit_authorization(p);
            }
            Change::Version => {
                let mut p = proof();
                p.checks_version = false;
                *backend = backend.clone().with_commit_authorization(p);
            }
            Change::Operation => {
                let mut p = proof();
                p.records_operation_and_approval = false;
                *backend = backend.clone().with_commit_authorization(p);
            }
            Change::Revocation => {
                *backend = backend
                    .clone()
                    .with_revocation_check(RevocationCheck::NotOrdered);
            }
            Change::PreviewDigest => {
                tool_mut(&mut file, "ledger", "transfer_funds").backend_enforces_preview_digest =
                    false;
            }
        }
        assert_eq!(decision(&file, "transfer_funds"), Err(expected));
    }
}

#[test]
fn additive_external_sink_is_irreversible_even_with_an_undo_tool() {
    let mut file = fully_reviewed();
    backend_mut(&mut file, "ledger").tools.push(
        bare_tool("undo_note", "ledger:undo")
            .with_effect(tatarus_core::Effect::Destructive)
            .with_action_classes(vec![ActionClass::InternalRecord]),
    );
    let note = tool_mut(&mut file, "ledger", "add_note");
    note.undo_tool = Some(tool_name("undo_note"));
    note.backend_enforces_preview_digest = false;
    assert_eq!(
        decision(&file, "add_note"),
        Err(AssuranceDeny::VersionNotChecked)
    );
    let evidence = reversal_proof(&mut file);
    tool_mut(&mut file, "ledger", "add_note").undo_evidence = Some(evidence);
    assert_eq!(decision(&file, "add_note"), Ok(()));
    let note = tool_mut(&mut file, "ledger", "add_note")
        .clone()
        .with_action_classes(vec![ActionClass::ExternalSink]);
    *tool_mut(&mut file, "ledger", "add_note") = note;
    assert_eq!(
        decision(&file, "add_note"),
        Err(AssuranceDeny::VersionNotChecked)
    );
}

#[test]
fn stale_undo_evidence_cannot_make_an_additive_tool_reversible() {
    let mut file = fully_reviewed();
    backend_mut(&mut file, "ledger").tools.push(
        bare_tool("undo_note", "ledger:undo")
            .with_effect(tatarus_core::Effect::Destructive)
            .with_action_classes(vec![ActionClass::InternalRecord]),
    );
    let note = tool_mut(&mut file, "ledger", "add_note");
    note.undo_tool = Some(tool_name("undo_note"));
    note.backend_enforces_preview_digest = false;
    let mut evidence = reversal_proof(&mut file);
    evidence.image_digest = Sha256Digest::from_bytes([0xE5; 32]);
    tool_mut(&mut file, "ledger", "add_note").undo_evidence = Some(evidence);
    assert_eq!(
        decision(&file, "add_note"),
        Err(AssuranceDeny::VersionNotChecked)
    );
}

#[test]
fn reversal_requires_a_digest_pinned_workload_registration() {
    let mut file = fully_reviewed();
    backend_mut(&mut file, "ledger").tools.push(
        bare_tool("undo_note", "ledger:undo")
            .with_effect(tatarus_core::Effect::Destructive)
            .with_action_classes(vec![ActionClass::InternalRecord]),
    );
    let note = tool_mut(&mut file, "ledger", "add_note");
    note.undo_tool = Some(tool_name("undo_note"));
    note.backend_enforces_preview_digest = false;
    let evidence = reversal_proof(&mut file);
    backend_mut(&mut file, "ledger").image_repository = None;
    tool_mut(&mut file, "ledger", "add_note").undo_evidence = Some(evidence);
    assert_eq!(
        decision(&file, "add_note"),
        Err(AssuranceDeny::VersionNotChecked)
    );
}

#[test]
fn reversal_report_must_bind_both_approved_tool_definitions() {
    for change_forward in [false, true] {
        let mut file = fully_reviewed();
        backend_mut(&mut file, "ledger").tools.push(
            bare_tool("undo_note", "ledger:undo")
                .with_effect(Effect::Destructive)
                .with_action_classes(vec![ActionClass::InternalRecord]),
        );
        let note = tool_mut(&mut file, "ledger", "add_note");
        note.undo_tool = Some(tool_name("undo_note"));
        note.backend_enforces_preview_digest = false;
        let mut evidence = reversal_proof(&mut file);
        if change_forward {
            evidence.forward_pin.digest = Sha256Digest::from_bytes([0xE5; 32]);
        } else {
            evidence.undo_pin.digest = Sha256Digest::from_bytes([0xE5; 32]);
        }
        tool_mut(&mut file, "ledger", "add_note").undo_evidence = Some(evidence);
        assert_eq!(
            decision(&file, "add_note"),
            Err(AssuranceDeny::VersionNotChecked)
        );
    }
}

#[test]
fn reversible_write_still_requires_ordered_kill_check_if_post_kill_is_unacceptable() {
    let mut file = fully_reviewed();
    backend_mut(&mut file, "ledger").tools.push(
        bare_tool("undo_note", "ledger:undo")
            .with_effect(tatarus_core::Effect::Destructive)
            .with_action_classes(vec![ActionClass::InternalRecord]),
    );
    let note = tool_mut(&mut file, "ledger", "add_note");
    note.undo_tool = Some(tool_name("undo_note"));
    let evidence = reversal_proof(&mut file);
    tool_mut(&mut file, "ledger", "add_note").undo_evidence = Some(evidence);
    assert_eq!(decision(&file, "add_note"), Ok(()));
    *backend_mut(&mut file, "ledger") = backend_mut(&mut file, "ledger")
        .clone()
        .with_revocation_check(RevocationCheck::NotOrdered);
    assert_eq!(
        decision(&file, "add_note"),
        Err(AssuranceDeny::RevocationNotOrdered)
    );
    *tool_mut(&mut file, "ledger", "add_note") = tool_mut(&mut file, "ledger", "add_note")
        .clone()
        .with_post_kill_execution(PostKillExecution::Acceptable);
    assert_eq!(decision(&file, "add_note"), Ok(()));
}

#[test]
fn undo_must_name_a_distinct_write_tool_of_same_backend() {
    for bad in ["add_note", "get_balance", "elsewhere"] {
        let mut file = valid_file();
        tool_mut(&mut file, "ledger", "add_note").undo_tool = Some(tool_name(bad));
        assert!(matches!(
            validate(&file),
            Err(tatarus_registry::ValidationError::InvalidUndoTool { .. })
        ));
    }
}

#[test]
fn unknown_signed_route_or_tool_is_denied() {
    let world = World::new();
    let registry = world.load_file(&valid_file()).unwrap();
    assert_eq!(
        registry.assure_tool_call(&route_id("unknown"), &tool_name("get_balance"), T0),
        Err(AssuranceDeny::UnknownRoute)
    );
    assert_eq!(
        registry.assure_tool_call(&route_id("ledger-route"), &tool_name("unknown"), T0),
        Err(AssuranceDeny::UnknownTool)
    );
}

#[test]
fn quarantined_backend_denies_even_read_only_tool() {
    let mut file = fully_reviewed();
    backend_mut(&mut file, "ledger").review = Some(ReviewPolicy {
        owner: person("person:owner-1"),
        review_due_at: T0,
        temporary_exception: true,
    });
    let registry = World::new().load_file(&file).unwrap();
    assert_eq!(
        registry.assure_tool_call(&route_id("ledger-route"), &tool_name("get_balance"), T0),
        Err(AssuranceDeny::QuarantinedBackend)
    );
}

#[test]
fn remote_write_cannot_hide_a_missing_ordered_kill_check_or_backend_commit_verifier() {
    let mut file = valid_file();
    let mut remote = RemoteSaasMcpEntry::new(
        backend_name("saas-crm"),
        namespace("tenant-a"),
        "https://crm.example.com",
        resource("https://crm.example.com/v1"),
    )
    .with_pinned_tls_spki_sha256(Sha256Digest::from_bytes([0xC1; 32]));
    remote.review = Some(ReviewPolicy::new(person("person:owner-1"), T0.plus(HOUR)));
    remote.tools.push(
        bare_tool("send", "crm:write")
            .with_effect(Effect::Additive)
            .with_action_classes(vec![ActionClass::ExternalSink]),
    );
    file.routes.push(RouteEntry::new(
        route_id("crm-route"),
        namespace("tenant-a"),
        backend_name("saas-crm"),
        false,
    ));
    file.remote_saas_mcp.push(remote.clone());
    let world = World::new();
    let registry = world.load_file(&file).unwrap();
    assert_eq!(
        registry.assure_tool_call(&route_id("crm-route"), &tool_name("send"), T0),
        Err(AssuranceDeny::RevocationNotOrdered)
    );
    file.remote_saas_mcp[0] = remote.with_revocation_check(RevocationCheck::OrderedWithCommit);
    let world = World::new();
    let registry = world.load_file(&file).unwrap();
    assert_eq!(
        registry.assure_tool_call(&route_id("crm-route"), &tool_name("send"), T0),
        Err(AssuranceDeny::MissingCommitment)
    );
    file.remote_saas_mcp[0].tools[0] = bare_tool("send", "crm:write")
        .with_effect(Effect::ReadOnly)
        .with_action_classes(vec![ActionClass::ExternalSink]);
    let registry = World::new().load_file(&file).unwrap();
    assert_eq!(
        registry.assure_tool_call(&route_id("crm-route"), &tool_name("send"), T0),
        Err(AssuranceDeny::MissingCommitment)
    );
}
