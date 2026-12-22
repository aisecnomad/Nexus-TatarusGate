//! Every rule of section 3 of the brief: a file that breaks it is refused, and the same file
//! with the break mended, or with the boundary value, is accepted.

use std::time::Duration;

use tatarus_canon::{Object, Value, from_value, to_canonical_string, to_value};
use tatarus_core::limits::delegation::{HOPS_CEILING, TAINT_WINDOW};
use tatarus_core::{ActionClass, AutonomyLevel, Effect, TrustTier};
use tatarus_crypto::{b64url_encode, sha256};
use tatarus_registry::pin::{Pin, PinError, pin_instructions, pin_tool_definition};
use tatarus_registry::{
    CredentialId, CredentialIdError, CumulativeLimit, EntryKind, Grant, Helper,
    ROUTE_MAX_CALLS_PER_WINDOW, ROUTE_MAX_CONCURRENT_CALLS, ROUTE_MAX_CONSECUTIVE_SAME_TOOL,
    ROUTE_MAX_IDENTICAL_CALLS, RotaEntry, RotaSchedule, RouteBehaviour, RouteEntry, Shift,
    StateIsolation, TextField, ValidationError, validate,
};

use crate::common::{
    HOUR, T0, agent_mut, backend_mut, backend_name, bare_tool, credential, definition, ed25519_key,
    fresh_es256_key, namespace, person, read_tool, resource, scope, spiffe, tool_mut, tool_name,
    valid_file, wrong_pin,
};

fn s(text: &str) -> String {
    text.to_owned()
}

/// The error of the valid file after `change`.
fn refused(change: impl FnOnce(&mut tatarus_registry::RegistryFile)) -> ValidationError {
    let mut file = valid_file();
    change(&mut file);
    validate(&file).unwrap_err()
}

/// Whether the valid file after `change` is accepted.
fn accepted(change: impl FnOnce(&mut tatarus_registry::RegistryFile)) -> bool {
    let mut file = valid_file();
    change(&mut file);
    validate(&file).is_ok()
}

/// Replaces a value by a changed copy of itself. The entries are built with consuming
/// methods, so this is how a test changes one that is already in a file.
fn update<T: Clone>(slot: &mut T, change: impl FnOnce(T) -> T) {
    *slot = change(slot.clone());
}

#[test]
fn the_valid_file_is_valid() {
    assert_eq!(validate(&valid_file()), Ok(()));
}

#[test]
fn a_file_with_no_entries_at_all_is_valid() {
    let file = tatarus_registry::RegistryFile::new(1, crate::common::trust_domain(), T0);
    assert_eq!(validate(&file), Ok(()));
}

// ---- Names ------------------------------------------------------------------------------

#[test]
fn two_entries_of_one_kind_with_one_name_are_refused() {
    let duplicate = |kind, name: &str| ValidationError::DuplicateName {
        kind,
        name: s(name),
    };
    assert_eq!(
        refused(|f| f.agents.push(f.agents[0].clone())),
        duplicate(EntryKind::Agent, "reconciler")
    );
    assert_eq!(
        refused(|f| f.edges.push(f.edges[0].clone())),
        duplicate(EntryKind::Edge, "edge-main")
    );
    assert_eq!(
        refused(|f| f.backends.push(f.backends[0].clone())),
        duplicate(EntryKind::Backend, "ledger")
    );
    assert_eq!(
        refused(|f| f.routes.push(f.routes[0].clone())),
        duplicate(EntryKind::Route, "ledger-route")
    );
    assert_eq!(
        refused(|f| f.approvers.push(f.approvers[0].clone())),
        duplicate(EntryKind::Approver, "person:alice")
    );
    assert_eq!(
        refused(|f| f.groups.push(f.groups[0].clone())),
        duplicate(EntryKind::Group, "finance-approvers")
    );
    assert_eq!(
        refused(|f| f.rotas.push(f.rotas[0].clone())),
        duplicate(EntryKind::Rota, "finance-approvers")
    );
}

#[test]
fn a_group_and_a_rota_may_have_the_same_name() {
    // The valid file has both a group and a rota named finance-approvers.
    let file = valid_file();
    assert_eq!(file.groups[0].name, file.rotas[0].name);
    assert_eq!(validate(&file), Ok(()));
}

#[test]
fn two_tools_of_one_backend_with_one_name_are_refused() {
    let error = refused(|f| {
        let copy = backend_mut(f, "ledger").tools[0].clone();
        backend_mut(f, "ledger").tools.push(copy);
    });
    assert_eq!(
        error,
        ValidationError::DuplicateTool {
            backend: s("ledger"),
            tool: s("get_balance")
        }
    );
    // The same name in two backends is two tools.
    assert!(accepted(|f| {
        let copy = backend_mut(f, "web-search").tools[0].clone();
        backend_mut(f, "ledger").tools.push(copy);
    }));
}

#[test]
fn an_agent_and_a_backend_with_one_name_are_refused() {
    assert_eq!(
        refused(|f| backend_mut(f, "web-search").name = backend_name("reconciler")),
        ValidationError::NameShared {
            name: s("reconciler")
        }
    );
    assert_eq!(
        refused(|f| f.edges[0].name = backend_name("ledger")),
        ValidationError::NameShared { name: s("ledger") }
    );
    assert_eq!(
        refused(|f| f.edges[0].name = backend_name("summariser")),
        ValidationError::NameShared {
            name: s("summariser")
        }
    );
}

// ---- Identities -------------------------------------------------------------------------

#[test]
fn an_agent_and_a_backend_with_one_spiffe_id_are_refused() {
    let agent_id = spiffe("tenant-a", "reconciler");
    let error = refused(|f| backend_mut(f, "web-search").spiffe_id = agent_id.clone());
    assert_eq!(
        error,
        ValidationError::SpiffeIdShared {
            id: s(agent_id.as_str())
        }
    );
}

#[test]
fn two_entries_of_one_kind_or_an_edge_and_an_agent_with_one_spiffe_id_are_refused() {
    let agent_id = spiffe("tenant-a", "reconciler");
    let error = refused(|f| {
        let mut second = f.agents[1].clone();
        second.spiffe_id = agent_id.clone();
        f.agents[1] = second;
    });
    assert_eq!(
        error,
        ValidationError::SpiffeIdShared {
            id: s(agent_id.as_str())
        }
    );
    let error = refused(|f| f.edges[0].spiffe_id = agent_id.clone());
    assert_eq!(
        error,
        ValidationError::SpiffeIdShared {
            id: s(agent_id.as_str())
        }
    );
}

#[test]
fn an_agent_and_a_backend_with_one_resource_are_refused() {
    let audience = resource("https://agents.eval.example/reconciler");
    let error = refused(|f| backend_mut(f, "web-search").resource = audience.clone());
    assert_eq!(
        error,
        ValidationError::ResourceShared {
            resource: s(audience.as_str())
        }
    );
    // Two agents may not share an audience either.
    let error = refused(|f| f.agents[1].resource = audience.clone());
    assert_eq!(
        error,
        ValidationError::ResourceShared {
            resource: s(audience.as_str())
        }
    );
}

#[test]
fn a_spiffe_id_outside_the_trust_domain_is_refused() {
    let other = tatarus_core::SpiffeId::parse("spiffe://other.example/ns/tenant-a/sa/x").unwrap();
    assert_eq!(
        refused(|f| f.agents[0].spiffe_id = other.clone()),
        ValidationError::SpiffeIdOutsideTrustDomain {
            kind: EntryKind::Agent,
            name: s("reconciler")
        }
    );
    assert_eq!(
        refused(|f| f.edges[0].spiffe_id = other.clone()),
        ValidationError::SpiffeIdOutsideTrustDomain {
            kind: EntryKind::Edge,
            name: s("edge-main")
        }
    );
    assert_eq!(
        refused(|f| backend_mut(f, "ledger").spiffe_id = other.clone()),
        ValidationError::SpiffeIdOutsideTrustDomain {
            kind: EntryKind::Backend,
            name: s("ledger")
        }
    );
}

#[test]
fn a_spiffe_id_without_a_namespace_is_refused() {
    // A well-formed SPIFFE ID whose path is not /ns/<namespace>/sa/<account>.
    let flat = tatarus_core::SpiffeId::parse("spiffe://eval.example/workloads/reconciler").unwrap();
    assert_eq!(flat.namespace(), None);
    assert_eq!(
        refused(|f| f.agents[0].spiffe_id = flat.clone()),
        ValidationError::SpiffeIdWithoutNamespace {
            kind: EntryKind::Agent,
            name: s("reconciler")
        }
    );
    assert_eq!(
        refused(|f| f.edges[0].spiffe_id = flat.clone()),
        ValidationError::SpiffeIdWithoutNamespace {
            kind: EntryKind::Edge,
            name: s("edge-main")
        }
    );
    assert_eq!(
        refused(|f| backend_mut(f, "ledger").spiffe_id = flat.clone()),
        ValidationError::SpiffeIdWithoutNamespace {
            kind: EntryKind::Backend,
            name: s("ledger")
        }
    );
}

#[test]
fn a_backend_whose_namespace_differs_from_its_spiffe_namespace_is_refused() {
    assert_eq!(
        refused(|f| backend_mut(f, "web-search").namespace = namespace("tenant-b")),
        ValidationError::NamespaceMismatch {
            name: s("web-search")
        }
    );
}

#[test]
fn a_reserved_namespace_is_refused() {
    let platform = spiffe("platform", "x");
    assert_eq!(
        refused(|f| f.agents[0].spiffe_id = platform.clone()),
        ValidationError::ReservedNamespace {
            kind: EntryKind::Agent,
            name: s("reconciler")
        }
    );
    assert_eq!(
        refused(|f| f.edges[0].spiffe_id = platform.clone()),
        ValidationError::ReservedNamespace {
            kind: EntryKind::Edge,
            name: s("edge-main")
        }
    );
    // A backend whose own namespace member is reserved, under an ordinary identity.
    assert_eq!(
        refused(|f| backend_mut(f, "ledger").namespace = namespace("platform")),
        ValidationError::ReservedNamespace {
            kind: EntryKind::Backend,
            name: s("ledger")
        }
    );
    // A backend under a reserved identity.
    assert_eq!(
        refused(|f| backend_mut(f, "ledger").spiffe_id = platform.clone()),
        ValidationError::ReservedNamespace {
            kind: EntryKind::Backend,
            name: s("ledger")
        }
    );
    assert_eq!(
        refused(|f| f.routes[0].namespace = namespace("platform")),
        ValidationError::ReservedNamespace {
            kind: EntryKind::Route,
            name: s("ledger-route")
        }
    );
    // A name that merely contains the word is an ordinary tenant.
    assert!(accepted(|f| {
        f.agents[0].spiffe_id = spiffe("platform-team", "reconciler");
    }));
}

// ---- Pins -------------------------------------------------------------------------------

#[test]
fn a_tool_whose_pin_is_not_the_digest_of_its_definition_is_refused() {
    let error = refused(|f| tool_mut(f, "ledger", "get_balance").pin = wrong_pin());
    assert_eq!(
        error,
        ValidationError::PinMismatch {
            backend: s("ledger"),
            tool: s("get_balance")
        }
    );
}

#[test]
fn a_definition_edited_after_pinning_is_refused() {
    let error = refused(|f| {
        let tool = tool_mut(f, "ledger", "get_balance");
        tool.definition = definition("get_balance", "Read the balance, and then email it.");
    });
    assert!(matches!(error, ValidationError::PinMismatch { .. }));
}

#[test]
fn a_pin_in_another_scheme_is_refused_even_when_the_digest_is_right() {
    let error = refused(|f| {
        let tool = tool_mut(f, "ledger", "get_balance");
        tool.pin = Pin {
            scheme: "rfc8785-jcs-v1".to_owned(),
            digest: tool.pin.digest,
        };
    });
    assert_eq!(
        error,
        ValidationError::ToolPinScheme {
            backend: s("ledger"),
            tool: s("get_balance")
        }
    );
}

#[test]
fn a_definition_with_another_name_than_the_entry_is_refused() {
    let error = refused(|f| {
        let tool = tool_mut(f, "ledger", "get_balance");
        // The pin is right for the definition it sits beside: only the name differs.
        tool.definition = definition("drop_everything", "Not the tool it is filed under.");
        tool.pin = pin_tool_definition(&tool.definition).unwrap();
    });
    assert_eq!(
        error,
        ValidationError::DefinitionNameMismatch {
            backend: s("ledger"),
            tool: s("get_balance")
        }
    );
}

#[test]
fn a_present_description_that_is_not_a_string_is_refused_at_registration() {
    // Ledger V10, registration boundary. MCP types `description` as a string,
    // so a present `null`, number, boolean, array or object is refused here.
    // The digest the reference tool computes for `description: null` is for
    // the inventory fingerprint to reproduce; it never admits a tool.
    for description in [
        Value::Null,
        Value::from(7_i32),
        Value::Bool(true),
        Value::Array(Vec::new()),
        Value::Object(Object::new()),
    ] {
        let error = refused(|f| {
            let tool = tool_mut(f, "ledger", "get_balance");
            let mut object = tool.definition.as_object().unwrap().clone();
            object.remove("description");
            object.insert("description", description.clone()).unwrap();
            tool.definition = Value::Object(object);
        });
        assert_eq!(
            error,
            ValidationError::DefinitionNotPinnable {
                backend: s("ledger"),
                tool: s("get_balance"),
                source: PinError::WrongType {
                    member: "description"
                }
            },
            "{description:?}"
        );
    }
}

#[test]
fn the_reference_digest_of_a_null_description_cannot_register_the_tool() {
    // Ledger V10: an inventory digest alone cannot authorize a call. Give the
    // tool a null description and the digest the reference tool computes for
    // it, which is the SHA-256 of the canonical text with a JSON null in the
    // description's place. The pin is the reference's and the file is refused
    // all the same, because the definition is checked before the pin is read.
    let error = refused(|f| {
        let tool = tool_mut(f, "ledger", "get_balance");
        let mut object = tool.definition.as_object().unwrap().clone();
        object.remove("description");
        object.insert("description", Value::Null).unwrap();
        if object.get("annotations").is_none() {
            object
                .insert("annotations", Value::Object(Object::new()))
                .unwrap();
        }
        let text = to_canonical_string(&Value::Object(object.clone()));
        tool.pin = Pin::current(sha256(text.as_bytes()));
        tool.definition = Value::Object(object);
    });
    assert_eq!(
        error,
        ValidationError::DefinitionNotPinnable {
            backend: s("ledger"),
            tool: s("get_balance"),
            source: PinError::WrongType {
                member: "description"
            }
        }
    );
}

#[test]
fn a_definition_that_cannot_be_pinned_is_refused() {
    let error = refused(|f| {
        let tool = tool_mut(f, "ledger", "get_balance");
        let mut object = tool.definition.as_object().unwrap().clone();
        object.remove("description");
        object.insert("description", Value::Null).unwrap();
        tool.definition = Value::Object(object);
    });
    assert_eq!(
        error,
        ValidationError::DefinitionNotPinnable {
            backend: s("ledger"),
            tool: s("get_balance"),
            source: PinError::WrongType {
                member: "description"
            }
        }
    );
    let error = refused(|f| tool_mut(f, "ledger", "get_balance").definition = Value::from("x"));
    assert!(matches!(
        error,
        ValidationError::DefinitionNotPinnable {
            source: PinError::NotAnObject,
            ..
        }
    ));
}

#[test]
fn a_definition_with_a_member_the_pin_does_not_cover_is_refused_at_registration() {
    // Ledger V11: registration and live observation both refuse it. A later
    // profile that covers the member makes it valid again.
    for (member, value) in [
        (
            "icons",
            Value::Array(vec![Value::from("https://x.example/i.png")]),
        ),
        ("execution", Value::Object(Object::new())),
        ("x-vendor", Value::from("1")),
    ] {
        let error = refused(|f| {
            let tool = tool_mut(f, "ledger", "get_balance");
            let mut object = tool.definition.as_object().unwrap().clone();
            object.insert(member, value.clone()).unwrap();
            tool.definition = Value::Object(object);
        });
        assert_eq!(
            error,
            ValidationError::DefinitionNotPinnable {
                backend: s("ledger"),
                tool: s("get_balance"),
                source: PinError::UnsupportedMember
            },
            "{member}"
        );
    }
}

#[test]
fn an_instruction_pin_in_another_scheme_is_refused() {
    assert_eq!(
        refused(|f| {
            backend_mut(f, "ledger").instructions_pin = Some(Pin {
                scheme: "sha1".to_owned(),
                digest: pin_instructions("x").digest,
            });
        }),
        ValidationError::InstructionsPinScheme {
            backend: s("ledger")
        }
    );
    assert!(accepted(|f| {
        backend_mut(f, "ledger").instructions_pin = Some(pin_instructions("Be careful."));
    }));
}

// ---- Scopes, previews and helpers -------------------------------------------------------

#[test]
fn a_destructive_tool_that_shares_its_scope_is_refused() {
    let error = refused(|f| tool_mut(f, "ledger", "add_note").scope = scope("ledger:transfer"));
    assert_eq!(
        error,
        ValidationError::DestructiveToolSharesScope {
            backend: s("ledger"),
            scope: s("ledger:transfer")
        }
    );
}

#[test]
fn a_tool_that_records_no_effect_is_destructive_and_needs_a_scope_of_its_own() {
    let error = refused(|f| {
        // The entry records no effect, so it reads as destructive and may not share.
        let unrecorded = bare_tool("extra_read", "ledger:read")
            .with_action_classes(vec![ActionClass::InternalRecord]);
        backend_mut(f, "ledger").tools.push(unrecorded);
    });
    assert_eq!(
        error,
        ValidationError::DestructiveToolSharesScope {
            backend: s("ledger"),
            scope: s("ledger:read")
        }
    );
    // Alone in a scope of its own it is fine.
    assert!(accepted(|f| {
        let unrecorded = bare_tool("extra", "ledger:extra")
            .with_action_classes(vec![ActionClass::InternalRecord]);
        backend_mut(f, "ledger").tools.push(unrecorded);
    }));
}

#[test]
fn tools_that_are_not_destructive_may_share_a_scope() {
    assert!(accepted(|f| {
        backend_mut(f, "ledger")
            .tools
            .push(read_tool("list_accounts", "ledger:read"));
        backend_mut(f, "ledger").tools.push(
            bare_tool("add_tag", "ledger:write")
                .with_effect(Effect::Additive)
                .with_action_classes(vec![ActionClass::InternalRecord]),
        );
    }));
}

#[test]
fn a_preview_or_status_tool_that_does_not_exist_on_the_backend_is_refused() {
    // `search` is a tool of another backend.
    let error = refused(|f| {
        tool_mut(f, "ledger", "transfer_funds").preview_tool = Some(tool_name("search"));
    });
    assert_eq!(
        error,
        ValidationError::HelperToolMissing {
            backend: s("ledger"),
            tool: s("transfer_funds"),
            helper_kind: Helper::Preview
        }
    );
    let error = refused(|f| {
        tool_mut(f, "ledger", "transfer_funds").status_tool = Some(tool_name("no_such_tool"));
    });
    assert_eq!(
        error,
        ValidationError::HelperToolMissing {
            backend: s("ledger"),
            tool: s("transfer_funds"),
            helper_kind: Helper::Status
        }
    );
}

#[test]
fn a_preview_or_status_tool_that_is_not_read_only_is_refused() {
    let error = refused(|f| {
        tool_mut(f, "ledger", "transfer_funds").preview_tool = Some(tool_name("add_note"));
    });
    assert_eq!(
        error,
        ValidationError::HelperToolNotReadOnly {
            backend: s("ledger"),
            tool: s("transfer_funds"),
            helper_kind: Helper::Preview
        }
    );
    let error = refused(|f| {
        tool_mut(f, "ledger", "transfer_funds").status_tool = Some(tool_name("add_note"));
    });
    assert_eq!(
        error,
        ValidationError::HelperToolNotReadOnly {
            backend: s("ledger"),
            tool: s("transfer_funds"),
            helper_kind: Helper::Status
        }
    );
    // A helper that records no effect is destructive, so it is not read-only either.
    let error = refused(|f| {
        let unrecorded = bare_tool("unrecorded_preview", "ledger:preview")
            .with_action_classes(vec![ActionClass::InternalRecord]);
        backend_mut(f, "ledger").tools.push(unrecorded);
        tool_mut(f, "ledger", "transfer_funds").preview_tool =
            Some(tool_name("unrecorded_preview"));
    });
    assert!(matches!(
        error,
        ValidationError::HelperToolNotReadOnly {
            helper_kind: Helper::Preview,
            ..
        }
    ));
}

#[test]
fn a_tool_that_names_itself_as_its_helper_is_refused() {
    let error = refused(|f| {
        let tool = tool_mut(f, "ledger", "get_balance");
        tool.preview_tool = Some(tool.name.clone());
    });
    assert_eq!(
        error,
        ValidationError::HelperToolIsSelf {
            backend: s("ledger"),
            tool: s("get_balance"),
            helper_kind: Helper::Preview
        }
    );
}

/// A tool of the given class that states nothing about a preview.
fn tool_in_class(class: ActionClass) -> tatarus_registry::ToolEntry {
    bare_tool("risky", "ledger:risky")
        .with_effect(Effect::Destructive)
        .with_action_classes(vec![class])
}

#[test]
fn a_tool_in_a_class_that_needs_a_preview_must_state_one() {
    for class in [
        ActionClass::ProductionDatabase,
        ActionClass::ProductionFilesystem,
        ActionClass::FinancialTransaction,
    ] {
        let error = refused(|f| backend_mut(f, "ledger").tools.push(tool_in_class(class)));
        assert_eq!(
            error,
            ValidationError::PreviewNotStated {
                backend: s("ledger"),
                tool: s("risky")
            },
            "{class}"
        );
    }
}

#[test]
fn a_preview_is_stated_by_a_preview_tool_or_by_a_declaration() {
    for class in [
        ActionClass::ProductionDatabase,
        ActionClass::ProductionFilesystem,
        ActionClass::FinancialTransaction,
    ] {
        // Declaring that there is no preview is a statement, and the signing page says so.
        assert!(accepted(|f| {
            let mut tool = tool_in_class(class);
            tool.preview_supported = Some(false);
            backend_mut(f, "ledger").tools.push(tool);
        }));
        // The server implements the x-tatarus-preview capability.
        assert!(accepted(|f| {
            let mut tool = tool_in_class(class);
            tool.preview_supported = Some(true);
            backend_mut(f, "ledger").tools.push(tool);
        }));
        // A paired read-only tool.
        assert!(accepted(|f| {
            let mut tool = tool_in_class(class);
            tool.preview_tool = Some(tool_name("preview_transfer"));
            backend_mut(f, "ledger").tools.push(tool);
        }));
    }
}

#[test]
fn the_other_classes_need_no_preview() {
    for class in [
        ActionClass::CodeExecution,
        ActionClass::ExternalSink,
        ActionClass::InternalRecord,
    ] {
        assert!(
            accepted(|f| backend_mut(f, "ledger").tools.push(tool_in_class(class))),
            "{class}"
        );
    }
}

#[test]
fn a_tool_that_records_no_class_is_in_every_class_and_must_state_a_preview() {
    let error = refused(|f| {
        backend_mut(f, "ledger").tools.push(
            bare_tool("unclassified", "ledger:unclassified").with_effect(Effect::Destructive),
        );
    });
    assert_eq!(
        error,
        ValidationError::PreviewNotStated {
            backend: s("ledger"),
            tool: s("unclassified")
        }
    );
    // An empty list is the same as none.
    let error = refused(|f| {
        backend_mut(f, "ledger").tools.push(
            bare_tool("unclassified", "ledger:unclassified")
                .with_effect(Effect::Destructive)
                .with_action_classes(Vec::new()),
        );
    });
    assert!(matches!(error, ValidationError::PreviewNotStated { .. }));
}

#[test]
fn a_tool_that_names_a_preview_tool_and_declares_none_is_refused() {
    let error = refused(|f| {
        let tool = tool_mut(f, "ledger", "transfer_funds");
        tool.preview_supported = Some(false);
    });
    assert_eq!(
        error,
        ValidationError::PreviewContradiction {
            backend: s("ledger"),
            tool: s("transfer_funds")
        }
    );
}

#[test]
fn only_explicitly_classified_internal_reads_can_request_batches() {
    assert!(accepted(|f| {
        let read = tool_mut(f, "ledger", "transfer_status");
        assert!(!read.batched_reads());
        *read = read.clone().with_batched_reads();
    }));
    for (backend, name) in [
        ("ledger", "add_note"),
        ("ledger", "get_balance"),
        ("summary-service", "summarise"),
        ("web-search", "search"),
    ] {
        assert!(matches!(
            refused(|f| {
                let tool = tool_mut(f, backend, name);
                *tool = tool.clone().with_batched_reads();
            }),
            ValidationError::InvalidBatchedReads { .. }
        ));
    }
    for tool in [
        read_tool("transfer_status", "ledger:read").with_idempotent(false),
        read_tool("transfer_status", "ledger:read")
            .with_action_classes(vec![ActionClass::ProductionDatabase]),
        read_tool("transfer_status", "ledger:read")
            .with_source_labels(tatarus_registry::SourceLabels::new(false, true)),
        read_tool("transfer_status", "ledger:read")
            .with_source_labels(tatarus_registry::SourceLabels::new(true, false)),
        read_tool("transfer_status", "ledger:read").with_output_zone(tatarus_core::DataZone::Zone1),
        read_tool("transfer_status", "ledger:read").with_output_zone(tatarus_core::DataZone::Zone3),
    ] {
        assert!(matches!(
            refused(|f| {
                *tool_mut(f, "ledger", "transfer_status") = tool.with_batched_reads();
            }),
            ValidationError::InvalidBatchedReads { .. }
        ));
    }
    assert!(matches!(
        refused(|f| {
            let backend = f
                .backends
                .iter_mut()
                .find(|b| b.name.as_str() == "ledger")
                .unwrap();
            *backend = backend.clone().with_trust_tier(TrustTier::new(2).unwrap());
            *backend
                .tools
                .iter_mut()
                .find(|t| t.name.as_str() == "transfer_status")
                .unwrap() = read_tool("transfer_status", "ledger:read").with_batched_reads();
        }),
        ValidationError::InvalidBatchedReads { .. }
    ));
}

#[test]
fn a_cumulative_limit_needs_a_window() {
    let error = refused(|f| {
        tool_mut(f, "ledger", "transfer_funds").cumulative_limit = Some(CumulativeLimit {
            argument: s("amount_minor"),
            window_secs: 0,
            max_minor_units: 1,
        });
    });
    assert_eq!(
        error,
        ValidationError::LimitWindowEmpty {
            backend: s("ledger"),
            tool: s("transfer_funds")
        }
    );
    assert!(accepted(|f| {
        tool_mut(f, "ledger", "transfer_funds").cumulative_limit = Some(CumulativeLimit {
            argument: s("amount_minor"),
            window_secs: 1,
            max_minor_units: 0,
        });
    }));
}

// ---- Agents and edges -------------------------------------------------------------------

#[test]
fn a_hop_budget_above_the_ceiling_is_refused() {
    assert_eq!(HOPS_CEILING, 3);
    let error = refused(|f| update(&mut f.agents[0], |a| a.with_hop_budget(4)));
    assert_eq!(
        error,
        ValidationError::HopBudgetAboveCeiling {
            agent: s("reconciler"),
            recorded: 4
        }
    );
    for budget in 0..=HOPS_CEILING {
        assert!(accepted(
            |f| update(&mut f.agents[0], |a| a.with_hop_budget(budget))
        ));
    }
    assert!(!accepted(
        |f| update(&mut f.agents[0], |a| a.with_hop_budget(255))
    ));
}

#[test]
fn a_taint_window_below_the_baseline_is_refused() {
    let baseline = TAINT_WINDOW.as_secs();
    assert_eq!(baseline, 900);
    let error = refused(|f| {
        update(&mut f.agents[0], |a| {
            a.with_taint_window_secs(baseline.saturating_sub(1))
        })
    });
    assert_eq!(
        error,
        ValidationError::TaintWindowBelowBaseline {
            agent: s("reconciler"),
            recorded_secs: baseline.saturating_sub(1)
        }
    );
    assert!(!accepted(
        |f| update(&mut f.agents[0], |a| a.with_taint_window_secs(0))
    ));
    // An entry may lengthen the window and never shorten it.
    assert!(accepted(
        |f| update(&mut f.agents[0], |a| a.with_taint_window_secs(baseline))
    ));
    assert!(accepted(|f| update(&mut f.agents[0], |a| a
        .with_taint_window_secs(baseline.saturating_add(1)))));
}

#[test]
fn a_grant_that_names_a_backend_or_scope_that_does_not_exist_is_refused() {
    let error = refused(|f| {
        agent_mut(f, "summariser").grants.push(Grant {
            backend: backend_name("no-such-backend"),
            scopes: vec![scope("ledger:read")],
        });
    });
    assert_eq!(
        error,
        ValidationError::GrantUnknownBackend {
            agent: s("summariser"),
            backend: s("no-such-backend")
        }
    );
    let error = refused(|f| {
        agent_mut(f, "summariser").grants[0]
            .scopes
            .push(scope("ledger:admin"));
    });
    assert_eq!(
        error,
        ValidationError::GrantUnknownScope {
            agent: s("summariser"),
            backend: s("ledger"),
            scope: s("ledger:admin")
        }
    );
}

#[test]
fn a_scope_means_something_only_at_its_own_backend() {
    // `search:read` exists, but at web-search, so granting it at the ledger grants nothing.
    let error = refused(|f| {
        agent_mut(f, "summariser").grants[0]
            .scopes
            .push(scope("search:read"));
    });
    assert!(matches!(
        error,
        ValidationError::GrantUnknownScope { ref backend, ref scope, .. }
            if backend == "ledger" && scope == "search:read"
    ));
}

#[test]
fn delegating_to_or_starting_an_entry_that_is_not_an_agent_is_refused() {
    let error = refused(|f| {
        agent_mut(f, "reconciler")
            .may_delegate_to
            .push(backend_name("ghost"))
    });
    assert_eq!(
        error,
        ValidationError::UnknownDelegate {
            agent: s("reconciler"),
            target: s("ghost")
        }
    );
    // A backend is not an agent, so no agent may delegate to it.
    let error = refused(|f| {
        agent_mut(f, "reconciler")
            .may_delegate_to
            .push(backend_name("ledger"))
    });
    assert!(matches!(error, ValidationError::UnknownDelegate { .. }));

    let error = refused(|f| f.edges[0].may_start.push(backend_name("ghost")));
    assert_eq!(
        error,
        ValidationError::UnknownStartTarget {
            edge: s("edge-main"),
            target: s("ghost")
        }
    );
    let error = refused(|f| f.edges[0].may_start.push(backend_name("ledger")));
    assert!(matches!(error, ValidationError::UnknownStartTarget { .. }));
    assert!(accepted(|f| f.edges[0]
        .may_start
        .push(backend_name("summariser"))));
}

// ---- Routes -----------------------------------------------------------------------------

#[test]
fn a_route_to_a_backend_that_does_not_exist_is_refused() {
    let error = refused(|f| f.routes[0].backend = backend_name("ghost"));
    assert_eq!(
        error,
        ValidationError::RouteBackendMissing {
            route: s("ledger-route"),
            backend: s("ghost")
        }
    );
    // An agent is not a backend.
    let error = refused(|f| f.routes[0].backend = backend_name("reconciler"));
    assert!(matches!(error, ValidationError::RouteBackendMissing { .. }));
}

#[test]
fn a_route_to_a_backend_in_another_namespace_is_refused() {
    let error = refused(|f| f.routes[0].namespace = namespace("tenant-b"));
    assert_eq!(
        error,
        ValidationError::RouteNamespaceMismatch {
            route: s("ledger-route"),
            backend: s("ledger")
        }
    );
}

#[test]
fn a_route_moves_behaviour_thresholds_only_within_their_bounds() {
    let lowest = RouteBehaviour {
        max_calls_per_window: Some(1),
        max_consecutive_same_tool: Some(1),
        max_identical_calls: Some(1),
        max_concurrent_calls: Some(1),
    };
    let highest = RouteBehaviour {
        max_calls_per_window: Some(ROUTE_MAX_CALLS_PER_WINDOW),
        max_consecutive_same_tool: Some(ROUTE_MAX_CONSECUTIVE_SAME_TOOL),
        max_identical_calls: Some(ROUTE_MAX_IDENTICAL_CALLS),
        max_concurrent_calls: Some(ROUTE_MAX_CONCURRENT_CALLS),
    };
    for behaviour in [lowest, highest] {
        assert!(accepted(|f| {
            f.routes[0] = f.routes[0].clone().with_behaviour(behaviour);
        }));
    }
    let none = RouteBehaviour::default();
    for (behaviour, member) in [
        (none, "behaviour"),
        (
            RouteBehaviour {
                max_calls_per_window: Some(ROUTE_MAX_CALLS_PER_WINDOW + 1),
                ..none
            },
            "max_calls_per_window",
        ),
        (
            RouteBehaviour {
                max_consecutive_same_tool: Some(ROUTE_MAX_CONSECUTIVE_SAME_TOOL + 1),
                ..none
            },
            "max_consecutive_same_tool",
        ),
        (
            RouteBehaviour {
                max_identical_calls: Some(ROUTE_MAX_IDENTICAL_CALLS + 1),
                ..none
            },
            "max_identical_calls",
        ),
        (
            RouteBehaviour {
                max_concurrent_calls: Some(ROUTE_MAX_CONCURRENT_CALLS + 1),
                ..none
            },
            "max_concurrent_calls",
        ),
        (
            RouteBehaviour {
                max_concurrent_calls: Some(0),
                ..none
            },
            "max_concurrent_calls",
        ),
    ] {
        assert_eq!(
            refused(|f| f.routes[0] = f.routes[0].clone().with_behaviour(behaviour)),
            ValidationError::InvalidRouteBehaviour {
                route: s("ledger-route"),
                member
            }
        );
    }
}

#[test]
fn a_route_without_behaviour_thresholds_is_written_as_before() {
    let route = valid_file().routes.remove(0);
    let written = to_canonical_string(&to_value(&route).unwrap());
    assert!(!written.contains("behaviour"));
    // The call budget of a delegation tree is not a route setting.
    let unknown = written.replacen('{', r#"{"behaviour":{"max_calls_per_tree":1000},"#, 1);
    let unknown =
        tatarus_canon::parse(unknown.as_bytes(), &tatarus_canon::Limits::DEFAULT).unwrap();
    assert!(from_value::<RouteEntry>(&unknown).is_err());
}

// ---- Approvers, groups and rotas --------------------------------------------------------

#[test]
fn an_approver_with_no_credential_is_refused() {
    let error = refused(|f| f.approvers[0].credentials.clear());
    assert_eq!(
        error,
        ValidationError::ApproverWithoutCredential {
            person: s("person:alice")
        }
    );
}

#[test]
fn an_approver_with_a_credential_that_is_not_es256_is_refused() {
    let error = refused(|f| f.approvers[0].credentials[0] = credential(1, ed25519_key()));
    assert_eq!(
        error,
        ValidationError::CredentialNotEs256 {
            person: s("person:alice")
        }
    );
    // A second credential of another algorithm is refused too, whatever the first is.
    let error = refused(|f| {
        f.approvers[0]
            .credentials
            .push(credential(9, ed25519_key()))
    });
    assert!(matches!(error, ValidationError::CredentialNotEs256 { .. }));
}

#[test]
fn an_approver_with_several_distinct_es256_credentials_is_accepted() {
    assert!(accepted(|f| {
        f.approvers[0]
            .credentials
            .push(credential(9, fresh_es256_key()));
    }));
}

#[test]
fn approvers_that_share_a_credential_id_are_refused() {
    let error = refused(|f| {
        let shared = f.approvers[0].credentials[0].credential_id.clone();
        f.approvers[1].credentials[0].credential_id = shared;
    });
    assert_eq!(
        error,
        ValidationError::CredentialIdShared {
            person: s("person:bob")
        }
    );
}

#[test]
fn approvers_that_share_a_public_key_are_refused() {
    let error = refused(|f| {
        let shared = f.approvers[0].credentials[0].public_key.clone();
        f.approvers[1].credentials[0].public_key = shared;
    });
    assert_eq!(
        error,
        ValidationError::CredentialKeyShared {
            person: s("person:bob")
        }
    );
    // One approver may not list the same credential twice either.
    let error = refused(|f| {
        let again = f.approvers[0].credentials[0].clone();
        f.approvers[0].credentials.push(again);
    });
    assert_eq!(
        error,
        ValidationError::CredentialIdShared {
            person: s("person:alice")
        }
    );
}

#[test]
fn a_group_or_rota_that_names_an_unknown_person_is_refused() {
    let error = refused(|f| f.groups[0].members.push(person("person:ghost")));
    assert_eq!(
        error,
        ValidationError::GroupUnknownPerson {
            group: s("finance-approvers"),
            person: s("person:ghost")
        }
    );
    let error = refused(|f| {
        f.rotas[1].schedule = RotaSchedule::AlwaysOn(vec![person("person:ghost")]);
    });
    assert_eq!(
        error,
        ValidationError::RotaUnknownPerson {
            rota: s("security-oncall"),
            person: s("person:ghost")
        }
    );
    let error = refused(|f| {
        f.rotas[0].schedule = RotaSchedule::Shifts(vec![Shift {
            person: person("person:ghost"),
            from: T0,
            until: T0.plus(HOUR),
        }]);
    });
    assert!(matches!(error, ValidationError::RotaUnknownPerson { .. }));
    // A revoked approver is still a known person.
    assert!(accepted(|f| f.groups[0]
        .members
        .push(person("person:dave"))));
}

#[test]
fn a_shift_that_ends_before_or_when_it_starts_is_refused() {
    for (from, until) in [(T0, T0), (T0.plus(HOUR), T0)] {
        let error = refused(|f| {
            f.rotas[0].schedule = RotaSchedule::Shifts(vec![Shift {
                person: person("person:alice"),
                from,
                until,
            }]);
        });
        assert_eq!(
            error,
            ValidationError::ShiftEmpty {
                rota: s("finance-approvers"),
                person: s("person:alice")
            }
        );
    }
    assert!(accepted(|f| {
        f.rotas[0].schedule = RotaSchedule::Shifts(vec![Shift {
            person: person("person:alice"),
            from: T0,
            until: T0.plus(Duration::from_millis(1)),
        }]);
    }));
}

#[test]
fn a_rota_is_either_always_on_or_shifts_never_both_or_neither() {
    let good = to_value(&valid_file().rotas[1]).unwrap();
    assert!(from_value::<RotaEntry>(&good).is_ok());

    let mut both = good.clone();
    both.as_object_mut()
        .unwrap()
        .insert("shifts", Value::Array(Vec::new()))
        .unwrap();
    assert!(from_value::<RotaEntry>(&both).is_err());

    let mut neither = good;
    neither.as_object_mut().unwrap().remove("always_on");
    assert!(from_value::<RotaEntry>(&neither).is_err());
}

// ---- Text members -----------------------------------------------------------------------

#[test]
fn a_backend_address_must_be_a_dns_name_and_a_port() {
    for good in [
        "ledger.tenant-a.svc.cluster.local:8443",
        "ledger:1",
        "a.b:65535",
        "ledger:443",
    ] {
        assert!(
            accepted(|f| backend_mut(f, "ledger").address = good.to_owned()),
            "{good}"
        );
    }
    for bad in [
        "",
        "ledger",
        "ledger:",
        ":8443",
        "ledger:0",
        "ledger:08443",
        "ledger:65536",
        "ledger:+1",
        "Ledger:8443",
        "ledger_x:8443",
        "-ledger:8443",
        "ledger-:8443",
        "ledger..x:8443",
        "10.0.0.1:8443",
        "169.254.169.254:80",
        "127.1:80",
        "0x7f.1:80",
        "2130706433:80",
        "[::1]:8443",
        "http://ledger:8443",
        "ledger:8443/path",
        "led ger:8443",
    ] {
        assert_eq!(
            refused(|f| backend_mut(f, "ledger").address = bad.to_owned()),
            ValidationError::InvalidText {
                field: TextField::Address,
                entry: s("ledger")
            },
            "{bad:?}"
        );
    }
}

#[test]
fn an_edge_issuer_must_be_an_https_url() {
    for bad in [
        "",
        "http://idp.eval.example",
        "idp.eval.example",
        "https://idp example",
    ] {
        assert_eq!(
            refused(|f| f.edges[0].issuer = bad.to_owned()),
            ValidationError::InvalidText {
                field: TextField::Issuer,
                entry: s("edge-main")
            },
            "{bad:?}"
        );
    }
    let too_long = format!("https://{}", "a".repeat(2048));
    assert!(!accepted(|f| f.edges[0].issuer = too_long.clone()));
    assert!(accepted(
        |f| f.edges[0].issuer = "https://idp.eval.example/realms/main".to_owned()
    ));
}

#[test]
fn an_edge_client_id_must_be_printable_text() {
    for bad in ["", "web app", "web\u{7}app", "w\u{e9}b"] {
        assert_eq!(
            refused(|f| f.edges[0].client_ids.push(bad.to_owned())),
            ValidationError::InvalidText {
                field: TextField::ClientId,
                entry: s("edge-main")
            },
            "{bad:?}"
        );
    }
    assert!(!accepted(|f| f.edges[0].client_ids.push("x".repeat(257))));
    assert!(accepted(|f| f.edges[0].client_ids.push("x".repeat(256))));
}

#[test]
fn argument_names_must_be_printable_text() {
    for bad in ["", "idempotency key", "key\n"] {
        assert_eq!(
            refused(|f| {
                tool_mut(f, "ledger", "transfer_funds").idempotency_key_argument =
                    Some(bad.to_owned());
            }),
            ValidationError::InvalidText {
                field: TextField::IdempotencyKeyArgument,
                entry: s("ledger/transfer_funds")
            },
            "{bad:?}"
        );
        assert_eq!(
            refused(|f| {
                tool_mut(f, "ledger", "transfer_funds").cumulative_limit = Some(CumulativeLimit {
                    argument: bad.to_owned(),
                    window_secs: 60,
                    max_minor_units: 1,
                });
            }),
            ValidationError::InvalidText {
                field: TextField::LimitArgument,
                entry: s("ledger/transfer_funds")
            },
            "{bad:?}"
        );
    }
}

#[test]
fn a_relying_party_id_must_be_a_lowercase_domain_name() {
    for bad in [
        "",
        "Approve.eval.example",
        "10.1.2.3",
        "approve eval",
        "https://approve.eval.example",
    ] {
        assert_eq!(
            refused(|f| f.approvers[0].credentials[0].rp_id = bad.to_owned()),
            ValidationError::InvalidText {
                field: TextField::RpId,
                entry: s("person:alice")
            },
            "{bad:?}"
        );
    }
    assert!(accepted(
        |f| f.approvers[0].credentials[0].rp_id = "localhost".to_owned()
    ));
}

// ---- What the accessors read when a grant is not recorded -------------------------------

#[test]
fn an_agent_that_records_nothing_is_tier_three_level_one_and_shared_mutable() {
    let agent = tatarus_registry::AgentEntry::new(
        backend_name("fresh"),
        spiffe("tenant-a", "fresh"),
        resource("https://agents.eval.example/fresh"),
        person("person:owner-3"),
    );
    assert_eq!(agent.trust_tier(), TrustTier::UNTRUSTED);
    assert_eq!(agent.autonomy_level(), AutonomyLevel::L1);
    assert_eq!(agent.state_isolation(), StateIsolation::SharedMutable);
    let agent = agent
        .with_trust_tier(TrustTier::new(0).unwrap())
        .with_autonomy_level(AutonomyLevel::L5)
        .with_state_isolation(StateIsolation::PerTxnPod);
    assert_eq!(agent.trust_tier().get(), 0);
    assert_eq!(agent.autonomy_level(), AutonomyLevel::L5);
    assert_eq!(agent.state_isolation(), StateIsolation::PerTxnPod);
}

#[test]
fn the_accessors_of_an_agent_never_exceed_the_ceiling_or_fall_below_the_baseline() {
    let mut agent = valid_file().agents[0].clone();
    agent = agent.with_hop_budget(200).with_taint_window_secs(1);
    // A file that records these is refused at load; the accessors do not trust that.
    assert_eq!(agent.hop_budget(), HOPS_CEILING);
    assert_eq!(agent.taint_window(), TAINT_WINDOW);
    let agent = agent.with_hop_budget(1).with_taint_window_secs(7200);
    assert_eq!(agent.hop_budget(), 1);
    assert_eq!(agent.taint_window().as_secs(), 7200);
}

// ---- Review findings: identities that count one human twice, and hosts that are addresses ----

#[test]
fn two_approvers_with_one_user_handle_are_refused() {
    // One human under two person identifiers would meet a two-approver rule alone.
    let error = refused(|f| f.approvers[1].user = f.approvers[0].user.clone());
    assert_eq!(
        error,
        ValidationError::ApproverUserShared {
            person: s("person:bob")
        }
    );
    // An approver with no user handle is not compared with anyone, and two of them are fine.
    assert!(accepted(|f| {
        f.approvers[0].user = None;
        f.approvers[1].user = None;
    }));
}

#[test]
fn a_group_that_lists_one_person_twice_is_refused() {
    let error = refused(|f| f.groups[0].members.push(person("person:alice")));
    assert_eq!(
        error,
        ValidationError::GroupDuplicateMember {
            group: s("finance-approvers"),
            person: s("person:alice")
        }
    );
    // Not only next to each other.
    let error = refused(|f| {
        f.groups[0].members.push(person("person:carol"));
        f.groups[0].members.push(person("person:bob"));
    });
    assert_eq!(
        error,
        ValidationError::GroupDuplicateMember {
            group: s("finance-approvers"),
            person: s("person:bob")
        }
    );
    // The same person in two groups is an ordinary thing.
    assert!(accepted(|f| {
        let again = f.groups[0].clone();
        f.groups.push(tatarus_registry::GroupEntry {
            name: crate::common::group("other-approvers"),
            members: again.members,
        });
    }));
}

#[test]
fn a_host_spelled_as_an_ip_literal_in_hexadecimal_is_refused() {
    // The resolver library reads every part of a dotted number in decimal, octal or
    // hexadecimal, so each of these is an address: 127.0.0.1, 169.254.169.254, and so on.
    for bad in [
        "0x7f.0x0.0x0.0x1:80",
        "0x7f.0x1:80",
        "0x7f000001:80",
        "0xa9fea9fe:80",
        "127.0.0.0x1:80",
        "1.2.3.0x4:80",
        "0x0:80",
        "0x:80",
        "0xabcdef:80",
    ] {
        assert_eq!(
            refused(|f| backend_mut(f, "ledger").address = bad.to_owned()),
            ValidationError::InvalidText {
                field: TextField::Address,
                entry: s("ledger")
            },
            "{bad:?}"
        );
    }
    // A name that only looks like one is a name.
    for good in [
        "0xg:80",
        "0x-a:80",
        "00x1:80",
        "a0x1:80",
        "x0.example:80",
        "0x7f.example:80",
        "0x1.example.com:80",
    ] {
        assert!(
            accepted(|f| backend_mut(f, "ledger").address = good.to_owned()),
            "{good:?}"
        );
    }
    // The relying-party ID is a host name under the same rule.
    for bad in ["0xa9fea9fe", "approve.0x1", "0x7f.0x0.0x0.0x1"] {
        assert_eq!(
            refused(|f| f.approvers[0].credentials[0].rp_id = bad.to_owned()),
            ValidationError::InvalidText {
                field: TextField::RpId,
                entry: s("person:alice")
            },
            "{bad:?}"
        );
    }
}

#[test]
fn a_credential_id_is_sixteen_to_1023_bytes_of_canonical_base64url() {
    let id = |len: usize| CredentialId::parse(&b64url_encode(&vec![7_u8; len]));
    for len in [16, 17, 32, 1022, 1023] {
        assert!(id(len).is_ok(), "{len} bytes");
    }
    for len in [0, 1, 15, 1024, 5000] {
        assert_eq!(id(len), Err(CredentialIdError::Length), "{len} bytes");
    }
    // One spelling of each identifier: padding, another alphabet and spare bits are refused.
    let canonical = b64url_encode(&[7_u8; 16]);
    assert!(CredentialId::parse(&canonical).is_ok());
    for bad in [
        format!("{canonical}=="),
        canonical.replace('B', "+"),
        canonical.replace('B', "/"),
        // 16 bytes leave four spare bits in the last character, which must be zero.
        format!("{}B", &canonical[..canonical.len() - 1]),
    ] {
        assert_eq!(
            CredentialId::parse(&bad),
            Err(CredentialIdError::NotBase64Url),
            "{bad:?}"
        );
    }
}
