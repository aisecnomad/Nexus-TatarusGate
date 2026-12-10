//! "A value with no valid signature counts as the most dangerous one, and so does a value
//! that is missing." What each accessor reads when the file does not record a grant, and
//! that a value the file does record is read as recorded.

use tatarus_canon::{Limits, Value, canonical_bytes_of, from_value, parse_as, to_value};
use tatarus_core::{
    ActionClass, AutonomyLevel, DataZone, Effect, PostKillExecution, RevocationCheck, TaintFlags,
    TrustTier,
};
use tatarus_registry::{AgentEntry, BackendEntry, SourceLabels, StateIsolation, ToolEntry};

use crate::common::{World, backend_mut, backend_name, bare_tool, tool_name, valid_file};

/// The JSON of a tool entry that records nothing but what is mandatory: exactly what a
/// file looks like when its author leaves the grants out.
fn unrecorded_tool_json() -> Vec<u8> {
    canonical_bytes_of(&bare_tool("unrecorded", "ledger:unrecorded")).unwrap()
}

fn parse_tool(json: &[u8]) -> ToolEntry {
    parse_as(json, &Limits::DEFAULT).unwrap()
}

#[test]
fn a_tool_entry_with_no_grants_does_not_even_write_them() {
    let value = to_value(&bare_tool("unrecorded", "ledger:unrecorded")).unwrap();
    for member in [
        "action_classes",
        "effect",
        "idempotent",
        "source_labels",
        "output_zone",
        "post_kill_execution",
    ] {
        assert!(value.get(member).is_none(), "{member}");
    }
}

#[test]
fn a_tool_entry_with_no_action_classes_no_effect_and_no_idempotent_member_reads_as_the_most_dangerous()
 {
    let tool = parse_tool(&unrecorded_tool_json());
    // Every high-impact class, and not the one class that is not high-impact.
    for class in ActionClass::HIGH_IMPACT {
        assert!(tool.action_classes().contains(class), "{class}");
    }
    assert!(!tool.action_classes().contains(ActionClass::InternalRecord));
    assert!(tool.action_classes().is_high_impact());
    assert_eq!(tool.effect(), Effect::Destructive);
    assert!(!tool.idempotent());
    // And, for the other grants that can be left out:
    assert_eq!(tool.source_labels(), TaintFlags::ALL);
    assert_eq!(tool.output_zone(), DataZone::Zone3);
    // An effect nobody said may outlive a kill may not.
    assert_eq!(tool.post_kill_execution(), PostKillExecution::Unacceptable);
    assert_eq!(
        bare_tool("t", "s:t")
            .with_post_kill_execution(PostKillExecution::Acceptable)
            .post_kill_execution(),
        PostKillExecution::Acceptable
    );
}

#[test]
fn an_empty_class_list_reads_as_every_high_impact_class_too() {
    let mut value = from_value::<Value>(&to_value(&bare_tool("t", "s:t")).unwrap()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("action_classes", Value::Array(Vec::new()))
        .unwrap();
    let tool: ToolEntry = from_value(&value).unwrap();
    for class in ActionClass::HIGH_IMPACT {
        assert!(tool.action_classes().contains(class), "{class}");
    }
}

#[test]
fn a_grant_that_is_recorded_is_read_as_recorded() {
    let tool = bare_tool("t", "s:t")
        .with_action_classes(vec![ActionClass::InternalRecord])
        .with_effect(Effect::ReadOnly)
        .with_idempotent(true)
        .with_source_labels(SourceLabels::new(false, false))
        .with_output_zone(DataZone::Zone1);
    let tool: ToolEntry = parse_as(&canonical_bytes_of(&tool).unwrap(), &Limits::DEFAULT).unwrap();
    assert!(!tool.action_classes().is_high_impact());
    assert!(tool.action_classes().contains(ActionClass::InternalRecord));
    assert_eq!(tool.effect(), Effect::ReadOnly);
    assert!(tool.idempotent());
    assert_eq!(tool.source_labels(), TaintFlags::CLEAN);
    assert_eq!(tool.output_zone(), DataZone::Zone1);
}

#[test]
fn a_source_label_that_is_not_recorded_is_set_whatever_the_other_says() {
    for (json, untrusted, sensitive) in [
        (r#"{}"#, true, true),
        (r#"{"untrusted_content":false}"#, false, true),
        (r#"{"sensitive_data":false}"#, true, false),
        (
            r#"{"untrusted_content":false,"sensitive_data":false}"#,
            false,
            false,
        ),
        (
            r#"{"untrusted_content":true,"sensitive_data":false}"#,
            true,
            false,
        ),
    ] {
        let labels: SourceLabels = parse_as(json.as_bytes(), &Limits::DEFAULT).unwrap();
        assert_eq!(
            labels.flags(),
            TaintFlags {
                untrusted_content: untrusted,
                sensitive_data: sensitive
            },
            "{json}"
        );
    }
    assert_eq!(SourceLabels::default().flags(), TaintFlags::ALL);
}

#[test]
fn an_agent_that_does_not_record_its_grants_reads_as_tier_three_level_one_and_shared_mutable() {
    let mut value = to_value(&valid_file().agents[0]).unwrap();
    let members = value.as_object_mut().unwrap();
    for member in ["trust_tier", "autonomy_level", "state_isolation"] {
        assert!(
            members.remove(member).is_some(),
            "{member} is in the valid file"
        );
    }
    let agent: AgentEntry = from_value(&value).unwrap();
    assert_eq!(agent.trust_tier(), TrustTier::UNTRUSTED);
    assert_eq!(agent.autonomy_level(), AutonomyLevel::L1);
    assert_eq!(agent.state_isolation(), StateIsolation::SharedMutable);
}

#[test]
fn a_backend_that_does_not_record_its_grants_is_agentic_and_tier_three() {
    let mut value = to_value(&valid_file().backends[0]).unwrap();
    let members = value.as_object_mut().unwrap();
    for member in ["agentic", "trust_tier", "revocation_check"] {
        assert!(
            members.remove(member).is_some(),
            "{member} is in the valid file"
        );
    }
    let backend: BackendEntry = from_value(&value).unwrap();
    assert!(backend.agentic());
    assert_eq!(backend.trust_tier(), TrustTier::UNTRUSTED);
    // A revocation check nobody declared is not relied on.
    assert_eq!(backend.revocation_check(), RevocationCheck::NotOrdered);

    let recorded = valid_file().backends[0].clone();
    assert!(!recorded.agentic());
    assert_eq!(recorded.trust_tier().get(), 1);
    assert_eq!(
        recorded.revocation_check(),
        RevocationCheck::OrderedWithCommit
    );
}

#[test]
fn a_value_that_is_not_a_valid_grant_is_an_error_and_never_a_default() {
    let base = to_value(&bare_tool("t", "s:t")).unwrap();
    for (member, bad) in [
        ("effect", Value::from("read-only")),
        ("effect", Value::from("Destructive")),
        ("effect", Value::from(1_i32)),
        ("action_classes", Value::from("external_sink")),
        (
            "action_classes",
            Value::Array(vec![Value::from("everything")]),
        ),
        ("idempotent", Value::from("yes")),
        ("output_zone", Value::from(4_i32)),
        ("output_zone", Value::from("zone3")),
        ("source_labels", Value::Bool(true)),
        ("post_kill_execution", Value::from("Acceptable")),
        ("post_kill_execution", Value::from("sometimes")),
        ("post_kill_execution", Value::Bool(false)),
    ] {
        let mut value = base.clone();
        value
            .as_object_mut()
            .unwrap()
            .insert(member, bad.clone())
            .unwrap();
        assert!(
            from_value::<ToolEntry>(&value).is_err(),
            "{member} = {bad:?} was read"
        );
    }

    let backend = to_value(&valid_file().backends[0]).unwrap();
    for (member, bad) in [
        ("revocation_check", Value::from("ordered")),
        ("revocation_check", Value::from("OrderedWithCommit")),
        ("revocation_check", Value::Bool(true)),
    ] {
        let mut value = backend.clone();
        let members = value.as_object_mut().unwrap();
        members.remove(member);
        members.insert(member, bad.clone()).unwrap();
        assert!(
            from_value::<BackendEntry>(&value).is_err(),
            "{member} = {bad:?} was read"
        );
    }

    let agent = to_value(&valid_file().agents[0]).unwrap();
    for (member, bad) in [
        ("trust_tier", Value::from(4_i32)),
        ("trust_tier", Value::from("tier2")),
        ("autonomy_level", Value::from("L6")),
        ("autonomy_level", Value::from(3_i32)),
        ("state_isolation", Value::from("isolated")),
    ] {
        let mut value = agent.clone();
        let members = value.as_object_mut().unwrap();
        members.remove(member);
        members.insert(member, bad.clone()).unwrap();
        assert!(
            from_value::<AgentEntry>(&value).is_err(),
            "{member} = {bad:?} was read"
        );
    }
}

#[test]
fn a_member_that_the_type_does_not_have_is_an_error_and_never_dropped() {
    let mut tool = to_value(&bare_tool("t", "s:t")).unwrap();
    tool.as_object_mut()
        .unwrap()
        .insert("effect_hint", Value::from("read_only"))
        .unwrap();
    assert!(from_value::<ToolEntry>(&tool).is_err());

    let mut agent = to_value(&valid_file().agents[0]).unwrap();
    agent
        .as_object_mut()
        .unwrap()
        .insert("autonomy", Value::from("L5"))
        .unwrap();
    assert!(from_value::<AgentEntry>(&agent).is_err());
}

#[test]
fn a_member_that_is_mandatory_cannot_be_left_out() {
    for member in [
        "name",
        "definition",
        "pin",
        "scope",
        "backend_enforces_preview_digest",
    ] {
        let mut value = to_value(&bare_tool("t", "s:t")).unwrap();
        assert!(value.as_object_mut().unwrap().remove(member).is_some());
        assert!(from_value::<ToolEntry>(&value).is_err(), "{member}");
    }
    for member in [
        "name",
        "spiffe_id",
        "resource",
        "owner",
        "scheduled",
        "hop_budget",
        "grants",
    ] {
        let mut value = to_value(&valid_file().agents[0]).unwrap();
        assert!(value.as_object_mut().unwrap().remove(member).is_some());
        assert!(from_value::<AgentEntry>(&value).is_err(), "{member}");
    }
}

#[test]
fn a_loaded_registry_gives_a_tool_that_records_nothing_the_most_dangerous_reading() {
    let world = World::new();
    let mut file = valid_file();
    // Stating that there is no preview is what lets an unclassified tool through the
    // preview rule: the rest of what the entry leaves out is still read as dangerous.
    let mut tool = bare_tool("unrecorded", "ledger:unrecorded");
    tool.preview_supported = Some(false);
    backend_mut(&mut file, "ledger").tools.push(tool);
    let registry = world.load_file(&file).unwrap();

    let tool = registry
        .tool(&backend_name("ledger"), &tool_name("unrecorded"))
        .unwrap();
    assert_eq!(tool.effect(), Effect::Destructive);
    assert!(!tool.idempotent());
    assert_eq!(tool.source_labels(), TaintFlags::ALL);
    assert_eq!(tool.output_zone(), DataZone::Zone3);
    for class in ActionClass::HIGH_IMPACT {
        assert!(tool.action_classes().contains(class), "{class}");
    }
    // The destructive tool has the scope to itself.
    assert_eq!(
        registry
            .tools_in_scope(
                &backend_name("ledger"),
                &crate::common::scope("ledger:unrecorded")
            )
            .len(),
        1
    );
}
