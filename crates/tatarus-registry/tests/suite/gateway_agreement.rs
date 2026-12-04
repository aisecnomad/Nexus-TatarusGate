//! The gateway's `tools/list` filter and the Registry's pin agree on which
//! tool definitions may be served.
//!
//! Each keeps its own list of the members a tool may carry, because the
//! gateway does not depend on the Registry. This is the one place where both
//! are linked, so it is where a change to one list and not the other fails.
//!
//! The first test compares the two lists. The others try definitions: they
//! catch a difference that shows on the members they name, which a list
//! comparison does not need to be told.

use std::collections::BTreeSet;

use tatarus_canon::{Object, Value};
use tatarus_core::ToolName;
use tatarus_mcp::{Era, SERVED_TOOL_MEMBERS, ToolsListError, filter_tools_list};
use tatarus_registry::pin::{COVERED_MEMBERS, PinError, pin_tool_definition};

fn granted() -> BTreeSet<ToolName> {
    BTreeSet::from([ToolName::parse("t").unwrap()])
}

/// A page of one tool.
fn page(tool: &Object) -> Value {
    let mut result = Object::new();
    result
        .insert("tools", Value::Array(vec![Value::Object(tool.clone())]))
        .unwrap();
    Value::Object(result)
}

/// A value of the type a covered member must have.
fn right_value(member: &str) -> Value {
    match member {
        "name" => Value::from("t"),
        "title" | "description" => Value::from("x"),
        _ => Value::Object(Object::new()),
    }
}

/// A tool with a name, an input schema and `member` set to `value`.
fn tool_with(member: &str, value: Value) -> Object {
    let mut tool = Object::new();
    tool.insert("name", Value::from("t")).unwrap();
    tool.insert("inputSchema", Value::Object(Object::new()))
        .unwrap();
    tool.remove(member);
    tool.insert(member, value).unwrap();
    tool
}

fn served(tool: &Object) -> Result<Value, ToolsListError> {
    // Every definition is approved, so that what is refused here is refused by
    // the filter's own rules and not by a pin check. The filter and the pin
    // check together are tested in `served_list.rs`.
    filter_tools_list(
        &page(tool),
        &granted(),
        |definitions| vec![true; definitions.len()],
        Era::Legacy,
    )
    .map(|list| list.result().clone())
}

#[test]
fn the_two_lists_name_the_same_members() {
    // Compared as sets, because the order is each crate's own. The tests below
    // can only try the names someone thought of; a member that one list gained
    // and the other did not is found here, whatever it is called.
    let gateway: BTreeSet<&str> = SERVED_TOOL_MEMBERS.into_iter().collect();
    let pin: BTreeSet<&str> = COVERED_MEMBERS.into_iter().collect();
    assert_eq!(
        gateway.len(),
        SERVED_TOOL_MEMBERS.len(),
        "the gateway's list repeats a name"
    );
    assert_eq!(
        pin.len(),
        COVERED_MEMBERS.len(),
        "the pin's list repeats a name"
    );
    assert_eq!(gateway, pin);
}

#[test]
fn a_definition_the_pin_covers_is_served_as_it_is() {
    for member in COVERED_MEMBERS {
        let tool = tool_with(member, right_value(member));
        let definition = Value::Object(tool.clone());
        assert!(pin_tool_definition(&definition).is_ok(), "{member}");
        let result = served(&tool).unwrap_or_else(|error| panic!("{member}: {error:?}"));
        // What is served is the definition, member for member, so its pin is
        // the pin of what was registered.
        let Some(Value::Array(tools)) = result.get("tools") else {
            panic!("{member}: no tools");
        };
        assert_eq!(tools, &[definition], "{member}");
    }
}

#[test]
fn a_member_outside_the_covered_set_is_refused_by_both() {
    for member in [
        "icons",
        "execution",
        "x-vendor",
        "Title",
        "input_schema",
        "",
    ] {
        let tool = tool_with(member, Value::Object(Object::new()));
        assert_eq!(
            pin_tool_definition(&Value::Object(tool.clone())),
            Err(PinError::UnsupportedMember),
            "{member:?}"
        );
        assert_eq!(
            served(&tool).unwrap_err(),
            ToolsListError::BadTool,
            "{member:?}"
        );
    }
}

#[test]
fn a_covered_member_of_the_wrong_type_is_refused_by_both() {
    // A string where an object belongs, and an object where a string belongs.
    for member in COVERED_MEMBERS {
        if member == "name" {
            continue;
        }
        let wrong = if matches!(member, "title" | "description") {
            Value::Object(Object::new())
        } else {
            Value::from("x")
        };
        let tool = tool_with(member, wrong);
        assert!(
            matches!(
                pin_tool_definition(&Value::Object(tool.clone())),
                Err(PinError::WrongType { .. })
            ),
            "{member}"
        );
        assert_eq!(
            served(&tool).unwrap_err(),
            ToolsListError::BadTool,
            "{member}"
        );
    }
}

#[test]
fn a_null_for_an_optional_member_is_where_the_two_differ() {
    // The pin reads `null` as absent for these five members, as the reference
    // tool's gateway path does, so a registered tool whose server shows one has
    // the registered pin. The filter does not read it as absent and refuses the
    // list. That is the stricter side, and it can only deny; recorded here so
    // that a change to either side is a decision and not an accident.
    for member in [
        "inputSchema",
        "annotations",
        "title",
        "outputSchema",
        "_meta",
    ] {
        let tool = tool_with(member, Value::Null);
        let definition = Value::Object(tool.clone());
        assert!(pin_tool_definition(&definition).is_ok(), "{member}");
        assert_eq!(
            served(&tool).unwrap_err(),
            ToolsListError::BadTool,
            "{member}"
        );
    }
}
