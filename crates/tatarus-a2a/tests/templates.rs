//! A table-driven oracle for the member lists.
//!
//! For each operation in each form there is a request that uses every member
//! the protocol gives it. Edits of that request are then classified, and the
//! result must be the one the specification implies:
//!
//! * the full request is accepted, and what the gateway reads from it is what
//!   an independent JSON reader finds at the documented place in the bytes the
//!   gateway would forward;
//! * a member added to any object that has a fixed member list is refused,
//!   whatever its name, and the same member in a free-form object
//!   (`metadata`, `data`) changes nothing;
//! * a member that is required, removed, is refused;
//! * an identifier replaced by `null`, an empty string, a number, an array, an
//!   object or a boolean is refused.
//!
//! A change to the grammar in the crate that is not made here as well fails
//! one of these, and the other way round.

// Integration tests assert with `unwrap` and `panic`, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{INJECTED_NAMES, pointer, pointer_mut, read, remove, templates};
use serde_json::{Value, json};

#[test]
fn every_full_request_is_accepted_and_read_as_the_independent_reader_reads_it() {
    for template in templates() {
        let request = read(&template, &template.params)
            .unwrap_or_else(|e| panic!("{}: {e:?}", template.method));
        assert_eq!(
            request.operation(),
            template.operation,
            "{}",
            template.method
        );
        assert_eq!(request.form(), template.form, "{}", template.method);

        // What a different parser finds in the bytes that would be forwarded.
        let forwarded: Value = serde_json::from_slice(&request.canonical_bytes()).unwrap();
        let params = &forwarded["params"];
        let text = |path: Option<&str>| {
            path.and_then(|p| pointer(params, p))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        assert_eq!(
            request.task_id().map(str::to_owned),
            text(template.task),
            "{} task",
            template.method
        );
        assert_eq!(
            request.context_id().map(str::to_owned),
            text(template.context),
            "{} context",
            template.method
        );
        assert_eq!(
            request.config_id().map(str::to_owned),
            text(template.config),
            "{} config",
            template.method
        );
        assert_eq!(
            request.tenant().map(str::to_owned),
            text(template.tenant),
            "{} tenant",
            template.method
        );
        let references: Vec<String> = template
            .references
            .and_then(|p| pointer(params, p))
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            request.reference_task_ids(),
            references.as_slice(),
            "{} references",
            template.method
        );
        assert_eq!(forwarded["method"], template.method);
        assert_eq!(forwarded["id"], 7);
    }
}

#[test]
fn a_member_added_to_an_object_with_a_fixed_list_is_always_refused() {
    for template in templates() {
        for path in template.closed {
            let object = pointer(&template.params, path).unwrap();
            let Value::Object(existing) = object else {
                panic!("{path} is not an object")
            };
            for name in INJECTED_NAMES {
                if existing.contains_key(*name) {
                    continue;
                }
                let mut params = template.params.clone();
                let Value::Object(map) = pointer_mut(&mut params, path).unwrap() else {
                    panic!("{path} is not an object")
                };
                map.insert((*name).to_owned(), json!("victim"));
                let result = read(&template, &params);
                assert!(
                    result.is_err(),
                    "{} accepted {name:?} added at {path}: {result:?}",
                    template.method
                );
            }
        }
    }
}

#[test]
fn a_member_added_to_a_free_object_changes_nothing() {
    for template in templates() {
        let baseline = read(&template, &template.params).unwrap();
        for path in template.free {
            for name in INJECTED_NAMES {
                let mut params = template.params.clone();
                let target = pointer_mut(&mut params, path).unwrap();
                if let Value::Object(map) = target {
                    map.insert((*name).to_owned(), json!("anything"));
                } else {
                    *target = json!({ *name: "anything" });
                }
                let request = read(&template, &params)
                    .unwrap_or_else(|e| panic!("{} {path} {name:?}: {e:?}", template.method));
                assert_eq!(request.task_id(), baseline.task_id());
                assert_eq!(request.context_id(), baseline.context_id());
                assert_eq!(request.reference_task_ids(), baseline.reference_task_ids());
                assert_eq!(request.tenant(), baseline.tenant());
            }
        }
    }
}

#[test]
fn a_required_member_that_is_removed_is_refused() {
    for template in templates() {
        for path in template.required {
            let mut params = template.params.clone();
            assert!(remove(&mut params, path), "{} {path}", template.method);
            let result = read(&template, &params);
            assert!(
                result.is_err(),
                "{} accepted a request without {path}: {result:?}",
                template.method
            );
        }
    }
}

#[test]
fn an_identifier_that_is_not_one_is_refused() {
    let wrong = [
        json!(null),
        json!(""),
        json!(0),
        json!(1.5),
        json!(true),
        json!([]),
        json!({}),
        json!(["a"]),
        json!("a b"),
        json!("a\nb"),
        json!("a\u{0}b"),
        json!("a\u{a0}b"),
        json!("x".repeat(257)),
    ];
    for template in templates() {
        for path in template.identifiers {
            for value in &wrong {
                let mut params = template.params.clone();
                *pointer_mut(&mut params, path).unwrap() = value.clone();
                let result = read(&template, &params);
                assert!(
                    result.is_err(),
                    "{} accepted {value} as the identifier at {path}: {result:?}",
                    template.method
                );
            }
        }
    }
}

#[test]
fn an_identifier_that_is_one_is_accepted_and_read_back_as_it_is() {
    for template in templates() {
        for path in template.identifiers {
            for good in ["a", "ID_1", "a/b:c-d.e", "é", "x".repeat(256).as_str()] {
                let mut params = template.params.clone();
                *pointer_mut(&mut params, path).unwrap() = json!(good);
                let request = read(&template, &params)
                    .unwrap_or_else(|e| panic!("{} {path} {good:?}: {e:?}", template.method));
                let forwarded: Value = serde_json::from_slice(&request.canonical_bytes()).unwrap();
                assert_eq!(pointer(&forwarded["params"], path), Some(&json!(good)));
            }
        }
    }
}

#[test]
fn parameters_that_both_forms_accept_mean_the_same_thing_in_both() {
    // The two member lists of an operation overlap (`CancelTask` takes `id`
    // and `metadata` in both). Where the same parameters are acceptable to
    // both, they must name the same task, context, references and tenant, so
    // that nothing can be gained by presenting a request in the other form.
    let all = templates();
    for template in &all {
        for other in all
            .iter()
            .filter(|o| o.operation == template.operation && o.form != template.form)
        {
            let Ok(mine) = read(template, &template.params) else {
                continue;
            };
            let Ok(theirs) = read(other, &template.params) else {
                continue;
            };
            assert_eq!(
                mine.task_id(),
                theirs.task_id(),
                "{} / {}",
                template.method,
                other.method
            );
            assert_eq!(
                mine.context_id(),
                theirs.context_id(),
                "{} / {}",
                template.method,
                other.method
            );
            assert_eq!(
                mine.reference_task_ids(),
                theirs.reference_task_ids(),
                "{} / {}",
                template.method,
                other.method
            );
            assert_eq!(
                mine.tenant(),
                theirs.tenant(),
                "{} / {}",
                template.method,
                other.method
            );
            assert_eq!(
                mine.config_id(),
                theirs.config_id(),
                "{} / {}",
                template.method,
                other.method
            );
        }
    }
}

#[test]
fn most_parameters_are_acceptable_to_one_form_only() {
    // A count, so that a change that makes the two grammars converge shows up
    // as a decision and not as a surprise.
    let all = templates();
    let mut shared = Vec::new();
    for template in &all {
        for other in all
            .iter()
            .filter(|o| o.operation == template.operation && o.form != template.form)
        {
            if read(other, &template.params).is_ok() {
                shared.push(format!("{} -> {}", template.method, other.method));
            }
        }
    }
    shared.sort();
    assert_eq!(
        shared,
        [
            // `{}` is a valid card request in both forms, and the 1.0 one has
            // a tenant that 0.3 does not.
            "agent/getAuthenticatedExtendedCard -> GetExtendedAgentCard",
            // `id` and `metadata` are the whole of `CancelTask` in both.
            "tasks/cancel -> CancelTask",
        ]
    );
}
