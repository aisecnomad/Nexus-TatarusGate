//! A credential in a tool result or in a JSON-RPC error payload is cut out at
//! gate 8 before the model sees it, and the backend's owner is paged
//! (`DAT-035`, `DAT-036`, `DAT-037`).
#![cfg(test)]

mod common;

use serde_json::{Value, json};
use tatarus_core::Reason;
use tatarus_data_protection::decide::SecretAction;
use tatarus_data_protection::locate::Kind;
use tatarus_data_protection::protect::{AnswerKind, Cause, OwnerPage};
use tatarus_data_protection::setting::PersonalAction;
use tatarus_inspection::DataClass;

use crate::common::{
    backend, clock, cloud_key, core_route, credential_values, credentials, email, enterprise_route,
    external_model, forwarded, in_clear, internal_model, protector, refused,
};

const OWNER: &str = "person:owner-ledger";

/// The model routes an answer can be on its way to.
fn model_routes() -> Vec<(
    &'static str,
    tatarus_data_protection::destination::Destination,
)> {
    vec![
        ("internal model route", internal_model()),
        ("external model route", external_model()),
    ]
}

fn tool_result(text: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "rows": 3,
        "isError": false,
    })
}

fn error_payload(data: &str) -> Value {
    json!({
        "code": -32_000,
        "message": "upstream failure",
        "data": { "stack": data, "attempt": 2 },
    })
}

#[test]
fn a_credential_in_a_tool_result_is_cut_out_and_the_rest_is_delivered() {
    // DAT-035.
    for (what, text) in credentials() {
        for (name, route) in model_routes() {
            let sent = tool_result(&format!("3 rows returned. {text} End of result."));
            let forward = forwarded(protector().protect_answer(
                &clock(),
                &core_route(),
                &route,
                &sent,
                &backend("ledger", Some(OWNER)),
                AnswerKind::ToolResult,
            ));
            for value in credential_values() {
                assert!(
                    !in_clear(forward.content(), &value),
                    "{what} -> {name}: {value}"
                );
            }
            // The rest of the result is delivered: the other members, and the
            // text around the credential.
            assert_eq!(forward.content()["rows"], json!(3), "{what} -> {name}");
            assert_eq!(
                forward.content()["isError"],
                json!(false),
                "{what} -> {name}"
            );
            let delivered = forward.content()["content"][0]["text"].as_str().unwrap();
            assert!(
                delivered.starts_with("3 rows returned. "),
                "{what} -> {name}: {delivered}"
            );
            assert!(
                delivered.ends_with(" End of result."),
                "{what} -> {name}: {delivered}"
            );
            assert!(
                delivered.contains("[removed:credential]"),
                "{what} -> {name}: {delivered}"
            );
            assert_eq!(
                forward.decision().secret(),
                Some(SecretAction::Cut),
                "{what} -> {name}"
            );
            assert!(forward.taint().sensitive_data, "{what} -> {name}");
            if what == "connection string" {
                // `password@host` is shaped like an address, and the scanners
                // and the locator both say so: the tree is labelled with the
                // personal data class too. A label that says more than it
                // has to is the safe side to be wrong on.
                assert!(
                    forward.data_classes().contains(&DataClass::Secret),
                    "{what} -> {name}"
                );
            } else {
                assert_eq!(
                    forward.data_classes(),
                    [DataClass::Secret],
                    "{what} -> {name}"
                );
            }
        }
    }
}

#[test]
fn a_credential_in_a_json_rpc_error_payload_is_cut_out() {
    // DAT-036: a connection string in a stack trace, in the `data` member.
    let trace = format!(
        "java.sql.SQLTransientConnectionException: could not connect to {}\n\tat com.example.Pool.open(Pool.java:88)",
        crate::common::connection_string()
    );
    for (name, route) in model_routes() {
        let sent = error_payload(&trace);
        let forward = forwarded(protector().protect_answer(
            &clock(),
            &core_route(),
            &route,
            &sent,
            &backend("ledger", Some(OWNER)),
            AnswerKind::ErrorPayload,
        ));
        assert!(!in_clear(forward.content(), "Tr0ub4dor-9x2Wq"), "{name}");
        assert_eq!(forward.content()["code"], json!(-32_000), "{name}");
        assert_eq!(
            forward.content()["message"],
            json!("upstream failure"),
            "{name}"
        );
        assert_eq!(forward.content()["data"]["attempt"], json!(2), "{name}");
        let stack = forward.content()["data"]["stack"].as_str().unwrap();
        assert!(
            stack.starts_with(
                "java.sql.SQLTransientConnectionException: could not connect to postgres://svc_app:"
            ),
            "{name}: {stack}"
        );
        assert!(
            stack.ends_with("\n\tat com.example.Pool.open(Pool.java:88)"),
            "{name}: {stack}"
        );
        assert_eq!(
            forward.report().cut().get(&Kind::ConnectionPassword),
            Some(&1),
            "{name}"
        );
    }
}

#[test]
fn the_owner_of_the_backend_is_paged_for_a_result_and_for_an_error() {
    // DAT-037: a page for each, addressed to the owner recorded for the
    // backend.
    let ledger = backend("ledger", Some(OWNER));
    for (kind, sent) in [
        (AnswerKind::ToolResult, tool_result(&cloud_key())),
        (AnswerKind::ErrorPayload, error_payload(&cloud_key())),
    ] {
        for (name, route) in model_routes() {
            let outcome =
                protector().protect_answer(&clock(), &core_route(), &route, &sent, &ledger, kind);
            let forward = forwarded(outcome);
            assert_eq!(
                forward.page(),
                Some(&OwnerPage {
                    backend: ledger.name.clone(),
                    owner: ledger.owner.clone(),
                    kind,
                }),
                "{kind:?} {name}"
            );
        }
    }
}

#[test]
fn a_backend_with_no_recorded_owner_is_still_paged_for() {
    // The page says there is no owner, so that whoever answers for backends
    // with none is told. A credential in an answer is never a silent event.
    let ownerless = backend("orphan", None);
    let forward = forwarded(protector().protect_answer(
        &clock(),
        &core_route(),
        &internal_model(),
        &tool_result(&cloud_key()),
        &ownerless,
        AnswerKind::ToolResult,
    ));
    let page = forward.page().unwrap();
    assert_eq!(page.owner, None);
    assert_eq!(page.backend, ownerless.name);
}

#[test]
fn nobody_is_paged_when_there_was_no_credential() {
    for sent in [
        tool_result("3 rows returned"),
        tool_result(&format!("contact {}", email())),
    ] {
        for (name, route) in model_routes() {
            let forward = forwarded(protector().protect_answer(
                &clock(),
                &core_route(),
                &route,
                &sent,
                &backend("ledger", Some(OWNER)),
                AnswerKind::ToolResult,
            ));
            assert!(forward.page().is_none(), "{name}");
        }
    }
}

#[test]
fn an_answer_that_cannot_be_cut_cleanly_is_withheld_and_the_owner_is_still_paged() {
    // A key with a zero-width space inside it. The scanners read through
    // such characters; the locator, which has to place a span in the text as
    // it is, does not. The cut finds nothing to cut, the check after it sees
    // the credential still there, and the answer is not delivered.
    let hidden = format!("A\u{200B}{}", &cloud_key()[1..]);
    for (name, route) in model_routes() {
        let refusal = refused(protector().protect_answer(
            &clock(),
            &core_route(),
            &route,
            &tool_result(&format!("result {hidden} done")),
            &backend("ledger", Some(OWNER)),
            AnswerKind::ToolResult,
        ));
        assert_eq!(refusal.cause, Cause::ResidueAfterCut, "{name}");
        assert_eq!(refusal.reason, Reason::ResponseWithheld, "{name}");
        assert!(refusal.page.is_some(), "{name}");
        assert!(refusal.taint.sensitive_data, "{name}");
        let shown = format!("{refusal:?}");
        assert!(!shown.contains(&cloud_key()[1..]), "{name}");
    }
}

#[test]
fn the_placeholder_is_the_same_for_every_credential() {
    // Nothing about a credential survives in what takes its place: not its
    // kind, its length or a digest of it.
    let route = internal_model();
    let cut = |text: &str| {
        forwarded(protector().protect_answer(
            &clock(),
            &core_route(),
            &route,
            &json!({ "t": text }),
            &backend("ledger", Some(OWNER)),
            AnswerKind::ToolResult,
        ))
        .into_content()
    };
    let key = cut(&cloud_key());
    let token = cut(&crate::common::github_token());
    let pem = cut(&crate::common::private_key_block());
    assert_eq!(key, json!({ "t": "[removed:credential]" }));
    assert_eq!(token, key);
    assert_eq!(pem, key);
}

#[test]
fn personal_data_in_the_same_answer_is_decided_on_its_own_row() {
    let sent = tool_result(&format!("mail {} key {}", email(), cloud_key()));

    // Inside an approved domain the address is labelled and stays; the key
    // is cut.
    let inside = forwarded(protector().protect_answer(
        &clock(),
        &core_route(),
        &internal_model(),
        &sent,
        &backend("ledger", Some(OWNER)),
        AnswerKind::ToolResult,
    ));
    assert_eq!(
        inside.decision().personal(),
        Some(PersonalAction::LabelAndTaint)
    );
    assert!(in_clear(inside.content(), &email()));
    assert!(!in_clear(inside.content(), &cloud_key()));
    assert_eq!(
        inside.data_classes(),
        [DataClass::PersonalData, DataClass::Secret]
    );

    // Toward an external model both are cut.
    let across = forwarded(protector().protect_answer(
        &clock(),
        &core_route(),
        &external_model(),
        &sent,
        &backend("ledger", Some(OWNER)),
        AnswerKind::ToolResult,
    ));
    assert!(!in_clear(across.content(), &email()));
    assert!(!in_clear(across.content(), &cloud_key()));

    // Toward an external model in Enterprise the personal data blocks the
    // answer, and the credential in it is still the backend owner's page.
    let withheld = refused(protector().protect_answer(
        &clock(),
        &enterprise_route(),
        &external_model(),
        &sent,
        &backend("ledger", Some(OWNER)),
        AnswerKind::ToolResult,
    ));
    assert_eq!(withheld.cause, Cause::PersonalData);
    assert_eq!(withheld.reason, Reason::ResponseWithheld);
    assert!(withheld.page.is_some());
}
