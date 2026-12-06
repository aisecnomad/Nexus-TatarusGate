//! Push-notification rules: off by default, a registered webhook only, and a
//! delivery that is an external sink decided again when it is sent.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use tatarus_a2a::{Operation, PushPolicy, PushRefusal, Request, WebhookRegistry, classify};
use tatarus_core::{ActionClass, ResourceUri};

const KNOWN: &str = "https://hooks.example.com/a";

fn url(text: &str) -> ResourceUri {
    ResourceUri::parse(text).unwrap()
}

fn read(method: &str, params: &Value, version: Option<&'static str>) -> Request {
    let mut headers = HeaderMap::new();
    if let Some(version) = version {
        headers.insert("a2a-version", HeaderValue::from_static(version));
    }
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }))
    .unwrap();
    classify(&headers, &body).unwrap()
}

fn message_current() -> Value {
    json!({"messageId": "m1", "role": "ROLE_USER", "parts": [{"text": "hi"}]})
}

fn message_legacy() -> Value {
    json!({"messageId": "m1", "role": "user", "parts": [{"kind": "text", "text": "hi"}]})
}

/// Every request of the push-notification family, in both forms, for `target`.
fn push_requests(target: &str) -> Vec<Request> {
    vec![
        read(
            "CreateTaskPushNotificationConfig",
            &json!({"taskId": "t1", "id": "c1", "url": target}),
            Some("1.0"),
        ),
        read(
            "tasks/pushNotificationConfig/set",
            &json!({"taskId": "t1", "pushNotificationConfig": {"id": "c1", "url": target}}),
            None,
        ),
    ]
}

/// The operations of the family that carry no URL.
fn push_requests_without_url() -> Vec<Request> {
    vec![
        read(
            "GetTaskPushNotificationConfig",
            &json!({"taskId": "t1", "id": "c1"}),
            Some("1.0"),
        ),
        read(
            "ListTaskPushNotificationConfigs",
            &json!({"taskId": "t1"}),
            Some("1.0"),
        ),
        read(
            "DeleteTaskPushNotificationConfig",
            &json!({"taskId": "t1", "id": "c1"}),
            Some("1.0"),
        ),
        read(
            "tasks/pushNotificationConfig/get",
            &json!({"id": "t1", "pushNotificationConfigId": "c1"}),
            None,
        ),
        read(
            "tasks/pushNotificationConfig/list",
            &json!({"id": "t1"}),
            None,
        ),
        read(
            "tasks/pushNotificationConfig/delete",
            &json!({"id": "t1", "pushNotificationConfigId": "c1"}),
            None,
        ),
    ]
}

/// A send that carries a registration, in both forms.
fn sends_with_registration(target: &str) -> Vec<Request> {
    vec![
        read(
            "SendMessage",
            &json!({
                "message": message_current(),
                "configuration": {"taskPushNotificationConfig": {"url": target}},
            }),
            Some("1.0"),
        ),
        read(
            "SendStreamingMessage",
            &json!({
                "message": message_current(),
                "configuration": {"taskPushNotificationConfig": {"url": target}},
            }),
            Some("1.0"),
        ),
        read(
            "message/send",
            &json!({
                "message": message_legacy(),
                "configuration": {"pushNotificationConfig": {"url": target}},
            }),
            None,
        ),
        read(
            "message/stream",
            &json!({
                "message": message_legacy(),
                "configuration": {"pushNotificationConfig": {"url": target}},
            }),
            None,
        ),
    ]
}

/// A send with no registration, in both forms, and the operations that have
/// nothing to do with webhooks.
fn unrelated_requests() -> Vec<Request> {
    vec![
        read(
            "SendMessage",
            &json!({"message": message_current()}),
            Some("1.0"),
        ),
        read("message/send", &json!({"message": message_legacy()}), None),
        read("GetTask", &json!({"id": "t1"}), Some("1.0")),
        read("ListTasks", &json!({}), Some("1.0")),
        read("CancelTask", &json!({"id": "t1"}), Some("1.0")),
        read("SubscribeToTask", &json!({"id": "t1"}), Some("1.0")),
        read("GetExtendedAgentCard", &json!({}), Some("1.0")),
        read("tasks/get", &json!({"id": "t1"}), None),
    ]
}

fn enabled() -> PushPolicy {
    PushPolicy::Enabled(std::iter::once(url(KNOWN)).collect())
}

// ------------------------------------------------------------ off by default --

#[test]
fn push_notifications_are_off_by_default() {
    assert_eq!(PushPolicy::default(), PushPolicy::Disabled);
}

#[test]
fn with_the_feature_off_every_push_configuration_operation_is_refused() {
    let policy = PushPolicy::default();
    for request in push_requests(KNOWN)
        .into_iter()
        .chain(push_requests_without_url())
    {
        assert!(request.operation().is_push_configuration());
        assert_eq!(policy.admit(&request), Err(PushRefusal::Disabled));
    }
}

#[test]
fn with_the_feature_off_a_send_that_carries_a_registration_is_refused() {
    for request in sends_with_registration(KNOWN) {
        assert!(request.push_registration().is_some());
        assert_eq!(
            PushPolicy::Disabled.admit(&request),
            Err(PushRefusal::Disabled)
        );
    }
}

#[test]
fn with_the_feature_off_other_requests_are_not_touched() {
    for request in unrelated_requests() {
        assert_eq!(PushPolicy::Disabled.admit(&request), Ok(()));
    }
}

#[test]
fn the_refusal_with_the_feature_off_does_not_depend_on_the_webhook() {
    // A caller cannot learn which webhooks exist from the refusal.
    let known_in_a_registry = PushPolicy::Disabled;
    for target in [KNOWN, "https://elsewhere.example.net/x"] {
        for request in push_requests(target) {
            assert_eq!(
                known_in_a_registry.admit(&request),
                Err(PushRefusal::Disabled)
            );
        }
    }
}

// ------------------------------------------------------------ the Registry --

#[test]
fn an_enabled_route_accepts_a_registered_webhook_and_refuses_another() {
    let policy = enabled();
    for request in push_requests(KNOWN) {
        assert_eq!(policy.admit(&request), Ok(()));
    }
    for request in push_requests("https://elsewhere.example.net/x") {
        assert_eq!(policy.admit(&request), Err(PushRefusal::NotRegistered));
    }
}

#[test]
fn a_send_with_a_registration_is_held_to_the_registry_too() {
    let policy = enabled();
    for request in sends_with_registration(KNOWN) {
        assert_eq!(policy.admit(&request), Ok(()));
    }
    for request in sends_with_registration("https://elsewhere.example.net/x") {
        assert_eq!(policy.admit(&request), Err(PushRefusal::NotRegistered));
    }
}

#[test]
fn the_match_is_exact_and_not_a_prefix_a_host_or_a_pattern() {
    let policy = enabled();
    for near in [
        "https://hooks.example.com/a/b",
        "https://hooks.example.com/ab",
        "https://hooks.example.com",
        "https://hooks.example.com:8443/a",
        "https://sub.hooks.example.com/a",
        "https://hooks.example.org/a",
    ] {
        for request in push_requests(near) {
            assert_eq!(
                policy.admit(&request),
                Err(PushRefusal::NotRegistered),
                "{near}"
            );
        }
    }
}

#[test]
fn reading_listing_and_removing_registrations_carry_no_url_and_pass_the_policy() {
    let policy = enabled();
    for request in push_requests_without_url() {
        assert_eq!(policy.admit(&request), Ok(()));
    }
}

#[test]
fn an_enabled_route_with_an_empty_registry_accepts_no_webhook() {
    let policy = PushPolicy::Enabled(WebhookRegistry::new());
    for request in push_requests(KNOWN)
        .into_iter()
        .chain(sends_with_registration(KNOWN))
    {
        assert_eq!(policy.admit(&request), Err(PushRefusal::NotRegistered));
    }
    for request in unrelated_requests() {
        assert_eq!(policy.admit(&request), Ok(()));
    }
}

#[test]
fn the_registry_records_removes_and_counts() {
    let mut registry = WebhookRegistry::new();
    assert!(registry.is_empty());
    assert!(registry.record(url(KNOWN)));
    assert!(!registry.record(url(KNOWN)));
    assert_eq!(registry.len(), 1);
    assert!(!registry.is_empty());
    assert!(registry.record(url("https://hooks.example.com/second")));
    assert_eq!(registry.len(), 2);
    assert!(registry.remove(&url("https://hooks.example.com/second")));
    assert_eq!(registry.len(), 1);
    assert!(registry.contains(&url(KNOWN)));
    assert!(!registry.contains(&url("https://hooks.example.com/b")));
    assert!(registry.remove(&url(KNOWN)));
    assert!(!registry.remove(&url(KNOWN)));
    assert!(registry.is_empty());
}

// ---------------------------------------------------------------- delivery --

fn registration_of(target: &str) -> tatarus_a2a::PushRegistration {
    push_requests(target)
        .remove(0)
        .push_registration()
        .unwrap()
        .clone()
}

#[test]
fn a_delivery_is_an_external_sink_to_the_registered_webhook() {
    let registration = registration_of(KNOWN);
    let delivery = enabled().delivery(&registration).unwrap();
    assert_eq!(delivery.action_class(), ActionClass::ExternalSink);
    assert_eq!(delivery.destination(), &url(KNOWN));
}

#[test]
fn a_delivery_is_refused_when_the_feature_has_been_turned_off_since() {
    let registration = registration_of(KNOWN);
    assert!(enabled().delivery(&registration).is_ok());
    assert_eq!(
        PushPolicy::Disabled.delivery(&registration).unwrap_err(),
        PushRefusal::Disabled
    );
}

#[test]
fn a_delivery_is_refused_when_the_webhook_has_left_the_registry_since() {
    let registration = registration_of(KNOWN);
    let mut registry: WebhookRegistry = std::iter::once(url(KNOWN)).collect();
    assert!(
        PushPolicy::Enabled(registry.clone())
            .delivery(&registration)
            .is_ok()
    );
    registry.remove(&url(KNOWN));
    assert_eq!(
        PushPolicy::Enabled(registry)
            .delivery(&registration)
            .unwrap_err(),
        PushRefusal::NotRegistered
    );
}

#[test]
fn a_delivery_describes_the_destination_and_not_the_registrations_secrets() {
    let request = read(
        "CreateTaskPushNotificationConfig",
        &json!({
            "taskId": "t1", "url": KNOWN, "token": "tok-SECRET-1",
            "authentication": {"scheme": "Bearer", "credentials": "cred-SECRET-2"},
        }),
        Some("1.0"),
    );
    let registration = request.push_registration().unwrap();
    let delivery = enabled().delivery(registration).unwrap();
    let shown = format!("{delivery:?}");
    assert!(!shown.contains("SECRET"));
    assert!(shown.contains("hooks.example.com"));
}

#[test]
fn the_refusals_have_fixed_messages_that_name_no_url() {
    for refusal in [PushRefusal::Disabled, PushRefusal::NotRegistered] {
        let text = refusal.to_string();
        assert!(!text.contains("http"));
        assert!(!text.is_empty());
    }
    assert_ne!(
        PushRefusal::Disabled.to_string(),
        PushRefusal::NotRegistered.to_string()
    );
}

#[test]
fn every_push_operation_is_in_the_family_the_policy_guards() {
    // If a new operation of the family were added without being listed by
    // `is_push_configuration`, a disabled route would serve it.
    let family: Vec<Operation> = Operation::ALL
        .into_iter()
        .filter(|operation| operation.name().contains("PushNotification"))
        .collect();
    assert_eq!(family.len(), 4);
    for operation in family {
        assert!(operation.is_push_configuration(), "{operation:?}");
    }
    for operation in Operation::ALL {
        if !operation.name().contains("PushNotification") {
            assert!(!operation.is_push_configuration(), "{operation:?}");
        }
    }
}
