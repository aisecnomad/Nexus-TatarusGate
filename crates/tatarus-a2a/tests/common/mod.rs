//! Requests that use every member the protocol gives them, and the places an
//! independent reader finds what each request is read as. Shared by the tests
//! that edit them.
//!
//! Each test crate that includes this module uses some of it, so what a
//! given crate does not use is not an error.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use tatarus_a2a::{Form, Operation, RequestError, VERSION_HEADER, classify};

pub(crate) struct Template {
    pub(crate) method: &'static str,
    pub(crate) operation: Operation,
    pub(crate) form: Form,
    pub(crate) params: Value,
    /// Objects that have a fixed list of members.
    pub(crate) closed: &'static [&'static str],
    /// Objects whose members are the client's own.
    pub(crate) free: &'static [&'static str],
    /// Members that must be there.
    pub(crate) required: &'static [&'static str],
    /// Members that are identifiers.
    pub(crate) identifiers: &'static [&'static str],
    /// Where the independent reader finds each thing a request is read as.
    pub(crate) task: Option<&'static str>,
    pub(crate) context: Option<&'static str>,
    pub(crate) references: Option<&'static str>,
    pub(crate) config: Option<&'static str>,
    pub(crate) tenant: Option<&'static str>,
}

pub(crate) fn templates() -> Vec<Template> {
    let mut all = Vec::new();
    // ---- current form ----------------------------------------------------
    let send_current = json!({
        "tenant": "acme",
        "message": {
            "messageId": "m1", "contextId": "c1", "taskId": "t1", "role": "ROLE_USER",
            "parts": [
                {"text": "hi", "metadata": {"a": 1}, "filename": "f.txt", "mediaType": "text/plain"},
                {"url": "https://files.example.com/a", "mediaType": "application/pdf"},
                {"data": {"k": 1}}
            ],
            "metadata": {"a": 1},
            "extensions": ["https://example.com/ext"],
            "referenceTaskIds": ["t2", "t3"]
        },
        "configuration": {
            "acceptedOutputModes": ["text/plain"], "historyLength": 2, "returnImmediately": true,
            "taskPushNotificationConfig": {
                "id": "c9", "url": "https://hooks.example.com/a", "token": "tok",
                "authentication": {"scheme": "Bearer", "credentials": "cred"}
            }
        },
        "metadata": {"a": 1}
    });
    for (method, operation) in [
        ("SendMessage", Operation::SendMessage),
        ("SendStreamingMessage", Operation::SendStreamingMessage),
    ] {
        all.push(Template {
            method,
            operation,
            form: Form::Current,
            params: send_current.clone(),
            closed: &[
                "/params",
                "/params/message",
                "/params/message/parts/0",
                "/params/message/parts/1",
                "/params/configuration",
                "/params/configuration/taskPushNotificationConfig",
                "/params/configuration/taskPushNotificationConfig/authentication",
            ],
            free: &[
                "/params/metadata",
                "/params/message/metadata",
                "/params/message/parts/0/metadata",
                "/params/message/parts/2/data",
            ],
            required: &[
                "/params/message",
                "/params/message/messageId",
                "/params/message/role",
                "/params/message/parts",
                "/params/message/parts/0/text",
                "/params/message/parts/1/url",
                "/params/message/parts/2/data",
                "/params/configuration/taskPushNotificationConfig/url",
                "/params/configuration/taskPushNotificationConfig/authentication/scheme",
            ],
            identifiers: &[
                "/params/tenant",
                "/params/message/messageId",
                "/params/message/contextId",
                "/params/message/taskId",
                "/params/message/referenceTaskIds/0",
                "/params/message/referenceTaskIds/1",
                "/params/configuration/taskPushNotificationConfig/id",
            ],
            task: Some("/params/message/taskId"),
            context: Some("/params/message/contextId"),
            references: Some("/params/message/referenceTaskIds"),
            config: None,
            tenant: Some("/params/tenant"),
        });
    }
    all.push(Template {
        method: "GetTask",
        operation: Operation::GetTask,
        form: Form::Current,
        params: json!({"tenant": "acme", "id": "t1", "historyLength": 2}),
        closed: &["/params"],
        free: &[],
        required: &["/params/id"],
        identifiers: &["/params/tenant", "/params/id"],
        task: Some("/params/id"),
        context: None,
        references: None,
        config: None,
        tenant: Some("/params/tenant"),
    });
    all.push(Template {
        method: "ListTasks",
        operation: Operation::ListTasks,
        form: Form::Current,
        params: json!({
            "tenant": "acme", "contextId": "c1", "status": "TASK_STATE_WORKING", "pageSize": 10,
            "pageToken": "p", "historyLength": 1, "statusTimestampAfter": "2026-12-06T10:20:30Z",
            "includeArtifacts": true
        }),
        closed: &["/params"],
        free: &[],
        required: &[],
        identifiers: &["/params/tenant", "/params/contextId"],
        task: None,
        context: Some("/params/contextId"),
        references: None,
        config: None,
        tenant: Some("/params/tenant"),
    });
    all.push(Template {
        method: "CancelTask",
        operation: Operation::CancelTask,
        form: Form::Current,
        params: json!({"tenant": "acme", "id": "t1", "metadata": {"a": 1}}),
        closed: &["/params"],
        free: &["/params/metadata"],
        required: &["/params/id"],
        identifiers: &["/params/tenant", "/params/id"],
        task: Some("/params/id"),
        context: None,
        references: None,
        config: None,
        tenant: Some("/params/tenant"),
    });
    all.push(Template {
        method: "SubscribeToTask",
        operation: Operation::SubscribeToTask,
        form: Form::Current,
        params: json!({"tenant": "acme", "id": "t1"}),
        closed: &["/params"],
        free: &[],
        required: &["/params/id"],
        identifiers: &["/params/tenant", "/params/id"],
        task: Some("/params/id"),
        context: None,
        references: None,
        config: None,
        tenant: Some("/params/tenant"),
    });
    all.push(Template {
        method: "CreateTaskPushNotificationConfig",
        operation: Operation::CreateTaskPushNotificationConfig,
        form: Form::Current,
        params: json!({
            "tenant": "acme", "taskId": "t1", "id": "c1", "url": "https://hooks.example.com/a",
            "token": "tok", "authentication": {"scheme": "Bearer", "credentials": "cred"}
        }),
        closed: &["/params", "/params/authentication"],
        free: &[],
        required: &[
            "/params/taskId",
            "/params/url",
            "/params/authentication/scheme",
        ],
        identifiers: &["/params/tenant", "/params/taskId", "/params/id"],
        task: Some("/params/taskId"),
        context: None,
        references: None,
        config: Some("/params/id"),
        tenant: Some("/params/tenant"),
    });
    for (method, operation) in [
        (
            "GetTaskPushNotificationConfig",
            Operation::GetTaskPushNotificationConfig,
        ),
        (
            "DeleteTaskPushNotificationConfig",
            Operation::DeleteTaskPushNotificationConfig,
        ),
    ] {
        all.push(Template {
            method,
            operation,
            form: Form::Current,
            params: json!({"tenant": "acme", "taskId": "t1", "id": "c1"}),
            closed: &["/params"],
            free: &[],
            required: &["/params/taskId", "/params/id"],
            identifiers: &["/params/tenant", "/params/taskId", "/params/id"],
            task: Some("/params/taskId"),
            context: None,
            references: None,
            config: Some("/params/id"),
            tenant: Some("/params/tenant"),
        });
    }
    all.push(Template {
        method: "ListTaskPushNotificationConfigs",
        operation: Operation::ListTaskPushNotificationConfigs,
        form: Form::Current,
        params: json!({"tenant": "acme", "taskId": "t1", "pageSize": 5, "pageToken": "p"}),
        closed: &["/params"],
        free: &[],
        required: &["/params/taskId"],
        identifiers: &["/params/tenant", "/params/taskId"],
        task: Some("/params/taskId"),
        context: None,
        references: None,
        config: None,
        tenant: Some("/params/tenant"),
    });
    all.push(Template {
        method: "GetExtendedAgentCard",
        operation: Operation::GetExtendedAgentCard,
        form: Form::Current,
        params: json!({"tenant": "acme"}),
        closed: &["/params"],
        free: &[],
        required: &[],
        identifiers: &["/params/tenant"],
        task: None,
        context: None,
        references: None,
        config: None,
        tenant: Some("/params/tenant"),
    });

    // ---- legacy form -----------------------------------------------------
    let send_legacy = json!({
        "message": {
            "kind": "message", "messageId": "m1", "contextId": "c1", "taskId": "t1", "role": "user",
            "parts": [
                {"kind": "text", "text": "hi", "metadata": {"a": 1}},
                {"kind": "file", "file": {"uri": "https://files.example.com/a", "mimeType": "text/plain", "name": "a.txt"}, "metadata": {"a": 1}},
                {"kind": "data", "data": {"k": 1}}
            ],
            "metadata": {"a": 1},
            "extensions": ["https://example.com/ext"],
            "referenceTaskIds": ["t2", "t3"]
        },
        "configuration": {
            "acceptedOutputModes": ["text/plain"], "blocking": true, "historyLength": 2,
            "pushNotificationConfig": {
                "id": "c9", "url": "https://hooks.example.com/a", "token": "tok",
                "authentication": {"schemes": ["Bearer"], "credentials": "cred"}
            }
        },
        "metadata": {"a": 1}
    });
    for (method, operation) in [
        ("message/send", Operation::SendMessage),
        ("message/stream", Operation::SendStreamingMessage),
    ] {
        all.push(Template {
            method,
            operation,
            form: Form::Legacy,
            params: send_legacy.clone(),
            closed: &[
                "/params",
                "/params/message",
                "/params/message/parts/0",
                "/params/message/parts/1",
                "/params/message/parts/1/file",
                "/params/message/parts/2",
                "/params/configuration",
                "/params/configuration/pushNotificationConfig",
                "/params/configuration/pushNotificationConfig/authentication",
            ],
            free: &[
                "/params/metadata",
                "/params/message/metadata",
                "/params/message/parts/0/metadata",
                "/params/message/parts/1/metadata",
                "/params/message/parts/2/data",
            ],
            required: &[
                "/params/message",
                "/params/message/messageId",
                "/params/message/role",
                "/params/message/parts",
                "/params/message/parts/0/kind",
                "/params/message/parts/0/text",
                "/params/message/parts/1/file",
                "/params/message/parts/1/file/uri",
                "/params/message/parts/2/data",
                "/params/configuration/pushNotificationConfig/url",
                "/params/configuration/pushNotificationConfig/authentication/schemes",
            ],
            identifiers: &[
                "/params/message/messageId",
                "/params/message/contextId",
                "/params/message/taskId",
                "/params/message/referenceTaskIds/0",
                "/params/configuration/pushNotificationConfig/id",
            ],
            task: Some("/params/message/taskId"),
            context: Some("/params/message/contextId"),
            references: Some("/params/message/referenceTaskIds"),
            config: None,
            tenant: None,
        });
    }
    all.push(Template {
        method: "tasks/get",
        operation: Operation::GetTask,
        form: Form::Legacy,
        params: json!({"id": "t1", "historyLength": 1, "metadata": {"a": 1}}),
        closed: &["/params"],
        free: &["/params/metadata"],
        required: &["/params/id"],
        identifiers: &["/params/id"],
        task: Some("/params/id"),
        context: None,
        references: None,
        config: None,
        tenant: None,
    });
    for (method, operation) in [
        ("tasks/cancel", Operation::CancelTask),
        ("tasks/resubscribe", Operation::SubscribeToTask),
    ] {
        all.push(Template {
            method,
            operation,
            form: Form::Legacy,
            params: json!({"id": "t1", "metadata": {"a": 1}}),
            closed: &["/params"],
            free: &["/params/metadata"],
            required: &["/params/id"],
            identifiers: &["/params/id"],
            task: Some("/params/id"),
            context: None,
            references: None,
            config: None,
            tenant: None,
        });
    }
    all.push(Template {
        method: "tasks/pushNotificationConfig/set",
        operation: Operation::CreateTaskPushNotificationConfig,
        form: Form::Legacy,
        params: json!({
            "taskId": "t1",
            "pushNotificationConfig": {
                "id": "c1", "url": "https://hooks.example.com/a", "token": "tok",
                "authentication": {"schemes": ["Bearer"], "credentials": "cred"}
            }
        }),
        closed: &[
            "/params",
            "/params/pushNotificationConfig",
            "/params/pushNotificationConfig/authentication",
        ],
        free: &[],
        required: &[
            "/params/taskId",
            "/params/pushNotificationConfig",
            "/params/pushNotificationConfig/url",
            "/params/pushNotificationConfig/authentication/schemes",
        ],
        identifiers: &["/params/taskId", "/params/pushNotificationConfig/id"],
        task: Some("/params/taskId"),
        context: None,
        references: None,
        config: Some("/params/pushNotificationConfig/id"),
        tenant: None,
    });
    all.push(Template {
        method: "tasks/pushNotificationConfig/get",
        operation: Operation::GetTaskPushNotificationConfig,
        form: Form::Legacy,
        params: json!({"id": "t1", "pushNotificationConfigId": "c1", "metadata": {"a": 1}}),
        closed: &["/params"],
        free: &["/params/metadata"],
        required: &["/params/id"],
        identifiers: &["/params/id", "/params/pushNotificationConfigId"],
        task: Some("/params/id"),
        context: None,
        references: None,
        config: Some("/params/pushNotificationConfigId"),
        tenant: None,
    });
    all.push(Template {
        method: "tasks/pushNotificationConfig/list",
        operation: Operation::ListTaskPushNotificationConfigs,
        form: Form::Legacy,
        params: json!({"id": "t1", "metadata": {"a": 1}}),
        closed: &["/params"],
        free: &["/params/metadata"],
        required: &["/params/id"],
        identifiers: &["/params/id"],
        task: Some("/params/id"),
        context: None,
        references: None,
        config: None,
        tenant: None,
    });
    all.push(Template {
        method: "tasks/pushNotificationConfig/delete",
        operation: Operation::DeleteTaskPushNotificationConfig,
        form: Form::Legacy,
        params: json!({"id": "t1", "pushNotificationConfigId": "c1", "metadata": {"a": 1}}),
        closed: &["/params"],
        free: &["/params/metadata"],
        required: &["/params/id", "/params/pushNotificationConfigId"],
        identifiers: &["/params/id", "/params/pushNotificationConfigId"],
        task: Some("/params/id"),
        context: None,
        references: None,
        config: Some("/params/pushNotificationConfigId"),
        tenant: None,
    });
    all.push(Template {
        method: "agent/getAuthenticatedExtendedCard",
        operation: Operation::GetExtendedAgentCard,
        form: Form::Legacy,
        params: json!({}),
        closed: &["/params"],
        free: &[],
        required: &[],
        identifiers: &[],
        task: None,
        context: None,
        references: None,
        config: None,
        tenant: None,
    });
    all
}

pub(crate) fn headers_for(form: Form) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if form == Form::Current {
        headers.insert(VERSION_HEADER, HeaderValue::from_static("1.0"));
    }
    headers
}

pub(crate) fn envelope(template: &Template, params: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 7, "method": template.method, "params": params
    }))
    .unwrap()
}

pub(crate) fn read(
    template: &Template,
    params: &Value,
) -> Result<tatarus_a2a::Request, RequestError> {
    classify(&headers_for(template.form), &envelope(template, params))
        .map_err(|rejected| *rejected.error())
}

/// The value at a JSON pointer written relative to the whole envelope
/// (`/params/...`), in the params of the template.
pub(crate) fn pointer<'a>(params: &'a Value, path: &str) -> Option<&'a Value> {
    let inner = path.strip_prefix("/params")?;
    if inner.is_empty() {
        Some(params)
    } else {
        params.pointer(inner)
    }
}

pub(crate) fn pointer_mut<'a>(params: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    let inner = path.strip_prefix("/params")?;
    if inner.is_empty() {
        Some(params)
    } else {
        params.pointer_mut(inner)
    }
}

pub(crate) fn remove(params: &mut Value, path: &str) -> bool {
    let (parent, name) = path.rsplit_once('/').unwrap();
    let Some(parent) = pointer_mut(params, parent) else {
        return false;
    };
    match parent {
        Value::Object(map) => map.remove(name).is_some(),
        Value::Array(items) => {
            let index: usize = name.parse().unwrap();
            if index < items.len() {
                items.remove(index);
                true
            } else {
                false
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// Names that a protocol library behind the gateway reads as something, or
/// ignores.
pub(crate) const INJECTED_NAMES: &[&str] = &[
    "zzz",
    "task_id",
    "context_id",
    "message_id",
    "reference_task_ids",
    "page_size",
    "history_length",
    "taskid",
    "TaskId",
    "ID",
    "Id",
    "kind",
    "tenant",
    "taskId",
    "id",
    "metadata",
    "__proto__",
    "constructor",
    "",
    " id",
    "id ",
    "i\u{200b}d",
];
