//! Reading an A2A request: the envelope, the operation, the parameters.
//!
//! [`classify`] is the one function a caller needs. It takes the headers and
//! the body of an HTTP request and either returns a [`Request`], in which
//! everything that matters for authorisation has been read once and in one
//! way, or refuses it.
//!
//! # What "read once and in one way" means
//!
//! The body is parsed by `tatarus-canon`, which refuses duplicate members at
//! every depth, a byte order mark, invalid UTF-8, trailing data and numbers a
//! double cannot hold. The envelope is then held to JSON-RPC 2.0 exactly: one
//! object, no batch, `jsonrpc` is `"2.0"`, `id` is a string or a safe
//! integer and is there, `method` is a string and one of the 21 names of the
//! two forms, `params` is an object, and there is nothing else.
//!
//! The parameters are held to the member list of the operation in the form
//! it is written in. Every member is taken by one exact name and anything
//! left over refuses the request ([`crate::members`]). So the identifiers on
//! which task ownership is decided (`id`, `taskId`, `message.taskId`,
//! `contextId` and `referenceTaskIds`) are read from the one place where the
//! protocol puts them, by the one spelling the protocol gives them, and a
//! protocol library behind the gateway, which accepts `task_id` as well as
//! `taskId` and ignores what it does not know, has no member left to read
//! differently.
//!
//! # What this does not do
//!
//! It does not decide that a request is allowed. It does not look up a task,
//! a tenant, a card or a registry. It reads no clock and opens no socket.
//! The caller takes [`Request::operation`], [`Request::task_id`] and the
//! rest to the places that decide.

use std::fmt;

use http::HeaderMap;
use tatarus_canon::{Limits, Object, ParseError, Value, parse, to_canonical_bytes};
use tatarus_core::limits::size::A2A_REQUEST_MAX;
use tatarus_mcp::RequestId;

use crate::error::{Rejected, RequestError};
use crate::limits::{
    MAX_HISTORY_LENGTH, MAX_IDENTIFIER_BYTES, MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_MEDIA_TYPE_BYTES,
    MAX_OUTPUT_MODES, MAX_PAGE_SIZE, MAX_PAGE_TOKEN_BYTES, MAX_TIMESTAMP_BYTES,
};
use crate::members::Members;
use crate::message::{Message, read_message};
use crate::operation::{Form, Operation};
use crate::push::{self, Placement, PushRegistration};
use crate::version;

/// The states a task can be listed by. `TASK_STATE_UNSPECIFIED` is the
/// default of the protocol's enum and is not a state, so it is not here.
const LISTABLE_STATES: [&str; 8] = [
    "TASK_STATE_SUBMITTED",
    "TASK_STATE_WORKING",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_REJECTED",
    "TASK_STATE_AUTH_REQUIRED",
];

/// An A2A request that has been read and found well formed.
///
/// A value of this type has the properties listed in the [module
/// documentation](self), and it cannot be built any other way than by
/// [`classify`].
///
/// `Debug` shows the identifiers and the operation. It does not show the
/// message, the metadata, a webhook token or anything else the client wrote
/// in the parameters.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub(crate) form: Form,
    pub(crate) operation: Operation,
    pub(crate) method: &'static str,
    pub(crate) id: RequestId,
    pub(crate) params: Object,
    pub(crate) tenant: Option<String>,
    pub(crate) task_id: Option<String>,
    pub(crate) context_id: Option<String>,
    pub(crate) config_id: Option<String>,
    pub(crate) message: Option<Message>,
    pub(crate) push: Option<PushRegistration>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("form", &self.form)
            .field("operation", &self.operation)
            .field("id", &self.id)
            .field("tenant", &self.tenant)
            .field("task_id", &self.task_id)
            .field("context_id", &self.context_id)
            .field("config_id", &self.config_id)
            .field("push", &self.push.is_some())
            .field("params", &format_args!("<{} members>", self.params.len()))
            .finish_non_exhaustive()
    }
}

impl Request {
    /// The form of the protocol the request is written in.
    #[must_use]
    pub const fn form(&self) -> Form {
        self.form
    }

    /// The operation the request asks for, whichever spelling it came in.
    #[must_use]
    pub const fn operation(&self) -> Operation {
        self.operation
    }

    /// The JSON-RPC id of the request.
    #[must_use]
    pub const fn id(&self) -> &RequestId {
        &self.id
    }

    /// The tenant the request names, when it names one. Only the current form
    /// has tenants.
    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    /// The task the request is about: the task `message.taskId` continues, the
    /// task `id` names, or the task a webhook registration belongs to. A send
    /// request that starts a new task has none, and neither has a request to
    /// list tasks or to read the extended card.
    #[must_use]
    pub fn task_id(&self) -> Option<&str> {
        self.task_id.as_deref()
    }

    /// The context the request joins (`message.contextId`) or lists by
    /// (`contextId`).
    #[must_use]
    pub fn context_id(&self) -> Option<&str> {
        self.context_id.as_deref()
    }

    /// The other tasks a message refers to. Their content can reach the agent
    /// through the reference, so they are held to the ownership rules as well.
    #[must_use]
    pub fn reference_task_ids(&self) -> &[String] {
        self.message
            .as_ref()
            .map_or(&[], Message::reference_task_ids)
    }

    /// The identifier of the webhook registration that a get or delete names.
    #[must_use]
    pub fn config_id(&self) -> Option<&str> {
        self.config_id.as_deref()
    }

    /// The message, for a request that sends one.
    #[must_use]
    pub const fn message(&self) -> Option<&Message> {
        self.message.as_ref()
    }

    /// The webhook registration the request asks for: the whole of a create
    /// request, or the one inside the configuration of a send.
    #[must_use]
    pub const fn push_registration(&self) -> Option<&PushRegistration> {
        self.push.as_ref()
    }

    /// The request as the one canonical JSON document that it means.
    ///
    /// This is what the gateway forwards, not the bytes that arrived. The
    /// members are in canonical order, the whitespace is gone and a missing
    /// `params` is `{}`, so what the backend reads is what was authorised.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut envelope = Object::new();
        put(&mut envelope, "jsonrpc", Value::String("2.0".to_owned()));
        put(&mut envelope, "id", self.id.to_value());
        put(
            &mut envelope,
            "method",
            Value::String(self.method.to_owned()),
        );
        put(&mut envelope, "params", Value::Object(self.params.clone()));
        to_canonical_bytes(&Value::Object(envelope))
    }
}

/// Adds a member to an object that is being built from literal names.
fn put(object: &mut Object, name: &str, value: Value) {
    // The names are literals chosen here, so a repeat is a bug in this
    // function and not something a client can cause.
    let _ignored: Result<(), tatarus_canon::DuplicateKey> = object.insert(name, value);
}

/// Reads the headers and body of an HTTP request to an A2A endpoint.
///
/// The order of the checks is: size and strict JSON, the envelope, the
/// method, the version header against the method, the parameters. A refusal
/// carries the request id as soon as it has been read, so that a client can
/// match the refusal to its call.
///
/// # Errors
/// [`Rejected`] with the [`RequestError`] for the first rule the request
/// breaks.
pub fn classify(headers: &HeaderMap, body: &[u8]) -> Result<Request, Rejected> {
    let envelope = read_envelope(body)?;
    let id = envelope.id;
    let refuse = |error: RequestError| Rejected::new(error, Some(id.clone()));

    let (operation, form) = Operation::from_method(&envelope.method)
        .ok_or_else(|| refuse(RequestError::UnknownMethod))?;
    // `ListTasks` has no 0.3 name, so a pair that has none is not an operation.
    let method = operation
        .method(form)
        .ok_or_else(|| refuse(RequestError::UnknownMethod))?;
    version::agree(headers, form).map_err(&refuse)?;

    let params = envelope.params.unwrap_or_default();
    let parsed = match form {
        Form::Current => read_current(operation, params.clone()),
        Form::Legacy => read_legacy(operation, params.clone()),
    }
    .map_err(&refuse)?;

    Ok(Request {
        form,
        operation,
        method,
        id,
        params,
        tenant: parsed.tenant,
        task_id: parsed.task_id,
        context_id: parsed.context_id,
        config_id: parsed.config_id,
        message: parsed.message,
        push: parsed.push,
    })
}

/// One JSON-RPC request with its pieces separated.
#[derive(Debug)]
struct Envelope {
    id: RequestId,
    method: String,
    params: Option<Object>,
}

fn read_envelope(body: &[u8]) -> Result<Envelope, Rejected> {
    let limits = Limits::new(A2A_REQUEST_MAX, MAX_JSON_DEPTH, MAX_JSON_NODES);
    let value = parse(body, &limits).map_err(|fault| {
        let error = match fault {
            ParseError::TooLarge { .. } => RequestError::TooLarge,
            ParseError::ByteOrderMark
            | ParseError::InvalidUtf8 { .. }
            | ParseError::TooDeep { .. }
            | ParseError::TooManyNodes { .. }
            | ParseError::DuplicateKey { .. }
            | ParseError::NumberOutOfRange { .. }
            | ParseError::Syntax { .. }
            | ParseError::TrailingData { .. } => RequestError::NotStrictJson,
        };
        Rejected::new(error, None)
    })?;
    let mut object = match value {
        Value::Object(object) => object,
        Value::Array(_) => return Err(Rejected::new(RequestError::Batch, None)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            return Err(Rejected::new(RequestError::NotAnObject, None));
        }
    };

    let id = match object.get("id") {
        None => None,
        Some(value) => match RequestId::from_value(value) {
            Ok(id) => Some(id),
            Err(_) => return Err(Rejected::new(RequestError::BadId, None)),
        },
    };

    let mut has_response_member = false;
    for (name, _) in &object {
        match name {
            "jsonrpc" | "id" | "method" | "params" => {}
            "result" | "error" => has_response_member = true,
            _ => return Err(Rejected::new(RequestError::UnknownMember, id)),
        }
    }
    if has_response_member {
        // A message with a method and a result is neither a request nor a
        // response, and another parser might read it as either. A message
        // without a method is a response sent by the client, which this
        // gateway never asked for.
        let error = if object.contains_key("method") {
            RequestError::UnknownMember
        } else {
            RequestError::ClientResponse
        };
        return Err(Rejected::new(error, id));
    }

    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Rejected::new(RequestError::JsonRpcVersion, id));
    }
    let Some(id) = id else {
        return Err(Rejected::new(RequestError::MissingId, None));
    };
    let method = match object.remove("method") {
        Some(Value::String(method)) => method,
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        )
        | None => return Err(Rejected::new(RequestError::BadMethod, Some(id))),
    };
    let params = match object.remove("params") {
        None => None,
        Some(Value::Object(params)) => Some(params),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => return Err(Rejected::new(RequestError::BadParams, Some(id))),
    };
    Ok(Envelope { id, method, params })
}

/// What reading the parameters found.
#[derive(Debug, Default)]
struct Parsed {
    tenant: Option<String>,
    task_id: Option<String>,
    context_id: Option<String>,
    config_id: Option<String>,
    message: Option<Message>,
    push: Option<PushRegistration>,
}

impl Parsed {
    fn for_task(tenant: Option<String>, task_id: String) -> Self {
        Self {
            tenant,
            task_id: Some(task_id),
            ..Self::default()
        }
    }

    fn for_message(
        tenant: Option<String>,
        message: Message,
        push: Option<PushRegistration>,
    ) -> Self {
        Self {
            tenant,
            task_id: message.task_id().map(str::to_owned),
            context_id: message.context_id().map(str::to_owned),
            config_id: None,
            message: Some(message),
            push,
        }
    }
}

/// Reads the parameters of an operation written in the current form.
fn read_current(operation: Operation, params: Object) -> Result<Parsed, RequestError> {
    let mut p = Members::new(params);
    match operation {
        Operation::SendMessage | Operation::SendStreamingMessage => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            let message = read_message(p.required_object("message")?, Form::Current)?;
            let push = match p.object("configuration")? {
                None => None,
                Some(configuration) => read_send_configuration(configuration, Form::Current)?,
            };
            p.free_object("metadata")?;
            p.finish()?;
            Ok(Parsed::for_message(tenant, message, push))
        }
        Operation::GetTask => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            let id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.integer("historyLength", 0, MAX_HISTORY_LENGTH)?;
            p.finish()?;
            Ok(Parsed::for_task(tenant, id))
        }
        Operation::ListTasks => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            let context_id = p.identifier("contextId", MAX_IDENTIFIER_BYTES)?;
            if let Some(status) = p.text("status", 32)?
                && !LISTABLE_STATES.contains(&status.as_str())
            {
                return Err(RequestError::BadMember("status"));
            }
            p.integer("pageSize", 1, MAX_PAGE_SIZE)?;
            p.text("pageToken", MAX_PAGE_TOKEN_BYTES)?;
            p.integer("historyLength", 0, MAX_HISTORY_LENGTH)?;
            if let Some(after) = p.text("statusTimestampAfter", MAX_TIMESTAMP_BYTES)?
                && !is_timestamp(&after)
            {
                return Err(RequestError::BadMember("statusTimestampAfter"));
            }
            p.boolean("includeArtifacts")?;
            p.finish()?;
            Ok(Parsed {
                tenant,
                context_id,
                ..Parsed::default()
            })
        }
        Operation::CancelTask => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            let id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.free_object("metadata")?;
            p.finish()?;
            Ok(Parsed::for_task(tenant, id))
        }
        Operation::SubscribeToTask => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            let id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.finish()?;
            Ok(Parsed::for_task(tenant, id))
        }
        Operation::CreateTaskPushNotificationConfig => {
            // The parameters are the registration, and name their task.
            let read = push::read_current(p, Placement::Stand)?;
            Ok(Parsed {
                tenant: read.tenant,
                task_id: read.task_id,
                config_id: read.registration.id().map(str::to_owned),
                push: Some(read.registration),
                ..Parsed::default()
            })
        }
        Operation::GetTaskPushNotificationConfig | Operation::DeleteTaskPushNotificationConfig => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            let task_id = p.required_identifier("taskId", MAX_IDENTIFIER_BYTES)?;
            let config_id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.finish()?;
            Ok(Parsed {
                config_id: Some(config_id),
                ..Parsed::for_task(tenant, task_id)
            })
        }
        Operation::ListTaskPushNotificationConfigs => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            let task_id = p.required_identifier("taskId", MAX_IDENTIFIER_BYTES)?;
            p.integer("pageSize", 1, MAX_PAGE_SIZE)?;
            p.text("pageToken", MAX_PAGE_TOKEN_BYTES)?;
            p.finish()?;
            Ok(Parsed::for_task(tenant, task_id))
        }
        Operation::GetExtendedAgentCard => {
            let tenant = p.identifier("tenant", MAX_IDENTIFIER_BYTES)?;
            p.finish()?;
            Ok(Parsed {
                tenant,
                ..Parsed::default()
            })
        }
    }
}

/// Reads the parameters of an operation written in the 0.3 form.
fn read_legacy(operation: Operation, params: Object) -> Result<Parsed, RequestError> {
    let mut p = Members::new(params);
    match operation {
        Operation::SendMessage | Operation::SendStreamingMessage => {
            let message = read_message(p.required_object("message")?, Form::Legacy)?;
            let push = match p.object("configuration")? {
                None => None,
                Some(configuration) => read_send_configuration(configuration, Form::Legacy)?,
            };
            p.free_object("metadata")?;
            p.finish()?;
            Ok(Parsed::for_message(None, message, push))
        }
        Operation::GetTask => {
            let id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.integer("historyLength", 0, MAX_HISTORY_LENGTH)?;
            p.free_object("metadata")?;
            p.finish()?;
            Ok(Parsed::for_task(None, id))
        }
        Operation::CancelTask | Operation::SubscribeToTask => {
            let id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.free_object("metadata")?;
            p.finish()?;
            Ok(Parsed::for_task(None, id))
        }
        Operation::CreateTaskPushNotificationConfig => {
            let task_id = p.required_identifier("taskId", MAX_IDENTIFIER_BYTES)?;
            let registration = push::read_legacy(p.required_object("pushNotificationConfig")?)?;
            p.finish()?;
            Ok(Parsed {
                config_id: registration.id().map(str::to_owned),
                push: Some(registration),
                ..Parsed::for_task(None, task_id)
            })
        }
        Operation::GetTaskPushNotificationConfig => {
            let task_id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.free_object("metadata")?;
            let config_id = p.identifier("pushNotificationConfigId", MAX_IDENTIFIER_BYTES)?;
            p.finish()?;
            Ok(Parsed {
                config_id,
                ..Parsed::for_task(None, task_id)
            })
        }
        Operation::ListTaskPushNotificationConfigs => {
            let task_id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.free_object("metadata")?;
            p.finish()?;
            Ok(Parsed::for_task(None, task_id))
        }
        Operation::DeleteTaskPushNotificationConfig => {
            let task_id = p.required_identifier("id", MAX_IDENTIFIER_BYTES)?;
            p.free_object("metadata")?;
            let config_id =
                p.required_identifier("pushNotificationConfigId", MAX_IDENTIFIER_BYTES)?;
            p.finish()?;
            Ok(Parsed {
                config_id: Some(config_id),
                ..Parsed::for_task(None, task_id)
            })
        }
        Operation::GetExtendedAgentCard => {
            p.finish()?;
            Ok(Parsed::default())
        }
        // 0.3 has no operation that lists tasks. `classify` cannot get here,
        // because `Operation::method` has no 0.3 name for it, and the answer
        // is the same if it does.
        Operation::ListTasks => Err(RequestError::UnknownMethod),
    }
}

/// Reads the `configuration` of a send request in either form and returns the
/// webhook registration it carries, if any.
fn read_send_configuration(
    mut c: Members,
    form: Form,
) -> Result<Option<PushRegistration>, RequestError> {
    c.text_list(
        "acceptedOutputModes",
        MAX_OUTPUT_MODES,
        MAX_MEDIA_TYPE_BYTES,
    )?;
    c.integer("historyLength", 0, MAX_HISTORY_LENGTH)?;
    let registration = match form {
        Form::Current => {
            c.boolean("returnImmediately")?;
            c.object("taskPushNotificationConfig")?
        }
        Form::Legacy => {
            c.boolean("blocking")?;
            c.object("pushNotificationConfig")?
        }
    };
    let registration = match registration {
        None => None,
        Some(members) => Some(push::read_embedded(members, form)?),
    };
    c.finish()?;
    Ok(registration)
}

/// Whether `text` is a timestamp in the one form this crate accepts:
/// RFC 3339 with an upper-case `T`, a `Z` or a numeric offset, and at most
/// nine digits of fraction. The protocol's own library reads exactly this.
fn is_timestamp(text: &str) -> bool {
    read_timestamp(text.as_bytes()).is_some()
}

fn read_timestamp(bytes: &[u8]) -> Option<()> {
    let mut cursor = Cursor(bytes);
    let year = cursor.digits(4)?;
    cursor.byte(b'-')?;
    let month = cursor.digits(2)?;
    cursor.byte(b'-')?;
    let day = cursor.digits(2)?;
    cursor.byte(b'T')?;
    let hour = cursor.digits(2)?;
    cursor.byte(b':')?;
    let minute = cursor.digits(2)?;
    cursor.byte(b':')?;
    let second = cursor.digits(2)?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    if cursor.byte(b'.').is_some() {
        let fraction = cursor.take_digits();
        if !(1..=9).contains(&fraction) {
            return None;
        }
    }
    if cursor.byte(b'Z').is_some() {
        return cursor.is_empty().then_some(());
    }
    if cursor.byte(b'+').is_none() {
        cursor.byte(b'-')?;
    }
    let offset_hour = cursor.digits(2)?;
    cursor.byte(b':')?;
    let offset_minute = cursor.digits(2)?;
    (offset_hour <= 23 && offset_minute <= 59 && cursor.is_empty()).then_some(())
}

/// A position in a byte string, read forward without indexing.
struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    /// Reads exactly `n` ASCII digits as a number.
    fn digits(&mut self, n: usize) -> Option<u32> {
        let (head, rest) = self.0.split_at_checked(n)?;
        let value = head.iter().try_fold(0_u32, |acc, &d| {
            acc.checked_mul(10)?
                .checked_add(char::from(d).to_digit(10)?)
        })?;
        self.0 = rest;
        Some(value)
    }

    /// Reads as many digits as there are and says how many.
    fn take_digits(&mut self) -> usize {
        let count = self.0.iter().take_while(|d| d.is_ascii_digit()).count();
        self.0 = self.0.get(count..).unwrap_or_default();
        count
    }

    /// Reads one byte if it is `expected`.
    fn byte(&mut self, expected: u8) -> Option<()> {
        match self.0.split_first() {
            Some((&b, rest)) if b == expected => {
                self.0 = rest;
                Some(())
            }
            Some(_) | None => None,
        }
    }

    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_rfc_3339_in_one_spelling() {
        for good in [
            "2026-12-06T10:20:30Z",
            "2026-12-06T10:20:30.5Z",
            "2026-12-06T10:20:30.123456789Z",
            "2026-12-06T10:20:30+01:00",
            "2026-12-06T10:20:30-23:59",
            "0001-01-01T00:00:00Z",
            "9999-12-31T23:59:59Z",
        ] {
            assert!(is_timestamp(good), "{good}");
        }
        for bad in [
            "",
            "2026-12-06",
            "2026-12-06 10:20:30Z",
            "2026-12-06t10:20:30Z",
            "2026-12-06T10:20:30z",
            "2026-12-06T10:20:30",
            "2026-12-06T10:20:30.Z",
            "2026-12-06T10:20:30.1234567890Z",
            "2026-12-06T10:20:30+0100",
            "2026-12-06T10:20:30+24:00",
            "2026-12-06T10:20:30+01:60",
            "2026-12-06T24:00:00Z",
            "2026-12-06T10:60:00Z",
            "2026-12-06T10:20:60Z",
            "2026-13-06T10:20:30Z",
            "2026-00-06T10:20:30Z",
            "2026-12-00T10:20:30Z",
            "2026-12-32T10:20:30Z",
            "0000-01-01T00:00:00Z",
            "2026-12-06T10:20:30Z ",
            " 2026-12-06T10:20:30Z",
            "2026-12-06T10:20:30ZZ",
            "２026-12-06T10:20:30Z",
            "+2026-12-06T10:20:30Z",
        ] {
            assert!(!is_timestamp(bad), "{bad:?}");
        }
    }
}
