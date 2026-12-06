//! Replacing the identifiers a request names.
//!
//! The directory turns the identifiers a client names (keys the gateway
//! issued) into the agent's own before a request is forwarded. The places an
//! identifier sits are the places the reader took it from, and [`slots`] is
//! the one table of them, checked in `tests/` against the independent table
//! of `tests/common`: a place that is in one and not the other fails.
//!
//! A replacement never adds an identifier that was not there, so a request
//! that starts a task does not come out as one that continues another, and it
//! never leaves one behind: if a place the reader found cannot be found
//! again, nothing is returned.

use tatarus_canon::{Object, Value};

use crate::operation::{Form, Operation};
use crate::request::Request;

/// Where an identifier sits in the parameters, as the names from the root.
type Slot = &'static [&'static str];

/// The places in the parameters of a request where its identifiers sit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Slots {
    pub(crate) task: Option<Slot>,
    pub(crate) context: Option<Slot>,
    pub(crate) references: Option<Slot>,
}

/// The one table of where each operation, in each form, keeps the
/// identifiers that decide who may make it.
pub(crate) const fn slots(operation: Operation, form: Form) -> Slots {
    match operation {
        Operation::SendMessage | Operation::SendStreamingMessage => Slots {
            task: Some(&["message", "taskId"]),
            context: Some(&["message", "contextId"]),
            references: Some(&["message", "referenceTaskIds"]),
        },
        Operation::GetTask | Operation::CancelTask | Operation::SubscribeToTask => Slots {
            task: Some(&["id"]),
            context: None,
            references: None,
        },
        Operation::ListTasks => match form {
            Form::Current => Slots {
                task: None,
                context: Some(&["contextId"]),
                references: None,
            },
            Form::Legacy => Slots {
                task: None,
                context: None,
                references: None,
            },
        },
        Operation::CreateTaskPushNotificationConfig => Slots {
            task: Some(&["taskId"]),
            context: None,
            references: None,
        },
        Operation::GetTaskPushNotificationConfig
        | Operation::ListTaskPushNotificationConfigs
        | Operation::DeleteTaskPushNotificationConfig => match form {
            Form::Current => Slots {
                task: Some(&["taskId"]),
                context: None,
                references: None,
            },
            Form::Legacy => Slots {
                task: Some(&["id"]),
                context: None,
                references: None,
            },
        },
        Operation::GetExtendedAgentCard => Slots {
            task: None,
            context: None,
            references: None,
        },
    }
}

/// The identifiers to put in a request. A member that is `None` is left as it
/// is.
#[derive(Debug, Clone, Copy, Default)]
pub struct Identifiers<'a> {
    /// The task the request names.
    pub task: Option<&'a str>,
    /// The context the request names.
    pub context: Option<&'a str>,
    /// The tasks a message refers to, in the order the message gives them.
    pub references: Option<&'a [String]>,
}

/// Why identifiers could not be replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RewriteError {
    /// The operation has no place for this identifier.
    #[error("the operation has no place for the {0} identifier")]
    NoSlot(&'static str),
    /// The request does not carry the identifier that is to be replaced.
    #[error("the request does not carry the {0} identifier")]
    Absent(&'static str),
    /// The references are not as many as the request has.
    #[error("the references are not as many as the request has")]
    Count,
    /// An identifier is empty.
    #[error("an identifier is empty")]
    Empty,
}

impl Request {
    /// The same request with other identifiers where it names them.
    ///
    /// # Errors
    /// [`RewriteError`] when the operation has no place for an identifier that
    /// is to be replaced, when the request does not carry it, when the
    /// references are not as many as the request's, or when an identifier is
    /// empty. Nothing is returned then: a request is never half rewritten.
    pub fn with_identifiers(&self, ids: &Identifiers<'_>) -> Result<Self, RewriteError> {
        let slots = slots(self.operation, self.form);
        let mut params = self.params.clone();

        if let Some(task) = ids.task {
            let slot = slots.task.ok_or(RewriteError::NoSlot("task"))?;
            replace_text(&mut params, slot, task, "task")?;
        }
        if let Some(context) = ids.context {
            let slot = slots.context.ok_or(RewriteError::NoSlot("context"))?;
            replace_text(&mut params, slot, context, "context")?;
        }
        if let Some(references) = ids.references {
            let slot = slots.references.ok_or(RewriteError::NoSlot("reference"))?;
            replace_list(&mut params, slot, references)?;
        }

        let mut out = self.clone();
        out.params = params;
        if let Some(task) = ids.task {
            out.task_id = Some(task.to_owned());
        }
        if let Some(context) = ids.context {
            out.context_id = Some(context.to_owned());
        }
        out.message = self
            .message
            .as_ref()
            .map(|m| m.with_identifiers(ids.task, ids.context, ids.references));
        Ok(out)
    }
}

fn slot_mut<'a>(params: &'a mut Object, path: &[&str]) -> Option<&'a mut Value> {
    let (first, rest) = path.split_first()?;
    let mut current = params.get_mut(first)?;
    for name in rest {
        current = current.as_object_mut()?.get_mut(name)?;
    }
    Some(current)
}

fn replace_text(
    params: &mut Object,
    path: &[&str],
    text: &str,
    what: &'static str,
) -> Result<(), RewriteError> {
    if text.is_empty() {
        return Err(RewriteError::Empty);
    }
    match slot_mut(params, path) {
        Some(slot @ Value::String(_)) => {
            *slot = Value::String(text.to_owned());
            Ok(())
        }
        Some(_) | None => Err(RewriteError::Absent(what)),
    }
}

fn replace_list(params: &mut Object, path: &[&str], texts: &[String]) -> Result<(), RewriteError> {
    if texts.iter().any(String::is_empty) {
        return Err(RewriteError::Empty);
    }
    match slot_mut(params, path) {
        Some(Value::Array(items)) if items.len() == texts.len() => {
            for (item, text) in items.iter_mut().zip(texts) {
                *item = Value::String(text.clone());
            }
            Ok(())
        }
        Some(Value::Array(_)) => Err(RewriteError::Count),
        Some(_) | None => Err(RewriteError::Absent("reference")),
    }
}
