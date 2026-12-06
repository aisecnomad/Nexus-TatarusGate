//! The eleven operations of A2A, and the two spellings of their names.
//!
//! A2A 1.0 names its JSON-RPC methods after the operations (`SendMessage`).
//! The older 0.3 form uses slash-separated names (`message/send`). Both are
//! mediated, and both are authorised as the same operation, so a rule that
//! denies `CancelTask` denies `tasks/cancel` as well (requirement MED-107).
//!
//! The names are matched byte for byte. There is no case folding, no trimming
//! and no Unicode normalisation: a method name that a lenient backend would
//! read as `SendMessage` but that is not spelled exactly so is not an
//! operation here, and the request is refused (MED-108).
//!
//! The names in [`TABLE`] were taken from the dispatch tables of the
//! reference implementation, `a2a-sdk` 1.4.0 (`a2a/server/routes/
//! jsonrpc_dispatcher.py`) for the current form and `a2a-sdk` 0.3.26
//! (`jsonrpc_adapter.py` of the 0.3 compatibility layer) for the older one.
//! 0.3 has no operation that lists tasks, so [`Operation::ListTasks`] has no
//! legacy name, and a request for `tasks/list` in the 0.3 form is refused.

use std::fmt;

/// Which spelling of the protocol a request is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Form {
    /// A2A 1.0: method names such as `SendMessage`, and `A2A-Version: 1.x`.
    Current,
    /// A2A 0.3: method names such as `message/send`, and no version header
    /// or `A2A-Version: 0.3`.
    Legacy,
}

impl Form {
    /// The major and minor version a request of this form names in its
    /// `A2A-Version` header, for text that says which one a request used.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "1.0",
            Self::Legacy => "0.3",
        }
    }
}

impl fmt::Display for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One of the operations a caller can ask an agent to perform.
///
/// Authorisation and rate limits are decided for each operation on its own:
/// permission for one grants none of the others (MED-109, MED-110).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Operation {
    /// Send a message and wait for the answer.
    SendMessage,
    /// Send a message and receive a stream of updates.
    SendStreamingMessage,
    /// Read one task.
    GetTask,
    /// List tasks.
    ListTasks,
    /// Ask an agent to stop a task.
    CancelTask,
    /// Subscribe to the updates of a task.
    SubscribeToTask,
    /// Register a webhook for the updates of a task.
    CreateTaskPushNotificationConfig,
    /// Read one webhook registration.
    GetTaskPushNotificationConfig,
    /// List the webhook registrations of a task.
    ListTaskPushNotificationConfigs,
    /// Remove a webhook registration.
    DeleteTaskPushNotificationConfig,
    /// Read the extended Agent Card.
    GetExtendedAgentCard,
}

/// What an operation does to the tasks it names.
///
/// Ownership of a task is checked for every kind of access except
/// [`TaskAccess::None`], because knowing a task ID gives no access
/// (MED-113). That includes the push-notification operations: a webhook
/// registered on someone else's task would receive that task's updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskAccess {
    /// Names no task.
    None,
    /// Starts a task, or continues the one named by `message.taskId`.
    Starts,
    /// Reads a task, or the webhook registrations of one.
    Reads,
    /// Lists the tasks the caller owns.
    Lists,
    /// Changes a task or its webhook registrations.
    Changes,
}

/// One row of the name table.
struct Row {
    operation: Operation,
    current: &'static str,
    legacy: Option<&'static str>,
}

/// Every operation with its 1.0 name and its 0.3 name, if it has one.
const TABLE: [Row; 11] = [
    Row {
        operation: Operation::SendMessage,
        current: "SendMessage",
        legacy: Some("message/send"),
    },
    Row {
        operation: Operation::SendStreamingMessage,
        current: "SendStreamingMessage",
        legacy: Some("message/stream"),
    },
    Row {
        operation: Operation::GetTask,
        current: "GetTask",
        legacy: Some("tasks/get"),
    },
    Row {
        operation: Operation::ListTasks,
        current: "ListTasks",
        legacy: None,
    },
    Row {
        operation: Operation::CancelTask,
        current: "CancelTask",
        legacy: Some("tasks/cancel"),
    },
    Row {
        operation: Operation::SubscribeToTask,
        current: "SubscribeToTask",
        legacy: Some("tasks/resubscribe"),
    },
    Row {
        operation: Operation::CreateTaskPushNotificationConfig,
        current: "CreateTaskPushNotificationConfig",
        legacy: Some("tasks/pushNotificationConfig/set"),
    },
    Row {
        operation: Operation::GetTaskPushNotificationConfig,
        current: "GetTaskPushNotificationConfig",
        legacy: Some("tasks/pushNotificationConfig/get"),
    },
    Row {
        operation: Operation::ListTaskPushNotificationConfigs,
        current: "ListTaskPushNotificationConfigs",
        legacy: Some("tasks/pushNotificationConfig/list"),
    },
    Row {
        operation: Operation::DeleteTaskPushNotificationConfig,
        current: "DeleteTaskPushNotificationConfig",
        legacy: Some("tasks/pushNotificationConfig/delete"),
    },
    Row {
        operation: Operation::GetExtendedAgentCard,
        current: "GetExtendedAgentCard",
        legacy: Some("agent/getAuthenticatedExtendedCard"),
    },
];

impl Operation {
    /// Every operation, in the order of the specification's list.
    pub const ALL: [Self; 11] = [
        Self::SendMessage,
        Self::SendStreamingMessage,
        Self::GetTask,
        Self::ListTasks,
        Self::CancelTask,
        Self::SubscribeToTask,
        Self::CreateTaskPushNotificationConfig,
        Self::GetTaskPushNotificationConfig,
        Self::ListTaskPushNotificationConfigs,
        Self::DeleteTaskPushNotificationConfig,
        Self::GetExtendedAgentCard,
    ];

    /// Finds the operation a JSON-RPC method name stands for, and the
    /// spelling it is written in. The match is exact.
    #[must_use]
    pub fn from_method(method: &str) -> Option<(Self, Form)> {
        TABLE.iter().find_map(|row| {
            if method == row.current {
                Some((row.operation, Form::Current))
            } else if row.legacy == Some(method) {
                Some((row.operation, Form::Legacy))
            } else {
                None
            }
        })
    }

    /// The name of the operation: its 1.0 method name. It is the name that
    /// policy, rate limits and receipts use, whichever spelling the request
    /// arrived in.
    #[must_use]
    pub fn name(self) -> &'static str {
        TABLE
            .iter()
            .find(|row| row.operation == self)
            .map_or("", |row| row.current)
    }

    /// The method name in the 0.3 form, or `None` for an operation that 0.3
    /// does not have.
    #[must_use]
    pub fn legacy_name(self) -> Option<&'static str> {
        TABLE
            .iter()
            .find(|row| row.operation == self)
            .and_then(|row| row.legacy)
    }

    /// The method name in the given spelling.
    #[must_use]
    pub fn method(self, form: Form) -> Option<&'static str> {
        match form {
            Form::Current => Some(self.name()),
            Form::Legacy => self.legacy_name(),
        }
    }

    /// Whether the answer is a stream of events.
    #[must_use]
    pub const fn is_streaming(self) -> bool {
        matches!(self, Self::SendStreamingMessage | Self::SubscribeToTask)
    }

    /// Whether the operation registers, reads, lists or removes a webhook.
    #[must_use]
    pub const fn is_push_configuration(self) -> bool {
        matches!(
            self,
            Self::CreateTaskPushNotificationConfig
                | Self::GetTaskPushNotificationConfig
                | Self::ListTaskPushNotificationConfigs
                | Self::DeleteTaskPushNotificationConfig
        )
    }

    /// What the operation does to the tasks it names.
    #[must_use]
    pub const fn task_access(self) -> TaskAccess {
        match self {
            Self::GetExtendedAgentCard => TaskAccess::None,
            Self::SendMessage | Self::SendStreamingMessage => TaskAccess::Starts,
            Self::GetTask
            | Self::SubscribeToTask
            | Self::GetTaskPushNotificationConfig
            | Self::ListTaskPushNotificationConfigs => TaskAccess::Reads,
            Self::ListTasks => TaskAccess::Lists,
            Self::CancelTask
            | Self::CreateTaskPushNotificationConfig
            | Self::DeleteTaskPushNotificationConfig => TaskAccess::Changes,
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The names, written out by hand from the two dispatch tables of the
    /// reference implementation (see the module documentation). This test
    /// does not read `TABLE`: it is the second copy that `TABLE` is checked
    /// against.
    const CURRENT_NAMES: [(&str, Operation); 11] = [
        ("SendMessage", Operation::SendMessage),
        ("SendStreamingMessage", Operation::SendStreamingMessage),
        ("GetTask", Operation::GetTask),
        ("ListTasks", Operation::ListTasks),
        ("CancelTask", Operation::CancelTask),
        ("SubscribeToTask", Operation::SubscribeToTask),
        (
            "CreateTaskPushNotificationConfig",
            Operation::CreateTaskPushNotificationConfig,
        ),
        (
            "GetTaskPushNotificationConfig",
            Operation::GetTaskPushNotificationConfig,
        ),
        (
            "ListTaskPushNotificationConfigs",
            Operation::ListTaskPushNotificationConfigs,
        ),
        (
            "DeleteTaskPushNotificationConfig",
            Operation::DeleteTaskPushNotificationConfig,
        ),
        ("GetExtendedAgentCard", Operation::GetExtendedAgentCard),
    ];

    const LEGACY_NAMES: [(&str, Operation); 10] = [
        ("message/send", Operation::SendMessage),
        ("message/stream", Operation::SendStreamingMessage),
        ("tasks/get", Operation::GetTask),
        ("tasks/cancel", Operation::CancelTask),
        ("tasks/resubscribe", Operation::SubscribeToTask),
        (
            "tasks/pushNotificationConfig/set",
            Operation::CreateTaskPushNotificationConfig,
        ),
        (
            "tasks/pushNotificationConfig/get",
            Operation::GetTaskPushNotificationConfig,
        ),
        (
            "tasks/pushNotificationConfig/list",
            Operation::ListTaskPushNotificationConfigs,
        ),
        (
            "tasks/pushNotificationConfig/delete",
            Operation::DeleteTaskPushNotificationConfig,
        ),
        (
            "agent/getAuthenticatedExtendedCard",
            Operation::GetExtendedAgentCard,
        ),
    ];

    #[test]
    fn every_current_name_is_the_operation_it_should_be() {
        for (name, operation) in CURRENT_NAMES {
            assert_eq!(
                Operation::from_method(name),
                Some((operation, Form::Current)),
                "{name}"
            );
            assert_eq!(operation.name(), name);
        }
    }

    #[test]
    fn every_legacy_name_is_the_operation_it_should_be() {
        for (name, operation) in LEGACY_NAMES {
            assert_eq!(
                Operation::from_method(name),
                Some((operation, Form::Legacy)),
                "{name}"
            );
            assert_eq!(operation.legacy_name(), Some(name));
        }
    }

    #[test]
    fn the_older_form_has_no_way_to_list_tasks() {
        assert_eq!(Operation::ListTasks.legacy_name(), None);
        assert_eq!(Operation::ListTasks.method(Form::Legacy), None);
        for guess in ["tasks/list", "tasks/List", "tasks/listAll", "tasks"] {
            assert_eq!(Operation::from_method(guess), None, "{guess}");
        }
    }

    #[test]
    fn all_lists_each_operation_once_and_the_names_are_all_different() {
        let all: BTreeSet<Operation> = Operation::ALL.into_iter().collect();
        assert_eq!(all.len(), 11);
        let mut names = BTreeSet::new();
        for (name, _) in CURRENT_NAMES.iter().chain(LEGACY_NAMES.iter()) {
            assert!(names.insert(*name), "{name} appears twice");
        }
        assert_eq!(names.len(), 21);
        // One row per operation, in the order of `ALL`.
        for (row, operation) in TABLE.iter().zip(Operation::ALL) {
            assert_eq!(row.operation, operation);
        }
    }

    #[test]
    fn a_name_is_matched_exactly_and_nothing_near_it_is_an_operation() {
        let near = [
            "sendMessage",
            "SENDMESSAGE",
            "Sendmessage",
            "SendMessage ",
            " SendMessage",
            "SendMessage\n",
            "SendMessage\0",
            "SendMessage\u{200b}",
            "Send\u{200b}Message",
            // Cyrillic capital ES in place of the Latin S.
            "\u{0405}endMessage",
            // Full-width letters.
            "\u{ff33}endMessage",
            "message/Send",
            "Message/send",
            "message/send ",
            "message\\send",
            "message//send",
            "/message/send",
            "message/send/",
            "tasks/pushNotificationConfig/Set",
            "tasks/pushnotificationconfig/set",
            "tasks/pushNotificationConfig",
            "tasks/pushNotificationConfig/update",
            "agent/getAuthenticatedExtendedCard ",
            "agent/getextendedcard",
            "GetAuthenticatedExtendedCard",
            "",
            " ",
            "send",
            "message",
            "tasks/",
            "initialize",
            "tools/call",
        ];
        for method in near {
            assert_eq!(Operation::from_method(method), None, "{method:?}");
        }
    }

    #[test]
    fn each_operation_is_in_exactly_one_access_class_and_the_classes_are_right() {
        use TaskAccess::{Changes, Lists, None, Reads, Starts};
        let expected = [
            (Operation::SendMessage, Starts),
            (Operation::SendStreamingMessage, Starts),
            (Operation::GetTask, Reads),
            (Operation::ListTasks, Lists),
            (Operation::CancelTask, Changes),
            (Operation::SubscribeToTask, Reads),
            (Operation::CreateTaskPushNotificationConfig, Changes),
            (Operation::GetTaskPushNotificationConfig, Reads),
            (Operation::ListTaskPushNotificationConfigs, Reads),
            (Operation::DeleteTaskPushNotificationConfig, Changes),
            (Operation::GetExtendedAgentCard, None),
        ];
        for (operation, access) in expected {
            assert_eq!(operation.task_access(), access, "{operation}");
        }
    }

    #[test]
    fn streaming_and_push_configuration_flags_are_exact() {
        let streaming: Vec<Operation> = Operation::ALL
            .into_iter()
            .filter(|operation| operation.is_streaming())
            .collect();
        assert_eq!(
            streaming,
            [Operation::SendStreamingMessage, Operation::SubscribeToTask]
        );
        let push: Vec<Operation> = Operation::ALL
            .into_iter()
            .filter(|operation| operation.is_push_configuration())
            .collect();
        assert_eq!(
            push,
            [
                Operation::CreateTaskPushNotificationConfig,
                Operation::GetTaskPushNotificationConfig,
                Operation::ListTaskPushNotificationConfigs,
                Operation::DeleteTaskPushNotificationConfig,
            ]
        );
    }

    #[test]
    fn display_and_method_agree_with_the_name() {
        for operation in Operation::ALL {
            assert_eq!(operation.to_string(), operation.name());
            assert_eq!(operation.method(Form::Current), Some(operation.name()));
        }
        assert_eq!(Form::Current.to_string(), "1.0");
        assert_eq!(Form::Legacy.to_string(), "0.3");
    }
}
