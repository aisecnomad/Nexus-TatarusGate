//! The two tools of the Release 1a connector, as `tools/list` serves them.
//!
//! The definitions are fixed text: the Registry pins them, the gateway shows
//! the model the pinned members, and this crate serves the same bytes. Each
//! tool is in exactly one scope, and the connector requires that scope on
//! the credential before it acts.

use tatarus_canon::Value;
use tatarus_core::{ActionClass, Effect, ScopeName, ToolName};

/// The internal read.
pub const GET_RECORD: &str = "get_record";
/// The reversible write.
pub const ANNOTATE_RECORD: &str = "annotate_record";
/// The scope that covers the read.
pub const READ_SCOPE: &str = "records:read";
/// The scope that covers the write.
pub const WRITE_SCOPE: &str = "records:write";

/// One of the connector's tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// `get_record`.
    GetRecord,
    /// `annotate_record`.
    AnnotateRecord,
}

impl Tool {
    /// Both tools, in the order `tools/list` serves them.
    pub const ALL: [Self; 2] = [Self::GetRecord, Self::AnnotateRecord];

    /// The tool a call names, if it is one of the two.
    #[must_use]
    pub fn by_name(name: &ToolName) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|tool| tool.name() == name.as_str())
    }

    /// The name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GetRecord => GET_RECORD,
            Self::AnnotateRecord => ANNOTATE_RECORD,
        }
    }

    /// The scope a credential must carry for this tool.
    ///
    /// # Errors
    /// The literals are fixed and `scopes_parse` checks them; the error is
    /// kept so that no call can be made for a tool whose scope did not parse.
    pub fn scope(self) -> Result<ScopeName, tatarus_core::IdError> {
        let text = match self {
            Self::GetRecord => READ_SCOPE,
            Self::AnnotateRecord => WRITE_SCOPE,
        };
        ScopeName::parse(text)
    }

    /// The action class the Registry records for the tool.
    #[must_use]
    pub const fn class(self) -> ActionClass {
        ActionClass::InternalRecord
    }

    /// The effect the Registry records for the tool.
    #[must_use]
    pub const fn effect(self) -> Effect {
        match self {
            Self::GetRecord => Effect::ReadOnly,
            Self::AnnotateRecord => Effect::Additive,
        }
    }

    /// The tool's definition as `tools/list` serves it.
    #[must_use]
    // The gateway's schema subset rejects arbitrary regexes. The connector
    // enforces the character set with RecordId and IdempotencyKey before
    // calling the backend. Keep this wire schema compilable by the gateway.
    pub fn definition(self) -> serde_json::Value {
        match self {
            Self::GetRecord => serde_json::json!({
                "name": GET_RECORD,
                "title": "Read a record",
                "description": "Returns one internal record by its identifier, with the notes on it.",
                "inputSchema": {
                    "type": "object",
                    "required": ["record_id"],
                    "additionalProperties": false,
                    "properties": {
                        "record_id": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 64
                        }
                    }
                },
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            }),
            Self::AnnotateRecord => serde_json::json!({
                "name": ANNOTATE_RECORD,
                "title": "Annotate a record",
                "description": "Appends one note to an internal record. The same idempotency key writes once; the operator can retract the note.",
                "inputSchema": {
                    "type": "object",
                    "required": ["record_id", "note", "idempotency_key"],
                    "additionalProperties": false,
                    "properties": {
                        "record_id": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 64
                        },
                        "note": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 4096
                        },
                        "idempotency_key": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 128
                        }
                    }
                },
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            }),
        }
    }
}

/// The `tools/list` result: both definitions, no cursor.
///
/// # Errors
/// The definitions are fixed literals within every canonical limit; the error
/// is kept so that a list that did not encode is never served half-made.
pub fn tools_list_result() -> Result<Value, tatarus_canon::EncodeError> {
    let tools: Vec<serde_json::Value> = Tool::ALL.into_iter().map(Tool::definition).collect();
    let result = serde_json::json!({ "tools": tools });
    tatarus_canon::from_serde_json(&result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_parse() {
        for tool in Tool::ALL {
            assert!(tool.scope().is_ok(), "{tool:?}");
        }
    }

    #[test]
    fn names_round_trip_and_the_list_has_both() {
        for tool in Tool::ALL {
            let name = ToolName::parse(tool.name()).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(Tool::by_name(&name), Some(tool));
        }
        let other = ToolName::parse("delete_record").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(Tool::by_name(&other), None);
        let list = tools_list_result().unwrap_or_else(|e| panic!("{e}"));
        let tools = list
            .get("tools")
            .and_then(Value::as_array)
            .unwrap_or_default();
        assert_eq!(tools.len(), 2);
    }

    #[test]
    fn definitions_carry_only_served_members() {
        for tool in Tool::ALL {
            let definition = tool.definition();
            let members = definition
                .as_object()
                .map(|o| o.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            for member in &members {
                assert!(
                    tatarus_mcp::SERVED_TOOL_MEMBERS.contains(&member.as_str()),
                    "{member}"
                );
            }
        }
    }
}
