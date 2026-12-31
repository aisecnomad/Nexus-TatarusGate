//! Rebuilding a `tools/list` result for the client.
//!
//! The tool server's list is not forwarded. A new result is built from it:
//! only the tools the caller may see are in it, and each of those carries only
//! the members the Registry pins (`name`, `title`, `description`,
//! `inputSchema`, `outputSchema`, `annotations` and `_meta`). A visible tool
//! with any other member (`icons`, `execution` or one this crate does not
//! know) is refused and the list is not served: the Registry does not register
//! such a tool and hides it when a server shows it, so one that gets here means
//! the two disagree. A tool that is hidden from a caller is absent and not
//! marked, whatever members it carries.
//!
//! In the modern era the result carries `ttlMs` and `cacheScope`. The scope
//! is always `private`: the list depends on who asks. The freshness is the
//! server's, never longer than [`MAX_TOOLS_LIST_TTL_MS`]. The caller must
//! also send `Cache-Control: private`, which [`FilteredToolsList::reply`]
//! does and [`FilteredToolsList::needs_private_cache_control`] reports.

use std::collections::BTreeSet;

use tatarus_canon::{Object, Value};
use tatarus_core::{Reason, Stage, ToolName};

use crate::jsonrpc::RequestId;
use crate::limits::{MAX_CURSOR_BYTES, MAX_TOOLS_LIST_TTL_MS};
use crate::reply::{HttpReply, private, result_reply};
use crate::revision::Era;
use crate::wire::{object, put, text, uint};

/// The top-level members a served tool may carry, in the order they are
/// checked. A visible tool with any other member is refused. They are the
/// members the Registry's pin covers (`COVERED_MEMBERS` in
/// `tatarus-registry`). The list is public so that a test which links both
/// crates can compare the two; the gateway does not depend on the Registry.
pub const SERVED_TOOL_MEMBERS: [&str; 7] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
    "_meta",
];

/// Why a tool list was not accepted. No variant holds text from the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ToolsListError {
    /// The result is not an object with a `tools` array.
    #[error("the tool list is not a tools/list result")]
    NotAToolList,
    /// A tool the caller may see is not a valid tool descriptor.
    #[error("a visible tool is malformed")]
    BadTool,
    /// A tool the caller may see appears twice in the page. Which of the two
    /// the pin covers cannot be told.
    #[error("a visible tool appears twice")]
    DuplicateTool,
    /// `nextCursor` is not a string, or is longer than the limit.
    #[error("the next cursor is not usable")]
    BadCursor,
    /// A modern result of another type than `complete`.
    #[error("the tool list has an unexpected result type")]
    UnexpectedResultType,
    /// `ttlMs` is not a non-negative integer.
    #[error("the freshness hint is not usable")]
    BadTtl,
}

impl ToolsListError {
    /// The reason a caller is told.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        Reason::ResponseWithheld
    }

    /// The gate that refuses: 8.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        Stage::InspectAndRecord
    }
}

/// The rebuilt result, with what was left out.
#[derive(Clone, PartialEq)]
pub struct FilteredToolsList {
    result: Value,
    era: Era,
    kept: usize,
    hidden: usize,
    kept_names: BTreeSet<ToolName>,
}

impl std::fmt::Debug for FilteredToolsList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilteredToolsList")
            .field("era", &self.era)
            .field("kept", &self.kept)
            .field("hidden", &self.hidden)
            .finish_non_exhaustive()
    }
}

impl FilteredToolsList {
    /// The `result` object to send to the client.
    #[must_use]
    pub const fn result(&self) -> &Value {
        &self.result
    }

    /// How many tools are in the result.
    #[must_use]
    pub const fn kept(&self) -> usize {
        self.kept
    }

    /// How many tools of the served page the caller may not see.
    #[must_use]
    pub const fn hidden(&self) -> usize {
        self.hidden
    }

    /// The exact set of tool names kept in the filtered response.
    #[must_use]
    pub const fn kept_names(&self) -> &BTreeSet<ToolName> {
        &self.kept_names
    }

    /// Whether the HTTP reply needs `Cache-Control: private`. True in the
    /// modern era, where the result says `cacheScope: "private"` and the
    /// header must say the same to a shared cache that reads headers only.
    #[must_use]
    pub const fn needs_private_cache_control(&self) -> bool {
        matches!(self.era, Era::Modern)
    }

    /// The HTTP reply for the request `id`.
    #[must_use]
    pub fn reply(&self, id: &RequestId) -> HttpReply {
        let reply = result_reply(id, self.result.clone());
        if self.needs_private_cache_control() {
            private(reply)
        } else {
            reply
        }
    }
}

/// Builds the result of `tools/list` for a caller.
///
/// `served` is the `result` of the tool server's answer, `visible` is the
/// set of tool names the caller may see, and `era` is the era of the
/// caller's request.
///
/// # Errors
/// A [`ToolsListError`] when the result is not a tool list or a tool the
/// caller may see is malformed.
pub fn filter_tools_list(
    served: &Value,
    visible: &BTreeSet<ToolName>,
    era: Era,
) -> Result<FilteredToolsList, ToolsListError> {
    let Value::Object(served) = served else {
        return Err(ToolsListError::NotAToolList);
    };
    if era == Era::Modern {
        match served.get("resultType") {
            None => {}
            Some(Value::String(kind)) if kind == "complete" => {}
            Some(_) => return Err(ToolsListError::UnexpectedResultType),
        }
    }
    let Some(Value::Array(tools)) = served.get("tools") else {
        return Err(ToolsListError::NotAToolList);
    };

    let mut kept = Vec::new();
    let mut seen = BTreeSet::new();
    let mut kept_names = BTreeSet::new();
    let mut hidden = 0usize;
    for tool in tools {
        let Value::Object(tool) = tool else {
            // A page entry that is not an object cannot be a tool the caller
            // may see, so it is left out like a hidden one.
            hidden = hidden.saturating_add(1);
            continue;
        };
        let name = match tool.get("name") {
            Some(Value::String(name)) => ToolName::parse(name).ok(),
            Some(_) | None => None,
        };
        let Some(name) = name.filter(|name| visible.contains(name)) else {
            hidden = hidden.saturating_add(1);
            continue;
        };
        if !seen.insert(name.clone()) {
            return Err(ToolsListError::DuplicateTool);
        }
        let rebuilt = rebuild_tool(tool)?;
        if era == Era::Modern
            && let Some(input_schema) = rebuilt.get("inputSchema")
            && crate::header::HeaderBindings::from_input_schema(input_schema).is_err()
        {
            // MCP modern era: a tool whose `x-mcp-header` annotations are
            // invalid cannot be called in the modern era and must be omitted
            // from the served list (`header.rs`, `NTG-SWARM-017`).
            hidden = hidden.saturating_add(1);
            continue;
        }
        kept_names.insert(name);
        kept.push(Value::Object(rebuilt));
    }

    let mut result = Object::new();
    let count = kept.len();
    put(&mut result, "tools", Value::Array(kept));
    match served.get("nextCursor") {
        None => {}
        Some(Value::String(cursor)) if cursor.len() <= MAX_CURSOR_BYTES => {
            put(&mut result, "nextCursor", text(cursor));
        }
        Some(_) => return Err(ToolsListError::BadCursor),
    }
    if era == Era::Modern {
        put(&mut result, "resultType", text("complete"));
        put(&mut result, "ttlMs", uint(ttl_ms(served)?));
        put(&mut result, "cacheScope", text("private"));
    }
    Ok(FilteredToolsList {
        result: Value::Object(result),
        era,
        kept: count,
        hidden,
        kept_names,
    })
}

/// The freshness to advertise: the server's, up to the ceiling. A missing
/// hint is zero, which the specification reads as "stale at once".
fn ttl_ms(served: &Object) -> Result<u32, ToolsListError> {
    let ceiling = u32::try_from(MAX_TOOLS_LIST_TTL_MS).unwrap_or(u32::MAX);
    match served.get("ttlMs") {
        None => Ok(0),
        Some(Value::Number(number)) => match number.as_i64() {
            Some(ms) => Ok(u32::try_from(ms.max(0)).unwrap_or(u32::MAX).min(ceiling)),
            None => Err(ToolsListError::BadTtl),
        },
        Some(_) => Err(ToolsListError::BadTtl),
    }
}

/// Copies the members of one visible tool, and refuses a tool that has a member
/// outside [`SERVED_TOOL_MEMBERS`] or a kept member of the wrong type.
fn rebuild_tool(tool: &Object) -> Result<Object, ToolsListError> {
    let mut rebuilt = Object::new();
    for member in SERVED_TOOL_MEMBERS {
        let Some(value) = tool.get(member) else {
            continue;
        };
        let fits = matches!(
            (member, value),
            ("name" | "title" | "description", Value::String(_))
                | (
                    "inputSchema" | "outputSchema" | "annotations" | "_meta",
                    Value::Object(_)
                )
        );
        if !fits {
            return Err(ToolsListError::BadTool);
        }
        put(&mut rebuilt, member, value.clone());
    }
    if !rebuilt.contains_key("name") || !rebuilt.contains_key("inputSchema") {
        return Err(ToolsListError::BadTool);
    }
    // Every member of the tool was copied, or the tool has one the pin does not
    // cover, and what a client would see is not what was pinned.
    if rebuilt.len() != tool.len() {
        return Err(ToolsListError::BadTool);
    }
    Ok(rebuilt)
}

/// Builds the one-member object `{"tools": []}`, the empty list.
#[must_use]
pub fn empty_tools_result(era: Era) -> Value {
    let mut result = object([("tools", Value::Array(Vec::new()))]);
    if era == Era::Modern {
        put(&mut result, "resultType", text("complete"));
        put(&mut result, "ttlMs", uint(0));
        put(&mut result, "cacheScope", text("private"));
    }
    Value::Object(result)
}

#[cfg(test)]
mod tests {
    use tatarus_canon::{Limits, parse};

    use super::*;

    fn value(json: &str) -> Value {
        parse(json.as_bytes(), &Limits::DEFAULT).unwrap()
    }

    fn visible(names: &[&str]) -> BTreeSet<ToolName> {
        names
            .iter()
            .map(|name| ToolName::parse(name).unwrap())
            .collect()
    }

    fn served() -> Value {
        value(
            r#"{"resultType":"complete","ttlMs":3600000,"cacheScope":"public","nextCursor":"c1",
                "tools":[
                  {"name":"get_weather","title":"Weather","description":"d",
                   "inputSchema":{"type":"object"},"outputSchema":{"type":"object"},
                   "annotations":{"readOnlyHint":true},"_meta":{"k":1}},
                  {"name":"delete_all","inputSchema":{"type":"object"}}
                ]}"#,
        )
    }

    /// A page whose one tool carries `extra` besides a name and a schema.
    fn served_with(extra: &str) -> Value {
        value(&format!(
            r#"{{"tools":[{{"name":"get_weather","inputSchema":{{"type":"object"}},{extra}}}]}}"#
        ))
    }

    fn names(result: &Value) -> Vec<String> {
        let Value::Object(result) = result else {
            panic!()
        };
        let Some(Value::Array(tools)) = result.get("tools") else {
            panic!()
        };
        tools
            .iter()
            .map(|tool| {
                let Value::Object(tool) = tool else { panic!() };
                tool.get("name").and_then(Value::as_str).unwrap().to_owned()
            })
            .collect()
    }

    #[test]
    fn a_hidden_tool_is_absent() {
        let list = filter_tools_list(&served(), &visible(&["get_weather"]), Era::Legacy).unwrap();
        assert_eq!(names(list.result()), ["get_weather"]);
        assert_eq!(list.kept(), 1);
        assert_eq!(list.hidden(), 1);
        assert!(!format!("{:?}", list.result()).contains("delete_all"));
    }

    #[test]
    fn a_visible_tool_is_served_with_exactly_the_members_the_pin_covers() {
        let list = filter_tools_list(&served(), &visible(&["get_weather"]), Era::Legacy).unwrap();
        let Value::Object(result) = list.result() else {
            panic!()
        };
        let Some(Value::Array(tools)) = result.get("tools") else {
            panic!()
        };
        let Some(Value::Object(tool)) = tools.first() else {
            panic!()
        };
        let members: Vec<&str> = tool.iter().map(|(name, _)| name).collect();
        assert_eq!(
            members,
            [
                "_meta",
                "annotations",
                "description",
                "inputSchema",
                "name",
                "outputSchema",
                "title"
            ]
        );
    }

    #[test]
    fn a_visible_tool_with_a_member_the_pin_does_not_cover_is_refused() {
        // Ledger V11: the member is not trimmed away. A client would see a
        // definition other than the one that was pinned, so the list is not
        // served at all.
        for extra in [
            r#""icons":[{"src":"https://x/i.png"}]"#,
            r#""execution":{"taskSupport":"optional"}"#,
            r#""extra":1"#,
            r#""icons":null"#,
            r#""Title":"near miss of a covered name""#,
        ] {
            for era in [Era::Legacy, Era::Modern] {
                assert_eq!(
                    filter_tools_list(&served_with(extra), &visible(&["get_weather"]), era)
                        .unwrap_err(),
                    ToolsListError::BadTool,
                    "{extra}"
                );
            }
        }
    }

    #[test]
    fn a_hidden_tool_is_not_read_beyond_its_name() {
        // What a caller may not see is left out whole, whatever it carries, so
        // one hidden tool with an unsupported member does not fail the page.
        let page = value(
            r#"{"tools":[{"name":"a","inputSchema":{}},
                         {"name":"b","inputSchema":{},"icons":[],"description":null}]}"#,
        );
        let list = filter_tools_list(&page, &visible(&["a"]), Era::Legacy).unwrap();
        assert_eq!(names(list.result()), ["a"]);
        assert_eq!(list.hidden(), 1);
    }

    #[test]
    fn a_present_description_that_is_not_a_string_is_refused() {
        // Ledger V10, serving boundary: only the inventory fingerprint
        // reproduces the reference tool's digest for `description: null`. Live
        // serving refuses a present description that is not a string.
        for description in ["null", "1", "true", "[]", "{}"] {
            assert_eq!(
                filter_tools_list(
                    &served_with(&format!(r#""description":{description}"#)),
                    &visible(&["get_weather"]),
                    Era::Legacy
                )
                .unwrap_err(),
                ToolsListError::BadTool,
                "{description}"
            );
        }
        assert!(
            filter_tools_list(
                &served_with(r#""description":"a string""#),
                &visible(&["get_weather"]),
                Era::Legacy
            )
            .is_ok()
        );
    }

    #[test]
    fn the_legacy_result_has_only_tools_and_the_cursor() {
        let list = filter_tools_list(&served(), &visible(&["get_weather"]), Era::Legacy).unwrap();
        let Value::Object(result) = list.result() else {
            panic!()
        };
        let members: Vec<&str> = result.iter().map(|(name, _)| name).collect();
        assert_eq!(members, ["nextCursor", "tools"]);
        assert!(!list.needs_private_cache_control());
        let reply = list.reply(&RequestId::number(1).unwrap());
        assert!(!reply.headers().contains_key(http::header::CACHE_CONTROL));
    }

    #[test]
    fn the_modern_cache_scope_is_private_whatever_the_server_said() {
        let list = filter_tools_list(&served(), &visible(&["get_weather"]), Era::Modern).unwrap();
        let Value::Object(result) = list.result() else {
            panic!()
        };
        assert_eq!(result.get("cacheScope"), Some(&text("private")));
        assert_eq!(result.get("resultType"), Some(&text("complete")));
        assert_eq!(result.get("ttlMs"), Some(&uint(300_000)));
        assert!(list.needs_private_cache_control());
        let reply = list.reply(&RequestId::number(1).unwrap());
        assert_eq!(
            reply.headers().get(http::header::CACHE_CONTROL).unwrap(),
            "private"
        );
    }

    #[test]
    fn a_missing_ttl_is_zero_and_a_bad_one_is_refused() {
        let no_ttl = value(r#"{"tools":[]}"#);
        let list = filter_tools_list(&no_ttl, &visible(&[]), Era::Modern).unwrap();
        let Value::Object(result) = list.result() else {
            panic!()
        };
        assert_eq!(result.get("ttlMs"), Some(&uint(0)));
        for bad in [r#"{"tools":[],"ttlMs":"1"}"#, r#"{"tools":[],"ttlMs":1.5}"#] {
            assert_eq!(
                filter_tools_list(&value(bad), &visible(&[]), Era::Modern).unwrap_err(),
                ToolsListError::BadTtl,
                "{bad}"
            );
        }
        let negative = value(r#"{"tools":[],"ttlMs":-5}"#);
        let list = filter_tools_list(&negative, &visible(&[]), Era::Modern).unwrap();
        let Value::Object(result) = list.result() else {
            panic!()
        };
        assert_eq!(result.get("ttlMs"), Some(&uint(0)));
    }

    #[test]
    fn a_modern_list_of_another_result_type_is_refused() {
        let body = value(r#"{"resultType":"input_required","tools":[]}"#);
        assert_eq!(
            filter_tools_list(&body, &visible(&[]), Era::Modern).unwrap_err(),
            ToolsListError::UnexpectedResultType
        );
    }

    #[test]
    fn a_result_without_a_tools_array_is_refused() {
        for bad in ["[]", "{}", r#"{"tools":{}}"#] {
            assert_eq!(
                filter_tools_list(&value(bad), &visible(&[]), Era::Legacy).unwrap_err(),
                ToolsListError::NotAToolList,
                "{bad}"
            );
        }
    }

    #[test]
    fn a_visible_tool_that_is_malformed_or_repeated_is_refused() {
        let cases = [
            (r#"{"tools":[{"name":"a"}]}"#, ToolsListError::BadTool),
            (
                r#"{"tools":[{"name":"a","inputSchema":[]}]}"#,
                ToolsListError::BadTool,
            ),
            (
                r#"{"tools":[{"name":"a","inputSchema":{},"description":5}]}"#,
                ToolsListError::BadTool,
            ),
            (
                r#"{"tools":[{"name":"a","inputSchema":{}},{"name":"a","inputSchema":{}}]}"#,
                ToolsListError::DuplicateTool,
            ),
        ];
        for (body, expected) in cases {
            assert_eq!(
                filter_tools_list(&value(body), &visible(&["a"]), Era::Legacy).unwrap_err(),
                expected,
                "{body}"
            );
        }
    }

    #[test]
    fn a_malformed_tool_the_caller_may_not_see_is_not_an_error() {
        let body = value(r#"{"tools":[{"name":"b"},5,{"name":7},{"name":"a","inputSchema":{}}]}"#);
        let list = filter_tools_list(&body, &visible(&["a"]), Era::Legacy).unwrap();
        assert_eq!(list.kept(), 1);
        assert_eq!(list.hidden(), 3);
    }

    #[test]
    fn the_cursor_is_passed_on_and_bounded() {
        let long = format!(
            r#"{{"tools":[],"nextCursor":"{}"}}"#,
            "x".repeat(MAX_CURSOR_BYTES + 1)
        );
        assert_eq!(
            filter_tools_list(&value(&long), &visible(&[]), Era::Legacy).unwrap_err(),
            ToolsListError::BadCursor
        );
        assert_eq!(
            filter_tools_list(
                &value(r#"{"tools":[],"nextCursor":5}"#),
                &visible(&[]),
                Era::Legacy
            )
            .unwrap_err(),
            ToolsListError::BadCursor
        );
    }

    #[test]
    fn the_empty_result_is_a_list_with_no_tools() {
        assert_eq!(
            names(&empty_tools_result(Era::Legacy)),
            Vec::<String>::new()
        );
        let Value::Object(modern) = empty_tools_result(Era::Modern) else {
            panic!()
        };
        assert_eq!(modern.get("cacheScope"), Some(&text("private")));
    }

    #[test]
    fn modern_filter_hides_tools_with_invalid_x_mcp_header_bindings() {
        let body = value(
            r#"{"resultType":"complete","tools":[
                {"name":"good_tool","inputSchema":{"type":"object","properties":{"tenant":{"type":"string","x-mcp-header":"tenant"}}}},
                {"name":"bad_header_type","inputSchema":{"type":"object","properties":{"payload":{"type":"object","x-mcp-header":"payload"}}}},
                {"name":"bad_header_name","inputSchema":{"type":"object","properties":{"id":{"type":"string","x-mcp-header":"bad header name"}}}}
            ]}"#,
        );
        let vis = visible(&["good_tool", "bad_header_type", "bad_header_name"]);
        let modern = filter_tools_list(&body, &vis, Era::Modern).unwrap();
        assert_eq!(names(modern.result()), ["good_tool"]);
        assert_eq!(modern.kept(), 1);
        assert_eq!(modern.hidden(), 2);

        // Legacy era ignores modern `x-mcp-header` annotations.
        let legacy = filter_tools_list(&body, &vis, Era::Legacy).unwrap();
        assert_eq!(legacy.kept(), 3);
        assert_eq!(legacy.hidden(), 0);
    }
}
