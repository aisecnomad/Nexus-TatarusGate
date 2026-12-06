//! Gateway pin-drift mediation for `tools/list` and `tools/call` (`RMP-063`).
//!
//! Combines [`tatarus_registry::Registry::check_tools_list`] (`rfc8785-jcs-v2` pin check over the
//! seven covered tool-definition members) with [`tatarus_mcp::filter_tools_list`] and
//! pre-dispatch `tools/call` verification so that any server-side change to a pinned tool's
//! definition is caught, hidden from `tools/list`, and refused on `tools/call`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_canon::Value;
use tatarus_core::{BackendName, Reason, Refusal, Stage, ToolName, TraceId};
use tatarus_mcp::{Era, FilteredToolsList, ToolsListError, filter_tools_list};
use tatarus_registry::{Registry, ToolEntry, ToolVerdict};

/// Classification of a non-visible or missing tool detected at the gateway (`RMP-063`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    /// Registered tool's live `rfc8785-jcs-v2` pin differed from the reviewer-signed pin.
    DriftedFromApprovedPin,
    /// Unregistered tool offered by the server.
    UnregisteredAtBackend,
    /// Malformed, unpinnable, or duplicate tool entry in the server's list.
    MalformedOrDuplicate,
    /// Registered tool was omitted from the server's `tools/list` response.
    MissingRegisteredTool,
}

/// Structured finding recorded whenever an MCP server's `tools/list` diverges from [`Registry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftFinding {
    /// Backend that served the list.
    pub backend: BackendName,
    /// Tool name, when extractable.
    pub tool: Option<ToolName>,
    /// Why the tool was hidden or flagged.
    pub kind: DriftKind,
}

/// Result of mediating an MCP server's `tools/list` response through [`Registry`] + [`tatarus_mcp`].
#[derive(Debug, Clone)]
pub struct MediatedToolsList {
    /// Rebuilt client-safe `tools/list` carrying **only** pin-verified `Visible` tools.
    pub filtered: FilteredToolsList,
    /// Exact set of approved, pin-verified tool names served to the caller.
    pub approved_visible_tools: BTreeSet<ToolName>,
    /// Every drifted, unregistered, invalid, or missing tool detected during mediation.
    pub findings: Vec<DriftFinding>,
}

/// Errors returned when mediating `tools/list` or `tools/call` against pinned definitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PinGateError {
    /// Server response was not a valid MCP `tools/list` result or contained a malformed visible tool.
    #[error("tools/list response failed MCP wire filtering: {0}")]
    InvalidToolsList(#[from] ToolsListError),
    /// Requested tool is unregistered, omitted, or drifted from its pinned definition (`RMP-063`).
    #[error(
        "tool `{tool}` on backend `{backend}` is not approved or drifted from its pinned definition"
    )]
    ToolNotApprovedOrDrifted {
        /// Target backend.
        backend: BackendName,
        /// Target tool.
        tool: ToolName,
        /// Standard gateway refusal returned to the caller (`403 tool_unavailable` at `Stage::Validate`).
        refusal: Refusal,
    },
}

/// Mediates a raw MCP `tools/list` result (`served_result`) from `backend` against `registry`
/// (`RMP-063`).
///
/// Any tool whose `description` (or `title`, `inputSchema`, `outputSchema`, `annotations`, `_meta`)
/// differs from its `rfc8785-jcs-v2` pin in `registry` receives [`ToolVerdict::HiddenDrifted`], is
/// recorded in [`MediatedToolsList::findings`], and is excluded from the [`FilteredToolsList`]
/// served to the caller.
///
/// # Errors
/// Returns [`PinGateError::InvalidToolsList`] if `served_result` is not an object with a `tools` array.
pub fn mediate_tools_list(
    registry: &Registry,
    backend: &BackendName,
    served_result: &Value,
    caller_allowed: Option<&BTreeSet<ToolName>>,
    era: Era,
) -> Result<MediatedToolsList, PinGateError> {
    let Value::Object(obj) = served_result else {
        return Err(PinGateError::InvalidToolsList(ToolsListError::NotAToolList));
    };
    let Some(Value::Array(raw_tools)) = obj.get("tools") else {
        return Err(PinGateError::InvalidToolsList(ToolsListError::NotAToolList));
    };

    let list_verdict = registry.check_tools_list(backend, raw_tools);
    let mut approved_visible = BTreeSet::new();
    let mut findings = Vec::new();

    for entry in list_verdict.served() {
        match entry.verdict {
            ToolVerdict::Visible => {
                if let Some(name) = &entry.name {
                    let allowed_for_caller = caller_allowed.is_none_or(|set| set.contains(name));
                    if allowed_for_caller {
                        approved_visible.insert(name.clone());
                    }
                }
            }
            ToolVerdict::HiddenDrifted => {
                findings.push(DriftFinding {
                    backend: backend.clone(),
                    tool: entry.name.clone(),
                    kind: DriftKind::DriftedFromApprovedPin,
                });
            }
            ToolVerdict::HiddenUnregistered => {
                findings.push(DriftFinding {
                    backend: backend.clone(),
                    tool: entry.name.clone(),
                    kind: DriftKind::UnregisteredAtBackend,
                });
            }
            ToolVerdict::HiddenInvalid(_) => {
                findings.push(DriftFinding {
                    backend: backend.clone(),
                    tool: entry.name.clone(),
                    kind: DriftKind::MalformedOrDuplicate,
                });
            }
        }
    }

    for missing in list_verdict.not_served() {
        findings.push(DriftFinding {
            backend: backend.clone(),
            tool: Some(missing.clone()),
            kind: DriftKind::MissingRegisteredTool,
        });
    }

    let filtered = filter_tools_list(served_result, &approved_visible, era)?;
    Ok(MediatedToolsList {
        filtered,
        approved_visible_tools: approved_visible,
        findings,
    })
}

/// Validates an inbound `tools/call` for `(backend, tool)` against `registry` AND the server's
/// live observed tool descriptors (`live_served_tools`) before allowing Gate 4 to proceed (`RMP-063`).
///
/// Fails closed with [`Reason::ToolUnavailable`] (`Stage::Validate`) whenever:
/// 1. `(backend, tool)` is not registered in `registry`, OR
/// 2. `live_served_tools` is empty/missing `tool`, OR
/// 3. `tool`'s live descriptor on the server differs from its pinned `rfc8785-jcs-v2` form!
///
/// # Errors
/// Returns [`PinGateError::ToolNotApprovedOrDrifted`] when the tool is unregistered, missing, or drifted.
pub fn mediate_tool_call<'a>(
    registry: &'a Registry,
    backend: &BackendName,
    tool: &ToolName,
    live_served_tools: &[Value],
    trace_id: &TraceId,
) -> Result<&'a ToolEntry, PinGateError> {
    let deny = || PinGateError::ToolNotApprovedOrDrifted {
        backend: backend.clone(),
        tool: tool.clone(),
        refusal: Refusal::new(Reason::ToolUnavailable, Stage::Validate)
            .with_trace(trace_id.clone()),
    };

    let Some(registered) = registry.tool(backend, tool) else {
        return Err(deny());
    };

    let verdict = registry.check_tools_list(backend, live_served_tools);
    let is_live_and_unmodified = verdict
        .served()
        .iter()
        .any(|s| s.name.as_ref() == Some(tool) && s.verdict == ToolVerdict::Visible);

    if !is_live_and_unmodified {
        return Err(deny());
    }

    Ok(registered)
}
