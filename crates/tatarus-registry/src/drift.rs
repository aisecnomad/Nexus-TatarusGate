//! Checking a served tool list against the registered pins: gate 4, "A drifted tool is
//! hidden".
//!
//! Architecture specification, "Tool, MCP, A2A and model mediation", "Pinning": a call
//! carries no definition, so a definition is checked on every list. Only the changed item
//! is hidden and denied; the rest of the list stays usable.
//!
//! The same holds for the instruction block of a server, which reaches the model as a tool
//! description does and which no tool pin covers: [`Registry::instructions_are_approved`]
//! compares it with the pin recorded for the backend.
//!
//! Neither check shows anything by itself. The gateway builds what the model sees from the
//! server's text, so the checks are the arguments of that step (`filter_tools_list` and
//! `ServerInitialize::result_with_instructions` in `tatarus-mcp`), and a result is built
//! only from what they approve. [`ToolsListVerdict::visible_flags`] is the shape the first
//! one takes.

use std::collections::BTreeMap;

use tatarus_canon::Value;
use tatarus_core::{BackendName, ToolName};

use crate::pin::{PinError, pin_instructions, pin_tool_definition};
use crate::registry::Registry;

/// Why a served definition cannot be judged at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReason {
    /// The definition is not an object, or its `name` is missing, not a string, or not a
    /// valid tool name.
    NoUsableName,
    /// Another definition in the same list has the same name. Both are hidden: a client
    /// that keeps the last one and a gateway that checked the first would disagree about
    /// which tool they are talking about.
    DuplicateName,
    /// The definition has a member of the wrong type, or is too large, so it has no pin.
    NotPinnable(PinError),
}

/// What the Registry says about one served definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolVerdict {
    /// The name is registered and the pin of the definition equals the registered pin. Only
    /// a tool with this verdict may be shown to a caller or called.
    Visible,
    /// The name is registered and the pin differs: the server changed the tool since the
    /// reviewers approved it.
    HiddenDrifted,
    /// No tool of this name is registered at the backend, or the backend is not registered.
    HiddenUnregistered,
    /// The definition cannot be judged. See [`InvalidReason`].
    HiddenInvalid(InvalidReason),
}

impl ToolVerdict {
    /// Whether the tool may be shown and called.
    #[must_use]
    pub const fn is_visible(&self) -> bool {
        matches!(self, Self::Visible)
    }
}

/// The verdict on one served definition, and the name it was served under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedTool {
    /// The tool's name, where the definition has a usable one.
    pub name: Option<ToolName>,
    /// What the Registry says about the definition.
    pub verdict: ToolVerdict,
}

/// The verdict on a whole served list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsListVerdict {
    served: Vec<ServedTool>,
    not_served: Vec<ToolName>,
}

impl ToolsListVerdict {
    /// One entry for each served definition, in the order they were served.
    #[must_use]
    pub fn served(&self) -> &[ServedTool] {
        &self.served
    }

    /// The registered tools of the backend that the list did not contain, ordered by name.
    /// A tool the server stopped offering is a change worth an alert, even though nothing
    /// is served to hide.
    #[must_use]
    pub fn not_served(&self) -> &[ToolName] {
        &self.not_served
    }

    /// The verdict on the definition at `position` of the served list. `None` when the list
    /// had no such position, which a caller reads as hidden.
    #[must_use]
    pub fn verdict(&self, position: usize) -> Option<ToolVerdict> {
        self.served.get(position).map(|served| served.verdict)
    }

    /// The positions of the definitions that may be shown and called.
    pub fn visible(&self) -> impl Iterator<Item = usize> + '_ {
        self.served
            .iter()
            .enumerate()
            .filter(|(_, served)| served.verdict.is_visible())
            .map(|(position, _)| position)
    }

    /// One flag for each served definition, in the order they were served: `true` exactly
    /// when the definition may be shown and called. This is what the gateway's list filter
    /// takes from the check, so that a definition is shown only if this verdict says so.
    #[must_use]
    pub fn visible_flags(&self) -> Vec<bool> {
        self.served
            .iter()
            .map(|served| served.verdict.is_visible())
            .collect()
    }

    /// Whether the list matches the registered tools exactly: every definition visible and
    /// no registered tool missing.
    #[must_use]
    pub fn is_exact(&self) -> bool {
        self.not_served.is_empty() && self.served.iter().all(|served| served.verdict.is_visible())
    }
}

/// The tool name of a served definition, where it has a usable one.
fn served_name(definition: &Value) -> Option<ToolName> {
    let name = definition.get("name")?.as_str()?;
    ToolName::parse(name).ok()
}

impl Registry {
    /// Checks the definitions that `backend` served in one `tools/list` answer.
    ///
    /// Each served definition gets one verdict, in order:
    ///
    /// 1. No usable name: [`InvalidReason::NoUsableName`].
    /// 2. Its name is on the list more than once: [`InvalidReason::DuplicateName`], for every
    ///    occurrence.
    /// 3. The name is not registered at `backend`: [`ToolVerdict::HiddenUnregistered`].
    /// 4. It cannot be pinned: [`InvalidReason::NotPinnable`].
    /// 5. Its pin differs from the registered pin: [`ToolVerdict::HiddenDrifted`].
    /// 6. Otherwise [`ToolVerdict::Visible`].
    ///
    /// A backend the Registry does not know has no registered tools, so nothing it serves is
    /// visible. The caller bounds the list: the size of a response is limited where it is
    /// read, and the work here is one pin per definition.
    ///
    /// The check never fails open. A definition that could not be examined is hidden, and a
    /// caller that cannot match a position to a verdict must hide the definition.
    #[must_use]
    pub fn check_tools_list(&self, backend: &BackendName, served: &[Value]) -> ToolsListVerdict {
        let names: Vec<Option<ToolName>> = served.iter().map(served_name).collect();
        let mut occurrences: BTreeMap<&ToolName, usize> = BTreeMap::new();
        for name in names.iter().flatten() {
            let count = occurrences.entry(name).or_insert(0);
            *count = count.saturating_add(1);
        }

        let verdicts = served
            .iter()
            .zip(&names)
            .map(|(definition, name)| {
                let verdict = match name {
                    None => ToolVerdict::HiddenInvalid(InvalidReason::NoUsableName),
                    Some(name) if occurrences.get(name).copied().unwrap_or(0) > 1 => {
                        ToolVerdict::HiddenInvalid(InvalidReason::DuplicateName)
                    }
                    Some(name) => match self.tool(backend, name) {
                        None => ToolVerdict::HiddenUnregistered,
                        Some(registered) => match pin_tool_definition(definition) {
                            Err(error) => {
                                ToolVerdict::HiddenInvalid(InvalidReason::NotPinnable(error))
                            }
                            Ok(pin) if pin == registered.pin => ToolVerdict::Visible,
                            Ok(_) => ToolVerdict::HiddenDrifted,
                        },
                    },
                };
                ServedTool {
                    name: name.clone(),
                    verdict,
                }
            })
            .collect();

        // A registered tool is "served" when its name is on the list, whatever the verdict
        // on the definition: a drifted tool has been reported as drifted already.
        let not_served = self
            .backend_by_name(backend)
            .into_iter()
            .flat_map(|entry| &entry.tools)
            .map(|tool| &tool.name)
            .filter(|name| !occurrences.contains_key(name))
            .cloned()
            .collect::<std::collections::BTreeSet<ToolName>>()
            .into_iter()
            .collect();

        ToolsListVerdict {
            served: verdicts,
            not_served,
        }
    }

    /// Whether `instructions` is the instruction block that the reviewers approved for
    /// `backend`: the text, as the server sent it, has the pin recorded in the backend's
    /// entry.
    ///
    /// `false` when the backend is not registered, when its entry records no pin (nobody
    /// reviewed an instruction block for it, so a server that sends one is sending text no
    /// reviewer saw), and when the pin of the text differs. The check never fails open.
    #[must_use]
    pub fn instructions_are_approved(&self, backend: &BackendName, instructions: &str) -> bool {
        self.backend_by_name(backend)
            .and_then(|entry| entry.instructions_pin.as_ref())
            .is_some_and(|recorded| *recorded == pin_instructions(instructions))
    }
}
