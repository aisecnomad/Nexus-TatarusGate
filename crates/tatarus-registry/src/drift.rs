//! Checking a served tool list against the registered pins: gate 4, "A drifted tool is
//! hidden".
//!
//! Architecture specification, "Tool, MCP, A2A and model mediation", "Pinning": a call
//! carries no definition, so a definition is checked on every list. Only the changed item
//! is hidden and denied; the rest of the list stays usable.

use std::collections::BTreeMap;

use tatarus_canon::Value;
use tatarus_core::{BackendName, ToolName, UnixMillis};

use crate::pin::{PinError, pin_tool_definition};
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
    /// The name is registered and the pin of the definition equals the registered pin, but the
    /// review schedule of the backend has quarantined it (`MED-026`, `MED-027`): the reviewers'
    /// approval no longer stands, so none of its tools may be shown or called. A definition that
    /// would have been judged otherwise keeps that verdict, so a change at a quarantined backend
    /// is still reported as a change.
    HiddenQuarantined,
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
    quarantined: bool,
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

    /// Whether the list matches the registered tools exactly: every definition visible and
    /// no registered tool missing. A quarantined backend is never exact, not even one that
    /// registers no tool and serves none, because nothing it serves may be shown
    /// ([`ToolsListVerdict::quarantined`]).
    #[must_use]
    pub fn is_exact(&self) -> bool {
        !self.quarantined
            && self.not_served.is_empty()
            && self.served.iter().all(|served| served.verdict.is_visible())
    }

    /// Whether the backend's review schedule had quarantined it at the time of the check
    /// (`MED-026`, `MED-027`). No definition of a quarantined backend is visible, whatever
    /// its pin: one that matches its pin says [`ToolVerdict::HiddenQuarantined`], and every
    /// other definition keeps the verdict it would have had, so a drifted, unregistered or
    /// unpinnable definition is still reported as such.
    #[must_use]
    pub const fn quarantined(&self) -> bool {
        self.quarantined
    }
}

/// The tool name of a served definition, where it has a usable one.
fn served_name(definition: &Value) -> Option<ToolName> {
    let name = definition.get("name")?.as_str()?;
    ToolName::parse(name).ok()
}

impl Registry {
    /// Whether the review schedule of `backend` has quarantined it at `now` (`MED-026`,
    /// `MED-027`): a temporary exception or a trust tier 3 entry whose review date has passed,
    /// or one that records no review at all. `backend` is an internal `BackendEntry` or a
    /// `remote_saas_mcp` server. A backend the Registry does not know is not quarantined; it
    /// has no registered tools, so nothing it serves is visible anyway.
    ///
    /// The gradual expiry of an ordinary entry (`MED-023`, `MED-024`) is not a quarantine.
    #[must_use]
    pub fn backend_quarantined_at(&self, backend: &BackendName, now: UnixMillis) -> bool {
        self.backend_by_name(backend)
            .is_some_and(|entry| entry.review_status(now).tools_hidden())
            || self
                .remote_saas_mcp_by_name(backend)
                .is_some_and(|entry| entry.review_status(now).tools_hidden())
    }

    /// Checks the definitions that `backend` served in one `tools/list` answer at `now`.
    ///
    /// `backend` is an internal `BackendEntry` or a `remote_saas_mcp` server. Each served
    /// definition gets one verdict, in order:
    ///
    /// 1. No usable name: [`InvalidReason::NoUsableName`].
    /// 2. Its name is on the list more than once: [`InvalidReason::DuplicateName`], for every
    ///    occurrence.
    /// 3. The name is not registered at `backend`: [`ToolVerdict::HiddenUnregistered`].
    /// 4. It cannot be pinned: [`InvalidReason::NotPinnable`].
    /// 5. Its pin differs from the registered pin: [`ToolVerdict::HiddenDrifted`].
    /// 6. Its pin equals the registered pin: [`ToolVerdict::Visible`], unless the review
    ///    schedule of the backend has quarantined it at `now` (see
    ///    [`Registry::backend_quarantined_at`]; `MED-026`, `MED-027`, `AG-AUD-007`,
    ///    `AG-AUD-008`), in which case [`ToolVerdict::HiddenQuarantined`].
    ///
    /// A quarantine hides a definition that would have been visible and changes no other
    /// verdict, so a drifted definition at a quarantined backend is still reported as drifted;
    /// [`ToolsListVerdict::quarantined`] says the backend as a whole is quarantined. A backend
    /// the Registry does not know has no registered tools, so nothing it serves is visible.
    /// The caller bounds the list: the size of a response is limited where it is read, and the
    /// work here is one pin per definition.
    ///
    /// The check never fails open. A definition that could not be examined is hidden, and a
    /// caller that cannot match a position to a verdict must hide the definition. There is
    /// no check without a clock: a pin that matches says what the reviewers approved, and
    /// whether the approval still stands depends on when it is asked.
    #[must_use]
    pub fn check_tools_list_at(
        &self,
        backend: &BackendName,
        served: &[Value],
        now: UnixMillis,
    ) -> ToolsListVerdict {
        let quarantined = self.backend_quarantined_at(backend, now);
        self.check_tools_list_inner(backend, served, quarantined)
    }

    fn check_tools_list_inner(
        &self,
        backend: &BackendName,
        served: &[Value],
        quarantined: bool,
    ) -> ToolsListVerdict {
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
                            Ok(pin) if pin == registered.pin && quarantined => {
                                ToolVerdict::HiddenQuarantined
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
            .chain(
                self.remote_saas_mcp_by_name(backend)
                    .into_iter()
                    .flat_map(|entry| &entry.tools),
            )
            .map(|tool| &tool.name)
            .filter(|name| !occurrences.contains_key(name))
            .cloned()
            .collect::<std::collections::BTreeSet<ToolName>>()
            .into_iter()
            .collect();

        ToolsListVerdict {
            served: verdicts,
            not_served,
            quarantined,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ToolsListVerdict;

    #[test]
    fn a_quarantined_list_is_never_exact_even_when_nothing_is_registered_or_served() {
        // Nothing to hide, but the backend is still under quarantine, and `is_exact` must not
        // read as "all is well" for it.
        let empty = |quarantined| ToolsListVerdict {
            served: Vec::new(),
            not_served: Vec::new(),
            quarantined,
        };
        assert!(empty(false).is_exact());
        assert!(!empty(true).is_exact());
    }
}
