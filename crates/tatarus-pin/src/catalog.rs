use std::collections::{BTreeMap, BTreeSet};

use tatarus_canon::Value;
use tatarus_crypto::Sha256Digest;

use crate::scheme::{instructions_pin, prompt_pin, tool_pin};

/// Re-list a server when its last verified listing is older than this
/// (`pinMaxAge`, 5 minutes).
pub const DEFAULT_PIN_MAX_AGE_SECS: u64 = 5 * 60;

/// A planned upgrade may approve the old and new digest together for at most
/// seven days.
pub const MAX_UPGRADE_OVERLAP_SECS: u64 = 7 * 24 * 60 * 60;

/// What is pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemKind {
    /// A tool from `tools/list`.
    Tool,
    /// A prompt template from `prompts/list`.
    Prompt,
    /// The server's instruction block.
    Instructions,
}

/// One pinned item of one backend.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItemKey {
    /// Registry id of the backend (MCP server).
    pub server: String,
    /// Item kind.
    pub kind: ItemKind,
    /// Tool or prompt name; empty for instructions.
    pub name: String,
}

impl ItemKey {
    /// Key of a tool.
    #[must_use]
    pub fn tool(server: &str, name: &str) -> Self {
        Self {
            server: server.to_owned(),
            kind: ItemKind::Tool,
            name: name.to_owned(),
        }
    }
}

/// A Registry approval for one item: the approved digest, and optionally a
/// second digest during a planned upgrade window.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovedItem {
    /// The approved digest.
    pub digest: Sha256Digest,
    /// A planned-upgrade digest and the instant (unix seconds) it stops being
    /// accepted. [`PinVerifier::approve`] caps the window at seven days.
    pub upgrade: Option<(Sha256Digest, u64)>,
    /// The approved descriptor the model is shown — never the live text.
    pub approved_descriptor: Value,
}

/// Outcome of verifying one listing against the approvals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListReport {
    /// Items whose live digest matches an approval; these are shown, using
    /// the approved descriptor.
    pub verified: Vec<ItemKey>,
    /// Approved items whose live digest changed: hidden, denied, alerted.
    pub drifted: Vec<ItemKey>,
    /// Items the Registry has never approved: hidden and denied.
    pub unapproved: Vec<ItemKey>,
    /// Descriptors that could not be pinned at all (unknown field, bad type).
    pub malformed: usize,
    /// Approved items missing from the listing.
    pub missing: Vec<ItemKey>,
}

/// Why a call is refused at gate 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallRefusal {
    /// The Registry has no approval for this item.
    NotApproved,
    /// The item's live definition no longer matches its approval.
    Drifted,
    /// No listing has verified the item within `pinMaxAge`; re-list first.
    Stale,
}

#[derive(Debug, Clone)]
struct Observation {
    verified: bool,
    at: u64,
}

/// Verifies live listings against Registry approvals and answers whether an
/// item may be called now.
///
/// The state is per backend; a drifted item does not affect its siblings.
#[derive(Debug, Clone)]
pub struct PinVerifier {
    approved: BTreeMap<ItemKey, ApprovedItem>,
    observed: BTreeMap<ItemKey, Observation>,
    pin_max_age: u64,
}

impl Default for PinVerifier {
    fn default() -> Self {
        Self::new(DEFAULT_PIN_MAX_AGE_SECS)
    }
}

impl PinVerifier {
    /// A verifier with the given `pinMaxAge` in seconds.
    #[must_use]
    pub fn new(pin_max_age: u64) -> Self {
        Self {
            approved: BTreeMap::new(),
            observed: BTreeMap::new(),
            pin_max_age,
        }
    }

    /// Records a Registry approval. An upgrade window longer than seven days
    /// from `now` is shortened to seven days.
    pub fn approve(&mut self, key: ItemKey, mut item: ApprovedItem, now: u64) {
        if let Some((_, until)) = item.upgrade.as_mut() {
            *until = (*until).min(now.saturating_add(MAX_UPGRADE_OVERLAP_SECS));
        }
        self.observed.remove(&key);
        self.approved.insert(key, item);
    }

    /// The descriptor the model may see for `key`, if callable now.
    #[must_use]
    pub fn model_visible(&self, key: &ItemKey, now: u64) -> Option<&Value> {
        self.may_call(key, now).ok()?;
        self.approved.get(key).map(|a| &a.approved_descriptor)
    }

    /// Verifies a server's `tools/list`, `prompts/list` and instructions.
    pub fn observe_listing(
        &mut self,
        server: &str,
        tools: &[Value],
        prompts: &[Value],
        instructions: Option<&str>,
        now: u64,
    ) -> ListReport {
        let mut report = ListReport::default();
        let mut seen = BTreeSet::new();

        let mut items: Vec<(ItemKey, Option<Sha256Digest>)> = Vec::new();
        for (kind, list) in [(ItemKind::Tool, tools), (ItemKind::Prompt, prompts)] {
            for descriptor in list {
                let name = descriptor
                    .as_object()
                    .and_then(|o| o.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let pin = match kind {
                    ItemKind::Tool => tool_pin(descriptor),
                    _ => prompt_pin(descriptor),
                };
                let key = ItemKey {
                    server: server.to_owned(),
                    kind,
                    name,
                };
                match pin {
                    Ok(p) => items.push((key, Some(p.digest))),
                    Err(_) if !key.name.is_empty() => items.push((key, None)),
                    Err(_) => report.malformed = report.malformed.saturating_add(1),
                }
            }
        }
        if let Some(text) = instructions {
            let key = ItemKey {
                server: server.to_owned(),
                kind: ItemKind::Instructions,
                name: String::new(),
            };
            items.push((key, Some(instructions_pin(text).digest)));
        }

        for (key, digest) in items {
            // A second listing entry with the same name is ambiguous: refuse both.
            if !seen.insert(key.clone()) {
                self.observed.insert(
                    key.clone(),
                    Observation {
                        verified: false,
                        at: now,
                    },
                );
                report.drifted.push(key);
                continue;
            }
            let verified = match (self.approved.get(&key), digest) {
                (None, _) => {
                    report.unapproved.push(key.clone());
                    false
                }
                (Some(_), None) => {
                    report.malformed = report.malformed.saturating_add(1);
                    report.drifted.push(key.clone());
                    false
                }
                (Some(approval), Some(live)) => {
                    let upgrade_ok = approval
                        .upgrade
                        .is_some_and(|(d, until)| d == live && now <= until);
                    if approval.digest == live || upgrade_ok {
                        report.verified.push(key.clone());
                        true
                    } else {
                        report.drifted.push(key.clone());
                        false
                    }
                }
            };
            self.observed.insert(key, Observation { verified, at: now });
        }

        for key in self
            .approved
            .keys()
            .filter(|k| k.server == server && !seen.contains(*k))
        {
            report.missing.push(key.clone());
        }
        // A missing item is not callable until it is listed and verified again.
        for key in &report.missing {
            self.observed.remove(key);
        }
        report
    }

    /// Gate-4 check: may `key` be called at `now`?
    ///
    /// # Errors
    /// The [`CallRefusal`] reason.
    pub fn may_call(&self, key: &ItemKey, now: u64) -> Result<(), CallRefusal> {
        if !self.approved.contains_key(key) {
            return Err(CallRefusal::NotApproved);
        }
        let observation = self.observed.get(key).ok_or(CallRefusal::Stale)?;
        if !observation.verified {
            return Err(CallRefusal::Drifted);
        }
        if now.saturating_sub(observation.at) > self.pin_max_age || now < observation.at {
            return Err(CallRefusal::Stale);
        }
        Ok(())
    }
}
