//! Tool and instruction pins.
//!
//! **This module is a stand-in.** Another session's crate, `tatarus-pin`, will
//! own this code once it moves onto this workspace. All of the pin code of the
//! Registry is in this one file and the rest of the crate reaches it only
//! through this module, so that replacing it means deleting this file and
//! pointing `pub mod pin` at the other crate. Nothing else in the crate
//! computes or compares a digest of a tool definition.
//!
//! # The scheme `rfc8785-jcs-v2`
//!
//! The scheme is identical to the one the reference AgentBOM tool emits
//! (`hash_tool_definition` in `nexus_symbiote.core.hashing`), so that one
//! digest serves both. The digest is the SHA-256 of the RFC 8785 canonical
//! JSON of an object with these members and no others:
//!
//! | Member | When it is present |
//! |---|---|
//! | `name` | always |
//! | `description` | always: the definition's, or the empty string when it has none |
//! | `inputSchema` | only when the definition has one |
//! | `annotations` | always: the definition's, or `{}` when it has none |
//! | `title`, `outputSchema`, `_meta` | only when the definition has them |
//!
//! A member that is present with the wrong type is refused. `null` is read as
//! absent for `inputSchema`, `annotations`, `title`, `outputSchema` and
//! `_meta`, as the reference tool's gateway path does and as `tatarus-pin`
//! does, so that the Registry and the Engine never disagree about one
//! definition. The reduced form that [`pinned_members`] returns never carries
//! a `null`. `description: null` is refused: the reference tool would hash a
//! JSON `null` there, and MCP defines `description` as a string.
//!
//! A definition with any other top-level member (`icons`, `execution` and
//! whatever a later protocol revision adds) is refused:
//! [`PinError::UnsupportedMember`]. The members the digest covers are the
//! [`COVERED_MEMBERS`] and no others. A member outside the digest could change
//! without a pin moving, and a definition that is trimmed to the covered
//! members is not the one a reviewer approved. This follows the architecture
//! specification and the reference runtime, which both refuse such a definition
//! (`docs/adr/0019-unsupported-tool-members.md`). A later profile covers a new
//! member by adding it to [`COVERED_MEMBERS`] explicitly; until then a tool that
//! carries one is not registered, and a server that shows one has the tool
//! hidden.
//!
//! # What this module does not do
//!
//! It never reads a clock, a file or the network. It does not look at the
//! values it hashes beyond their types: whether a schema is a good schema is
//! not a question for a pin.

use serde::{Deserialize, Serialize};
use tatarus_canon::{Object, Value, to_canonical_string};
use tatarus_core::Sha256Digest;
use tatarus_core::limits::MIB;
use tatarus_crypto::sha256;

/// The name of the current pin scheme. The Registry stores it beside every
/// digest, and a pin with another scheme is not compared with a current one.
pub const SCHEME: &str = "rfc8785-jcs-v2";

/// The top-level members of a tool definition that the scheme covers, and the
/// only ones a definition may carry. A definition with another member cannot
/// be pinned.
///
/// The gateway's `tools/list` filter keeps the same seven and refuses any
/// other; the two lists have to change together, and a test in this crate
/// checks that they agree.
pub const COVERED_MEMBERS: [&str; 7] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
    "_meta",
];

/// The largest canonical form of a tool definition that is pinned, in bytes.
/// The limit bounds the work one definition can cause: a signed Registry file
/// and a served tool list are limited in size by the code that reads them, and
/// this keeps one member from using all of that allowance.
pub const MAX_DEFINITION_BYTES: usize = MIB;

/// A digest together with the name of the scheme that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    /// The scheme, [`SCHEME`] for every pin this crate makes.
    pub scheme: String,
    /// The SHA-256 digest.
    pub digest: Sha256Digest,
}

impl Pin {
    /// A pin in the current scheme.
    #[must_use]
    pub fn current(digest: Sha256Digest) -> Self {
        Self {
            scheme: SCHEME.to_owned(),
            digest,
        }
    }

    /// Whether the pin is in the current scheme. A pin in any other scheme
    /// was made by something else and is never equal to one this crate makes.
    #[must_use]
    pub fn has_current_scheme(&self) -> bool {
        self.scheme == SCHEME
    }
}

/// Why a tool definition cannot be pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PinError {
    /// The definition is not a JSON object.
    #[error("a tool definition must be a JSON object")]
    NotAnObject,
    /// `name` is missing, not a string, or empty.
    #[error("the tool definition has no usable name")]
    Name,
    /// A member that the pin covers has the wrong type. `null` counts only for `description`.
    #[error("the tool definition member {member} has the wrong type")]
    WrongType {
        /// The member's name in the definition.
        member: &'static str,
    },
    /// The definition has a top-level member outside [`COVERED_MEMBERS`]. The
    /// error does not name it: the name comes from the tool server.
    #[error("the tool definition has a member that the pin scheme does not cover")]
    UnsupportedMember,
    /// The covered members are larger than [`MAX_DEFINITION_BYTES`] in
    /// canonical form.
    #[error("the tool definition is larger than {max} bytes")]
    TooLarge {
        /// The limit.
        max: usize,
    },
}

/// Inserts a covered member into the object that is hashed.
///
/// Each member is inserted once into an object that starts empty, so a
/// duplicate cannot happen. If it ever did, the definition is refused and not
/// hashed with one of the two values.
fn put(covered: &mut Object, member: &'static str, value: Value) -> Result<(), PinError> {
    covered
        .insert(member, value)
        .map_err(|_| PinError::WrongType { member })
}

/// Copies an optional member that must be an object.
fn put_object(
    definition: &Object,
    covered: &mut Object,
    member: &'static str,
) -> Result<(), PinError> {
    match definition.get(member) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(object)) => put(covered, member, Value::Object(object.clone())),
        Some(Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_)) => {
            Err(PinError::WrongType { member })
        }
    }
}

/// The members the digest covers, and the canonical text that is hashed.
fn covered_members(definition: &Value) -> Result<(Value, String), PinError> {
    let definition = definition.as_object().ok_or(PinError::NotAnObject)?;

    // A member the digest does not cover is refused, before anything is read
    // from the definition, whatever else is wrong with it. Trimming it would
    // pin and serve a definition that is not the one a reviewer saw.
    if definition
        .iter()
        .any(|(member, _)| !COVERED_MEMBERS.contains(&member))
    {
        return Err(PinError::UnsupportedMember);
    }

    let mut covered = Object::new();

    match definition.get("name") {
        Some(Value::String(name)) if !name.is_empty() => {
            put(&mut covered, "name", Value::String(name.clone()))?;
        }
        Some(_) | None => return Err(PinError::Name),
    }

    // The reference scheme hashes an absent description as the empty string,
    // so that a server that omits it and one that sends "" have one digest.
    let description = match definition.get("description") {
        None => "",
        Some(Value::String(text)) => text.as_str(),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        ) => {
            return Err(PinError::WrongType {
                member: "description",
            });
        }
    };
    put(&mut covered, "description", Value::from(description))?;

    put_object(definition, &mut covered, "inputSchema")?;

    // Absent and empty annotations have one digest for the same reason.
    match definition.get("annotations") {
        None | Some(Value::Null) => put(&mut covered, "annotations", Value::Object(Object::new()))?,
        Some(Value::Object(object)) => {
            put(&mut covered, "annotations", Value::Object(object.clone()))?;
        }
        Some(Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_)) => {
            return Err(PinError::WrongType {
                member: "annotations",
            });
        }
    }

    match definition.get("title") {
        None | Some(Value::Null) => {}
        Some(Value::String(title)) => put(&mut covered, "title", Value::String(title.clone()))?,
        Some(Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
            return Err(PinError::WrongType { member: "title" });
        }
    }

    put_object(definition, &mut covered, "outputSchema")?;
    put_object(definition, &mut covered, "_meta")?;

    let covered = Value::Object(covered);
    let text = to_canonical_string(&covered);
    if text.len() > MAX_DEFINITION_BYTES {
        return Err(PinError::TooLarge {
            max: MAX_DEFINITION_BYTES,
        });
    }
    Ok((covered, text))
}

/// The exact text that [`pin_tool_definition`] hashes: the RFC 8785 canonical
/// JSON of the covered members. For fixtures, for debugging and for anyone who
/// recomputes a pin with another implementation.
///
/// # Errors
/// The same as [`pin_tool_definition`].
pub fn canonical_preimage(definition: &Value) -> Result<String, PinError> {
    covered_members(definition).map(|(_, text)| text)
}

/// The definition in the form that is hashed: `description` and `annotations`
/// are filled in when the definition has none, and a `null` that stands for
/// an absent member is gone. Every member of the result is one of the
/// [`COVERED_MEMBERS`], because a definition with another member has no pin.
///
/// The gateway serves this form, so that what a client is shown is what the
/// pin covers. Pinning the reduced form gives the same pin as pinning the
/// definition: `pin_tool_definition(&pinned_members(d)?)` equals
/// `pin_tool_definition(d)`.
///
/// # Errors
/// The same as [`pin_tool_definition`]. There is no reduced form of a
/// definition that cannot be pinned, and a caller must not serve one.
pub fn pinned_members(definition: &Value) -> Result<Value, PinError> {
    covered_members(definition).map(|(members, _)| members)
}

/// The pin of a tool definition, as `tools/list` serves it.
///
/// # Errors
/// Returns [`PinError`] when the definition is not an object, when it has a
/// top-level member outside [`COVERED_MEMBERS`], when `name` is not a
/// non-empty string, when `description` or `title` is present and not a
/// string, when `inputSchema`, `outputSchema`, `annotations` or `_meta` is
/// present and not an object, or when the covered members are larger than
/// [`MAX_DEFINITION_BYTES`]. A definition that cannot be pinned has no pin;
/// it is never given a default one.
pub fn pin_tool_definition(definition: &Value) -> Result<Pin, PinError> {
    pin_and_members(definition).map(|(pin, _)| pin)
}

/// The pin and the reduced form in one pass, for code that needs both.
pub(crate) fn pin_and_members(definition: &Value) -> Result<(Pin, Value), PinError> {
    let (members, text) = covered_members(definition)?;
    Ok((Pin::current(sha256(text.as_bytes())), members))
}

/// The pin of a server's instruction block: the SHA-256 of the RFC 8785
/// canonical JSON of `{"instructions": <text>}`.
///
/// This is the rule of the reference tool's live observation
/// (`scanners/live_mcp.py`, line 1561 at commit `76c28be`), recorded in the
/// project's notes on the reference formats. The reference gives the digest no
/// scheme name of its own; the pin carries [`SCHEME`], the one name every
/// canonical-JSON digest of this family has.
///
/// The text is hashed as it is. A server that has no instruction block has no
/// pin to compare with; see `BackendEntry::instructions_pin`.
#[must_use]
pub fn pin_instructions(instructions: &str) -> Pin {
    // The canonical form of an object with one member is the member's name and
    // value in braces, so the text is built around the canonical string and
    // no escaping is written here.
    let quoted = to_canonical_string(&Value::String(instructions.to_owned()));
    let mut preimage = String::with_capacity(quoted.len().saturating_add(17));
    preimage.push_str("{\"instructions\":");
    preimage.push_str(&quoted);
    preimage.push('}');
    Pin::current(sha256(preimage.as_bytes()))
}
