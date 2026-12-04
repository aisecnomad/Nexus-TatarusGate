use std::fmt;

use tatarus_canon::{Limits, Object, ParseError, Value, canonical_string, parse};
use tatarus_crypto::{Sha256Digest, sha256};

/// Tool definition digest scheme, shared with Nexus-Symbiote and the AgentBOM.
pub const TOOL_SCHEME: &str = "rfc8785-jcs-v2";

/// Prompt template digest scheme. The specification requires prompt templates
/// to be pinned but names no scheme; this one hashes the whole canonical
/// `prompts/list` entry, so any model-visible change is drift.
pub const PROMPT_SCHEME: &str = "tatarus-prompt-jcs-v1";

/// Server instruction block digest scheme: SHA-256 of the UTF-8 text.
pub const INSTRUCTIONS_SCHEME: &str = "tatarus-text-sha256-v1";

/// The model-visible tool descriptor fields `rfc8785-jcs-v2` covers. A
/// descriptor carrying any other top-level field is refused, never hashed
/// around: an unhashed field could carry text the model reads.
pub const TOOL_FIELDS: [&str; 7] = [
    "name",
    "description",
    "inputSchema",
    "annotations",
    "title",
    "outputSchema",
    "_meta",
];

/// Why a descriptor cannot be pinned. Every variant means "hide and deny".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    /// The descriptor bytes are not acceptable JSON.
    Parse(ParseError),
    /// The descriptor is not a JSON object.
    NotAnObject,
    /// A top-level field outside [`TOOL_FIELDS`].
    UnknownField(String),
    /// `name` is missing or empty.
    MissingName,
    /// A field has the wrong JSON type (including `description: null`).
    WrongType(&'static str),
    /// Canonical serialisation failed.
    Canonical,
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "descriptor is not acceptable JSON: {e}"),
            Self::NotAnObject => f.write_str("descriptor is not an object"),
            Self::UnknownField(_) => {
                f.write_str("descriptor has a field outside the pinned scheme")
            }
            Self::MissingName => f.write_str("descriptor has no name"),
            Self::WrongType(field) => write!(f, "descriptor field {field} has the wrong type"),
            Self::Canonical => f.write_str("descriptor cannot be canonicalised"),
        }
    }
}

impl std::error::Error for PinError {}

/// What a present `description: null` does to a digest.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NullDescription {
    /// Admission: MCP defines `description` as a string, so the tool stays
    /// hidden.
    Refuse,
    /// Inventory: hashed as JSON `null`, as Nexus-Symbiote does.
    Hash,
}

/// A computed pin: scheme, digest and the exact canonical text hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPin {
    /// Digest scheme name; the Registry stores it beside every digest.
    pub scheme: &'static str,
    /// SHA-256 of [`ToolPin::canonical`].
    pub digest: Sha256Digest,
    /// The canonical JSON that was hashed.
    pub canonical: String,
}

/// A descriptor digest for matching an inventory or AgentBOM made by
/// Nexus-Symbiote. It is not an admission pin; see [`inventory_fingerprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryFingerprint {
    /// Always [`TOOL_SCHEME`].
    pub scheme: &'static str,
    /// SHA-256 of [`InventoryFingerprint::canonical`].
    pub digest: Sha256Digest,
    /// The canonical JSON that was hashed.
    pub canonical: String,
}

/// Pins a tool descriptor under `rfc8785-jcs-v2`.
///
/// Normalisation matches Nexus-Symbiote exactly:
/// * `annotations` absent, `null` or `{}` all hash as `{}`;
/// * `inputSchema`, `title`, `outputSchema`, `_meta` absent or `null` are
///   omitted; present values (even empty ones) are hashed as given;
/// * `description` absent hashes as `""`.
///
/// One deliberate divergence, failing closed: `description: null` is refused
/// here (Symbiote would hash a JSON `null`). MCP defines `description` as a
/// string; a non-string has no agreed reading, so the tool stays hidden.
/// [`inventory_fingerprint`] hashes it as Symbiote does (V10 `Split` in #1).
///
/// # Errors
/// [`PinError`]; the caller hides and denies the tool.
pub fn tool_pin(descriptor: &Value) -> Result<ToolPin, PinError> {
    let canonical = canonical_definition(descriptor, NullDescription::Refuse)?;
    Ok(ToolPin {
        scheme: TOOL_SCHEME,
        digest: sha256(canonical.as_bytes()),
        canonical,
    })
}

/// The `rfc8785-jcs-v2` digest of a tool descriptor as Nexus-Symbiote
/// computes it for an inventory or AgentBOM (V10 `Split` in #1).
///
/// It equals [`tool_pin`]'s digest for every descriptor that [`tool_pin`]
/// accepts. It differs in one case: a present `description: null`, which
/// Symbiote hashes as JSON `null` and admission refuses. A fingerprint
/// therefore shows only that an inventory names this descriptor, never that
/// the tool may be served or called, and its type cannot stand in for a
/// [`ToolPin`]:
///
/// ```compile_fail,E0308
/// use tatarus_canon::{Limits, parse};
/// use tatarus_pin::{ToolPin, inventory_fingerprint};
///
/// fn admit(pin: ToolPin) -> ToolPin {
///     pin
/// }
/// let descriptor = parse(br#"{"name":"lookup","description":null}"#, &Limits::default()).unwrap();
/// admit(inventory_fingerprint(&descriptor).unwrap());
/// ```
///
/// # Errors
/// [`PinError`] for every descriptor Symbiote also refuses.
pub fn inventory_fingerprint(descriptor: &Value) -> Result<InventoryFingerprint, PinError> {
    let canonical = canonical_definition(descriptor, NullDescription::Hash)?;
    Ok(InventoryFingerprint {
        scheme: TOOL_SCHEME,
        digest: sha256(canonical.as_bytes()),
        canonical,
    })
}

/// The canonical definition both digests hash.
fn canonical_definition(
    descriptor: &Value,
    null_description: NullDescription,
) -> Result<String, PinError> {
    let object = descriptor.as_object().ok_or(PinError::NotAnObject)?;
    if let Some(unknown) = object.keys().find(|k| !TOOL_FIELDS.contains(k)) {
        return Err(PinError::UnknownField(unknown.to_owned()));
    }

    let name = match object.get("name") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::String(_)) | None => return Err(PinError::MissingName),
        Some(_) => return Err(PinError::WrongType("name")),
    };
    let description = match object.get("description") {
        None => Value::String(String::new()),
        Some(Value::String(s)) => Value::String(s.clone()),
        Some(Value::Null) if null_description == NullDescription::Hash => Value::Null,
        Some(_) => return Err(PinError::WrongType("description")),
    };

    let mut definition = Object::new();
    insert(&mut definition, "name", Value::String(name))?;
    insert(&mut definition, "description", description)?;
    if let Some(schema) = optional_object(object, "inputSchema")? {
        insert(&mut definition, "inputSchema", schema)?;
    }
    let annotations =
        optional_object(object, "annotations")?.unwrap_or_else(|| Value::Object(Object::new()));
    insert(&mut definition, "annotations", annotations)?;
    match object.get("title") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => insert(&mut definition, "title", Value::String(s.clone()))?,
        Some(_) => return Err(PinError::WrongType("title")),
    }
    if let Some(schema) = optional_object(object, "outputSchema")? {
        insert(&mut definition, "outputSchema", schema)?;
    }
    if let Some(meta) = optional_object(object, "_meta")? {
        insert(&mut definition, "_meta", meta)?;
    }

    canonical_string(&Value::Object(definition)).map_err(|_| PinError::Canonical)
}

/// Parses untrusted descriptor bytes strictly, then pins them.
///
/// # Errors
/// [`PinError`].
pub fn tool_pin_from_bytes(bytes: &[u8], limits: &Limits) -> Result<ToolPin, PinError> {
    let value = parse(bytes, limits).map_err(PinError::Parse)?;
    tool_pin(&value)
}

/// Pins a prompt template entry from `prompts/list` (whole canonical object).
///
/// # Errors
/// [`PinError::NotAnObject`] or [`PinError::MissingName`].
pub fn prompt_pin(prompt: &Value) -> Result<ToolPin, PinError> {
    let object = prompt.as_object().ok_or(PinError::NotAnObject)?;
    match object.get("name") {
        Some(Value::String(s)) if !s.is_empty() => {}
        _ => return Err(PinError::MissingName),
    }
    let canonical = canonical_string(prompt).map_err(|_| PinError::Canonical)?;
    Ok(ToolPin {
        scheme: PROMPT_SCHEME,
        digest: sha256(canonical.as_bytes()),
        canonical,
    })
}

/// Pins a server instruction block.
#[must_use]
pub fn instructions_pin(text: &str) -> ToolPin {
    ToolPin {
        scheme: INSTRUCTIONS_SCHEME,
        digest: sha256(text.as_bytes()),
        canonical: text.to_owned(),
    }
}

fn insert(object: &mut Object, key: &str, value: Value) -> Result<(), PinError> {
    object.insert(key, value).map_err(|_| PinError::Canonical)
}

/// An optional object field: absent or `null` mean "not present".
fn optional_object(object: &Object, field: &'static str) -> Result<Option<Value>, PinError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v @ Value::Object(_)) => Ok(Some(v.clone())),
        Some(_) => Err(PinError::WrongType(field)),
    }
}
