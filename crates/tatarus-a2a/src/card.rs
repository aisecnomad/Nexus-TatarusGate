//! Agent Cards: what the gateway reads, pins, verifies, rewrites and uses.
//!
//! An Agent Card is the document in which an A2A agent says who it is, where
//! it can be reached, what it can do and what it accepts. The gateway serves
//! an agent only with a card that has been approved and pinned (MED-115),
//! checks the origin's signature where the rules ask for one (MED-116,
//! MED-117, MED-120), serves callers a card of its own that leads to the
//! gateway (MED-122, MED-123), and refuses a message whose parts the card
//! does not declare (MED-147).
//!
//! This module does none of the fetching. [`CARD_PATH`] is the one path a
//! card is fetched from (MED-118), the caller makes that request, and
//! everything here starts from the bytes it got. It follows no URL: a key
//! named in a card is not fetched (MED-121), because the only keys it knows
//! are the ones the caller hands it from the Registry's pins.
//!
//! # One card, one set of bytes
//!
//! A card is read as strict JSON (no duplicate member, no number a double
//! cannot hold) and written back as RFC 8785 canonical bytes (MED-119). The
//! pin is the SHA-256 of the canonical bytes of the card **without** its
//! `signatures`, so a card re-signed with the same content is the same card
//! and a card with one field changed is not. Two renderings of one card, with
//! the members in another order and other whitespace, have one pin.
//!
//! # Signatures
//!
//! A signature of an Agent Card is a JWS (RFC 7515) over the canonical bytes
//! of the card without its `signatures`: the signing input is
//! `protected "." base64url(canonical card)`. Each one is verified by the
//! audited path of `tatarus_crypto::jws`, which takes the algorithm from the
//! key and refuses a header that lies about it or lists a critical
//! extension. The `kid` in the protected header only picks one of the pinned
//! keys; a `kid` that is not pinned verifies nothing, and `jku`, `jwk`, `x5u`
//! and `x5c` are read by nobody.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use tatarus_canon::{Limits, Object, Value, parse, to_canonical_bytes};
use tatarus_core::{KeyId, ResourceUri, Sha256Digest};
use tatarus_crypto::jws::{self, split_compact};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, Signer, b64url_encode, sha256};

use crate::limits::MAX_MEDIA_TYPE_BYTES;
use crate::message::{Message, Part, is_media_type};

/// The path an Agent Card is fetched from, and the only one (MED-118).
pub const CARD_PATH: &str = "/.well-known/agent-card.json";

/// Largest Agent Card the gateway reads, in bytes.
pub const MAX_CARD_BYTES: usize = 256 * 1024;

/// Deepest nesting of a card. The specification's own card has five levels.
const MAX_CARD_DEPTH: usize = 16;

/// Most JSON values and members in a card.
const MAX_CARD_NODES: usize = 20_000;

/// Most signatures a card may carry.
const MAX_CARD_SIGNATURES: usize = 4;

/// Most skills a card may list.
const MAX_SKILLS: usize = 256;

/// Most media types a card may declare in one list.
const MAX_DECLARED_TYPES: usize = 64;

/// Longest name, skill identifier or URL a card may carry, in bytes.
const MAX_CARD_TEXT_BYTES: usize = 2048;

/// Longest protected header of a card signature, in bytes.
const MAX_PROTECTED_BYTES: usize = 2048;

/// Longest compact token the gateway assembles to check a signature, in
/// bytes. The payload of a signature is the canonical card in base64url: a
/// card of at most [`MAX_CARD_BYTES`] (256 KiB) is some 342 KiB of it, and a
/// canonical form that is a little longer than its source still fits with
/// room to spare. Far more than that is not a card.
const MAX_TOKEN_BYTES: usize = 1 << 20;

/// The binding name of JSON-RPC over HTTP in a card, the only one the gateway
/// mediates.
const JSONRPC: &str = "JSONRPC";

/// Why a card was not accepted. The messages are fixed and carry nothing from
/// the card: a card is an agent's own text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CardError {
    /// The card is larger than [`MAX_CARD_BYTES`].
    #[error("the card is too large")]
    TooLarge,
    /// The card is not strict JSON within the limits.
    #[error("the card is not strict JSON within the limits")]
    NotStrictJson,
    /// The card is not an object, or lacks what every card has.
    #[error("the document is not an agent card")]
    NotACard,
    /// A member of the card has a value of the wrong kind or size.
    #[error("the card has a malformed {0} member")]
    BadMember(&'static str),
    /// The card carries signatures and none verifies under a pinned key.
    #[error("no signature of the card verifies under a pinned key")]
    BadSignature,
    /// A partner's card has no signature (MED-116).
    #[error("a partner's card must be signed by the partner")]
    PartnerUnsigned,
    /// The card is not the one that was pinned (MED-115).
    #[error("the card is not the one that was pinned")]
    PinMismatch,
    /// The card has no endpoint the gateway can stand in front of.
    #[error("the card has no JSON-RPC endpoint")]
    NoEndpoint,
    /// The gateway could not sign the card.
    #[error("the card could not be signed")]
    SigningFailed,
}

/// Where an agent is: inside the organisation, or a partner's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// An agent run by the organisation. Its card may be unsigned, and the
    /// Registry's review, counter-signature and pin carry the trust
    /// (MED-117).
    Internal,
    /// An agent run by another organisation. Its card must carry the
    /// partner's signature (MED-116).
    Partner,
}

/// What the signatures of a card came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signing {
    /// The card carries no signature.
    Unsigned,
    /// At least one signature verified under a pinned key.
    Signed {
        /// The identifiers of the pinned keys whose signatures verified.
        signers: BTreeSet<KeyId>,
    },
}

/// The SHA-256 of the canonical bytes of an Agent Card without its
/// signatures: what the Registry pins.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CardPin(Sha256Digest);

impl CardPin {
    /// A pin from the digest the Registry holds.
    #[must_use]
    pub const fn new(digest: Sha256Digest) -> Self {
        Self(digest)
    }

    /// The digest.
    #[must_use]
    pub const fn digest(&self) -> &Sha256Digest {
        &self.0
    }
}

impl fmt::Debug for CardPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CardPin({})", self.0.to_hex())
    }
}

impl fmt::Display for CardPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.to_hex())
    }
}

/// The public keys the Registry has pinned for an agent's origin. Nothing
/// else verifies a card.
#[derive(Debug, Clone, Default)]
pub struct PinnedKeys {
    keys: BTreeMap<KeyId, PublicKey>,
}

impl PinnedKeys {
    /// No keys.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    /// Pins a key, under the identifier that is computed from the key (its
    /// RFC 7638 thumbprint). A signature names its key by that identifier, so
    /// nobody can choose which pinned key a `kid` means.
    pub fn pin(&mut self, key: PublicKey) {
        self.keys.insert(key.key_id(), key);
    }

    /// How many keys are pinned.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no key is pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl FromIterator<PublicKey> for PinnedKeys {
    fn from_iter<T: IntoIterator<Item = PublicKey>>(iter: T) -> Self {
        let mut keys = Self::new();
        for key in iter {
            keys.pin(key);
        }
        keys
    }
}

/// One signature entry of a card, as written: the protected header and the
/// signature, both base64url.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CardSignature {
    protected: String,
    signature: String,
}

/// An Agent Card, read strictly.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCard {
    /// The card without its `signatures`.
    object: Object,
    signatures: Vec<CardSignature>,
    /// The canonical bytes of `object`.
    canonical: Vec<u8>,
    pin: CardPin,
}

impl AgentCard {
    /// Reads a card from the body a fetch of [`CARD_PATH`] returned.
    ///
    /// # Errors
    /// [`CardError`] when the body is not strict JSON within the limits, is
    /// not a card, or has a member of the wrong kind in one of the places this
    /// crate reads.
    pub fn parse(bytes: &[u8]) -> Result<Self, CardError> {
        if bytes.len() > MAX_CARD_BYTES {
            return Err(CardError::TooLarge);
        }
        let limits = Limits::new(MAX_CARD_BYTES, MAX_CARD_DEPTH, MAX_CARD_NODES);
        let value = parse(bytes, &limits).map_err(|_| CardError::NotStrictJson)?;
        let Value::Object(mut object) = value else {
            return Err(CardError::NotACard);
        };
        let signatures = take_signatures(&mut object)?;
        check_shape(&object)?;
        Ok(Self::assemble(object, signatures))
    }

    fn assemble(object: Object, signatures: Vec<CardSignature>) -> Self {
        let value = Value::Object(object);
        let canonical = to_canonical_bytes(&value);
        let pin = CardPin(sha256(&canonical));
        let Value::Object(object) = value else {
            // `value` was built from an object two lines up.
            return Self {
                object: Object::new(),
                signatures,
                canonical,
                pin,
            };
        };
        Self {
            object,
            signatures,
            canonical,
            pin,
        }
    }

    /// The agent's name as the card gives it.
    #[must_use]
    pub fn name(&self) -> &str {
        self.object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// The canonical bytes of the card without its signatures. This is what a
    /// signature covers and what the pin is taken of.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    /// The pin of this card.
    #[must_use]
    pub const fn pin(&self) -> CardPin {
        self.pin
    }

    /// How many signatures the card carries, verified or not.
    #[must_use]
    pub const fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Checks that this is the card that was pinned (MED-115). A card that is
    /// not is not served to callers, and the difference is an alert.
    ///
    /// # Errors
    /// [`CardError::PinMismatch`].
    pub fn check_pin(&self, pinned: &CardPin) -> Result<(), CardError> {
        if self.pin == *pinned {
            Ok(())
        } else {
            Err(CardError::PinMismatch)
        }
    }

    /// What the card's signatures come to, against the keys pinned for its
    /// origin (MED-120). A card with no signature is [`Signing::Unsigned`].
    ///
    /// A signature is skipped, and counts for nothing, when its header is not
    /// well formed, names a `kid` that is not pinned, or does not verify. A
    /// card that carries signatures of which none verifies is refused rather
    /// than called unsigned: a signature that is there and wrong is not the
    /// absence of one.
    ///
    /// # Errors
    /// [`CardError::BadSignature`].
    pub fn signing(&self, keys: &PinnedKeys) -> Result<Signing, CardError> {
        if self.signatures.is_empty() {
            return Ok(Signing::Unsigned);
        }
        let payload = b64url_encode(&self.canonical);
        let signers: BTreeSet<KeyId> = self
            .signatures
            .iter()
            .filter_map(|entry| verify_entry(entry, &payload, keys))
            .collect();
        if signers.is_empty() {
            Err(CardError::BadSignature)
        } else {
            Ok(Signing::Signed { signers })
        }
    }

    /// Decides whether the card may go to review, by where it comes from
    /// (MED-116, MED-117). A partner's card needs a signature that verifies
    /// under the key pinned for that partner. An internal card may be
    /// unsigned; what it needs then is the Registry's review, counter-signature
    /// and pin, which are not decided here.
    ///
    /// # Errors
    /// [`CardError::PartnerUnsigned`] for a partner's card with no signature
    /// and [`CardError::BadSignature`] for any card whose signatures do not
    /// verify.
    pub fn admit_for_review(
        &self,
        origin: Origin,
        keys: &PinnedKeys,
    ) -> Result<Signing, CardError> {
        let signing = self.signing(keys)?;
        match (origin, &signing) {
            (Origin::Partner, Signing::Unsigned) => Err(CardError::PartnerUnsigned),
            (Origin::Partner, Signing::Signed { .. })
            | (Origin::Internal, Signing::Unsigned | Signing::Signed { .. }) => Ok(signing),
        }
    }

    /// The media types the card declares it accepts (MED-147): its
    /// `defaultInputModes` and the `inputModes` of its skills.
    #[must_use]
    pub fn declared_input_types(&self) -> DeclaredTypes {
        let mut types = BTreeSet::new();
        collect_modes(self.object.get("defaultInputModes"), &mut types);
        if let Some(skills) = self.object.get("skills").and_then(Value::as_array) {
            for skill in skills {
                collect_modes(skill.get("inputModes"), &mut types);
            }
        }
        DeclaredTypes { types }
    }

    /// The card the gateway serves in its place (MED-122): every JSON-RPC
    /// endpoint names `gateway_url`, and every endpoint of another binding is
    /// dropped, because the gateway stands in front of JSON-RPC only and a
    /// card that listed the origin's gRPC address would lead around it. The
    /// origin's signatures are dropped too, since they no longer cover what
    /// is left.
    ///
    /// # Errors
    /// [`CardError::NoEndpoint`] when the card has no JSON-RPC endpoint to
    /// stand in front of.
    pub fn for_gateway(&self, gateway_url: &ResourceUri) -> Result<Self, CardError> {
        let mut object = self.object.clone();
        let url = Value::String(gateway_url.as_str().to_owned());
        let mut endpoints = 0_usize;

        // The 1.0 form: a list of interfaces, each with its binding.
        if let Some(Value::Array(interfaces)) = object.get_mut("supportedInterfaces") {
            interfaces.retain(|interface| text_of(interface, "protocolBinding") == Some(JSONRPC));
            for interface in interfaces.iter_mut() {
                if let Some(slot) = interface.get_mut("url") {
                    *slot = url.clone();
                    endpoints = endpoints.saturating_add(1);
                }
            }
        }
        // The 0.3 form: the preferred endpoint at the top, and others.
        let preferred_is_jsonrpc = object
            .get("preferredTransport")
            .is_none_or(|transport| transport.as_str() == Some(JSONRPC));
        if object.contains_key("url") {
            if preferred_is_jsonrpc {
                if let Some(slot) = object.get_mut("url") {
                    *slot = url.clone();
                    endpoints = endpoints.saturating_add(1);
                }
            } else {
                // The card's own address is not one the gateway can stand in
                // front of, and `url` is required of a card in this form.
                // Nothing is served that would name it.
                return Err(CardError::NoEndpoint);
            }
        }
        if let Some(Value::Array(interfaces)) = object.get_mut("additionalInterfaces") {
            interfaces.retain(|interface| text_of(interface, "transport") == Some(JSONRPC));
            for interface in interfaces.iter_mut() {
                if let Some(slot) = interface.get_mut("url") {
                    *slot = url.clone();
                    endpoints = endpoints.saturating_add(1);
                }
            }
        }
        if endpoints == 0 {
            return Err(CardError::NoEndpoint);
        }
        Ok(Self::assemble(object, Vec::new()))
    }

    /// The card with only the skills a caller may use (MED-127). A card that
    /// lists no skills is returned as it is.
    #[must_use]
    pub fn with_skills(&self, permitted: &BTreeSet<&str>) -> Self {
        let mut object = self.object.clone();
        if let Some(Value::Array(skills)) = object.get_mut("skills") {
            skills.retain(|skill| text_of(skill, "id").is_some_and(|id| permitted.contains(id)));
        }
        Self::assemble(object, Vec::new())
    }

    /// The card with only the members named, for the minimal public card
    /// (MED-125). Anything the extended card adds is not among them unless
    /// the caller names it.
    #[must_use]
    pub fn only_members(&self, members: &[&str]) -> Self {
        let mut object = Object::new();
        for name in members {
            if let Some(value) = self.object.get(name)
                && object.insert((*name).to_owned(), value.clone()).is_err()
            {
                // The same name twice in `members`: the first was kept.
            }
        }
        Self::assemble(object, Vec::new())
    }

    /// The card as bytes to serve, signed by the gateway (MED-123): the
    /// canonical bytes of the card with one signature over them.
    ///
    /// The protected header names the key's algorithm and `kid`, the
    /// identifier computed from the key.
    ///
    /// # Errors
    /// [`CardError::SigningFailed`].
    pub fn signed_by(&self, signer: &dyn Signer) -> Result<Vec<u8>, CardError> {
        let alg = match signer.algorithm() {
            SignatureAlgorithm::Es256 => "ES256",
            SignatureAlgorithm::Ed25519 => "EdDSA",
        };
        let mut header = Object::new();
        for (name, text) in [
            ("alg", alg.to_owned()),
            ("kid", signer.key_id().as_str().to_owned()),
            ("typ", "JOSE".to_owned()),
        ] {
            header
                .insert(name, Value::String(text))
                .map_err(|_| CardError::SigningFailed)?;
        }
        let header = to_canonical_bytes(&Value::Object(header));
        let token = jws::sign_compact(&header, &self.canonical, signer)
            .map_err(|_| CardError::SigningFailed)?;
        let mut segments = token.split('.');
        let (Some(protected), Some(_), Some(signature), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(CardError::SigningFailed);
        };
        let mut entry = Object::new();
        for (name, text) in [("protected", protected), ("signature", signature)] {
            entry
                .insert(name, Value::String(text.to_owned()))
                .map_err(|_| CardError::SigningFailed)?;
        }
        let mut served = self.object.clone();
        served
            .insert("signatures", Value::Array(vec![Value::Object(entry)]))
            .map_err(|_| CardError::SigningFailed)?;
        Ok(to_canonical_bytes(&Value::Object(served)))
    }
}

/// The media types a card declares it accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredTypes {
    types: BTreeSet<String>,
}

/// A part of a message has a type the target's card does not declare. Only
/// the position is kept; the type is the client's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("part {part} is of a type the agent's card does not declare")]
pub struct UndeclaredType {
    /// The index of the part in the message.
    pub part: usize,
}

impl DeclaredTypes {
    /// Whether no type is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }

    /// Whether `media_type` is declared. Parameters (`; charset=...`) and case
    /// are not part of the comparison. A card may declare `type/*` or `*/*`,
    /// and then they are declared; nothing else is read as a wildcard.
    #[must_use]
    pub fn declares(&self, media_type: &str) -> bool {
        let wanted = essence(media_type);
        if self.types.contains(&wanted) || self.types.contains("*/*") {
            return true;
        }
        wanted
            .split_once('/')
            .is_some_and(|(kind, _)| self.types.contains(&format!("{kind}/*")))
    }

    /// Checks every part of a message against the declaration (MED-147). A
    /// text part is `text/plain`, a data part is `application/json`, and a
    /// file is the type it names. A file that names none is refused: nothing
    /// shows that it is declared.
    ///
    /// # Errors
    /// [`UndeclaredType`] with the index of the first part that is not
    /// declared.
    pub fn allows(&self, message: &Message) -> Result<(), UndeclaredType> {
        for (index, part) in message.parts().iter().enumerate() {
            let declared = match part {
                Part::Text { .. } => self.declares("text/plain"),
                Part::Data => self.declares("application/json"),
                Part::File { media_type, .. } => media_type
                    .as_deref()
                    .is_some_and(|media_type| self.declares(media_type)),
            };
            if !declared {
                return Err(UndeclaredType { part: index });
            }
        }
        Ok(())
    }
}

/// `type/subtype` in lower case, without parameters.
fn essence(media_type: &str) -> String {
    media_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

fn collect_modes(value: Option<&Value>, into: &mut BTreeSet<String>) {
    if let Some(modes) = value.and_then(Value::as_array) {
        for mode in modes {
            if let Some(text) = mode.as_str() {
                into.insert(essence(text));
            }
        }
    }
}

fn text_of<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

/// Removes `signatures` from the card and reads the entries.
fn take_signatures(object: &mut Object) -> Result<Vec<CardSignature>, CardError> {
    let Some(value) = object.remove("signatures") else {
        return Ok(Vec::new());
    };
    let Value::Array(entries) = value else {
        return Err(CardError::BadMember("signatures"));
    };
    if entries.len() > MAX_CARD_SIGNATURES {
        return Err(CardError::BadMember("signatures"));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Value::Object(entry) = entry else {
            return Err(CardError::BadMember("signatures"));
        };
        let mut protected = None;
        let mut signature = None;
        for (name, value) in entry {
            match (name.as_str(), value) {
                ("protected", Value::String(text)) if text.len() <= MAX_PROTECTED_BYTES => {
                    protected = Some(text);
                }
                ("signature", Value::String(text)) if text.len() <= MAX_PROTECTED_BYTES => {
                    signature = Some(text);
                }
                // The unprotected header is neither signed nor read.
                ("header", Value::Object(_)) => {}
                _ => return Err(CardError::BadMember("signatures")),
            }
        }
        match (protected, signature) {
            (Some(protected), Some(signature)) => out.push(CardSignature {
                protected,
                signature,
            }),
            _ => return Err(CardError::BadMember("signatures")),
        }
    }
    Ok(out)
}

/// Checks the members this crate reads, and nothing else about the card.
fn check_shape(object: &Object) -> Result<(), CardError> {
    match object.get("name") {
        Some(Value::String(name)) if !name.is_empty() && name.len() <= MAX_CARD_TEXT_BYTES => {}
        Some(_) | None => return Err(CardError::NotACard),
    }
    check_modes(object.get("defaultInputModes"), "defaultInputModes")?;
    check_modes(object.get("defaultOutputModes"), "defaultOutputModes")?;
    match object.get("skills") {
        None => {}
        Some(Value::Array(skills)) if skills.len() <= MAX_SKILLS => {
            for skill in skills {
                match skill.get("id") {
                    Some(Value::String(id))
                        if !id.is_empty() && id.len() <= MAX_CARD_TEXT_BYTES => {}
                    Some(_) | None => return Err(CardError::BadMember("skills")),
                }
                check_modes(skill.get("inputModes"), "skills")?;
                check_modes(skill.get("outputModes"), "skills")?;
            }
        }
        Some(_) => return Err(CardError::BadMember("skills")),
    }
    check_url(object.get("url"), "url")?;
    for list in ["supportedInterfaces", "additionalInterfaces"] {
        match object.get(list) {
            None => {}
            Some(Value::Array(interfaces)) if interfaces.len() <= MAX_SKILLS => {
                for interface in interfaces {
                    if !matches!(interface, Value::Object(_)) {
                        return Err(CardError::BadMember("interfaces"));
                    }
                    check_url(interface.get("url"), "interfaces")?;
                }
            }
            Some(_) => return Err(CardError::BadMember("interfaces")),
        }
    }
    Ok(())
}

fn check_url(value: Option<&Value>, member: &'static str) -> Result<(), CardError> {
    match value {
        None => Ok(()),
        Some(Value::String(url)) if !url.is_empty() && url.len() <= MAX_CARD_TEXT_BYTES => Ok(()),
        Some(_) => Err(CardError::BadMember(member)),
    }
}

fn check_modes(value: Option<&Value>, member: &'static str) -> Result<(), CardError> {
    match value {
        None => Ok(()),
        Some(Value::Array(modes)) if modes.len() <= MAX_DECLARED_TYPES => {
            for mode in modes {
                let well_formed = mode.as_str().is_some_and(|text| {
                    text.len() <= MAX_MEDIA_TYPE_BYTES && (is_media_type(text) || is_wildcard(text))
                });
                if !well_formed {
                    return Err(CardError::BadMember(member));
                }
            }
            Ok(())
        }
        Some(_) => Err(CardError::BadMember(member)),
    }
}

/// `*/*` and `type/*`, which a card may declare.
fn is_wildcard(text: &str) -> bool {
    text == "*/*"
        || text
            .strip_suffix("/*")
            .is_some_and(|kind| !kind.is_empty() && is_media_type(&format!("{kind}/x")))
}

/// Verifies one entry against the pinned keys and returns the key it
/// verified under.
fn verify_entry(entry: &CardSignature, payload: &str, keys: &PinnedKeys) -> Option<KeyId> {
    let token = format!("{}.{payload}.{}", entry.protected, entry.signature);
    let parts = split_compact(&token, MAX_TOKEN_BYTES).ok()?;
    let kid = kid_of(parts.unverified_header())?;
    let key = keys.keys.get(&kid)?;
    jws::verify_compact_pinned(&parts, key).ok()?;
    Some(kid)
}

/// The `kid` of a protected header, read as strict JSON. It is used to pick a
/// pinned key and for nothing else until the signature has verified.
fn kid_of(header: &[u8]) -> Option<KeyId> {
    let limits = Limits::new(MAX_PROTECTED_BYTES, 4, 64);
    let Value::Object(header) = parse(header, &limits).ok()? else {
        return None;
    };
    KeyId::parse(header.get("kid")?.as_str()?).ok()
}
