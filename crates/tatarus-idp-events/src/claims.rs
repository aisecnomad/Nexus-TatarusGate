//! Strict readers for the parts of a security event token this receiver acts
//! on.
//!
//! Each reader takes the bytes as they arrived and reads only JSON objects. A
//! member the receiver acts on must appear once, with the type RFC 8417 or
//! RFC 9493 gives it: a member given twice is refused, never resolved, so two
//! parsers that would take the first and the last value respectively cannot
//! reach two different answers. `null` is not a string. Members the receiver
//! does not act on are skipped without being stored.

use serde_json::value::RawValue;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{
    DeserializeOwned, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};

/// The most entries `aud` may list.
pub(crate) const MAX_AUDIENCES: usize = 16;
/// The longest `jti`, in bytes.
pub(crate) const MAX_JTI_LEN: usize = 256;
/// The longest subject issuer, in bytes: the same limit as configuration's.
pub(crate) const MAX_SUBJECT_ISSUER_LEN: usize = crate::config::MAX_URI_LEN;
/// The longest subject, in bytes. OpenID Connect Core section 2 limits `sub`
/// to 255 ASCII characters.
pub(crate) const MAX_SUBJECT_LEN: usize = 255;

/// Reads `bytes` as one JSON object into `T`, refusing every other shape and
/// any text after the object.
///
/// A derived `Deserialize` for a struct also accepts a JSON array and fills
/// the fields by position; asking for a map makes every other shape an error.
pub(crate) fn parse_object<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    struct ObjectOnly<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let value = parser.deserialize_map(ObjectOnly(PhantomData)).ok()?;
    parser.end().ok()?;
    Some(value)
}

/// A member that must be a string when present.
fn string_member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// A NumericDate (RFC 7519 section 2): seconds since the epoch, as a JSON
/// number that may have a fraction or an exponent. It is read as whole
/// seconds, rounded down. A value at or beyond 2^53 in size, or not a number,
/// is refused.
pub(crate) struct NumericDate(pub(crate) i64);

impl<'de> Deserialize<'de> for NumericDate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NumericDateVisitor;

        impl Visitor<'_> for NumericDateVisitor {
            type Value = NumericDate;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a NumericDate")
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<NumericDate, E> {
                const LIMIT: u64 = 9_007_199_254_740_992;
                if value.unsigned_abs() >= LIMIT {
                    return Err(E::custom("a NumericDate out of range"));
                }
                Ok(NumericDate(value))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<NumericDate, E> {
                const LIMIT: u64 = 9_007_199_254_740_992;
                if value >= LIMIT {
                    return Err(E::custom("a NumericDate out of range"));
                }
                i64::try_from(value)
                    .map(NumericDate)
                    .map_err(|_| E::custom("a NumericDate out of range"))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<NumericDate, E> {
                // 2^53: below it every whole f64 is an integer that prints
                // exactly, so the text of its floor parses back unchanged.
                const LIMIT: f64 = 9_007_199_254_740_992.0;
                if !value.is_finite() || value.abs() >= LIMIT {
                    return Err(E::custom("a NumericDate out of range"));
                }
                format!("{:.0}", value.floor())
                    .parse::<i64>()
                    .map(NumericDate)
                    .map_err(|_| E::custom("a NumericDate out of range"))
            }
        }

        deserializer.deserialize_any(NumericDateVisitor)
    }
}

fn numeric_date_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i64>, D::Error> {
    NumericDate::deserialize(deserializer).map(|date| Some(date.0))
}

/// The JWT `sub` claim as it arrived: text, or anything else.
pub(crate) enum SubClaim {
    /// A string.
    Text(String),
    /// Any other JSON value, `null` included.
    NotText,
}

fn sub_member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<SubClaim>, D::Error> {
    Ok(Some(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(text) => SubClaim::Text(text),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::Array(_)
        | serde_json::Value::Object(_) => SubClaim::NotText,
    }))
}

/// The header members this receiver reads: `kid` to choose among the
/// issuer's pinned keys, and `typ`, which must type the token. `alg` and
/// `crit` are read by `tatarus-crypto`'s pinned verifier.
#[derive(Deserialize)]
pub(crate) struct HeaderFacts {
    #[serde(default, deserialize_with = "string_member")]
    pub(crate) kid: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    pub(crate) typ: Option<String>,
}

impl HeaderFacts {
    /// Whether `typ` names a security event token: `secevent+jwt`, or the
    /// same media type with its `application/` prefix, which RFC 7515 section
    /// 4.1.9 lets a producer write out. Media type names are compared without
    /// regard to ASCII case.
    pub(crate) fn typed_as_set(&self) -> bool {
        self.typ.as_deref().is_some_and(|typ| {
            typ.eq_ignore_ascii_case("secevent+jwt")
                || typ.eq_ignore_ascii_case("application/secevent+jwt")
        })
    }
}

/// The one claim read before the signature is checked: `iss`, to find the
/// issuer whose pinned keys check the signature. Nothing else is believed
/// until then, and `iss` is read again from the authenticated claims.
#[derive(Deserialize)]
pub(crate) struct IssuerOnly {
    #[serde(default, deserialize_with = "string_member")]
    pub(crate) iss: Option<String>,
}

/// The claims of a security event token, as far as this receiver acts on
/// them. Claims not named here (`txn`, `toe`, `nbf` and others) are
/// skipped: RFC 8417 lets a profile add claims, and none of them can name
/// another user or another issuer.
#[derive(Deserialize)]
pub(crate) struct Claims {
    #[serde(default, deserialize_with = "string_member")]
    pub(crate) iss: Option<String>,
    #[serde(default, deserialize_with = "audience_member")]
    pub(crate) aud: Option<Vec<String>>,
    #[serde(default, deserialize_with = "numeric_date_member")]
    pub(crate) iat: Option<i64>,
    #[serde(default, deserialize_with = "string_member")]
    pub(crate) jti: Option<String>,
    #[serde(default, deserialize_with = "events_member")]
    pub(crate) events: Option<Vec<Event>>,
    #[serde(default, deserialize_with = "subject_member")]
    pub(crate) sub_id: Option<RawSubject>,
    #[serde(default, rename = "exp", deserialize_with = "present")]
    pub(crate) has_exp: bool,
    /// The JWT `sub` claim. RFC 8417 allows it beside `sub_id`; it is
    /// accepted only where it names the same person (see `token::verify`).
    #[serde(default, deserialize_with = "sub_member")]
    pub(crate) sub: Option<SubClaim>,
}

/// `aud`: one string, or an array of at most [`MAX_AUDIENCES`] strings
/// (RFC 7519 section 4.1.3).
fn audience_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    struct AudienceVisitor;

    impl<'de> Visitor<'de> for AudienceVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or an array of strings")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Vec<String>, E> {
            Ok(vec![value.to_owned()])
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<String>, A::Error> {
            let mut audiences = Vec::new();
            while let Some(audience) = seq.next_element::<String>()? {
                if audiences.len() == MAX_AUDIENCES {
                    return Err(A::Error::custom("too many audiences"));
                }
                audiences.push(audience);
            }
            // An empty array addresses the token to nobody. It is read as
            // such, so the audience check refuses it as a wrong audience.
            Ok(audiences)
        }
    }

    deserializer.deserialize_any(AudienceVisitor).map(Some)
}

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

/// One member of `events`: the event type URI and what the receiver needs to
/// know of its payload.
pub(crate) struct Event {
    pub(crate) event_type: String,
    /// An optional legacy CAEP/RISC subject. Final SSF still requires top-level `sub_id`.
    pub(crate) legacy_subject: Option<Box<RawValue>>,
    pub(crate) nested_sub_id: bool,
    /// The payload's `event_timestamp` (CAEP): when the event happened at
    /// the identity provider.
    pub(crate) event_timestamp: Option<i64>,
}

/// `events`: a JSON object whose every member's value is a JSON object
/// (RFC 8417 section 2.2). Every member is kept, so that a token with two
/// events, or one event type written twice, is seen as such and refused,
/// rather than reduced to its last member.
fn events_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Event>>, D::Error> {
    struct EventsVisitor;

    impl<'de> Visitor<'de> for EventsVisitor {
        type Value = Vec<Event>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object of events")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Vec<Event>, A::Error> {
            let mut events = Vec::new();
            while let Some(event_type) = map.next_key::<String>()? {
                let payload: PayloadFacts = map.next_value()?;
                events.push(Event {
                    event_type,
                    legacy_subject: payload.legacy_subject,
                    nested_sub_id: payload.nested_sub_id,
                    event_timestamp: payload.event_timestamp,
                });
            }
            Ok(events)
        }
    }

    deserializer.deserialize_map(EventsVisitor).map(Some)
}

/// What the receiver reads of an event payload: whether it is an object,
/// whether it has a `subject` member, and its `event_timestamp`, read once.
/// The rest is skipped.
struct PayloadFacts {
    legacy_subject: Option<Box<RawValue>>,
    nested_sub_id: bool,
    event_timestamp: Option<i64>,
}

impl<'de> Deserialize<'de> for PayloadFacts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PayloadVisitor;

        impl<'de> Visitor<'de> for PayloadVisitor {
            type Value = PayloadFacts;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an event payload object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<PayloadFacts, A::Error> {
                let mut legacy_subject = None;
                let mut nested_sub_id = false;
                let mut event_timestamp = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "subject" => {
                            once(&mut legacy_subject, map.next_value()?, "subject")?;
                        }
                        "sub_id" => {
                            map.next_value::<IgnoredAny>()?;
                            nested_sub_id = true;
                        }
                        "event_timestamp" => {
                            let NumericDate(seconds) = map.next_value()?;
                            once(&mut event_timestamp, seconds, "event_timestamp")?;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(PayloadFacts {
                    legacy_subject,
                    nested_sub_id,
                    event_timestamp,
                })
            }
        }

        deserializer.deserialize_map(PayloadVisitor)
    }
}

/// `sub_id`, an RFC 9493 subject identifier, as it arrived.
fn subject_member<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RawSubject>, D::Error> {
    let raw = Box::<RawValue>::deserialize(deserializer)?;
    let mut identifier: RawSubject =
        serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
    identifier.original = Some(raw);
    Ok(Some(identifier))
}

/// A subject identifier before it is believed: the members this receiver
/// acts on, each once, and a count of the others.
pub(crate) struct RawSubject {
    original: Option<Box<RawValue>>,
    format: Option<String>,
    iss: Option<String>,
    sub: Option<String>,
    uri: Option<String>,
    user: Option<Box<RawSubject>>,
    other_members: usize,
}

impl<'de> Deserialize<'de> for RawSubject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SubjectVisitor;

        impl<'de> Visitor<'de> for SubjectVisitor {
            type Value = RawSubject;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a subject identifier object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<RawSubject, A::Error> {
                let mut subject = RawSubject {
                    original: None,
                    format: None,
                    iss: None,
                    sub: None,
                    uri: None,
                    user: None,
                    other_members: 0,
                };
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "format" => once(&mut subject.format, map.next_value()?, "format")?,
                        "iss" => once(&mut subject.iss, map.next_value()?, "iss")?,
                        "sub" => once(&mut subject.sub, map.next_value()?, "sub")?,
                        "uri" => once(&mut subject.uri, map.next_value()?, "uri")?,
                        "user" => {
                            once(&mut subject.user, map.next_value()?, "user")?;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                            subject.other_members = subject.other_members.saturating_add(1);
                        }
                    }
                }
                Ok(subject)
            }
        }

        deserializer.deserialize_map(SubjectVisitor)
    }
}

/// Stores the first value of a member and refuses a second.
fn once<T, E: serde::de::Error>(
    slot: &mut Option<T>,
    value: T,
    name: &'static str,
) -> Result<(), E> {
    if slot.is_some() {
        return Err(E::duplicate_field(name));
    }
    *slot = Some(value);
    Ok(())
}

/// Why a subject identifier was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubjectError {
    /// Not an `iss_sub`, nor a complex subject whose `user` is one.
    Format,
    /// An `iss_sub` with a member it does not define, or with a value
    /// outside its limits.
    Malformed,
}

impl RawSubject {
    /// Match the entire optional CAEP/RISC subject, including device and session members.
    /// Strict JSON parsing rejects duplicate members instead of collapsing two identities.
    pub(crate) fn agrees_with(&self, legacy: &RawValue) -> bool {
        let Some(primary) = &self.original else {
            return false;
        };
        let limits = tatarus_canon::Limits::new(crate::MAX_TOKEN_LEN, 32, 1024);
        match (
            tatarus_canon::parse(primary.get().as_bytes(), &limits),
            tatarus_canon::parse(legacy.get().as_bytes(), &limits),
        ) {
            (Ok(left), Ok(right)) => left == right,
            _ => false,
        }
    }

    pub(crate) fn into_scim(self) -> Result<ScimUserResource, SubjectError> {
        if self.format.as_deref() != Some("scim")
            || self.iss.is_some()
            || self.sub.is_some()
            || self.user.is_some()
        {
            return Err(SubjectError::Format);
        }
        let uri = self.uri.ok_or(SubjectError::Malformed)?;
        ScimUserResource::parse(uri).ok_or(SubjectError::Malformed)
    }

    /// The identity provider's issuer and subject that this identifier
    /// names.
    ///
    /// Two shapes are accepted. An `iss_sub` identifier (RFC 9493 section
    /// 3.2.3) with exactly `format`, `iss` and `sub`. Or a complex subject
    /// (`"format": "complex"`, from the Shared Signals Framework) whose
    /// `user` member is such an `iss_sub`: its other members (a session, a
    /// device, a tenant) describe the same person and do not change whom the
    /// event is about, because the specification revokes every tree of the
    /// user whichever session ended.
    pub(crate) fn into_subject(self) -> Result<IdpSubject, SubjectError> {
        match self.format.as_deref() {
            Some("iss_sub") => {
                if self.user.is_some() || self.uri.is_some() {
                    return Err(SubjectError::Malformed);
                }
                self.iss_sub()
            }
            Some("complex") => {
                if self.iss.is_some() || self.sub.is_some() || self.uri.is_some() {
                    return Err(SubjectError::Malformed);
                }
                let user = self.user.ok_or(SubjectError::Format)?;
                if user.format.as_deref() != Some("iss_sub")
                    || user.user.is_some()
                    || user.uri.is_some()
                {
                    return Err(SubjectError::Format);
                }
                user.iss_sub()
            }
            _ => Err(SubjectError::Format),
        }
    }

    fn iss_sub(self) -> Result<IdpSubject, SubjectError> {
        if self.other_members != 0 {
            return Err(SubjectError::Malformed);
        }
        let (Some(issuer), Some(subject)) = (self.iss, self.sub) else {
            return Err(SubjectError::Malformed);
        };
        IdpSubject::from_enrollment(&issuer, &subject).ok_or(SubjectError::Malformed)
    }
}

/// A person as an identity provider names them: the provider's issuer and
/// its subject for the person.
///
/// The subject is personal data for many providers (some use an e-mail
/// address), so `Debug` prints its length and never its text, and the type
/// has no `Display` and no `Serialize`. The Token Service maps the pair to
/// the opaque handle that tokens, receipts and the revocation list carry.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IdpSubject {
    issuer: String,
    subject: String,
}

impl IdpSubject {
    /// Construct an enrolled issuer/subject pair using the same bounds as a signed identifier.
    #[must_use]
    pub fn from_enrollment(issuer: &str, subject: &str) -> Option<Self> {
        if !crate::config::printable(issuer, MAX_SUBJECT_ISSUER_LEN)
            || subject.is_empty()
            || subject.len() > MAX_SUBJECT_LEN
            || subject.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
        })
    }

    /// The identity provider's issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The identity provider's subject for the person. Personal data: do not
    /// log it.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

/// A signed SCIM resource path used only as an exact lookup key in a transmitter's enrollment.
#[derive(Clone, PartialEq, Eq)]
pub struct ScimUserResource(String);

impl ScimUserResource {
    fn parse(path: String) -> Option<Self> {
        // The RFC 9967 §2.1 identifier is a path relative to the pinned service base.
        // It is never decoded, fetched, or joined to a URL.
        if path.len() <= 1
            || path.len() > MAX_SUBJECT_ISSUER_LEN
            || !path.starts_with('/')
            || path.starts_with("//")
            || path.contains(['?', '#', '\\'])
            || path.split('/').any(|part| matches!(part, "." | ".."))
            || !path.bytes().all(|byte| byte.is_ascii_graphic())
            || path.parse::<http::uri::PathAndQuery>().is_err()
        {
            return None;
        }
        Some(Self(path))
    }

    /// The exact path. It may contain a personal identifier and must stay out of logs.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ScimUserResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimUserResource")
            .field("path_len", &self.0.len())
            .finish()
    }
}

/// The authenticated subject on the wire, before consulting the Token Service's enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventSubject {
    /// RFC 9493 issuer and subject.
    Identity(IdpSubject),
    /// RFC 9967 resource in the signed transmitter's SCIM directory.
    Scim(ScimUserResource),
}

impl fmt::Debug for IdpSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdpSubject")
            .field("issuer", &self.issuer)
            .field("subject_len", &self.subject.len())
            .finish_non_exhaustive()
    }
}

/// Whether a `jti` is acceptable: 1 to [`MAX_JTI_LEN`] bytes with no control
/// character.
pub(crate) fn acceptable_jti(jti: &str) -> bool {
    (1..=MAX_JTI_LEN).contains(&jti.len()) && !jti.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(json: &str) -> Option<Claims> {
        parse_object(json.as_bytes())
    }

    fn subject(json: &str) -> Result<IdpSubject, SubjectError> {
        let text = format!(r#"{{"sub_id":{json}}}"#);
        claims(&text)
            .and_then(|c| c.sub_id)
            .ok_or(SubjectError::Format)?
            .into_subject()
    }

    #[test]
    fn only_an_object_is_read() {
        for text in [r#"["x"]"#, "1", "null", r#""iss""#, r#"{"iss":"a"} x"#, ""] {
            assert!(
                parse_object::<IssuerOnly>(text.as_bytes()).is_none(),
                "{text}"
            );
        }
        assert!(parse_object::<IssuerOnly>(br#" {"iss":"a"} "#).is_some());
    }

    #[test]
    fn a_member_read_twice_is_refused() {
        assert!(parse_object::<IssuerOnly>(br#"{"iss":"a","iss":"b"}"#).is_none());
        assert!(claims(r#"{"jti":"a","jti":"b"}"#).is_none());
        assert!(claims(r#"{"aud":"a","aud":"b"}"#).is_none());
        assert!(claims(r#"{"iat":1,"iat":1}"#).is_none());
        assert!(parse_object::<HeaderFacts>(br#"{"kid":"a","kid":"b"}"#).is_none());
        assert!(parse_object::<HeaderFacts>(br#"{"typ":"a","typ":"a"}"#).is_none());
        // A JSON escape does not hide a duplicate: the key is compared after
        // it is unescaped.
        assert!(parse_object::<IssuerOnly>(br#"{"iss":"a","iss":"b"}"#).is_none());
    }

    #[test]
    fn null_is_not_a_string_and_a_numericdate_may_have_a_fraction() {
        assert!(parse_object::<IssuerOnly>(br#"{"iss":null}"#).is_none());
        assert!(parse_object::<HeaderFacts>(br#"{"kid":null}"#).is_none());
        // RFC 7519 section 2: a NumericDate may be non-integer. It is read
        // as whole seconds, rounded down.
        for (iat, seconds) in [
            ("1800000000", 1_800_000_000),
            ("1800000000.25", 1_800_000_000),
            ("1800000000.999", 1_800_000_000),
            ("1.8e9", 1_800_000_000),
            ("1.0", 1),
            ("-1", -1),
            ("-0.5", -1),
            ("0", 0),
            ("9007199254740991", 9_007_199_254_740_991),
            ("-9007199254740991", -9_007_199_254_740_991),
        ] {
            assert_eq!(
                claims(&format!(r#"{{"iat":{iat}}}"#)).unwrap().iat,
                Some(seconds),
                "{iat}"
            );
        }
        for iat in [
            "\"1\"",
            "true",
            "null",
            "18446744073709551616",
            "1e300",
            "9007199254740992.0",
            "9007199254740992",
            "-9007199254740992",
            "9223372036854775807",
            "-9223372036854775808",
        ] {
            assert!(claims(&format!(r#"{{"iat":{iat}}}"#)).is_none(), "{iat}");
        }
    }

    #[test]
    fn audience_is_a_string_or_a_short_array_of_strings() {
        assert_eq!(claims(r#"{"aud":"a"}"#).unwrap().aud.unwrap(), ["a"]);
        assert_eq!(
            claims(r#"{"aud":["a","b"]}"#).unwrap().aud.unwrap(),
            ["a", "b"]
        );
        for aud in ["[1]", "null", "{}", r#"["a",null]"#] {
            assert!(claims(&format!(r#"{{"aud":{aud}}}"#)).is_none(), "{aud}");
        }
        assert!(claims(r#"{"aud":[]}"#).unwrap().aud.unwrap().is_empty());
        let sixteen = vec!["\"a\""; 16].join(",");
        assert!(claims(&format!(r#"{{"aud":[{sixteen}]}}"#)).is_some());
        let seventeen = vec!["\"a\""; 17].join(",");
        assert!(claims(&format!(r#"{{"aud":[{seventeen}]}}"#)).is_none());
    }

    #[test]
    fn every_event_is_kept_so_that_two_cannot_pass_as_one() {
        let c = claims(r#"{"events":{"a":{},"a":{"subject":{}}}}"#).unwrap();
        let events = c.events.unwrap();
        assert_eq!(events.len(), 2);
        assert!(events[0].legacy_subject.is_none());
        assert!(events[1].legacy_subject.is_some());
        assert!(claims(r#"{"events":{"a":null}}"#).is_none());
        assert!(claims(r#"{"events":{"a":[]}}"#).is_none());
        assert!(claims(r#"{"events":[]}"#).is_none());
        assert_eq!(claims(r#"{"events":{}}"#).unwrap().events.unwrap().len(), 0);
    }

    #[test]
    fn the_sub_claim_is_read_as_text_or_noticed_as_something_else() {
        assert!(matches!(
            claims(r#"{"sub":"x"}"#).unwrap().sub,
            Some(SubClaim::Text(text)) if text == "x"
        ));
        for value in ["null", "{}", "1", "[]", "true"] {
            assert!(
                matches!(
                    claims(&format!(r#"{{"sub":{value}}}"#)).unwrap().sub,
                    Some(SubClaim::NotText)
                ),
                "{value}"
            );
        }
        assert!(claims("{}").unwrap().sub.is_none());
        assert!(claims(r#"{"sub":"a","sub":"a"}"#).is_none());
    }

    #[test]
    fn an_event_timestamp_is_read_once_from_the_payload() {
        let c = claims(r#"{"events":{"e":{"event_timestamp":1800000000.5,"x":1}}}"#).unwrap();
        assert_eq!(c.events.unwrap()[0].event_timestamp, Some(1_800_000_000));
        assert!(claims(r#"{"events":{"e":{"event_timestamp":1,"event_timestamp":2}}}"#).is_none());
        assert!(claims(r#"{"events":{"e":{"event_timestamp":"1"}}}"#).is_none());
        let c = claims(r#"{"events":{"e":{}}}"#).unwrap();
        assert_eq!(c.events.unwrap()[0].event_timestamp, None);
    }

    #[test]
    fn an_iss_sub_identifier_names_the_provider_and_the_person() {
        let s = subject(r#"{"format":"iss_sub","iss":"https://idp.example","sub":"248289761001"}"#)
            .unwrap();
        assert_eq!(s.issuer(), "https://idp.example");
        assert_eq!(s.subject(), "248289761001");
    }

    #[test]
    fn a_complex_subject_is_read_through_its_user() {
        let s = subject(
            r#"{"format":"complex",
                "session":{"format":"opaque","id":"s-1"},
                "user":{"format":"iss_sub","iss":"https://idp.example","sub":"u-1"},
                "tenant":{"format":"opaque","id":"t-1"}}"#,
        )
        .unwrap();
        assert_eq!((s.issuer(), s.subject()), ("https://idp.example", "u-1"));
    }

    #[test]
    fn other_formats_and_shapes_are_refused() {
        use SubjectError::{Format, Malformed};
        let cases = [
            (r#"{"format":"email","email":"a@example.com"}"#, Format),
            (r#"{"format":"opaque","id":"x"}"#, Format),
            (r#"{"iss":"https://idp.example","sub":"x"}"#, Format),
            (
                r#"{"format":"ISS_SUB","iss":"https://idp.example","sub":"x"}"#,
                Format,
            ),
            (
                r#"{"format":"complex","session":{"format":"opaque","id":"x"}}"#,
                Format,
            ),
            (
                r#"{"format":"complex","user":{"format":"email","email":"a@b"}}"#,
                Format,
            ),
            (
                r#"{"format":"complex","user":{"format":"complex","user":{"format":"iss_sub","iss":"i","sub":"s"}}}"#,
                Format,
            ),
            (
                r#"{"format":"iss_sub","iss":"https://idp.example"}"#,
                Malformed,
            ),
            (r#"{"format":"iss_sub","sub":"x"}"#, Malformed),
            (
                r#"{"format":"iss_sub","iss":"i","sub":"s","email":"a@b"}"#,
                Malformed,
            ),
            (
                r#"{"format":"iss_sub","iss":"i","sub":"s","user":{"format":"iss_sub","iss":"i","sub":"t"}}"#,
                Malformed,
            ),
            (
                r#"{"format":"complex","iss":"i","user":{"format":"iss_sub","iss":"i","sub":"s"}}"#,
                Malformed,
            ),
            (
                r#"{"format":"iss_sub","iss":"has space","sub":"s"}"#,
                Malformed,
            ),
            (r#"{"format":"iss_sub","iss":"i","sub":""}"#, Malformed),
            (r#"{"format":"iss_sub","iss":"i","sub":"a\nb"}"#, Malformed),
        ];
        for (json, expected) in cases {
            assert_eq!(subject(json).unwrap_err(), expected, "{json}");
        }
        let long = "s".repeat(256);
        assert_eq!(
            subject(&format!(
                r#"{{"format":"iss_sub","iss":"i","sub":"{long}"}}"#
            ))
            .unwrap_err(),
            Malformed
        );
        let max = "s".repeat(255);
        assert!(
            subject(&format!(
                r#"{{"format":"iss_sub","iss":"i","sub":"{max}"}}"#
            ))
            .is_ok()
        );
    }

    #[test]
    fn a_subject_member_given_twice_is_refused() {
        let text = r#"{"sub_id":{"format":"iss_sub","iss":"i","sub":"alice","sub":"mallory"}}"#;
        assert!(claims(text).is_none());
        let text = r#"{"sub_id":{"format":"complex","user":{"format":"iss_sub","iss":"i","sub":"a"},"user":{"format":"iss_sub","iss":"i","sub":"b"}}}"#;
        assert!(claims(text).is_none());
    }

    #[test]
    fn debug_never_prints_the_person() {
        let s = subject(
            r#"{"format":"iss_sub","iss":"https://idp.example","sub":"jane.doe@example.com"}"#,
        )
        .unwrap();
        let text = format!("{s:?}");
        assert!(!text.contains("jane"), "{text}");
        assert!(text.contains("subject_len: 20"), "{text}");
    }

    #[test]
    fn a_jti_is_short_and_has_no_control_character() {
        assert!(acceptable_jti("756E69717565206964656E746966696572"));
        assert!(!acceptable_jti(""));
        assert!(!acceptable_jti("a\u{0}b"));
        assert!(!acceptable_jti("a\u{7f}"));
        assert!(acceptable_jti(&"j".repeat(256)));
        assert!(!acceptable_jti(&"j".repeat(257)));
    }

    #[test]
    fn typ_is_compared_as_a_media_type() {
        let typed = |typ: &str| {
            parse_object::<HeaderFacts>(format!(r#"{{"typ":"{typ}"}}"#).as_bytes())
                .unwrap()
                .typed_as_set()
        };
        assert!(typed("secevent+jwt"));
        assert!(typed("SECEVENT+JWT"));
        assert!(typed("application/secevent+jwt"));
        assert!(!typed("JWT"));
        assert!(!typed("at+jwt"));
        assert!(!typed("secevent+jwt; charset=utf-8"));
        assert!(!typed(" secevent+jwt"));
        assert!(!parse_object::<HeaderFacts>(b"{}").unwrap().typed_as_set());
    }
}
