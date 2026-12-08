//! Reading an RFC 7662 introspection answer, and writing the request.
//!
//! An answer counts as proof that a session is alive only when it is
//! unambiguous: a `200` with a JSON object in which `active` appears once, as
//! the boolean `true`, and which agrees with the session on everything it
//! says about it. Everything else is a failed check, and a failed check is
//! never proof (IDN-150).

use std::fmt;

use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, MapAccess, Visitor};
use tatarus_core::UnixMillis;
use tatarus_crypto::Zeroizing;

/// The longest answer read, in bytes.
pub const MAX_ANSWER_LEN: usize = 16 * 1024;

/// The longest issuer, subject or client identifier an [`Expectation`] may
/// hold, in bytes.
pub const MAX_EXPECTATION_LEN: usize = 512;

/// The value of `client_assertion_type` for a JWT client assertion
/// (RFC 7523 section 2.2).
pub const JWT_BEARER_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The reply of the identity provider's introspection endpoint, as the
/// transport received it.
#[derive(Clone, PartialEq, Eq)]
pub struct IntrospectionReply {
    /// The HTTP status code.
    pub status: u16,
    /// The `Content-Type` header, if there was exactly one.
    pub content_type: Option<String>,
    /// The body, which the transport stops reading at [`MAX_ANSWER_LEN`]
    /// bytes plus one.
    pub body: Vec<u8>,
}

impl fmt::Debug for IntrospectionReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The body can carry the person's subject and username.
        f.debug_struct("IntrospectionReply")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Why a check did not prove the session alive. A receipt names it when the
/// expiry rule then refuses a renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckFailure {
    /// No answer within the timeout, or the connection failed.
    NoAnswer,
    /// An HTTP status other than `200`.
    Status,
    /// A `Content-Type` other than `application/json`.
    NotJson,
    /// Not one JSON object with `active` once as a boolean, a member the
    /// receiver reads given twice or with the wrong type, or too long.
    Malformed,
    /// An `active` answer that names another subject, issuer or client.
    Disagrees,
    /// An `active` answer whose `exp` has passed.
    Expired,
    /// The last proof of life is older than one interval plus the timeout:
    /// the check that was due has not been recorded.
    Overdue,
}

impl CheckFailure {
    /// A stable name for receipts and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoAnswer => "session_check_no_answer",
            Self::Status => "session_check_status",
            Self::NotJson => "session_check_not_json",
            Self::Malformed => "session_check_malformed",
            Self::Disagrees => "session_check_disagrees",
            Self::Expired => "session_check_expired",
            Self::Overdue => "session_check_overdue",
        }
    }
}

/// What a check showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The provider says the session's token is active, optionally reporting
    /// when it expires (`exp`).
    Active {
        /// The token's `exp` claim from the introspection response, if
        /// present.
        exp: Option<UnixMillis>,
    },
    /// The provider says it is not: the session is over.
    Inactive,
    /// The check proved nothing.
    Failed(CheckFailure),
}

impl Answer {
    /// The `exp` timestamp carried by [`Answer::Active`], if any.
    #[must_use]
    pub const fn exp(self) -> Option<UnixMillis> {
        match self {
            Self::Active { exp } => exp,
            Self::Inactive | Self::Failed(_) => None,
        }
    }
}

/// What an `active` answer must agree with: the session's identity provider,
/// the person's subject there, this Token Service's client identifier, and
/// optionally the session (`sid`) and token (`jti`) identifiers.
#[derive(Clone, PartialEq, Eq)]
pub struct Expectation {
    issuer: String,
    subject: String,
    client_id: String,
    sid: Option<String>,
    jti: Option<String>,
}

/// Why an expectation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an expectation member is empty, longer than 512 bytes or holds a control character")]
pub struct ExpectationError;

fn valid_expectation_member(text: &str) -> bool {
    (1..=MAX_EXPECTATION_LEN).contains(&text.len()) && !text.chars().any(char::is_control)
}

impl Expectation {
    /// An expectation, each member 1 to [`MAX_EXPECTATION_LEN`] bytes without
    /// a control character.
    ///
    /// # Errors
    /// [`ExpectationError`] for a member outside those bounds.
    pub fn new(issuer: &str, subject: &str, client_id: &str) -> Result<Self, ExpectationError> {
        if valid_expectation_member(issuer)
            && valid_expectation_member(subject)
            && valid_expectation_member(client_id)
        {
            Ok(Self {
                issuer: issuer.to_owned(),
                subject: subject.to_owned(),
                client_id: client_id.to_owned(),
                sid: None,
                jti: None,
            })
        } else {
            Err(ExpectationError)
        }
    }

    /// Binds this expectation to the identity provider's session identifier (`sid`).
    ///
    /// # Errors
    /// [`ExpectationError`] if `sid` is empty, longer than [`MAX_EXPECTATION_LEN`],
    /// or contains a control character.
    pub fn with_sid(mut self, sid: &str) -> Result<Self, ExpectationError> {
        if !valid_expectation_member(sid) {
            return Err(ExpectationError);
        }
        self.sid = Some(sid.to_owned());
        Ok(self)
    }

    /// Binds this expectation to the presented edge token identifier (`jti`).
    ///
    /// # Errors
    /// [`ExpectationError`] if `jti` is empty, longer than [`MAX_EXPECTATION_LEN`],
    /// or contains a control character.
    pub fn with_jti(mut self, jti: &str) -> Result<Self, ExpectationError> {
        if !valid_expectation_member(jti) {
            return Err(ExpectationError);
        }
        self.jti = Some(jti.to_owned());
        Ok(self)
    }

    /// The identity provider's issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The person's subject identifier at the identity provider. Personal data:
    /// do not log.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The Token Service's client identifier at the provider.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The expected session identifier (`sid`), if bound.
    #[must_use]
    pub fn sid(&self) -> Option<&str> {
        self.sid.as_deref()
    }

    /// The expected token identifier (`jti`), if bound.
    #[must_use]
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    pub(crate) fn update_token_claims(
        &mut self,
        sid: Option<&str>,
        jti: Option<&str>,
    ) -> Result<(), ExpectationError> {
        if let Some(sid) = sid {
            if !valid_expectation_member(sid) {
                return Err(ExpectationError);
            }
            if let Some(existing) = &self.sid
                && existing != sid
            {
                return Err(ExpectationError);
            }
        }
        if let Some(jti) = jti
            && !valid_expectation_member(jti)
        {
            return Err(ExpectationError);
        }
        if let Some(sid) = sid
            && self.sid.is_none()
        {
            self.sid = Some(sid.to_owned());
        }
        self.jti = jti.map(str::to_owned);
        Ok(())
    }

    pub(crate) fn clear_jti(&mut self) {
        self.jti = None;
    }
}

impl fmt::Debug for Expectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Expectation")
            .field("issuer", &self.issuer)
            .field("subject_len", &self.subject.len())
            .field("client_id", &self.client_id)
            .field("has_sid", &self.sid.is_some())
            .field("has_jti", &self.jti.is_some())
            .finish()
    }
}

/// The members of an introspection answer the receiver reads, each once.
#[derive(Deserialize)]
struct Facts {
    #[serde(default, deserialize_with = "boolean_member")]
    active: Option<bool>,
    #[serde(default, deserialize_with = "string_member")]
    sub: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    iss: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    sid: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    jti: Option<String>,
    #[serde(default, deserialize_with = "integer_member")]
    exp: Option<i64>,
}

fn boolean_member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

fn string_member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn integer_member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    i64::deserialize(deserializer).map(Some)
}

/// Reads `bytes` as one JSON object into [`Facts`], refusing every other
/// shape and any text after it.
fn read_facts(bytes: &[u8]) -> Option<Facts> {
    struct ObjectOnly;

    impl<'de> Visitor<'de> for ObjectOnly {
        type Value = Facts;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an introspection answer object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Facts, A::Error> {
            Facts::deserialize(MapAccessDeserializer::new(map))
        }
    }

    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let facts = parser.deserialize_map(ObjectOnly).ok()?;
    parser.end().ok()?;
    Some(facts)
}

fn is_json(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("application/json")
    })
}

/// Judges a reply against the session's expectation at time `now`.
#[must_use]
pub fn judge(reply: &IntrospectionReply, expect: &Expectation, now: UnixMillis) -> Answer {
    if reply.status != 200 {
        return Answer::Failed(CheckFailure::Status);
    }
    if !is_json(reply.content_type.as_deref()) {
        return Answer::Failed(CheckFailure::NotJson);
    }
    if reply.body.len() > MAX_ANSWER_LEN {
        return Answer::Failed(CheckFailure::Malformed);
    }
    let Some(facts) = read_facts(&reply.body) else {
        return Answer::Failed(CheckFailure::Malformed);
    };
    match facts.active {
        None => Answer::Failed(CheckFailure::Malformed),
        Some(false) => Answer::Inactive,
        Some(true) => {
            if facts
                .sid
                .as_deref()
                .is_some_and(|sid| !valid_expectation_member(sid))
                || facts
                    .jti
                    .as_deref()
                    .is_some_and(|jti| !valid_expectation_member(jti))
            {
                return Answer::Failed(CheckFailure::Malformed);
            }
            if facts.sub.as_deref() != Some(expect.subject.as_str())
                || facts.iss.as_deref() != Some(expect.issuer.as_str())
                || facts.client_id.as_deref() != Some(expect.client_id.as_str())
            {
                return Answer::Failed(CheckFailure::Disagrees);
            }
            if let Some(expected_sid) = &expect.sid
                && facts.sid.as_deref() != Some(expected_sid.as_str())
            {
                return Answer::Failed(CheckFailure::Disagrees);
            }
            if let Some(expected_jti) = &expect.jti
                && facts.jti.as_deref() != Some(expected_jti.as_str())
            {
                return Answer::Failed(CheckFailure::Disagrees);
            }
            let exp = match facts.exp {
                Some(exp_secs) => {
                    let Some(millis) = exp_secs
                        .checked_mul(1000)
                        .filter(|millis| *millis > now.as_millis())
                    else {
                        return Answer::Failed(CheckFailure::Expired);
                    };
                    Some(UnixMillis(millis))
                }
                None => None,
            };
            Answer::Active { exp }
        }
    }
}

/// Which token the request asks about (RFC 7662 section 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTypeHint {
    /// A refresh token.
    RefreshToken,
    /// An access token.
    AccessToken,
}

impl TokenTypeHint {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh_token",
            Self::AccessToken => "access_token",
        }
    }
}

/// The body of an introspection request, `application/x-www-form-urlencoded`,
/// with the client authenticated by a JWT assertion (RFC 7523 section 2.2,
/// OpenID Connect's `private_key_jwt`).
///
/// The body holds the session's token, a credential, so it is returned in a
/// buffer that is erased when dropped.
#[must_use]
pub fn request_body(token: &str, hint: TokenTypeHint, client_assertion: &str) -> Zeroizing<String> {
    let mut body = Zeroizing::new(String::new());
    for (index, (name, value)) in [
        ("token", token),
        ("token_type_hint", hint.as_str()),
        ("client_assertion_type", JWT_BEARER_ASSERTION_TYPE),
        ("client_assertion", client_assertion),
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            body.push('&');
        }
        form_encode(name, &mut body);
        body.push('=');
        form_encode(value, &mut body);
    }
    body
}

/// Appends `text` encoded as the `application/x-www-form-urlencoded`
/// serializer of the URL Standard does: ASCII letters, digits, `*`, `-`, `.`
/// and `_` as they are, a space as `+`, and every other byte as `%XX`.
fn form_encode(text: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(char::from(
                    HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'),
                ));
                out.push(char::from(
                    HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect() -> Expectation {
        Expectation::new(
            "https://idp.example",
            "248289761001",
            "tatarus-token-service",
        )
        .unwrap()
    }

    fn reply(body: &str) -> IntrospectionReply {
        IntrospectionReply {
            status: 200,
            content_type: Some("application/json".to_owned()),
            body: body.as_bytes().to_vec(),
        }
    }

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    #[test]
    fn an_active_answer_that_agrees_is_proof() {
        let minimal_correlated = r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service"}"#;
        assert_eq!(
            judge(&reply(minimal_correlated), &expect(), NOW),
            Answer::Active { exp: None }
        );
        let full = r#"{"active":true,"sub":"248289761001","iss":"https://idp.example",
            "client_id":"tatarus-token-service","exp":1800000060,"scope":"openid","username":"jdoe"}"#;
        assert_eq!(
            judge(&reply(full), &expect(), NOW),
            Answer::Active {
                exp: Some(UnixMillis(1_800_000_060_000))
            }
        );
    }

    #[test]
    fn an_inactive_answer_ends_the_session_whatever_else_it_says() {
        assert_eq!(
            judge(&reply(r#"{"active":false}"#), &expect(), NOW),
            Answer::Inactive
        );
        assert_eq!(
            judge(
                &reply(r#"{"active":false,"sub":"someone-else"}"#),
                &expect(),
                NOW
            ),
            Answer::Inactive
        );
    }

    #[test]
    fn anything_unclear_is_a_failed_check() {
        use CheckFailure::{Disagrees, Expired, Malformed};
        let cases = [
            (r#"{}"#, Malformed),
            (r#"{"active":"true"}"#, Malformed),
            (r#"{"active":1}"#, Malformed),
            (r#"{"active":null}"#, Malformed),
            (r#"{"active":true,"active":false}"#, Malformed),
            (r#"{"active":false,"active":true}"#, Malformed),
            (r#"[{"active":true}]"#, Malformed),
            (r#"{"active":true} x"#, Malformed),
            (r#"{"active":true,"sub":1}"#, Malformed),
            (r#"{"active":true,"exp":1.5}"#, Malformed),
            (r#"{"active":true,"sid":1}"#, Malformed),
            (r#"{"active":true,"jti":1}"#, Malformed),
            (
                r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service","sid":""}"#,
                Malformed,
            ),
            (
                r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service","jti":"bad\n"}"#,
                Malformed,
            ),
            (r#"{"active":true}"#, Disagrees),
            (
                r#"{"active":true,"sub":"248289761001","iss":"https://idp.example"}"#,
                Disagrees,
            ),
            (
                r#"{"active":true,"sub":"248289761001","client_id":"tatarus-token-service"}"#,
                Disagrees,
            ),
            (
                r#"{"active":true,"iss":"https://idp.example","client_id":"tatarus-token-service"}"#,
                Disagrees,
            ),
            (
                r#"{"active":true,"sub":"other","iss":"https://idp.example","client_id":"tatarus-token-service"}"#,
                Disagrees,
            ),
            (
                r#"{"active":true,"sub":"248289761001","iss":"https://evil.example","client_id":"tatarus-token-service"}"#,
                Disagrees,
            ),
            (
                r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"someone-else"}"#,
                Disagrees,
            ),
            (
                r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service","exp":1800000000}"#,
                Expired,
            ),
            (
                r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service","exp":9223372036854775807}"#,
                Expired,
            ),
        ];
        for (body, failure) in cases {
            assert_eq!(
                judge(&reply(body), &expect(), NOW),
                Answer::Failed(failure),
                "{body}"
            );
        }
        let mut long = reply(&format!(
            r#"{{"active":true,"x":"{}"}}"#,
            "a".repeat(MAX_ANSWER_LEN)
        ));
        assert_eq!(judge(&long, &expect(), NOW), Answer::Failed(Malformed));
        long.body.truncate(10);
        assert_eq!(judge(&long, &expect(), NOW), Answer::Failed(Malformed));
    }

    #[test]
    fn the_status_and_the_media_type_come_first() {
        let mut r = reply(
            r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service"}"#,
        );
        for status in [201, 204, 301, 400, 401, 500, 503] {
            r.status = status;
            assert_eq!(
                judge(&r, &expect(), NOW),
                Answer::Failed(CheckFailure::Status),
                "{status}"
            );
        }
        r.status = 200;
        for content_type in [None, Some("text/plain"), Some("application/jwt")] {
            r.content_type = content_type.map(str::to_owned);
            assert_eq!(
                judge(&r, &expect(), NOW),
                Answer::Failed(CheckFailure::NotJson)
            );
        }
        r.content_type = Some("Application/JSON; charset=utf-8".to_owned());
        assert_eq!(judge(&r, &expect(), NOW), Answer::Active { exp: None });
    }

    #[test]
    fn the_request_body_is_form_encoded() {
        let body = request_body("a b+c/d=é", TokenTypeHint::RefreshToken, "h.p.s");
        assert_eq!(
            body.as_str(),
            "token=a+b%2Bc%2Fd%3D%C3%A9&token_type_hint=refresh_token\
             &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &client_assertion=h.p.s"
        );
        let body = request_body("t", TokenTypeHint::AccessToken, "x");
        assert!(body.contains("token_type_hint=access_token"));
    }

    #[test]
    fn nothing_personal_is_printed() {
        let expect_bound = expect()
            .with_sid("secret-sid")
            .unwrap()
            .with_jti("secret-jti")
            .unwrap();
        let text = format!("{expect_bound:?}");
        assert!(!text.contains("248289761001"), "{text}");
        assert!(!text.contains("secret-sid"), "{text}");
        assert!(!text.contains("secret-jti"), "{text}");
        let text = format!("{:?}", reply(r#"{"active":true,"username":"jane"}"#));
        assert!(!text.contains("jane"), "{text}");
    }

    #[test]
    fn an_expectation_is_bounded_and_printable() {
        assert!(Expectation::new("", "s", "c").is_err());
        assert!(Expectation::new("i", "s\n", "c").is_err());
        assert!(Expectation::new("i", "s", &"c".repeat(513)).is_err());
        assert!(Expectation::new("i", &"s".repeat(512), "c").is_ok());
        assert!(expect().with_sid("").is_err());
        assert!(expect().with_jti("j\n").is_err());
        assert!(expect().with_sid(&"s".repeat(513)).is_err());
        assert!(expect().with_jti(&"j".repeat(512)).is_ok());
    }

    #[test]
    fn sid_and_jti_correlation_is_enforced_when_configured() {
        let bound = expect()
            .with_sid("sid-1")
            .unwrap()
            .with_jti("jti-1")
            .unwrap();
        assert_eq!(bound.subject(), "248289761001");
        assert_eq!(bound.sid(), Some("sid-1"));
        assert_eq!(bound.jti(), Some("jti-1"));

        let missing_both = r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service"}"#;
        assert_eq!(
            judge(&reply(missing_both), &bound, NOW),
            Answer::Failed(CheckFailure::Disagrees)
        );
        let wrong_sid = r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service","sid":"sid-other","jti":"jti-1"}"#;
        assert_eq!(
            judge(&reply(wrong_sid), &bound, NOW),
            Answer::Failed(CheckFailure::Disagrees)
        );
        let wrong_jti = r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service","sid":"sid-1","jti":"jti-other"}"#;
        assert_eq!(
            judge(&reply(wrong_jti), &bound, NOW),
            Answer::Failed(CheckFailure::Disagrees)
        );
        let matched = r#"{"active":true,"sub":"248289761001","iss":"https://idp.example","client_id":"tatarus-token-service","sid":"sid-1","jti":"jti-1","exp":1800000010}"#;
        assert_eq!(
            judge(&reply(matched), &bound, NOW),
            Answer::Active {
                exp: Some(UnixMillis(1_800_000_010_000))
            }
        );
    }
}
