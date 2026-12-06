//! Webhook registrations, as a client asks for them.
//!
//! A push-notification registration is a request for the agent to make an
//! outbound call to a URL the client chose, each time the task changes. That
//! is a server-side request forgery primitive handed to a client, and the
//! reason push notifications are off by default (MED-128) and why an enabled
//! one is accepted only for a URL the Registry knows (MED-129).
//!
//! This module reads a registration into one form, whichever protocol form it
//! was written in. It does not decide whether a registration may stand: the
//! URL is checked here only for being in the canonical form of a resource URI
//! (which is the form the Registry stores), and everything after that is for
//! the caller.
//!
//! The token and the credentials are secrets the client wants echoed to its
//! webhook. They are kept so that the request can be forwarded, and they are
//! never shown by `Debug`.

use std::fmt;

use tatarus_core::ResourceUri;

use crate::error::RequestError;
use crate::limits::{
    MAX_IDENTIFIER_BYTES, MAX_PUSH_CREDENTIALS_BYTES, MAX_PUSH_SCHEME_BYTES, MAX_PUSH_TOKEN_BYTES,
    MAX_PUSH_URL_BYTES,
};
use crate::members::Members;
use crate::operation::Form;

/// Most authentication schemes a 0.3 registration may list.
const MAX_SCHEMES: usize = 8;

/// A secret that the registration carries. `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// The secret itself, for forwarding.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// How the agent is to authenticate itself to the webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookAuthentication {
    schemes: Vec<String>,
    credentials: Option<Secret>,
}

impl WebhookAuthentication {
    /// The names of the schemes: one in the current form, one or more in 0.3.
    #[must_use]
    pub fn schemes(&self) -> &[String] {
        &self.schemes
    }

    /// The credentials, when there are any.
    #[must_use]
    pub const fn credentials(&self) -> Option<&Secret> {
        self.credentials.as_ref()
    }
}

/// A request that an agent call a URL when a task changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRegistration {
    url: ResourceUri,
    id: Option<String>,
    token: Option<Secret>,
    authentication: Option<WebhookAuthentication>,
}

impl PushRegistration {
    /// The webhook URL, in the one canonical form of a resource URI.
    #[must_use]
    pub const fn url(&self) -> &ResourceUri {
        &self.url
    }

    /// The identifier the client gave this registration, when it gave one.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// The token the agent is to send back to the webhook, when there is one.
    #[must_use]
    pub const fn token(&self) -> Option<&Secret> {
        self.token.as_ref()
    }

    /// How the agent is to authenticate itself to the webhook.
    #[must_use]
    pub const fn authentication(&self) -> Option<&WebhookAuthentication> {
        self.authentication.as_ref()
    }
}

/// What a registration may say about the task it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placement {
    /// The registration is the whole of the params of its request, and names
    /// its task: `taskId` in the current form, and `taskId` beside the
    /// registration in 0.3.
    Stand,
    /// The registration sits inside a send request's configuration, and
    /// belongs to the task that request starts or continues. It names neither
    /// a task nor a tenant: they would be a second opinion on what the
    /// message already says.
    Embedded,
}

/// The pieces of a registration that are about the request around it.
#[derive(Debug)]
pub(crate) struct Registration {
    pub(crate) registration: PushRegistration,
    pub(crate) tenant: Option<String>,
    pub(crate) task_id: Option<String>,
}

/// Reads a 1.0 registration: the message `TaskPushNotificationConfig`.
///
/// `tenant` is read here for [`Placement::Stand`] because the registration is
/// then the whole params object, and refused for [`Placement::Embedded`].
pub(crate) fn read_current(
    mut m: Members,
    placement: Placement,
) -> Result<Registration, RequestError> {
    let (tenant, task_id) = match placement {
        Placement::Stand => (
            m.identifier("tenant", MAX_IDENTIFIER_BYTES)?,
            Some(m.required_identifier("taskId", MAX_IDENTIFIER_BYTES)?),
        ),
        Placement::Embedded => (None, None),
    };
    let id = m.identifier("id", MAX_IDENTIFIER_BYTES)?;
    let url = read_url(&mut m)?;
    let token = read_token(&mut m)?;
    let authentication = match m.object("authentication")? {
        None => None,
        Some(mut a) => {
            let scheme = read_scheme(a.required_text("scheme", MAX_PUSH_SCHEME_BYTES)?)?;
            let credentials = read_credentials(&mut a)?;
            a.finish()?;
            Some(WebhookAuthentication {
                schemes: vec![scheme],
                credentials,
            })
        }
    };
    m.finish()?;
    Ok(Registration {
        registration: PushRegistration {
            url,
            id,
            token,
            authentication,
        },
        tenant,
        task_id,
    })
}

/// Reads a 0.3 `PushNotificationConfig`: the object of that name.
pub(crate) fn read_legacy(mut m: Members) -> Result<PushRegistration, RequestError> {
    let id = m.identifier("id", MAX_IDENTIFIER_BYTES)?;
    let url = read_url(&mut m)?;
    let token = read_token(&mut m)?;
    let authentication = match m.object("authentication")? {
        None => None,
        Some(mut a) => {
            let schemes = a
                .text_list("schemes", MAX_SCHEMES, MAX_PUSH_SCHEME_BYTES)?
                .into_iter()
                .map(read_scheme)
                .collect::<Result<Vec<_>, _>>()?;
            if schemes.is_empty() {
                return Err(RequestError::MissingMember("schemes"));
            }
            let credentials = read_credentials(&mut a)?;
            a.finish()?;
            Some(WebhookAuthentication {
                schemes,
                credentials,
            })
        }
    };
    m.finish()?;
    Ok(PushRegistration {
        url,
        id,
        token,
        authentication,
    })
}

/// Reads whichever of the two forms `form` says, for a registration inside a
/// send request's configuration.
pub(crate) fn read_embedded(m: Members, form: Form) -> Result<PushRegistration, RequestError> {
    match form {
        Form::Current => read_current(m, Placement::Embedded).map(|r| r.registration),
        Form::Legacy => read_legacy(m),
    }
}

fn read_url(m: &mut Members) -> Result<ResourceUri, RequestError> {
    let url = m.required_text("url", MAX_PUSH_URL_BYTES)?;
    ResourceUri::parse(&url).map_err(|_| RequestError::BadWebhookUrl)
}

/// Whether `text` can travel in an HTTP header value: printable ASCII only, so
/// no CR, LF, NUL, other control character or non-ASCII byte.
fn header_safe(text: &str) -> bool {
    text.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// A scheme is an RFC 7235 token: visible ASCII with no separator.
fn scheme_safe(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn checked(text: String, name: &'static str, ok: fn(&str) -> bool) -> Result<String, RequestError> {
    if ok(&text) {
        Ok(text)
    } else {
        Err(RequestError::BadMember(name))
    }
}

fn read_scheme(text: String) -> Result<String, RequestError> {
    checked(text, "scheme", scheme_safe)
}

fn read_token(m: &mut Members) -> Result<Option<Secret>, RequestError> {
    m.text("token", MAX_PUSH_TOKEN_BYTES)?
        .map(|t| checked(t, "token", header_safe).map(Secret))
        .transpose()
}

fn read_credentials(m: &mut Members) -> Result<Option<Secret>, RequestError> {
    m.text("credentials", MAX_PUSH_CREDENTIALS_BYTES)?
        .map(|t| checked(t, "credentials", header_safe).map(Secret))
        .transpose()
}

#[cfg(test)]
mod tests {
    use tatarus_canon::{Limits, Value, parse};

    use super::*;

    fn members(json: &str) -> Members {
        match parse(json.as_bytes(), &Limits::DEFAULT) {
            Ok(Value::Object(object)) => Members::new(object),
            other => panic!("not an object: {other:?}"),
        }
    }

    #[test]
    fn a_current_registration_that_stands_alone_names_its_task() {
        let r = read_current(
            members(
                r#"{"tenant":"acme","taskId":"t1","id":"c1","url":"https://hooks.example.com/a2a",
                    "token":"s3cret","authentication":{"scheme":"Bearer","credentials":"abc"}}"#,
            ),
            Placement::Stand,
        )
        .unwrap();
        assert_eq!(r.tenant.as_deref(), Some("acme"));
        assert_eq!(r.task_id.as_deref(), Some("t1"));
        assert_eq!(
            r.registration.url().as_str(),
            "https://hooks.example.com/a2a"
        );
        assert_eq!(r.registration.id(), Some("c1"));
        assert_eq!(r.registration.token().map(Secret::expose), Some("s3cret"));
        let auth = r.registration.authentication().unwrap();
        assert_eq!(auth.schemes(), ["Bearer"]);
        assert_eq!(auth.credentials().map(Secret::expose), Some("abc"));
    }

    #[test]
    fn an_embedded_registration_names_neither_task_nor_tenant() {
        let ok = read_embedded(
            members(r#"{"url":"https://hooks.example.com/a2a"}"#),
            Form::Current,
        );
        assert!(ok.is_ok(), "{ok:?}");
        for json in [
            r#"{"taskId":"t1","url":"https://hooks.example.com/a2a"}"#,
            r#"{"tenant":"acme","url":"https://hooks.example.com/a2a"}"#,
            r#"{"task_id":"t1","url":"https://hooks.example.com/a2a"}"#,
        ] {
            assert_eq!(
                read_embedded(members(json), Form::Current).unwrap_err(),
                RequestError::UnexpectedMember,
                "{json}"
            );
        }
    }

    #[test]
    fn a_registration_that_stands_alone_needs_its_task_and_its_url() {
        assert_eq!(
            read_current(
                members(r#"{"url":"https://hooks.example.com/a"}"#),
                Placement::Stand
            )
            .unwrap_err(),
            RequestError::MissingMember("taskId")
        );
        assert_eq!(
            read_current(members(r#"{"taskId":"t1"}"#), Placement::Stand).unwrap_err(),
            RequestError::MissingMember("url")
        );
    }

    #[test]
    fn the_webhook_url_must_be_a_canonical_resource_uri() {
        for url in [
            "http://hooks.example.com/a",
            "https://hooks.example.com/a?token=1",
            "https://hooks.example.com/a#x",
            "https://127.0.0.1/a",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/a",
            "https://2130706433/a",
            "https://0x7f000001/a",
            "https://hooks.example.com./a",
            "https://user:pass@hooks.example.com/a",
            "https://Hooks.Example.com/a",
            "ftp://hooks.example.com/a",
            "hooks.example.com/a",
        ] {
            let json = format!(r#"{{"taskId":"t1","url":"{url}"}}"#);
            assert_eq!(
                read_current(members(&json), Placement::Stand).unwrap_err(),
                RequestError::BadWebhookUrl,
                "{url}"
            );
        }
    }

    #[test]
    fn a_name_that_resolves_to_an_internal_address_is_not_stopped_here() {
        // A resource URI is a canonical spelling, not a judgement about where
        // the name leads. Whether a webhook may be called is for the Registry
        // to say (MED-129), and where the call may go is for the egress guard,
        // which checks the addresses the name resolves to at connect time.
        for url in ["https://localhost/a", "https://internal.example.com/a"] {
            let json = format!(r#"{{"taskId":"t1","url":"{url}"}}"#);
            let read = read_current(members(&json), Placement::Stand).unwrap();
            assert_eq!(read.registration.url().as_str(), url);
        }
    }

    #[test]
    fn the_secrets_are_not_shown_by_debug() {
        let r = read_current(
            members(
                r#"{"taskId":"t1","url":"https://hooks.example.com/a","token":"tok-123",
                    "authentication":{"scheme":"Bearer","credentials":"cred-456"}}"#,
            ),
            Placement::Stand,
        )
        .unwrap();
        let shown = format!("{r:?}");
        assert!(!shown.contains("tok-123"), "{shown}");
        assert!(!shown.contains("cred-456"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn a_legacy_registration_lists_its_schemes() {
        let r = read_legacy(members(
            r#"{"id":"c1","url":"https://hooks.example.com/a","token":"t",
                "authentication":{"schemes":["Bearer","Basic"],"credentials":"x"}}"#,
        ))
        .unwrap();
        assert_eq!(r.id(), Some("c1"));
        assert_eq!(r.authentication().unwrap().schemes(), ["Bearer", "Basic"]);
        for json in [
            r#"{"url":"https://hooks.example.com/a","authentication":{"credentials":"x"}}"#,
            r#"{"url":"https://hooks.example.com/a","authentication":{"schemes":[]}}"#,
        ] {
            assert!(read_legacy(members(json)).is_err(), "{json}");
        }
        // The current form's `scheme` is not a 0.3 member.
        assert!(
            read_legacy(members(
                r#"{"url":"https://hooks.example.com/a","authentication":{"scheme":"Bearer","schemes":["Bearer"]}}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn nothing_else_is_a_member_of_a_registration() {
        assert_eq!(
            read_current(
                members(
                    r#"{"taskId":"t1","url":"https://hooks.example.com/a","headers":{"x":"y"}}"#
                ),
                Placement::Stand
            )
            .unwrap_err(),
            RequestError::UnexpectedMember
        );
        assert_eq!(
            read_current(
                members(
                    r#"{"taskId":"t1","url":"https://hooks.example.com/a","authentication":{"scheme":"Bearer","extra":1}}"#
                ),
                Placement::Stand
            )
            .unwrap_err(),
            RequestError::UnexpectedMember
        );
        assert_eq!(
            read_legacy(members(
                r#"{"url":"https://hooks.example.com/a","taskId":"t1"}"#
            ))
            .unwrap_err(),
            RequestError::UnexpectedMember
        );
    }

    #[test]
    fn the_token_and_credentials_are_bounded() {
        let long = "a".repeat(MAX_PUSH_TOKEN_BYTES + 1);
        let json =
            format!(r#"{{"taskId":"t1","url":"https://hooks.example.com/a","token":"{long}"}}"#);
        assert_eq!(
            read_current(members(&json), Placement::Stand).unwrap_err(),
            RequestError::BadMember("token")
        );
        let edge = "a".repeat(MAX_PUSH_TOKEN_BYTES);
        let json =
            format!(r#"{{"taskId":"t1","url":"https://hooks.example.com/a","token":"{edge}"}}"#);
        assert!(read_current(members(&json), Placement::Stand).is_ok());
    }
}
