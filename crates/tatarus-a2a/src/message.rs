//! The message a client sends, and its parts, in both forms of the protocol.
//!
//! A message is what a client says to an agent. Three things in it need a
//! decision before anything else is done with the request:
//!
//! * Which task or context it joins (`taskId`, `contextId`,
//!   `referenceTaskIds`). A task ID that is not the caller's must open nothing
//!   (MED-113), and that includes IDs that are only named here.
//! * What it brings with it. Attachments travel as registered resource URIs
//!   (LIFE-184): a file whose bytes are inside the request is refused, and a
//!   file named by a URI that is not in the one canonical form of a resource
//!   URI cannot be a registered one and is refused too.
//! * Who is speaking. A client sends messages from the user. A message that
//!   says it is from the agent is not something a client says.
//!
//! The reader is strict in the way described in [`crate::members`]: exact
//! member names, no `null`, no empty strings, nothing left over.

use tatarus_canon::Value;
use tatarus_core::ResourceUri;

use crate::error::RequestError;
use crate::limits::{
    MAX_EXTENSION_BYTES, MAX_EXTENSIONS, MAX_FILENAME_BYTES, MAX_IDENTIFIER_BYTES,
    MAX_MEDIA_TYPE_BYTES, MAX_PARTS, MAX_REFERENCE_TASK_IDS,
};
use crate::members::Members;
use crate::operation::Form;

/// One part of a message, with what a policy needs to know about it.
///
/// The content of a text or data part is not kept here: it stays in the
/// request, which is forwarded as it is, and inspection reads it from there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Text, with its length in bytes.
    Text {
        /// The length of the text in bytes.
        bytes: usize,
    },
    /// Structured data.
    Data,
    /// A file, named by a registered resource URI.
    File {
        /// The URI of the file, in the one canonical form.
        uri: ResourceUri,
        /// The media type the client gave, when it gave one.
        media_type: Option<String>,
        /// The file name the client gave, when it gave one.
        name: Option<String>,
    },
}

/// The message of a send request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    message_id: String,
    task_id: Option<String>,
    context_id: Option<String>,
    reference_task_ids: Vec<String>,
    extensions: Vec<String>,
    parts: Vec<Part>,
}

impl Message {
    /// The client's identifier for this message.
    #[must_use]
    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    /// The task this message continues, when it continues one.
    #[must_use]
    pub fn task_id(&self) -> Option<&str> {
        self.task_id.as_deref()
    }

    /// The context this message joins, when it names one.
    #[must_use]
    pub fn context_id(&self) -> Option<&str> {
        self.context_id.as_deref()
    }

    /// The other tasks the message refers to.
    #[must_use]
    pub fn reference_task_ids(&self) -> &[String] {
        &self.reference_task_ids
    }

    /// The extensions the message uses.
    #[must_use]
    pub fn extensions(&self) -> &[String] {
        &self.extensions
    }

    /// The parts of the message, in order. There is at least one.
    #[must_use]
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// The same message with other identifiers in the places that have one
    /// already. A place that is empty stays empty: an identifier is replaced,
    /// never added.
    pub(crate) fn with_identifiers(
        &self,
        task: Option<&str>,
        context: Option<&str>,
        references: Option<&[String]>,
    ) -> Self {
        let mut message = self.clone();
        if let (Some(task), Some(slot)) = (task, message.task_id.as_mut()) {
            task.clone_into(slot);
        }
        if let (Some(context), Some(slot)) = (context, message.context_id.as_mut()) {
            context.clone_into(slot);
        }
        if let Some(references) = references
            && references.len() == message.reference_task_ids.len()
        {
            message.reference_task_ids = references.to_vec();
        }
        message
    }
}

/// Reads the `message` member of a send request.
pub(crate) fn read_message(mut m: Members, form: Form) -> Result<Message, RequestError> {
    if form == Form::Legacy {
        // `kind` is optional in 0.3 because the protocol library defaults it,
        // but when it is there it says what the object is.
        if let Some(kind) = m.text("kind", 16)?
            && kind != "message"
        {
            return Err(RequestError::BadMember("kind"));
        }
    }
    let message_id = m.required_identifier("messageId", MAX_IDENTIFIER_BYTES)?;
    let context_id = m.identifier("contextId", MAX_IDENTIFIER_BYTES)?;
    let task_id = m.identifier("taskId", MAX_IDENTIFIER_BYTES)?;
    let role = m.required_text("role", 16)?;
    let expected_role = match form {
        Form::Current => "ROLE_USER",
        Form::Legacy => "user",
    };
    if role != expected_role {
        return Err(RequestError::BadMember("role"));
    }
    let items = m
        .array("parts", MAX_PARTS)?
        .ok_or(RequestError::MissingMember("parts"))?;
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::Object(object) => parts.push(read_part(Members::new(object), form)?),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => return Err(RequestError::BadMember("parts")),
        }
    }
    m.free_object("metadata")?;
    let extensions = m.text_list("extensions", MAX_EXTENSIONS, MAX_EXTENSION_BYTES)?;
    let reference_task_ids = m.identifier_list(
        "referenceTaskIds",
        MAX_REFERENCE_TASK_IDS,
        MAX_IDENTIFIER_BYTES,
    )?;
    m.finish()?;
    Ok(Message {
        message_id,
        task_id,
        context_id,
        reference_task_ids,
        extensions,
        parts,
    })
}

fn read_part(m: Members, form: Form) -> Result<Part, RequestError> {
    match form {
        Form::Current => read_part_current(m),
        Form::Legacy => read_part_legacy(m),
    }
}

/// A 1.0 part has exactly one of `text`, `raw`, `url` and `data`, and may have
/// `metadata`, `filename` and `mediaType` besides.
fn read_part_current(mut m: Members) -> Result<Part, RequestError> {
    let text = m.take("text");
    let raw = m.take("raw");
    let url = m.take("url");
    let data = m.take("data");
    let media_type = read_media_type(&mut m, "mediaType")?;
    let name = m.text("filename", MAX_FILENAME_BYTES)?;
    m.free_object("metadata")?;
    m.finish()?;

    let present = [&text, &raw, &url, &data]
        .into_iter()
        .filter(|content| content.is_some())
        .count();
    if present != 1 {
        return Err(RequestError::BadMember("parts"));
    }
    if raw.is_some() {
        return Err(RequestError::InlineAttachment);
    }
    if let Some(value) = text {
        return Ok(Part::Text {
            bytes: text_bytes(&value, "text")?,
        });
    }
    if let Some(value) = url {
        return Ok(Part::File {
            uri: attachment_uri(&value, "url")?,
            media_type,
            name,
        });
    }
    // The only content left is `data`, which may be any JSON value.
    Ok(Part::Data)
}

/// A 0.3 part names its kind, and the kind decides the one member it has.
fn read_part_legacy(mut m: Members) -> Result<Part, RequestError> {
    let kind = m.required_text("kind", 16)?;
    m.free_object("metadata")?;
    match kind.as_str() {
        "text" => {
            let value = m.take("text").ok_or(RequestError::MissingMember("text"))?;
            m.finish()?;
            Ok(Part::Text {
                bytes: text_bytes(&value, "text")?,
            })
        }
        "data" => {
            match m.take("data") {
                Some(Value::Object(_)) => {}
                Some(
                    Value::Null
                    | Value::Bool(_)
                    | Value::Number(_)
                    | Value::String(_)
                    | Value::Array(_),
                ) => return Err(RequestError::BadMember("data")),
                None => return Err(RequestError::MissingMember("data")),
            }
            m.finish()?;
            Ok(Part::Data)
        }
        "file" => {
            let file = m.required_object("file")?;
            m.finish()?;
            read_file_legacy(file)
        }
        _ => Err(RequestError::BadMember("kind")),
    }
}

/// A 0.3 file is `bytes` or `uri`, never both and never neither.
fn read_file_legacy(mut f: Members) -> Result<Part, RequestError> {
    let bytes = f.take("bytes");
    let uri = f.take("uri");
    let media_type = read_media_type(&mut f, "mimeType")?;
    let name = f.text("name", MAX_FILENAME_BYTES)?;
    f.finish()?;
    match (bytes, uri) {
        (None, Some(value)) => Ok(Part::File {
            uri: attachment_uri(&value, "uri")?,
            media_type,
            name,
        }),
        (Some(_), None) => Err(RequestError::InlineAttachment),
        // Both: the protocol library reads one of them and the gateway must
        // not have read the other. Neither: not a file.
        (Some(_), Some(_)) | (None, None) => Err(RequestError::BadMember("file")),
    }
}

fn text_bytes(value: &Value, name: &'static str) -> Result<usize, RequestError> {
    match value {
        Value::String(text) => Ok(text.len()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Err(RequestError::BadMember(name))
        }
    }
}

fn attachment_uri(value: &Value, name: &'static str) -> Result<ResourceUri, RequestError> {
    match value {
        Value::String(text) => ResourceUri::parse(text).map_err(|_| RequestError::BadAttachmentUri),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Err(RequestError::BadMember(name))
        }
    }
}

fn read_media_type(m: &mut Members, name: &'static str) -> Result<Option<String>, RequestError> {
    match m.text(name, MAX_MEDIA_TYPE_BYTES)? {
        None => Ok(None),
        Some(text) if is_media_type(&text) => Ok(Some(text)),
        Some(_) => Err(RequestError::BadMember(name)),
    }
}

/// Whether `text` begins with `type/subtype` in the characters RFC 6838 allows
/// for a name, and has nothing but visible characters after that.
///
/// Parameters (`; charset=utf-8`) are allowed and are not read: they do not
/// decide which payload type a card declares.
pub(crate) fn is_media_type(text: &str) -> bool {
    let essence = text
        .split_once(';')
        .map_or(text, |(essence, _)| essence)
        .trim_end();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    let token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    token(kind) && token(subtype) && text.bytes().all(|b| (0x20..0x7f).contains(&b))
}

#[cfg(test)]
mod tests {
    use tatarus_canon::{Limits, parse};

    use super::*;

    fn members(json: &str) -> Members {
        match parse(json.as_bytes(), &Limits::DEFAULT) {
            Ok(Value::Object(object)) => Members::new(object),
            other => panic!("not an object: {other:?}"),
        }
    }

    fn current(json: &str) -> Result<Message, RequestError> {
        read_message(members(json), Form::Current)
    }

    fn legacy(json: &str) -> Result<Message, RequestError> {
        read_message(members(json), Form::Legacy)
    }

    #[test]
    fn a_text_message_in_each_form() {
        let m =
            current(r#"{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}"#).unwrap();
        assert_eq!(m.message_id(), "m1");
        assert_eq!(m.parts(), [Part::Text { bytes: 5 }]);
        assert_eq!(m.task_id(), None);
        let m = legacy(
            r#"{"kind":"message","messageId":"m1","role":"user","parts":[{"kind":"text","text":"hello"}]}"#,
        )
        .unwrap();
        assert_eq!(m.parts(), [Part::Text { bytes: 5 }]);
    }

    #[test]
    fn the_task_context_and_references_are_read_by_their_camel_case_names() {
        let m = current(
            r#"{"messageId":"m1","role":"ROLE_USER","taskId":"t1","contextId":"c1",
                "referenceTaskIds":["t2","t3"],"extensions":["https://example.com/x"],
                "parts":[{"text":""}]}"#,
        )
        .unwrap();
        assert_eq!(m.task_id(), Some("t1"));
        assert_eq!(m.context_id(), Some("c1"));
        assert_eq!(m.reference_task_ids(), ["t2", "t3"]);
        assert_eq!(m.extensions(), ["https://example.com/x"]);
        assert_eq!(m.parts(), [Part::Text { bytes: 0 }]);
    }

    #[test]
    fn the_protobuf_names_are_not_aliases() {
        for member in ["task_id", "context_id", "message_id", "reference_task_ids"] {
            let json = format!(
                r#"{{"messageId":"m1","role":"ROLE_USER","parts":[{{"text":"x"}}],"{member}":"t1"}}"#
            );
            assert_eq!(
                current(&json),
                Err(RequestError::UnexpectedMember),
                "{member}"
            );
        }
        // `message_id` alone does not stand in for `messageId`.
        assert_eq!(
            current(r#"{"message_id":"m1","role":"ROLE_USER","parts":[{"text":"x"}]}"#),
            Err(RequestError::MissingMember("messageId"))
        );
        // Nor does it in 0.3, where the protocol library would accept it.
        assert_eq!(
            legacy(r#"{"message_id":"m1","role":"user","parts":[{"kind":"text","text":"x"}]}"#),
            Err(RequestError::MissingMember("messageId"))
        );
        // Both spellings at once are two members, and the second is left over.
        assert_eq!(
            current(
                r#"{"messageId":"m1","role":"ROLE_USER","taskId":"mine","task_id":"victim","parts":[{"text":"x"}]}"#
            ),
            Err(RequestError::UnexpectedMember)
        );
    }

    #[test]
    fn only_the_user_speaks_and_only_in_the_spelling_of_the_form() {
        for role in [
            "ROLE_AGENT",
            "ROLE_UNSPECIFIED",
            "user",
            "USER",
            "ROLE_user",
            "agent",
        ] {
            let json = format!(r#"{{"messageId":"m1","role":"{role}","parts":[{{"text":"x"}}]}}"#);
            assert_eq!(
                current(&json),
                Err(RequestError::BadMember("role")),
                "{role}"
            );
        }
        for role in ["agent", "ROLE_USER", "User", "USER", "1"] {
            let json = format!(
                r#"{{"messageId":"m1","role":"{role}","parts":[{{"kind":"text","text":"x"}}]}}"#
            );
            assert_eq!(
                legacy(&json),
                Err(RequestError::BadMember("role")),
                "{role}"
            );
        }
        // The numbers of the protobuf enum are not names.
        assert_eq!(
            current(r#"{"messageId":"m1","role":1,"parts":[{"text":"x"}]}"#),
            Err(RequestError::BadMember("role"))
        );
    }

    #[test]
    fn a_message_needs_its_id_role_and_at_least_one_part() {
        assert_eq!(
            current(r#"{"role":"ROLE_USER","parts":[{"text":"x"}]}"#),
            Err(RequestError::MissingMember("messageId"))
        );
        assert_eq!(
            current(r#"{"messageId":"m1","parts":[{"text":"x"}]}"#),
            Err(RequestError::MissingMember("role"))
        );
        assert_eq!(
            current(r#"{"messageId":"m1","role":"ROLE_USER"}"#),
            Err(RequestError::MissingMember("parts"))
        );
        assert_eq!(
            current(r#"{"messageId":"m1","role":"ROLE_USER","parts":[]}"#),
            Err(RequestError::BadMember("parts"))
        );
        assert_eq!(
            current(r#"{"messageId":"m1","role":"ROLE_USER","parts":null}"#),
            Err(RequestError::BadMember("parts"))
        );
        assert_eq!(
            current(r#"{"messageId":"m1","role":"ROLE_USER","parts":["x"]}"#),
            Err(RequestError::BadMember("parts"))
        );
    }

    #[test]
    fn one_content_member_a_part_and_no_more() {
        for json in [
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{}]}"#,
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","data":{}}]}"#,
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","url":"https://example.com/f"}]}"#,
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","raw":"AAAA"}]}"#,
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"url":"https://example.com/f","data":1}]}"#,
        ] {
            assert_eq!(
                current(json),
                Err(RequestError::BadMember("parts")),
                "{json}"
            );
        }
        // `data` may be any JSON value, including `null`.
        for data in ["1", "\"s\"", "null", "[1,2]", "{\"k\":1}", "false"] {
            let json =
                format!(r#"{{"messageId":"m","role":"ROLE_USER","parts":[{{"data":{data}}}]}}"#);
            assert_eq!(current(&json).unwrap().parts(), [Part::Data], "{data}");
        }
    }

    #[test]
    fn a_part_has_no_members_but_the_ones_the_protocol_gives_it() {
        for json in [
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","kind":"text"}]}"#,
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","media_type":"text/plain"}]}"#,
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","file_name":"x"}]}"#,
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","extra":1}]}"#,
        ] {
            assert_eq!(current(json), Err(RequestError::UnexpectedMember), "{json}");
        }
        let ok = current(
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","metadata":{"k":1},
               "filename":"a.txt","mediaType":"text/plain; charset=utf-8"}]}"#,
        );
        assert!(ok.is_ok(), "{ok:?}");
    }

    #[test]
    fn a_file_travels_as_a_resource_uri_and_never_inline_in_the_current_form() {
        let m = current(
            r#"{"messageId":"m","role":"ROLE_USER","parts":[{"url":"https://files.example.com/a/b",
               "filename":"b.pdf","mediaType":"application/pdf"}]}"#,
        )
        .unwrap();
        match m.parts() {
            [
                Part::File {
                    uri,
                    media_type,
                    name,
                },
            ] => {
                assert_eq!(uri.as_str(), "https://files.example.com/a/b");
                assert_eq!(media_type.as_deref(), Some("application/pdf"));
                assert_eq!(name.as_deref(), Some("b.pdf"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            current(r#"{"messageId":"m","role":"ROLE_USER","parts":[{"raw":"AAAA"}]}"#),
            Err(RequestError::InlineAttachment)
        );
        // Whatever the value of `raw` is, it is inline.
        assert_eq!(
            current(r#"{"messageId":"m","role":"ROLE_USER","parts":[{"raw":5}]}"#),
            Err(RequestError::InlineAttachment)
        );
        for url in [
            "http://files.example.com/a",
            "https://files.example.com/a?x=1",
            "https://files.example.com/a#f",
            "https://FILES.example.com/a",
            "https://files.example.com/a/",
            "https://files.example.com/../a",
            "https://127.0.0.1/a",
            "https://0x7f.1/a",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/plain;base64,AAAA",
            "//files.example.com/a",
            "files.example.com/a",
        ] {
            let json =
                format!(r#"{{"messageId":"m","role":"ROLE_USER","parts":[{{"url":"{url}"}}]}}"#);
            assert_eq!(current(&json), Err(RequestError::BadAttachmentUri), "{url}");
        }
        assert_eq!(
            current(r#"{"messageId":"m","role":"ROLE_USER","parts":[{"url":5}]}"#),
            Err(RequestError::BadMember("url"))
        );
    }

    #[test]
    fn a_file_in_the_legacy_form_is_bytes_or_uri_and_only_uri_is_accepted() {
        let m = legacy(
            r#"{"messageId":"m","role":"user","parts":[{"kind":"file","file":{"uri":"https://files.example.com/a",
               "mimeType":"text/plain","name":"a.txt"}}]}"#,
        )
        .unwrap();
        assert!(matches!(m.parts(), [Part::File { .. }]));
        assert_eq!(
            legacy(
                r#"{"messageId":"m","role":"user","parts":[{"kind":"file","file":{"bytes":"AAAA"}}]}"#
            ),
            Err(RequestError::InlineAttachment)
        );
        // Both: a protocol library reads one of them. Neither: not a file.
        assert_eq!(
            legacy(
                r#"{"messageId":"m","role":"user","parts":[{"kind":"file","file":{"bytes":"AAAA","uri":"https://files.example.com/a"}}]}"#
            ),
            Err(RequestError::BadMember("file"))
        );
        assert_eq!(
            legacy(r#"{"messageId":"m","role":"user","parts":[{"kind":"file","file":{}}]}"#),
            Err(RequestError::BadMember("file"))
        );
        assert_eq!(
            legacy(
                r#"{"messageId":"m","role":"user","parts":[{"kind":"file","file":{"uri":"http://files.example.com/a"}}]}"#
            ),
            Err(RequestError::BadAttachmentUri)
        );
        // `mime_type` is the protobuf-style alias a protocol library accepts.
        assert_eq!(
            legacy(
                r#"{"messageId":"m","role":"user","parts":[{"kind":"file","file":{"uri":"https://files.example.com/a","mime_type":"text/plain"}}]}"#
            ),
            Err(RequestError::UnexpectedMember)
        );
    }

    #[test]
    fn a_legacy_part_names_its_kind_and_carries_what_the_kind_says() {
        let ok = legacy(
            r#"{"messageId":"m","role":"user","parts":[{"kind":"text","text":"a"},{"kind":"data","data":{"k":1}}]}"#,
        )
        .unwrap();
        assert_eq!(ok.parts(), [Part::Text { bytes: 1 }, Part::Data]);
        for (json, expected) in [
            (r#"{"text":"a"}"#, RequestError::MissingMember("kind")),
            (r#"{"kind":"text"}"#, RequestError::MissingMember("text")),
            (
                r#"{"kind":"text","text":1}"#,
                RequestError::BadMember("text"),
            ),
            (
                r#"{"kind":"text","text":"a","data":{}}"#,
                RequestError::UnexpectedMember,
            ),
            (
                r#"{"kind":"data","data":[]}"#,
                RequestError::BadMember("data"),
            ),
            (
                r#"{"kind":"data","data":"x"}"#,
                RequestError::BadMember("data"),
            ),
            (r#"{"kind":"data"}"#, RequestError::MissingMember("data")),
            (
                r#"{"kind":"Text","text":"a"}"#,
                RequestError::BadMember("kind"),
            ),
            (
                r#"{"kind":"image","text":"a"}"#,
                RequestError::BadMember("kind"),
            ),
            (
                r#"{"kind":"file","file":"x"}"#,
                RequestError::BadMember("file"),
            ),
            (r#"{"kind":"file"}"#, RequestError::MissingMember("file")),
        ] {
            let message = format!(r#"{{"messageId":"m","role":"user","parts":[{json}]}}"#);
            assert_eq!(legacy(&message), Err(expected), "{json}");
        }
    }

    #[test]
    fn the_legacy_kind_of_a_message_is_message_or_absent() {
        assert!(legacy(r#"{"kind":"message","messageId":"m","role":"user","parts":[{"kind":"text","text":"a"}]}"#).is_ok());
        assert!(
            legacy(r#"{"messageId":"m","role":"user","parts":[{"kind":"text","text":"a"}]}"#)
                .is_ok()
        );
        assert_eq!(
            legacy(
                r#"{"kind":"task","messageId":"m","role":"user","parts":[{"kind":"text","text":"a"}]}"#
            ),
            Err(RequestError::BadMember("kind"))
        );
        // The current form has no `kind`.
        assert_eq!(
            current(
                r#"{"kind":"message","messageId":"m","role":"ROLE_USER","parts":[{"text":"a"}]}"#
            ),
            Err(RequestError::UnexpectedMember)
        );
    }

    #[test]
    fn identifiers_in_a_message_are_held_to_the_identifier_rules() {
        for (member, value) in [
            ("taskId", ""),
            ("taskId", "a b"),
            ("contextId", "a\\nb"),
            ("messageId", "a\\u0000"),
        ] {
            let json = if member == "messageId" {
                format!(r#"{{"messageId":"{value}","role":"ROLE_USER","parts":[{{"text":"x"}}]}}"#)
            } else {
                format!(
                    r#"{{"messageId":"m","{member}":"{value}","role":"ROLE_USER","parts":[{{"text":"x"}}]}}"#
                )
            };
            assert_eq!(
                current(&json),
                Err(RequestError::BadMember(member)),
                "{member} {value}"
            );
        }
        let long = "a".repeat(MAX_IDENTIFIER_BYTES + 1);
        let json = format!(
            r#"{{"messageId":"m","taskId":"{long}","role":"ROLE_USER","parts":[{{"text":"x"}}]}}"#
        );
        assert_eq!(current(&json), Err(RequestError::BadMember("taskId")));
        let edge = "a".repeat(MAX_IDENTIFIER_BYTES);
        let json = format!(
            r#"{{"messageId":"m","taskId":"{edge}","role":"ROLE_USER","parts":[{{"text":"x"}}]}}"#
        );
        assert!(current(&json).is_ok());
    }

    #[test]
    fn the_count_of_parts_references_and_extensions_is_bounded() {
        let parts = |n: usize| vec![r#"{"text":"x"}"#; n].join(",");
        let json = |n: usize| {
            format!(
                r#"{{"messageId":"m","role":"ROLE_USER","parts":[{}]}}"#,
                parts(n)
            )
        };
        assert!(current(&json(MAX_PARTS)).is_ok());
        assert_eq!(
            current(&json(MAX_PARTS + 1)),
            Err(RequestError::BadMember("parts"))
        );
        let refs = |n: usize| {
            (0..n)
                .map(|i| format!("\"t{i}\""))
                .collect::<Vec<_>>()
                .join(",")
        };
        let json = |n: usize| {
            format!(
                r#"{{"messageId":"m","role":"ROLE_USER","referenceTaskIds":[{}],"parts":[{{"text":"x"}}]}}"#,
                refs(n)
            )
        };
        assert!(current(&json(MAX_REFERENCE_TASK_IDS)).is_ok());
        assert_eq!(
            current(&json(MAX_REFERENCE_TASK_IDS + 1)),
            Err(RequestError::BadMember("referenceTaskIds"))
        );
    }

    #[test]
    fn media_types_are_a_type_a_slash_and_a_subtype() {
        for good in [
            "text/plain",
            "application/json",
            "application/vnd.api+json",
            "text/plain; charset=utf-8",
            "image/svg+xml",
            "application/x-www-form-urlencoded",
            "audio/L16;rate=44100",
        ] {
            assert!(is_media_type(good), "{good}");
        }
        for bad in [
            "",
            "text",
            "text/",
            "/plain",
            "text/plain/extra",
            "te xt/plain",
            "text/pl ain",
            "text/plain\n",
            "text/plain\u{0}",
            "text/\u{e9}",
            "*/*",
            "text/*",
            "; charset=utf-8",
        ] {
            assert!(!is_media_type(bad), "{bad:?}");
        }
    }
}
