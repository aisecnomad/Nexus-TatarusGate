//! What the Envoy messages mean, apart from how they are encoded.
//!
//! This module is the only place the Envoy v3 messages are read into the
//! types the rest of the crate works with, and the only place the answers
//! are written. Keeping it apart from the transport means each direction can
//! be tested against the golden vectors without a socket.
//!
//! # What is read
//!
//! A [`CheckRequest`] becomes an [`AuthzRequest`]: the request line, every
//! header (names lowercase, values text), the downstream certificate Envoy
//! forwarded, and the principal it names. A request that does not have the
//! parts every request Envoy mediates has, or that is not text, is refused
//! with [`Malformed`]. Nothing is guessed: a missing method is not `GET` and
//! a header that is not UTF-8 is not lossily converted, because the values
//! feed security decisions.
//!
//! # What is written
//!
//! Every answer is built here, so the properties that must hold for all of
//! them are stated once:
//!
//! - the processing status is always `CONTINUE`. `CONTINUE_AND_REPLACE` tells
//!   Envoy to send no further messages for the request or response, which
//!   would end the stream before Gate 8;
//! - a header that is set overwrites an existing one, so a duplicate the
//!   caller smuggled cannot sit beside the credential this server injects;
//! - a body that is released is a replacement and always comes with the
//!   header mutation that goes with it;
//! - a refusal is the [`Refusal`] JSON of ADR 0015 and nothing else. It has
//!   no free text, so no policy, path or credential can leak through it.

use std::fmt;

use tatarus_core::Refusal;
use tatarus_envoy::{EnvoyImmediateResponse, HeaderMutation};
use zeroize::{Zeroize, Zeroizing};

use crate::claims::ClaimId;
use crate::proto::{
    BodyMutation, BodyResponse, CheckRequest, CheckResponse, CommonResponse, DeniedHttpResponse,
    HeaderAppendAction, HeaderMap, HeaderMutation as WireHeaderMutation, HeaderValue,
    HeaderValueOption, HeadersResponse, HttpStatus, ImmediateResponse, OkHttpResponse,
    ProcessingResponse, RpcStatus, Struct, body_mutation, check_response, processing_response,
};

/// The most headers a request may have. Envoy's own default is 100.
pub const MAX_HEADERS: usize = 512;

/// The longest certificate, once decoded, that is accepted. A leaf
/// certificate is a few kilobytes.
pub const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

/// Why a message is not one this server will act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// There is no HTTP request in the attributes.
    #[error("the check request has no HTTP request")]
    NoRequest,
    /// The method or the path is empty.
    #[error("the check request has no method or no path")]
    NoRequestLine,
    /// The request has more headers than [`MAX_HEADERS`].
    #[error("the request has too many headers")]
    TooManyHeaders,
    /// A header has no name.
    #[error("a header has an empty name")]
    EmptyHeaderName,
    /// A header value is not UTF-8 text.
    #[error("a header value is not text")]
    NotText,
    /// The `:method` or `:path` header says something other than the
    /// method or path field.
    #[error("the pseudo-headers disagree with the request line")]
    Inconsistent,
    /// The forwarded certificate is not valid percent-encoded text, or is
    /// longer than [`MAX_CERTIFICATE_BYTES`].
    #[error("the forwarded certificate is not valid")]
    Certificate,
}

/// One header: a lowercase name and a value that is wiped when dropped.
///
/// The value of `authorization` is the caller's delegation token.
#[derive(Clone)]
struct Header {
    name: String,
    value: Zeroizing<String>,
}

/// The headers of a request or a response, in the order Envoy listed them.
///
/// Names are lowercase and values are text; both are checked when the list
/// is read, so nothing that holds one has to look again. Values are wiped
/// when the list is dropped. `Debug` shows the names only.
#[derive(Clone, Default)]
pub struct HeaderList(Vec<Header>);

impl fmt::Debug for HeaderList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.names()).finish()
    }
}

impl HeaderList {
    /// Reads Envoy's list of headers, moving the values out of `map`.
    ///
    /// # Errors
    /// [`Malformed::TooManyHeaders`] past [`MAX_HEADERS`],
    /// [`Malformed::EmptyHeaderName`] and [`Malformed::NotText`].
    pub fn from_map(map: &mut HeaderMap) -> Result<Self, Malformed> {
        if map.headers.len() > MAX_HEADERS {
            return Err(Malformed::TooManyHeaders);
        }
        let mut list = Vec::with_capacity(map.headers.len());
        for entry in &mut map.headers {
            let name = std::mem::take(&mut entry.key);
            list.push(header(&name, take_text(entry)?)?);
        }
        Ok(Self(list))
    }

    /// The value of the first header called `name`, which is lowercase.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|header| header.name == name)
            .map(|header| header.value.as_str())
    }

    /// Every header, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|header| (header.name.as_str(), header.value.as_str()))
    }

    /// The name of every header, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|header| header.name.as_str())
    }

    /// How many headers there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn push(&mut self, name: &str, value: String) -> Result<(), Malformed> {
        self.0.push(header(name, value)?);
        Ok(())
    }
}

/// A request that `ext_authz` is asked about, in the form the rest of this
/// crate uses.
///
/// `Debug` shows the method and the names of the headers, never a value, the
/// path or the certificate: the values can be credentials.
pub struct AuthzRequest {
    method: String,
    path: Zeroizing<String>,
    host: String,
    scheme: String,
    headers: HeaderList,
    principal: Option<String>,
    certificate: Option<Zeroizing<String>>,
}

impl fmt::Debug for AuthzRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthzRequest")
            .field("method", &self.method)
            .field("host", &self.host)
            .field("headers", &self.headers)
            .field("has_certificate", &self.certificate.is_some())
            .finish_non_exhaustive()
    }
}

impl AuthzRequest {
    /// Reads a check request.
    ///
    /// Takes the message by value. The header values move into wiping
    /// storage, and whatever is left in the decoded message, on success or on
    /// refusal, is wiped before it is dropped, so the decoded message leaves
    /// no second copy of a credential behind. (The bytes it was decoded from
    /// belong to the HTTP/2 layer and are not wiped: see the crate
    /// documentation.)
    ///
    /// # Errors
    /// [`Malformed`] when the request lacks what every mediated request has,
    /// has more headers than [`MAX_HEADERS`], or is not text.
    pub fn from_wire(mut request: CheckRequest) -> Result<Self, Malformed> {
        let result = Self::read(&mut request);
        wipe_check_request(&mut request);
        result
    }

    fn read(request: &mut CheckRequest) -> Result<Self, Malformed> {
        let attributes = request.attributes.as_mut().ok_or(Malformed::NoRequest)?;
        let http = attributes
            .request
            .as_mut()
            .and_then(|request| request.http.as_mut())
            .ok_or(Malformed::NoRequest)?;
        if http.method.is_empty() || http.path.is_empty() {
            return Err(Malformed::NoRequestLine);
        }
        let in_map = http.header_map.as_ref().map_or(0, |map| map.headers.len());
        if http.headers.len().max(in_map) > MAX_HEADERS {
            return Err(Malformed::TooManyHeaders);
        }

        // `header_map` keeps repeated headers apart, which the joined values
        // of `headers` do not. Take it when Envoy sent it.
        let mut headers = match http
            .header_map
            .as_mut()
            .filter(|map| !map.headers.is_empty())
        {
            Some(map) => HeaderList::from_map(map)?,
            None => {
                let mut list = HeaderList::default();
                for (name, value) in std::mem::take(&mut http.headers) {
                    list.push(&name, value)?;
                }
                list
            }
        };

        // The request line is always known, and the stripping rules want the
        // pseudo-headers in the list of names. A pseudo-header that is there
        // must agree with the field it repeats.
        for (name, value) in [(":method", &http.method), (":path", &http.path)] {
            match headers.get(name) {
                Some(found) if found != value => return Err(Malformed::Inconsistent),
                Some(_) => {}
                None => headers.push(name, value.clone())?,
            }
        }

        let method = std::mem::take(&mut http.method);
        let path = Zeroizing::new(std::mem::take(&mut http.path));
        let host = std::mem::take(&mut http.host);
        let scheme = std::mem::take(&mut http.scheme);
        let (principal, certificate) = match attributes.source.as_mut() {
            Some(peer) => {
                let certificate = if peer.certificate.is_empty() {
                    None
                } else {
                    Some(Zeroizing::new(
                        percent_decode(&peer.certificate).ok_or(Malformed::Certificate)?,
                    ))
                };
                let principal = std::mem::take(&mut peer.principal);
                ((!principal.is_empty()).then_some(principal), certificate)
            }
            None => (None, None),
        };
        Ok(Self {
            method,
            path,
            host,
            scheme,
            headers,
            principal,
            certificate,
        })
    }

    /// The HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The request target: the path and the query string.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The host Envoy routed on.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The scheme of the request.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The request's headers. The pseudo-headers `:method` and `:path` are
    /// always among them.
    #[must_use]
    pub const fn headers(&self) -> &HeaderList {
        &self.headers
    }

    /// Envoy's `x-request-id` for the request, when it has one.
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.headers.get("x-request-id")
    }

    /// The identity Envoy read from the downstream certificate: its URI SAN,
    /// which for a workload is its SPIFFE ID.
    ///
    /// This is Envoy's statement about its own caller. It is as trustworthy
    /// as the Envoy that made it, which is why this server answers only
    /// Envoys on its allowlist.
    #[must_use]
    pub fn source_principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }

    /// The downstream leaf certificate as PEM, when the filter forwards it
    /// (`include_peer_certificate`).
    #[must_use]
    pub fn peer_certificate_pem(&self) -> Option<&str> {
        self.certificate.as_ref().map(|pem| pem.as_str())
    }
}

/// A header with a lowercase name and a text value.
fn header(name: &str, value: String) -> Result<Header, Malformed> {
    if name.is_empty() {
        return Err(Malformed::EmptyHeaderName);
    }
    Ok(Header {
        name: name.to_ascii_lowercase(),
        value: Zeroizing::new(value),
    })
}

/// The value of a header entry as text, moved out of the entry. A value
/// that is not UTF-8 is wiped and refused.
fn take_text(entry: &mut HeaderValue) -> Result<String, Malformed> {
    // Envoy fills in one of the two and reads `raw_value` first.
    if entry.raw_value.is_empty() {
        return Ok(std::mem::take(&mut entry.value));
    }
    entry.value.zeroize();
    String::from_utf8(std::mem::take(&mut entry.raw_value)).map_err(|error| {
        let mut bytes = error.into_bytes();
        bytes.zeroize();
        Malformed::NotText
    })
}

/// Wipes what is left of a decoded check request: every header value, the
/// body and the certificate.
fn wipe_check_request(request: &mut CheckRequest) {
    let Some(attributes) = request.attributes.as_mut() else {
        return;
    };
    if let Some(peer) = attributes.source.as_mut() {
        peer.certificate.zeroize();
    }
    if let Some(http) = attributes
        .request
        .as_mut()
        .and_then(|request| request.http.as_mut())
    {
        for value in http.headers.values_mut() {
            value.zeroize();
        }
        if let Some(map) = http.header_map.as_mut() {
            for entry in &mut map.headers {
                entry.value.zeroize();
                entry.raw_value.zeroize();
            }
        }
        http.path.zeroize();
        http.body.zeroize();
        http.raw_body.zeroize();
    }
}

/// Decodes `%XX` escapes. Anything that is not a well-formed escape, any
/// result that is not UTF-8 and any result longer than
/// [`MAX_CERTIFICATE_BYTES`] is refused.
///
/// `+` is not a space here: Envoy encodes a space as `%20` and a plus as
/// `%2B`, and decoding `+` would change a certificate's base64.
fn percent_decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len().min(MAX_CERTIFICATE_BYTES));
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if out.len() >= MAX_CERTIFICATE_BYTES {
            return None;
        }
        if byte == b'%' {
            let high = hex_value(bytes.next()?)?;
            let low = hex_value(bytes.next()?)?;
            out.push((high << 4) | low);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).ok()
}

fn hex_value(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

// ---- Check answers --------------------------------------------------------

/// The key of the claim in the `ext_authz` filter's dynamic metadata.
pub const CLAIM_KEY: &str = "tatarus.claim";

/// The answer that admits a request.
///
/// `remove_headers` are removed from the request that goes upstream, and the
/// claim goes in the dynamic metadata Envoy forwards to the `ext_proc`
/// filter.
#[must_use]
pub fn check_allow(remove_headers: &[String], claim: ClaimId, claim_key: &str) -> CheckResponse {
    CheckResponse {
        status: Some(RpcStatus {
            code: 0,
            message: String::new(),
        }),
        http_response: Some(check_response::HttpResponse::OkResponse(OkHttpResponse {
            headers: Vec::new(),
            headers_to_remove: remove_headers
                .iter()
                // A pseudo-header is not removed: Envoy rejects the attempt
                // and the stripping rules never name one.
                .filter(|name| !name.starts_with(':'))
                .cloned()
                .collect(),
        })),
        dynamic_metadata: Some(Struct::with_string(claim_key, &claim.to_text())),
    }
}

/// The gRPC status code a refusal's HTTP status corresponds to. Envoy reads
/// only whether it is `OK`; the value is for the access log.
const fn rpc_code(http_status: u16) -> i32 {
    match http_status {
        400 | 413 => 3,
        401 => 16,
        429 => 8,
        500..=599 => 14,
        _ => 7,
    }
}

/// The answer that refuses a request: the refusal's HTTP status, its body
/// and, when it is retryable, `Retry-After`.
#[must_use]
pub fn check_deny(response: &EnvoyImmediateResponse) -> CheckResponse {
    CheckResponse {
        status: Some(RpcStatus {
            code: rpc_code(response.http_status),
            message: String::new(),
        }),
        http_response: Some(check_response::HttpResponse::DeniedResponse(
            DeniedHttpResponse {
                status: Some(HttpStatus {
                    code: i32::from(response.http_status),
                }),
                headers: refusal_headers(response)
                    .iter()
                    .map(|(name, value)| set_text_header(name, value))
                    .collect(),
                // The body is JSON, hence UTF-8; `refusal_body` never
                // produces anything else, and the fallback is the empty body.
                body: String::from_utf8(refusal_body(&response.refusal)).unwrap_or_default(),
            },
        )),
        dynamic_metadata: None,
    }
}

/// The status and body Envoy will make a refusal's local reply from, or `None` for an answer
/// that is not a refusal.
///
/// The echo token commits to exactly these (see the `echo` module), so it is read back
/// from the answer that is sent and not rebuilt from the refusal it was made from.
#[must_use]
pub fn denial(answer: &CheckResponse) -> Option<(u16, &[u8])> {
    let Some(check_response::HttpResponse::DeniedResponse(denied)) = &answer.http_response else {
        return None;
    };
    let status = u16::try_from(denied.status.as_ref()?.code).ok()?;
    Some((status, denied.body.as_bytes()))
}

/// `answer` with `token` in the dynamic metadata Envoy forwards to `ext_proc`.
///
/// Envoy runs a refusal's local reply through `ext_proc`, and the token is how the server
/// recognises that stream as its own refusal coming back (see the `echo` module).
#[must_use]
pub fn with_echo(mut answer: CheckResponse, claim_key: &str, token: &str) -> CheckResponse {
    answer.dynamic_metadata = Some(Struct::with_string(claim_key, token));
    answer
}

/// The refusal as ADR 0015 puts it on the wire.
fn refusal_body(refusal: &Refusal) -> Vec<u8> {
    // A `Refusal` is plain data and always serializes; the empty body is the
    // answer to the impossible case, and the status still says what happened.
    serde_json::to_vec(refusal).unwrap_or_default()
}

/// The headers of a refusal, as name and text. Every value is ASCII.
fn refusal_headers(response: &EnvoyImmediateResponse) -> Vec<(&'static str, String)> {
    let mut headers = vec![("content-type", "application/json".to_owned())];
    if let Some(secs) = response.retry_after_secs {
        headers.push(("retry-after", secs.to_string()));
    }
    headers
}

/// A header that replaces any header of that name, its value in `raw_value`. This is the form
/// `ext_proc` reads.
fn set_header(name: &str, value: &[u8]) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(HeaderValue {
            key: name.to_owned(),
            value: String::new(),
            raw_value: value.to_vec(),
        }),
        append_action: HeaderAppendAction::OverwriteIfExistsOrAdd as i32,
        keep_empty_value: false,
    }
}

/// A header that replaces any header of that name, its value in `value`. This is the only form
/// `ext_authz` reads: it ignores `raw_value`, and a header given that way is set empty
/// (observed with Envoy 1.40.2 by `path/tests/wire/envoy_live.rs`).
fn set_text_header(name: &str, value: &str) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(HeaderValue {
            key: name.to_owned(),
            value: value.to_owned(),
            raw_value: Vec::new(),
        }),
        append_action: HeaderAppendAction::OverwriteIfExistsOrAdd as i32,
        keep_empty_value: false,
    }
}

// ---- Processing answers ---------------------------------------------------

fn common(
    header_mutation: Option<WireHeaderMutation>,
    body: Option<Vec<u8>>,
) -> Option<CommonResponse> {
    Some(CommonResponse {
        // Always `CONTINUE` (0): see the module documentation.
        status: 0,
        header_mutation,
        body_mutation: body.map(|body| BodyMutation {
            mutation: Some(body_mutation::Mutation::Body(body)),
        }),
        clear_route_cache: false,
    })
}

/// The answer to the request headers that changes nothing: Envoy goes on to
/// buffer the body and send it.
#[must_use]
pub fn continue_request_headers() -> ProcessingResponse {
    ProcessingResponse {
        response: Some(processing_response::Response::RequestHeaders(
            HeadersResponse {
                response: common(None, None),
            },
        )),
    }
}

/// The answer to the response headers that changes nothing. Envoy holds the
/// headers until the body has been ruled on.
#[must_use]
pub fn continue_response_headers() -> ProcessingResponse {
    ProcessingResponse {
        response: Some(processing_response::Response::ResponseHeaders(
            HeadersResponse {
                response: common(None, None),
            },
        )),
    }
}

/// The answer to a response body that changes nothing. Only the refusals this server made
/// itself are passed on this way: see the `echo` module.
#[must_use]
pub fn continue_response_body() -> ProcessingResponse {
    ProcessingResponse {
        response: Some(processing_response::Response::ResponseBody(BodyResponse {
            response: common(None, None),
        })),
    }
}

/// The answer that releases the request: the Engine-authorised body as the
/// replacement, and the header mutation that goes with it.
///
/// Both parts are required together. A reply with only the header mutation
/// would let Envoy forward the caller's own body.
#[must_use]
pub fn release_request_body(body: Vec<u8>, mutation: &HeaderMutation) -> ProcessingResponse {
    ProcessingResponse {
        response: Some(processing_response::Response::RequestBody(BodyResponse {
            response: common(Some(wire_mutation(mutation)), Some(body)),
        })),
    }
}

/// The answer that releases a request that has no body: the header mutation
/// alone.
///
/// A request whose headers end the stream has no body message to answer, and
/// a body replacement is honoured only in reply to one, so a body cannot be
/// put on such a request. The driver releases one only when the body the
/// Engine authorised is empty too.
#[must_use]
pub fn release_request_headers(mutation: &HeaderMutation) -> ProcessingResponse {
    ProcessingResponse {
        response: Some(processing_response::Response::RequestHeaders(
            HeadersResponse {
                response: common(Some(wire_mutation(mutation)), None),
            },
        )),
    }
}

/// The answer that delivers the response Gate 8 released, in place of the
/// backend's own body, with the framing headers that match it.
#[must_use]
pub fn deliver_response_body(body: Vec<u8>) -> ProcessingResponse {
    let length = body.len().to_string();
    let mutation = WireHeaderMutation {
        set_headers: vec![set_header("content-length", length.as_bytes())],
        remove_headers: vec!["transfer-encoding".to_owned()],
    };
    ProcessingResponse {
        response: Some(processing_response::Response::ResponseBody(BodyResponse {
            response: common(Some(mutation), Some(body)),
        })),
    }
}

/// The answer that ends the exchange with a refusal of this server's own.
#[must_use]
pub fn immediate(response: &EnvoyImmediateResponse) -> ProcessingResponse {
    ProcessingResponse {
        response: Some(processing_response::Response::ImmediateResponse(
            ImmediateResponse {
                status: Some(HttpStatus {
                    code: i32::from(response.http_status),
                }),
                headers: Some(WireHeaderMutation {
                    set_headers: refusal_headers(response)
                        .iter()
                        .map(|(name, value)| set_header(name, value.as_bytes()))
                        .collect(),
                    remove_headers: Vec::new(),
                }),
                body: refusal_body(&response.refusal),
                // For Envoy's access log: the closed reason name, never free
                // text.
                details: response.refusal.reason.as_str().to_owned(),
            },
        )),
    }
}

/// A header mutation in Envoy's terms.
///
/// Every header that is set overwrites, and the values are copied into the
/// message because the wire needs them. [`wipe`] clears those copies once
/// the message is encoded.
fn wire_mutation(mutation: &HeaderMutation) -> WireHeaderMutation {
    WireHeaderMutation {
        set_headers: mutation
            .set_headers()
            .iter()
            .map(|(name, value)| set_header(name, value.as_bytes()))
            .collect(),
        remove_headers: mutation.remove_headers.clone(),
    }
}

/// Wipes the credential and body copies in a message that has been encoded.
pub fn wipe(response: &mut ProcessingResponse) {
    let wipe_common = |common: &mut Option<CommonResponse>| {
        if let Some(common) = common {
            if let Some(mutation) = &mut common.header_mutation {
                for option in &mut mutation.set_headers {
                    if let Some(header) = &mut option.header {
                        header.value.zeroize();
                        header.raw_value.zeroize();
                    }
                }
            }
            if let Some(BodyMutation {
                mutation: Some(body_mutation::Mutation::Body(body)),
            }) = &mut common.body_mutation
            {
                body.zeroize();
            }
        }
    };
    match &mut response.response {
        Some(
            processing_response::Response::RequestBody(BodyResponse { response })
            | processing_response::Response::ResponseBody(BodyResponse { response })
            | processing_response::Response::RequestHeaders(HeadersResponse { response })
            | processing_response::Response::ResponseHeaders(HeadersResponse { response }),
        ) => wipe_common(response),
        Some(processing_response::Response::ImmediateResponse(immediate)) => {
            immediate.body.zeroize();
        }
        Some(
            processing_response::Response::RequestTrailers(_)
            | processing_response::Response::ResponseTrailers(_),
        )
        | None => {}
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tatarus_core::{Reason, ResourceUri, Sha256Digest, Stage};
    use tatarus_envoy::ExchangedCredential;

    use super::*;
    use crate::proto::{AttributeContext, HeaderMap, HttpRequest, Peer, Request};

    const CERT_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAL8=\n-----END CERTIFICATE-----\n";
    const CERT_ENCODED: &str =
        "-----BEGIN%20CERTIFICATE-----%0AMIIBkTCB%2BwIJAL8%3D%0A-----END%20CERTIFICATE-----%0A";

    fn http(headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            id: "1".to_owned(),
            method: "POST".to_owned(),
            path: "/mcp?x=1".to_owned(),
            host: "api.example".to_owned(),
            scheme: "https".to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
            ..HttpRequest::default()
        }
    }

    fn check(http: HttpRequest) -> CheckRequest {
        CheckRequest {
            attributes: Some(AttributeContext {
                source: Some(Peer {
                    principal: "spiffe://corp.example/ns/agents/sa/planner".to_owned(),
                    certificate: CERT_ENCODED.to_owned(),
                }),
                request: Some(Request { http: Some(http) }),
                context_extensions: BTreeMap::new(),
            }),
        }
    }

    fn raw(name: &str, value: &[u8]) -> HeaderValue {
        HeaderValue {
            key: name.to_owned(),
            value: String::new(),
            raw_value: value.to_vec(),
        }
    }

    fn immediate_of(reason: Reason) -> EnvoyImmediateResponse {
        EnvoyImmediateResponse::from_refusal(Refusal::new(reason, Stage::Admit))
    }

    #[test]
    fn a_check_request_is_read_with_its_request_line_and_pseudo_headers() {
        let request = AuthzRequest::from_wire(check(http(&[
            ("authorization", "Bearer t0k3n"),
            ("x-request-id", "req-1"),
        ])))
        .unwrap();
        assert_eq!(request.method(), "POST");
        assert_eq!(request.path(), "/mcp?x=1");
        assert_eq!(request.host(), "api.example");
        assert_eq!(request.scheme(), "https");
        assert_eq!(request.headers().get("authorization"), Some("Bearer t0k3n"));
        assert_eq!(request.request_id(), Some("req-1"));
        assert_eq!(
            request.source_principal(),
            Some("spiffe://corp.example/ns/agents/sa/planner")
        );
        assert_eq!(request.peer_certificate_pem(), Some(CERT_PEM));
        // Envoy lists them, but the stripping rules need them whether or not
        // a filter configuration kept them out of the map.
        let names: Vec<&str> = request.headers().names().collect();
        assert!(
            names.contains(&":method") && names.contains(&":path"),
            "{names:?}"
        );
        assert_eq!(request.headers().get(":path"), Some("/mcp?x=1"));
        assert_eq!(request.headers().get(":method"), Some("POST"));
    }

    #[test]
    fn the_header_map_wins_and_keeps_repeated_headers_apart() {
        let mut http = http(&[("x-ignored", "from the joined map")]);
        http.header_map = Some(HeaderMap {
            headers: vec![
                raw("X-Forwarded-For", b"203.0.113.9"),
                raw("x-forwarded-for", b"198.51.100.2"),
                raw(":method", b"POST"),
                raw(":path", b"/mcp?x=1"),
            ],
        });
        let request = AuthzRequest::from_wire(check(http)).unwrap();
        let repeated: Vec<&str> = request
            .headers()
            .iter()
            .filter(|(name, _)| *name == "x-forwarded-for")
            .map(|(_, value)| value)
            .collect();
        assert_eq!(repeated, ["203.0.113.9", "198.51.100.2"]);
        // Names are folded to lowercase; the joined map was not read.
        assert_eq!(request.headers().get("x-ignored"), None);
    }

    #[test]
    fn pseudo_headers_that_disagree_with_the_request_line_are_refused() {
        for (name, value) in [(":method", "GET"), (":path", "/other")] {
            let request = check(http(&[(name, value)]));
            assert_eq!(
                AuthzRequest::from_wire(request).err(),
                Some(Malformed::Inconsistent),
                "{name}"
            );
        }
    }

    #[test]
    fn a_request_without_what_every_mediated_request_has_is_refused() {
        let no_attributes = CheckRequest { attributes: None };
        assert_eq!(
            AuthzRequest::from_wire(no_attributes).err(),
            Some(Malformed::NoRequest)
        );
        let no_http = CheckRequest {
            attributes: Some(AttributeContext::default()),
        };
        assert_eq!(
            AuthzRequest::from_wire(no_http).err(),
            Some(Malformed::NoRequest)
        );
        for edit in [
            (|h: &mut HttpRequest| h.method.clear()) as fn(&mut HttpRequest),
            |h| h.path.clear(),
        ] {
            let mut h = http(&[]);
            edit(&mut h);
            assert_eq!(
                AuthzRequest::from_wire(check(h)).err(),
                Some(Malformed::NoRequestLine)
            );
        }
    }

    #[test]
    fn a_request_with_too_many_headers_is_refused_before_it_is_copied() {
        let pairs: Vec<(String, String)> = (0..=MAX_HEADERS)
            .map(|i| (format!("h{i}"), "v".to_owned()))
            .collect();
        let borrowed: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            AuthzRequest::from_wire(check(http(&borrowed))).err(),
            Some(Malformed::TooManyHeaders)
        );
        // Exactly the limit is fine.
        let at_limit: Vec<(&str, &str)> = borrowed.iter().take(MAX_HEADERS).copied().collect();
        assert!(AuthzRequest::from_wire(check(http(&at_limit))).is_ok());
    }

    #[test]
    fn a_list_of_headers_is_bounded_where_it_is_read() {
        let map = |count: usize| HeaderMap {
            headers: (0..count)
                .map(|n| raw(&format!("h{n}"), b"v"))
                .collect::<Vec<_>>(),
        };
        let list = HeaderList::from_map(&mut map(MAX_HEADERS)).unwrap();
        assert_eq!(list.len(), MAX_HEADERS);
        assert_eq!(
            HeaderList::from_map(&mut map(MAX_HEADERS + 1)).err(),
            Some(Malformed::TooManyHeaders)
        );
    }

    #[test]
    fn the_first_of_a_repeated_header_is_the_one_a_lookup_returns() {
        let mut map = HeaderMap {
            headers: vec![raw("X-Repeat", b"first"), raw("x-repeat", b"second")],
        };
        let list = HeaderList::from_map(&mut map).unwrap();
        assert_eq!(list.get("x-repeat"), Some("first"));
        // Both are still there to be seen, and to be named for removal.
        assert_eq!(
            list.iter().filter(|(name, _)| *name == "x-repeat").count(),
            2
        );
    }

    #[test]
    fn a_header_that_is_not_text_is_refused_not_converted() {
        let mut h = http(&[]);
        h.header_map = Some(HeaderMap {
            headers: vec![raw("x-bin", &[0xff, 0xfe])],
        });
        assert_eq!(
            AuthzRequest::from_wire(check(h)).err(),
            Some(Malformed::NotText)
        );
        let mut h = http(&[]);
        h.header_map = Some(HeaderMap {
            headers: vec![raw("", b"v")],
        });
        assert_eq!(
            AuthzRequest::from_wire(check(h)).err(),
            Some(Malformed::EmptyHeaderName)
        );
    }

    #[test]
    fn the_forwarded_certificate_is_decoded_strictly() {
        assert_eq!(percent_decode(CERT_ENCODED).as_deref(), Some(CERT_PEM));
        // A plus stays a plus; Envoy writes a space as %20 and a plus as %2B.
        assert_eq!(percent_decode("a+b").as_deref(), Some("a+b"));
        for bad in ["%", "%4", "%zz", "%4g", "abc%", "%ff%fe"] {
            assert_eq!(percent_decode(bad), None, "{bad}");
        }
        let long = "a".repeat(MAX_CERTIFICATE_BYTES + 1);
        assert_eq!(percent_decode(&long), None);
        assert!(percent_decode(&long[..MAX_CERTIFICATE_BYTES]).is_some());
        for bad in ["%", "%zz"] {
            let mut request = check(http(&[]));
            if let Some(source) = request
                .attributes
                .as_mut()
                .and_then(|attributes| attributes.source.as_mut())
            {
                source.certificate = bad.to_owned();
            }
            assert_eq!(
                AuthzRequest::from_wire(request).err(),
                Some(Malformed::Certificate)
            );
        }
    }

    #[test]
    fn a_request_with_no_certificate_or_principal_is_still_read() {
        let mut request = check(http(&[]));
        if let Some(attributes) = request.attributes.as_mut() {
            attributes.source = None;
        }
        let request = AuthzRequest::from_wire(request).unwrap();
        assert_eq!(request.source_principal(), None);
        assert_eq!(request.peer_certificate_pem(), None);
    }

    #[test]
    fn debug_shows_names_and_never_values_paths_or_certificates() {
        let request = AuthzRequest::from_wire(check(http(&[
            ("authorization", "Bearer t0k3n"),
            ("x-request-id", "req-1"),
        ])))
        .unwrap();
        let shown = format!("{request:?}");
        assert!(shown.contains("authorization"));
        for secret in ["t0k3n", "req-1", "x=1", "MIIBkTCB", "planner"] {
            assert!(
                !shown.contains(secret),
                "request debug output contains protected data"
            );
        }
    }

    #[test]
    fn the_allow_answer_names_the_claim_and_the_removals() {
        let claim = ClaimId::mint().unwrap();
        let removals = vec![
            "authorization".to_owned(),
            "x-tatarus-subject".to_owned(),
            ":path".to_owned(),
        ];
        let answer = check_allow(&removals, claim, CLAIM_KEY);
        assert_eq!(answer.status.as_ref().map(|s| s.code), Some(0));
        let Some(check_response::HttpResponse::OkResponse(ok)) = &answer.http_response else {
            panic!("not an ok response: {answer:?}");
        };
        assert_eq!(ok.headers_to_remove, ["authorization", "x-tatarus-subject"]);
        assert!(ok.headers.is_empty());
        let metadata = answer.dynamic_metadata.as_ref().unwrap();
        assert_eq!(metadata.string(CLAIM_KEY), Some(claim.to_text().as_str()));
        // The Debug form of the answer does not print the claim.
        assert!(!format!("{answer:?}").contains(&claim.to_text()));
    }

    #[test]
    fn the_deny_answer_carries_status_json_body_and_retry_after_only_when_retryable() {
        let throttled = immediate_of(Reason::Overloaded);
        let answer = check_deny(&throttled);
        let Some(check_response::HttpResponse::DeniedResponse(denied)) = &answer.http_response
        else {
            panic!("not a denial: {answer:?}");
        };
        assert_eq!(denied.status, Some(HttpStatus { code: 429 }));
        assert_eq!(answer.status.as_ref().map(|s| s.code), Some(8));
        assert!(
            answer.dynamic_metadata.is_none(),
            "a refusal releases no claim"
        );
        let names: Vec<&str> = denied
            .headers
            .iter()
            .filter_map(|o| o.header.as_ref().map(|h| h.key.as_str()))
            .collect();
        assert_eq!(names, ["content-type", "retry-after"]);
        let refusal: Refusal = serde_json::from_str(&denied.body).unwrap();
        assert_eq!(refusal, throttled.refusal);

        let final_answer = check_deny(&immediate_of(Reason::PolicyError));
        let Some(check_response::HttpResponse::DeniedResponse(denied)) =
            &final_answer.http_response
        else {
            panic!("not a denial: {final_answer:?}");
        };
        assert_eq!(denied.status, Some(HttpStatus { code: 403 }));
        assert_eq!(denied.headers.len(), 1, "no retry-after on a final refusal");
    }

    #[test]
    fn the_deny_status_code_follows_the_http_status() {
        for (reason, code) in [
            (Reason::Unauthenticated, 16),
            (Reason::MalformedRequest, 3),
            (Reason::TooLarge, 3),
            (Reason::RateLimited, 8),
            (Reason::DependencyUnavailable, 14),
            (Reason::PolicyError, 7),
        ] {
            let answer = check_deny(&immediate_of(reason));
            assert_eq!(answer.status.map(|s| s.code), Some(code), "{reason:?}");
            assert_ne!(code, 0, "a refusal must never read as OK");
        }
    }

    #[test]
    fn no_refusal_of_any_reason_reads_as_an_allow() {
        // Envoy admits a request exactly when the status code is 0, and a response with no
        // status has the code 0. So every refusal, whatever its reason, must carry a status
        // that is not 0, a denied response with an HTTP error status, and no claim.
        for &reason in Reason::ALL {
            let answer = check_deny(&immediate_of(reason));
            let code = answer.status.as_ref().map(|status| status.code);
            assert!(
                matches!(code, Some(code) if code != 0),
                "{reason:?}: {code:?}"
            );
            let Some(check_response::HttpResponse::DeniedResponse(denied)) = &answer.http_response
            else {
                panic!("{reason:?}: not a denied response");
            };
            let http = denied.status.as_ref().map(|status| status.code);
            assert!(
                matches!(http, Some(code) if (400..=599).contains(&code)),
                "{reason:?}: {http:?}"
            );
            assert!(
                answer.dynamic_metadata.is_none(),
                "{reason:?}: hands out metadata"
            );
        }
    }

    fn credential_mutation() -> HeaderMutation {
        let credential = ExchangedCredential::bound(
            "s3cr3t-token",
            ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap(),
            None,
            Sha256Digest::from_bytes([0xAB; 32]),
        )
        .unwrap();
        let mut mutation = HeaderMutation::strip_untrusted();
        mutation.set_authorization(&credential);
        assert!(mutation.set_header("x-tatarus-operation-id", "op-1"));
        mutation.remove_headers.push("transfer-encoding".to_owned());
        mutation
    }

    #[test]
    fn every_answer_this_server_builds_continues() {
        let answers = [
            continue_request_headers(),
            continue_response_headers(),
            release_request_body(b"{}".to_vec(), &credential_mutation()),
            release_request_headers(&credential_mutation()),
            deliver_response_body(b"{}".to_vec()),
        ];
        for answer in answers {
            let common = match answer.response {
                Some(
                    processing_response::Response::RequestHeaders(HeadersResponse { response })
                    | processing_response::Response::ResponseHeaders(HeadersResponse { response })
                    | processing_response::Response::RequestBody(BodyResponse { response })
                    | processing_response::Response::ResponseBody(BodyResponse { response }),
                ) => response.unwrap(),
                other => panic!("unexpected answer {other:?}"),
            };
            // CONTINUE_AND_REPLACE would stop Envoy sending the response half
            // of the stream, and with it Gate 8.
            assert_eq!(common.status, 0);
            assert!(!common.clear_route_cache);
        }
    }

    #[test]
    fn a_released_bodyless_request_carries_the_mutation_and_no_body() {
        let mut answer = release_request_headers(&credential_mutation());
        let Some(processing_response::Response::RequestHeaders(HeadersResponse {
            response: Some(common),
        })) = &answer.response
        else {
            panic!("not a request-headers answer");
        };
        // A body replacement is honoured only in reply to a body message.
        assert!(common.body_mutation.is_none());
        let mutation = common.header_mutation.as_ref().unwrap();
        assert!(mutation.set_headers.iter().any(|o| {
            o.header
                .as_ref()
                .is_some_and(|h| h.key == "authorization" && h.raw_value == b"Bearer s3cr3t-token")
        }));
        wipe(&mut answer);
        let Some(processing_response::Response::RequestHeaders(HeadersResponse {
            response: Some(common),
        })) = &answer.response
        else {
            panic!("not a request-headers answer");
        };
        let credential = common
            .header_mutation
            .as_ref()
            .unwrap()
            .set_headers
            .iter()
            .find_map(|o| o.header.as_ref().filter(|h| h.key == "authorization"))
            .unwrap();
        assert!(credential.raw_value.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn a_released_request_carries_the_body_and_its_mutation_together() {
        let answer = release_request_body(b"{\"canonical\":true}".to_vec(), &credential_mutation());
        let Some(processing_response::Response::RequestBody(BodyResponse {
            response: Some(common),
        })) = answer.response
        else {
            panic!("not a request-body answer");
        };
        let Some(BodyMutation {
            mutation: Some(body_mutation::Mutation::Body(body)),
        }) = common.body_mutation
        else {
            panic!("the body is not replaced");
        };
        assert_eq!(body, b"{\"canonical\":true}");
        let mutation = common.header_mutation.unwrap();
        let credential = mutation
            .set_headers
            .iter()
            .find(|o| o.header.as_ref().is_some_and(|h| h.key == "authorization"))
            .unwrap();
        assert_eq!(
            credential.header.as_ref().unwrap().raw_value,
            b"Bearer s3cr3t-token"
        );
        // A credential that is set replaces a smuggled one.
        for option in &mutation.set_headers {
            assert_eq!(
                option.append_action,
                HeaderAppendAction::OverwriteIfExistsOrAdd as i32
            );
        }
        // The caller's own `authorization` is not both set and removed.
        assert!(!mutation.remove_headers.iter().any(|n| n == "authorization"));
        assert!(
            mutation
                .remove_headers
                .iter()
                .any(|n| n == "x-tatarus-subject")
        );
        assert!(
            mutation
                .remove_headers
                .iter()
                .any(|n| n == "transfer-encoding")
        );
    }

    #[test]
    fn a_delivered_response_sets_its_own_length_and_drops_chunking() {
        let answer = deliver_response_body(b"hello".to_vec());
        let Some(processing_response::Response::ResponseBody(BodyResponse {
            response: Some(common),
        })) = answer.response
        else {
            panic!("not a response-body answer");
        };
        let mutation = common.header_mutation.unwrap();
        let length = &mutation
            .set_headers
            .first()
            .unwrap()
            .header
            .as_ref()
            .unwrap();
        assert_eq!(
            (length.key.as_str(), &length.raw_value[..]),
            ("content-length", &b"5"[..])
        );
        assert_eq!(mutation.remove_headers, ["transfer-encoding"]);
        assert!(matches!(
            common.body_mutation,
            Some(BodyMutation {
                mutation: Some(body_mutation::Mutation::Body(ref body))
            }) if body == b"hello"
        ));
    }

    #[test]
    fn an_immediate_answer_is_the_refusal_json_with_a_closed_reason_for_details() {
        let refusal = Refusal::new(Reason::DependencyUnavailable, Stage::Dispatch);
        let answer = immediate(&EnvoyImmediateResponse::from_refusal(refusal.clone()));
        let Some(processing_response::Response::ImmediateResponse(immediate)) = answer.response
        else {
            panic!("not an immediate answer");
        };
        assert_eq!(immediate.status, Some(HttpStatus { code: 503 }));
        assert_eq!(immediate.details, Reason::DependencyUnavailable.as_str());
        assert_eq!(
            serde_json::from_slice::<Refusal>(&immediate.body).unwrap(),
            refusal
        );
        let headers = immediate.headers.unwrap();
        let sent: Vec<(&str, &[u8])> = headers
            .set_headers
            .iter()
            .filter_map(|o| o.header.as_ref())
            .map(|h| (h.key.as_str(), &h.raw_value[..]))
            .collect();
        assert_eq!(sent[0], ("content-type", &b"application/json"[..]));
        assert_eq!(sent[1].0, "retry-after");
    }

    #[test]
    fn wiping_an_encoded_answer_clears_the_credential_and_the_body() {
        let mut answer = release_request_body(b"payload".to_vec(), &credential_mutation());
        wipe(&mut answer);
        let Some(processing_response::Response::RequestBody(BodyResponse {
            response: Some(common),
        })) = answer.response
        else {
            panic!("not a request-body answer");
        };
        let mutation = common.header_mutation.unwrap();
        for option in &mutation.set_headers {
            let header = option.header.as_ref().unwrap();
            assert!(header.raw_value.is_empty(), "{}", header.key);
        }
        let Some(BodyMutation {
            mutation: Some(body_mutation::Mutation::Body(body)),
        }) = common.body_mutation
        else {
            panic!("no body");
        };
        assert!(body.is_empty());
    }
}
