//! gRPC over HTTP/2 as far as Envoy's two filters use it.
//!
//! Envoy talks to an `ext_authz` or `ext_proc` server with plain gRPC: a POST to
//! `/<service>/<method>` whose body is a run of length-prefixed protobuf messages and whose
//! response ends in trailers that carry `grpc-status`. Nothing else of gRPC is needed, so
//! nothing else is here: no compression, no reflection, no health service, no metadata
//! beyond what the two methods read.
//!
//! # What this layer refuses, and how
//!
//! Every anomaly ends the call with a `grpc-status` that is not `OK`, and Envoy, which is
//! configured to fail closed (`MODE-080`), turns that into its `status_on_error`. A request
//! that is not gRPC at all gets an HTTP error status instead, as the gRPC specification asks.
//!
//! | Anomaly | Answer |
//! |---|---|
//! | not `POST`, or not `application/grpc` | HTTP `405` / `415` |
//! | a path that is not one of the two methods | `UNIMPLEMENTED` |
//! | `grpc-encoding` other than `identity`, or a compressed message | `UNIMPLEMENTED` |
//! | a malformed `grpc-timeout` | `INVALID_ARGUMENT` |
//! | a message longer than the cap, declared before any of it is buffered | `RESOURCE_EXHAUSTED` |
//! | a message cut short by the end of the stream | `INVALID_ARGUMENT` |
//!
//! Statuses carry a fixed message from a closed list, never text built from the request.

use std::convert::Infallible;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use http::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, TE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use prost::Message;
use tokio::sync::mpsc;

/// The path of Envoy's `ext_authz` method.
pub const CHECK_PATH: &str = "/envoy.service.auth.v3.Authorization/Check";

/// The path of Envoy's `ext_proc` method.
pub const PROCESS_PATH: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";

/// The `content-type` of every response.
const GRPC_CONTENT_TYPE: &str = "application/grpc";

/// A message's length prefix: one flag byte and four bytes of length.
const PREFIX_LEN: usize = 5;

/// The longest `grpc-timeout` value the specification allows is eight digits and a unit.
const MAX_TIMEOUT_DIGITS: usize = 8;

/// How many messages a streaming response may hold before its writer waits.
///
/// A small number on purpose: a client that stops reading makes the writer wait, and the
/// writer is the call's own task, so the call stalls and its deadline ends it. A deep queue
/// would only let a slow reader cost memory.
const STREAM_QUEUE: usize = 4;

/// The gRPC status codes this server answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// `OK`.
    Ok,
    /// `INVALID_ARGUMENT`.
    InvalidArgument,
    /// `DEADLINE_EXCEEDED`.
    DeadlineExceeded,
    /// `PERMISSION_DENIED`.
    PermissionDenied,
    /// `RESOURCE_EXHAUSTED`.
    ResourceExhausted,
    /// `FAILED_PRECONDITION`.
    FailedPrecondition,
    /// `UNIMPLEMENTED`.
    Unimplemented,
    /// `INTERNAL`.
    Internal,
    /// `UNAVAILABLE`.
    Unavailable,
}

impl Code {
    /// The number the `grpc-status` trailer carries.
    #[must_use]
    pub const fn number(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::InvalidArgument => 3,
            Self::DeadlineExceeded => 4,
            Self::PermissionDenied => 7,
            Self::ResourceExhausted => 8,
            Self::FailedPrecondition => 9,
            Self::Unimplemented => 12,
            Self::Internal => 13,
            Self::Unavailable => 14,
        }
    }
}

/// A status and the fixed text that goes with it.
///
/// The text is a `&'static str`: it cannot be built from a request, so a status can neither
/// reflect what a caller sent nor say which check refused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    code: Code,
    message: &'static str,
}

impl Status {
    /// A status.
    #[must_use]
    pub const fn new(code: Code, message: &'static str) -> Self {
        Self { code, message }
    }

    /// The `OK` status.
    pub const OK: Self = Self::new(Code::Ok, "");

    /// The code.
    #[must_use]
    pub const fn code(self) -> Code {
        self.code
    }

    /// The text.
    #[must_use]
    pub const fn message(self) -> &'static str {
        self.message
    }

    fn trailers(self) -> HeaderMap {
        let mut trailers = HeaderMap::new();
        trailers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from(self.code.number()),
        );
        if !self.message.is_empty()
            && let Ok(value) = HeaderValue::from_str(&percent_encode(self.message))
        {
            trailers.insert(HeaderName::from_static("grpc-message"), value);
        }
        trailers
    }
}

/// Percent-encodes `text` as `grpc-message` asks: every byte outside `0x20..=0x7E`, and `%`.
fn percent_encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if (0x20..=0x7E).contains(&byte) && byte != b'%' {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

// ---- Messages on the wire ----------------------------------------------------------------

/// Why a message could not be read from a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// The message is flagged compressed. Nothing here decompresses, and nothing offers to.
    #[error("compressed message")]
    Compressed,
    /// The flag byte is neither `0` nor `1`.
    #[error("bad message flag")]
    BadFlag,
    /// The message declares a length above the cap. Nothing of it was buffered.
    #[error("message too large")]
    TooLarge,
    /// The stream ended inside a message.
    #[error("truncated message")]
    Truncated,
    /// The transport failed or the peer reset the stream.
    #[error("body error")]
    Body,
}

impl ReadError {
    /// What the call is answered with.
    #[must_use]
    pub const fn status(self) -> Status {
        match self {
            Self::Compressed => Status::new(Code::Unimplemented, "compression is not supported"),
            Self::BadFlag | Self::Truncated => {
                Status::new(Code::InvalidArgument, "malformed message")
            }
            Self::TooLarge => Status::new(Code::ResourceExhausted, "message too large"),
            Self::Body => Status::new(Code::InvalidArgument, "stream failed"),
        }
    }
}

/// Reads the messages of one request body.
///
/// The length of a message is read from its prefix and checked against the cap before any of
/// its payload is kept, so a peer cannot make this reader hold more than one cap's worth of
/// message plus one transport frame.
pub struct MessageReader<B> {
    body: B,
    buffer: BytesMut,
    max_message_bytes: usize,
    ended: bool,
}

impl<B> MessageReader<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    /// A reader that refuses any message longer than `max_message_bytes`.
    pub fn new(body: B, max_message_bytes: usize) -> Self {
        Self {
            body,
            buffer: BytesMut::new(),
            max_message_bytes,
            ended: false,
        }
    }

    /// Lowers the largest message this reader accepts, for the messages not yet read. A cap is
    /// never raised: a larger `max_message_bytes` changes nothing.
    pub fn lower_cap(&mut self, max_message_bytes: usize) {
        self.max_message_bytes = self.max_message_bytes.min(max_message_bytes);
    }

    /// The next message, or `None` when the body ended between messages.
    ///
    /// # Errors
    /// See [`ReadError`]. After an error nothing more should be read.
    pub async fn next(&mut self) -> Result<Option<Bytes>, ReadError> {
        loop {
            if let Some(message) = self.take()? {
                return Ok(Some(message));
            }
            if self.ended {
                return if self.buffer.is_empty() {
                    Ok(None)
                } else {
                    Err(ReadError::Truncated)
                };
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    // Trailers end a body. A client has none to send, and what they say is not
                    // a message.
                    match frame.into_data() {
                        Ok(data) => self.buffer.extend_from_slice(&data),
                        Err(_trailers) => self.ended = true,
                    }
                }
                Some(Err(_)) => return Err(ReadError::Body),
                None => self.ended = true,
            }
        }
    }

    /// The first buffered message, if all of it is here.
    fn take(&mut self) -> Result<Option<Bytes>, ReadError> {
        let Some(prefix) = self.buffer.get(..PREFIX_LEN) else {
            return Ok(None);
        };
        let (flag, length) = match prefix {
            [flag, a, b, c, d] => (*flag, u32::from_be_bytes([*a, *b, *c, *d])),
            _ => return Ok(None),
        };
        match flag {
            0 => {}
            1 => return Err(ReadError::Compressed),
            _ => return Err(ReadError::BadFlag),
        }
        let length = usize::try_from(length).map_err(|_| ReadError::TooLarge)?;
        if length > self.max_message_bytes {
            return Err(ReadError::TooLarge);
        }
        let total = PREFIX_LEN.saturating_add(length);
        if self.buffer.len() < total {
            // Reserving what is declared is safe: it is at most the cap.
            self.buffer.reserve(total.saturating_sub(self.buffer.len()));
            return Ok(None);
        }
        let mut message = self.buffer.split_to(total);
        message.advance(PREFIX_LEN);
        Ok(Some(message.freeze()))
    }
}

/// A message that cannot be framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("message does not fit a gRPC frame")]
pub struct EncodeError;

/// Frames `message` for the wire: a zero flag byte, a four-byte length, the encoding.
///
/// # Errors
/// [`EncodeError`] when the encoding is longer than a frame can say, which no message here is.
pub fn encode_message<M: Message>(message: &M) -> Result<Bytes, EncodeError> {
    let length = message.encoded_len();
    let declared = u32::try_from(length).map_err(|_| EncodeError)?;
    let mut framed = BytesMut::with_capacity(PREFIX_LEN.saturating_add(length));
    framed.extend_from_slice(&[0]);
    framed.extend_from_slice(&declared.to_be_bytes());
    message.encode(&mut framed).map_err(|_| EncodeError)?;
    Ok(framed.freeze())
}

// ---- Responses -----------------------------------------------------------------------------

/// A response body that ends in trailers.
///
/// It is the one body type every answer of this server has, so a handler returns a single
/// type whether it answers at once or streams.
pub struct ResponseBody {
    state: BodyState,
}

enum BodyState {
    /// A single message, then the trailers.
    Unary {
        message: Option<Bytes>,
        trailers: Option<HeaderMap>,
    },
    /// Messages as the call's task produces them, until it ends the call.
    Streaming {
        queue: mpsc::Receiver<Part>,
        finished: bool,
    },
    /// Nothing: the status is in the response headers.
    Empty,
}

enum Part {
    Message(Bytes),
    End(Status),
}

impl ResponseBody {
    const fn empty() -> Self {
        Self {
            state: BodyState::Empty,
        }
    }
}

impl fmt::Debug for ResponseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponseBody")
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match &mut self.state {
            BodyState::Empty => Poll::Ready(None),
            BodyState::Unary { message, trailers } => {
                if let Some(message) = message.take() {
                    return Poll::Ready(Some(Ok(Frame::data(message))));
                }
                Poll::Ready(
                    trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(trailers))),
                )
            }
            BodyState::Streaming { queue, finished } => {
                if *finished {
                    return Poll::Ready(None);
                }
                match queue.poll_recv(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Some(Part::Message(message))) => {
                        Poll::Ready(Some(Ok(Frame::data(message))))
                    }
                    Poll::Ready(Some(Part::End(status))) => {
                        *finished = true;
                        Poll::Ready(Some(Ok(Frame::trailers(status.trailers()))))
                    }
                    // The call's task went away without ending the call. A client that sees a
                    // body end with no status treats the call as failed, but says nothing
                    // useful; say that the server failed.
                    Poll::Ready(None) => {
                        *finished = true;
                        Poll::Ready(Some(Ok(Frame::trailers(
                            Status::new(Code::Internal, "call ended without a status").trailers(),
                        ))))
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.state {
            BodyState::Empty => true,
            BodyState::Unary { message, trailers } => message.is_none() && trailers.is_none(),
            BodyState::Streaming { finished, .. } => *finished,
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

fn response_headers() -> http::response::Builder {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, GRPC_CONTENT_TYPE)
}

/// A call that ends before any message: the status is in the headers, with no body, which is
/// gRPC's "trailers-only" response.
#[must_use]
pub fn trailers_only(status: Status) -> Response<ResponseBody> {
    let mut response = Response::new(ResponseBody::empty());
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(GRPC_CONTENT_TYPE));
    headers.extend(status.trailers());
    response
}

/// An answer made of one message and an `OK` status.
#[must_use]
pub fn unary(message: Bytes) -> Response<ResponseBody> {
    let body = ResponseBody {
        state: BodyState::Unary {
            message: Some(message),
            trailers: Some(Status::OK.trailers()),
        },
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(GRPC_CONTENT_TYPE));
    response
}

/// A plain HTTP refusal for a request that is not gRPC.
#[must_use]
pub fn http_refusal(status: StatusCode) -> Response<ResponseBody> {
    let mut response = Response::new(ResponseBody::empty());
    *response.status_mut() = status;
    response
}

/// The start of a streamed answer and the way to write to it.
///
/// Returns the response to hand back at once and the writer the call's task keeps. The
/// response's headers are sent as soon as it is returned, so a call can answer its first
/// message after that.
#[must_use]
pub fn streaming() -> (Response<ResponseBody>, Writer) {
    let (sender, queue) = mpsc::channel(STREAM_QUEUE);
    let body = ResponseBody {
        state: BodyState::Streaming {
            queue,
            finished: false,
        },
    };
    let response = response_headers()
        .body(body)
        // The builder only fails on an invalid status or header, and these are constants.
        .unwrap_or_else(|_| Response::new(ResponseBody::empty()));
    (response, Writer { sender })
}

/// The reading side went away: the caller reset the stream or the connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the peer is no longer reading")]
pub struct Closed;

/// Writes the messages of a streamed answer.
#[derive(Debug)]
pub struct Writer {
    sender: mpsc::Sender<Part>,
}

impl Writer {
    /// Sends one message, waiting while the peer's flow-control window is full.
    ///
    /// # Errors
    /// [`Closed`] when the peer has reset the stream or gone away.
    pub async fn send(&self, message: Bytes) -> Result<(), Closed> {
        self.sender
            .send(Part::Message(message))
            .await
            .map_err(|_| Closed)
    }

    /// Ends the call with `status`.
    ///
    /// # Errors
    /// [`Closed`] when the peer has reset the stream or gone away.
    pub async fn finish(self, status: Status) -> Result<(), Closed> {
        self.sender
            .send(Part::End(status))
            .await
            .map_err(|_| Closed)
    }

    /// Whether the peer has stopped reading.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }
}

// ---- Requests ------------------------------------------------------------------------------

/// Which of the two methods a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcMethod {
    /// `envoy.service.auth.v3.Authorization/Check`.
    Check,
    /// `envoy.service.ext_proc.v3.ExternalProcessor/Process`.
    Process,
}

/// A request that has been recognised as a call to one of the two methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rpc {
    /// The method.
    pub method: RpcMethod,
    /// The deadline the caller sent in `grpc-timeout`, if any.
    pub timeout: Option<Duration>,
}

/// Why a request is not served.
#[derive(Debug)]
pub enum Rejection {
    /// Not gRPC: an HTTP status.
    Http(StatusCode),
    /// gRPC, but not servable: a status in a trailers-only response.
    Grpc(Status),
}

impl Rejection {
    /// The response to send.
    #[must_use]
    pub fn into_response(self) -> Response<ResponseBody> {
        match self {
            Self::Http(status) => http_refusal(status),
            Self::Grpc(status) => trailers_only(status),
        }
    }
}

/// Recognises a request as a call to `Check` or `Process`.
///
/// # Errors
/// A [`Rejection`] for anything else; see the table at the top of this module.
pub fn classify<B>(request: &Request<B>) -> Result<Rpc, Rejection> {
    if request.method() != Method::POST {
        return Err(Rejection::Http(StatusCode::METHOD_NOT_ALLOWED));
    }
    let content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !is_grpc_proto(content_type) {
        return Err(Rejection::Http(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    // `te: trailers` is how gRPC clients say they read trailers. A client that does not say so
    // cannot read the status, but nothing depends on it, so it is not required.
    let _te: Option<&HeaderValue> = request.headers().get(TE);
    match request
        .headers()
        .get("grpc-encoding")
        .and_then(|value| value.to_str().ok())
    {
        None | Some("identity") => {}
        Some(_) => {
            return Err(Rejection::Grpc(Status::new(
                Code::Unimplemented,
                "compression is not supported",
            )));
        }
    }
    let timeout =
        match request.headers().get("grpc-timeout") {
            None => None,
            Some(value) => Some(value.to_str().ok().and_then(parse_timeout).ok_or(
                Rejection::Grpc(Status::new(Code::InvalidArgument, "malformed grpc-timeout")),
            )?),
        };
    let method = match request.uri().path() {
        CHECK_PATH => RpcMethod::Check,
        PROCESS_PATH => RpcMethod::Process,
        _ => {
            return Err(Rejection::Grpc(Status::new(
                Code::Unimplemented,
                "unknown method",
            )));
        }
    };
    Ok(Rpc { method, timeout })
}

/// `application/grpc`, with or without a `+proto` suffix and parameters.
fn is_grpc_proto(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/grpc" || essence == "application/grpc+proto"
}

/// A `grpc-timeout` value: up to eight digits and one of `H`, `M`, `S`, `m`, `u`, `n`.
fn parse_timeout(text: &str) -> Option<Duration> {
    let unit = text.chars().last()?;
    let digits = text.get(..text.len().checked_sub(unit.len_utf8())?)?;
    if digits.is_empty()
        || digits.len() > MAX_TIMEOUT_DIGITS
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let amount: u64 = digits.parse().ok()?;
    match unit {
        'H' => Some(Duration::from_secs(amount.saturating_mul(3600))),
        'M' => Some(Duration::from_secs(amount.saturating_mul(60))),
        'S' => Some(Duration::from_secs(amount)),
        'm' => Some(Duration::from_millis(amount)),
        'u' => Some(Duration::from_micros(amount)),
        'n' => Some(Duration::from_nanos(amount)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// A body made of scripted frames.
    struct ScriptedBody {
        frames: VecDeque<Result<Frame<Bytes>, ()>>,
    }

    impl ScriptedBody {
        /// A body that yields `chunks` as data frames, then ends.
        fn data(chunks: &[&[u8]]) -> Self {
            Self {
                frames: chunks
                    .iter()
                    .map(|chunk| Ok(Frame::data(Bytes::copy_from_slice(chunk))))
                    .collect(),
            }
        }

        /// A body that yields `chunks`, then fails.
        fn data_then_error(chunks: &[&[u8]]) -> Self {
            let mut body = Self::data(chunks);
            body.frames.push_back(Err(()));
            body
        }
    }

    impl Body for ScriptedBody {
        type Data = Bytes;
        type Error = ();

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, ()>>> {
            Poll::Ready(self.frames.pop_front())
        }
    }

    fn frame(flag: u8, payload: &[u8]) -> Vec<u8> {
        let mut framed = vec![flag];
        framed.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        framed.extend_from_slice(payload);
        framed
    }

    async fn read_all(chunks: &[&[u8]], cap: usize) -> Result<Vec<Bytes>, ReadError> {
        let mut reader = MessageReader::new(ScriptedBody::data(chunks), cap);
        let mut out = Vec::new();
        while let Some(message) = reader.next().await? {
            out.push(message);
        }
        Ok(out)
    }

    #[tokio::test]
    async fn two_messages_in_one_chunk_are_two_messages() {
        let mut both = frame(0, b"one");
        both.extend(frame(0, b"two"));
        let got = read_all(&[&both], 16).await.unwrap();
        assert_eq!(
            got,
            [Bytes::from_static(b"one"), Bytes::from_static(b"two")]
        );
    }

    #[tokio::test]
    async fn a_message_split_at_every_byte_is_read_whole() {
        let framed = frame(0, b"split-me");
        let chunks: Vec<&[u8]> = framed.chunks(1).collect();
        let got = read_all(&chunks, 16).await.unwrap();
        assert_eq!(got, [Bytes::from_static(b"split-me")]);
    }

    #[tokio::test]
    async fn an_empty_message_is_a_message() {
        let got = read_all(&[&frame(0, b"")], 16).await.unwrap();
        assert_eq!(got, [Bytes::new()]);
    }

    #[tokio::test]
    async fn a_body_with_no_bytes_has_no_messages() {
        assert_eq!(read_all(&[], 16).await.unwrap(), Vec::<Bytes>::new());
    }

    #[tokio::test]
    async fn a_message_over_the_cap_is_refused_before_its_payload_is_read() {
        // The prefix declares 17 bytes and none follow: the refusal cannot be from the
        // payload, which is not there.
        let mut prefix = vec![0];
        prefix.extend_from_slice(&17_u32.to_be_bytes());
        assert_eq!(read_all(&[&prefix], 16).await, Err(ReadError::TooLarge));
        // The cap itself is allowed.
        let exactly = frame(0, &[7; 16]);
        assert_eq!(read_all(&[&exactly], 16).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_declared_length_of_four_gibibytes_is_refused() {
        let mut prefix = vec![0];
        prefix.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            read_all(&[&prefix], 1 << 20).await,
            Err(ReadError::TooLarge)
        );
    }

    #[tokio::test]
    async fn a_compressed_or_unknown_flag_is_refused() {
        assert_eq!(
            read_all(&[&frame(1, b"x")], 16).await,
            Err(ReadError::Compressed)
        );
        assert_eq!(
            read_all(&[&frame(2, b"x")], 16).await,
            Err(ReadError::BadFlag)
        );
    }

    #[tokio::test]
    async fn a_stream_that_ends_inside_a_message_is_truncated() {
        let framed = frame(0, b"complete");
        for cut in 1..framed.len() {
            let got = read_all(&[framed.get(..cut).unwrap()], 16).await;
            assert_eq!(got, Err(ReadError::Truncated), "cut at {cut}");
        }
    }

    #[tokio::test]
    async fn a_failed_body_is_an_error_not_an_end() {
        let mut reader = MessageReader::new(ScriptedBody::data_then_error(&[b"\0\0"]), 16);
        assert_eq!(reader.next().await, Err(ReadError::Body));
    }

    #[test]
    fn a_framed_message_reads_back() {
        let message = crate::proto::RpcStatus {
            code: 7,
            message: "x".to_owned(),
        };
        let framed = encode_message(&message).unwrap();
        assert_eq!(framed.first(), Some(&0));
        let declared = u32::from_be_bytes(framed.get(1..5).unwrap().try_into().unwrap());
        assert_eq!(usize::try_from(declared).unwrap(), framed.len() - 5);
        assert_eq!(
            crate::proto::RpcStatus::decode(framed.get(5..).unwrap()).unwrap(),
            message
        );
    }

    #[test]
    fn grpc_timeouts_parse_in_every_unit_and_nothing_else_does() {
        assert_eq!(parse_timeout("250m"), Some(Duration::from_millis(250)));
        assert_eq!(parse_timeout("2S"), Some(Duration::from_secs(2)));
        assert_eq!(parse_timeout("3M"), Some(Duration::from_secs(180)));
        assert_eq!(parse_timeout("1H"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_timeout("5u"), Some(Duration::from_micros(5)));
        assert_eq!(parse_timeout("9n"), Some(Duration::from_nanos(9)));
        assert_eq!(
            parse_timeout("99999999S"),
            Some(Duration::from_secs(99_999_999))
        );
        for bad in [
            "",
            "S",
            "10",
            "10s",
            "-1S",
            "1.5S",
            "123456789S",
            "1 S",
            "+5S",
            "٣S",
        ] {
            assert_eq!(parse_timeout(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_status_message_is_percent_encoded() {
        assert_eq!(percent_encode("plain text"), "plain text");
        assert_eq!(percent_encode("100%"), "100%25");
        assert_eq!(percent_encode("é"), "%C3%A9");
    }

    fn post(path: &str, content_type: &str) -> http::request::Builder {
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, content_type)
    }

    fn rejected(request: Request<()>) -> Rejection {
        classify(&request).expect_err("the request is refused")
    }

    #[test]
    fn the_two_methods_are_recognised_and_nothing_else() {
        let check = classify(&post(CHECK_PATH, "application/grpc").body(()).unwrap()).ok();
        assert_eq!(check.map(|rpc| rpc.method), Some(RpcMethod::Check));
        let process = classify(
            &post(PROCESS_PATH, "application/grpc+proto; charset=utf-8")
                .body(())
                .unwrap(),
        )
        .ok();
        assert_eq!(process.map(|rpc| rpc.method), Some(RpcMethod::Process));

        let unknown = rejected(
            post(
                "/envoy.service.auth.v3.Authorization/Other",
                "application/grpc",
            )
            .body(())
            .unwrap(),
        );
        assert!(matches!(
            unknown,
            Rejection::Grpc(status) if status.code() == Code::Unimplemented
        ));
        let prefix = rejected(
            post(
                "/envoy.service.auth.v3.Authorization/Check/x",
                "application/grpc",
            )
            .body(())
            .unwrap(),
        );
        assert!(matches!(prefix, Rejection::Grpc(_)));
    }

    #[test]
    fn a_request_that_is_not_grpc_gets_an_http_status() {
        let get = rejected(
            Request::builder()
                .method(Method::GET)
                .uri(CHECK_PATH)
                .header(CONTENT_TYPE, "application/grpc")
                .body(())
                .unwrap(),
        );
        assert!(matches!(
            get,
            Rejection::Http(StatusCode::METHOD_NOT_ALLOWED)
        ));
        for content_type in ["application/json", "text/plain", "application/grpc-web", ""] {
            let other = rejected(post(CHECK_PATH, content_type).body(()).unwrap());
            assert!(
                matches!(other, Rejection::Http(StatusCode::UNSUPPORTED_MEDIA_TYPE)),
                "{content_type:?}"
            );
        }
    }

    #[test]
    fn compression_and_bad_deadlines_are_refused_and_good_ones_are_kept() {
        let gzip = rejected(
            post(CHECK_PATH, "application/grpc")
                .header("grpc-encoding", "gzip")
                .body(())
                .unwrap(),
        );
        assert!(matches!(
            gzip,
            Rejection::Grpc(status) if status.code() == Code::Unimplemented
        ));
        let bad = rejected(
            post(CHECK_PATH, "application/grpc")
                .header("grpc-timeout", "soon")
                .body(())
                .unwrap(),
        );
        assert!(matches!(
            bad,
            Rejection::Grpc(status) if status.code() == Code::InvalidArgument
        ));
        let ok = classify(
            &post(CHECK_PATH, "application/grpc")
                .header("grpc-encoding", "identity")
                .header("grpc-timeout", "200m")
                .body(())
                .unwrap(),
        )
        .ok();
        assert_eq!(
            ok.and_then(|rpc| rpc.timeout),
            Some(Duration::from_millis(200))
        );
    }

    #[tokio::test]
    async fn a_unary_answer_is_data_then_an_ok_status() {
        let response = unary(Bytes::from_static(b"\0\0\0\0\0"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/grpc"
        );
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(
            first.into_data().unwrap(),
            Bytes::from_static(b"\0\0\0\0\0")
        );
        let second = body.frame().await.unwrap().unwrap();
        let trailers = second.into_trailers().unwrap();
        assert_eq!(trailers.get("grpc-status").unwrap(), "0");
        assert!(body.frame().await.is_none());
    }

    #[test]
    fn a_trailers_only_answer_has_the_status_in_its_headers_and_no_body() {
        let response = trailers_only(Status::new(Code::PermissionDenied, "no claim"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("grpc-status").unwrap(), "7");
        assert_eq!(response.headers().get("grpc-message").unwrap(), "no claim");
        assert!(response.into_body().is_end_stream());
    }

    #[tokio::test]
    async fn a_streamed_answer_ends_with_the_status_it_is_given() {
        let (response, writer) = streaming();
        let mut body = response.into_body();
        writer.send(Bytes::from_static(b"m1")).await.unwrap();
        writer
            .finish(Status::new(Code::FailedPrecondition, "x"))
            .await
            .unwrap();
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            Bytes::from_static(b"m1")
        );
        let trailers = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers.get("grpc-status").unwrap(), "9");
        assert!(body.frame().await.is_none());
        assert!(body.is_end_stream());
    }

    #[tokio::test]
    async fn a_writer_dropped_without_a_status_ends_the_call_as_a_failure() {
        let (response, writer) = streaming();
        drop(writer);
        let mut body = response.into_body();
        let trailers = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers.get("grpc-status").unwrap(), "13");
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn a_writer_learns_that_the_reader_went_away() {
        let (response, writer) = streaming();
        drop(response);
        assert!(writer.is_closed());
        assert_eq!(writer.send(Bytes::new()).await, Err(Closed));
    }
}
