//! gRPC framing over the HTTP/2 connections `tatarus-net` serves.
//!
//! Envoy speaks to an external processor and an external authorizer over
//! gRPC. This module is the part of gRPC the two services need and no more:
//! the five-byte message prefix, `application/grpc` content negotiation, the
//! `grpc-status` trailer, and a response body that streams messages as they
//! are produced. There is no compression (a message that claims to be
//! compressed is refused), no deadline propagation beyond the connection's
//! own limits and no reflection.
//!
//! Every inbound message is bounded by [`GrpcLimits::max_message_bytes`]
//! before it is decoded, so a peer cannot make the server hold an unbounded
//! buffer by lying in the length prefix.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use prost::Message;
use tokio::sync::mpsc;

/// The `content-type` of every gRPC request and response.
pub const CONTENT_TYPE_GRPC: &str = "application/grpc";

/// The trailer that carries the call's status.
pub const GRPC_STATUS: HeaderName = HeaderName::from_static("grpc-status");
/// The trailer that carries the call's status text, when there is one.
pub const GRPC_MESSAGE: HeaderName = HeaderName::from_static("grpc-message");

/// The length of the message prefix: one compression flag byte and a
/// four-byte big-endian length.
const PREFIX_LEN: usize = 5;

/// Bounds on what one stream may send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcLimits {
    /// The largest message accepted, after the prefix. Envoy sends a
    /// buffered request body as one message, so this bounds the request
    /// body a route may carry; the default is Envoy's own default buffer
    /// limit for a route (`per_connection_buffer_limit_bytes`), 1 MiB,
    /// plus the headers around it.
    pub max_message_bytes: usize,
}

impl Default for GrpcLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 1024 * 1024 + 64 * 1024,
        }
    }
}

/// A gRPC status code, as the `grpc-status` trailer carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code(u8);

impl Code {
    /// The call completed.
    pub const OK: Self = Self(0);
    /// A message was malformed.
    pub const INVALID_ARGUMENT: Self = Self(3);
    /// The stream outlived its allowed lifetime.
    pub const DEADLINE_EXCEEDED: Self = Self(4);
    /// The peer may not call this server.
    pub const PERMISSION_DENIED: Self = Self(7);
    /// A message was larger than the server accepts.
    pub const RESOURCE_EXHAUSTED: Self = Self(8);
    /// The method, or a feature such as compression, is not served.
    pub const UNIMPLEMENTED: Self = Self(12);
    /// The server failed.
    pub const INTERNAL: Self = Self(13);
    /// The request body could not be read.
    pub const UNAVAILABLE: Self = Self(14);
    /// The peer did not authenticate.
    pub const UNAUTHENTICATED: Self = Self(16);

    /// The numeric value.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

/// The status a stream ends with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    code: Code,
    message: &'static str,
}

impl Status {
    /// A status with a fixed message. Messages are static so that nothing a
    /// caller sent, and no detail of a refusal, reaches the trailer; the
    /// refusal reaches Envoy in the response message instead.
    #[must_use]
    pub const fn new(code: Code, message: &'static str) -> Self {
        Self { code, message }
    }

    /// `OK`.
    #[must_use]
    pub const fn ok() -> Self {
        Self::new(Code::OK, "")
    }

    /// The code.
    #[must_use]
    pub const fn code(&self) -> Code {
        self.code
    }

    fn trailers(&self) -> HeaderMap {
        let mut trailers = HeaderMap::with_capacity(2);
        trailers.insert(GRPC_STATUS, HeaderValue::from(u16::from(self.code.0)));
        if !self.message.is_empty()
            && let Ok(value) = HeaderValue::from_str(self.message)
        {
            trailers.insert(GRPC_MESSAGE, value);
        }
        trailers
    }
}

/// Why an inbound message could not be read.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The prefix claims a compressed message; no encoding was negotiated.
    #[error("compressed messages are not accepted")]
    Compressed,
    /// The prefix claims more bytes than the limit allows.
    #[error("message of {claimed} bytes exceeds the limit of {limit}")]
    TooLarge {
        /// The length the prefix claims.
        claimed: u32,
        /// The configured limit.
        limit: usize,
    },
    /// The body ended inside a prefix or a message.
    #[error("the stream ended inside a message")]
    Truncated,
    /// The message did not decode as the expected type.
    #[error("message does not decode: {0}")]
    Decode(#[from] prost::DecodeError),
    /// Reading the body failed.
    #[error("reading the request body failed: {0}")]
    Body(hyper::Error),
}

impl FrameError {
    /// The status the stream ends with because of this error.
    #[must_use]
    pub const fn status(&self) -> Status {
        match self {
            Self::Compressed => Status::new(Code::UNIMPLEMENTED, "compression is not supported"),
            Self::TooLarge { .. } => Status::new(Code::RESOURCE_EXHAUSTED, "message too large"),
            Self::Truncated | Self::Decode(_) => {
                Status::new(Code::INVALID_ARGUMENT, "malformed message")
            }
            Self::Body(_) => Status::new(Code::UNAVAILABLE, "request body failed"),
        }
    }
}

/// Reads length-prefixed messages from a request body.
pub struct MessageReader {
    body: Incoming,
    buffer: BytesMut,
    ended: bool,
    limits: GrpcLimits,
    trailers: Option<HeaderMap>,
}

impl fmt::Debug for MessageReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageReader")
            .field("buffered", &self.buffer.len())
            .field("ended", &self.ended)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl MessageReader {
    /// A reader over `body`.
    #[must_use]
    pub fn new(body: Incoming, limits: GrpcLimits) -> Self {
        Self {
            body,
            buffer: BytesMut::new(),
            ended: false,
            limits,
            trailers: None,
        }
    }

    /// The trailers the body ended with, once it has ended. On a response
    /// read by a client, this is where `grpc-status` is.
    #[must_use]
    pub const fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    /// The next message, or `None` when the peer has finished sending.
    ///
    /// # Errors
    /// A frame that is compressed, too large, truncated or does not decode.
    /// After an error the reader must not be used again.
    pub async fn next<M: Message + Default>(&mut self) -> Result<Option<M>, FrameError> {
        let Some(payload) = self.next_payload().await? else {
            return Ok(None);
        };
        Ok(Some(M::decode(payload)?))
    }

    async fn next_payload(&mut self) -> Result<Option<Bytes>, FrameError> {
        loop {
            if let Some(payload) = self.take_payload()? {
                return Ok(Some(payload));
            }
            if self.ended {
                return if self.buffer.is_empty() {
                    Ok(None)
                } else {
                    Err(FrameError::Truncated)
                };
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    let frame = frame.into_data();
                    if let Err(other) = &frame
                        && let Some(trailers) = other.trailers_ref()
                    {
                        self.trailers = Some(trailers.clone());
                    }
                    if let Ok(data) = frame {
                        // The limit bounds what is buffered, not only what
                        // a complete prefix claims: a peer that never
                        // completes a message cannot grow the buffer past
                        // one message and a prefix.
                        let would_hold = self.buffer.len().saturating_add(data.len());
                        if would_hold > self.limits.max_message_bytes.saturating_add(PREFIX_LEN) {
                            return Err(FrameError::TooLarge {
                                claimed: u32::try_from(would_hold).unwrap_or(u32::MAX),
                                limit: self.limits.max_message_bytes,
                            });
                        }
                        self.buffer.put(data);
                    }
                }
                Some(Err(error)) => return Err(FrameError::Body(error)),
                None => self.ended = true,
            }
        }
    }

    fn take_payload(&mut self) -> Result<Option<Bytes>, FrameError> {
        if self.buffer.len() < PREFIX_LEN {
            return Ok(None);
        }
        let Some(prefix) = self.buffer.get(..PREFIX_LEN) else {
            return Ok(None);
        };
        let compressed = prefix.first().copied().unwrap_or(0) != 0;
        if compressed {
            return Err(FrameError::Compressed);
        }
        let claimed = prefix.get(1..).map_or(0, |len| (&*len).get_u32());
        let len = usize::try_from(claimed).unwrap_or(usize::MAX);
        if len > self.limits.max_message_bytes {
            return Err(FrameError::TooLarge {
                claimed,
                limit: self.limits.max_message_bytes,
            });
        }
        let Some(total) = len.checked_add(PREFIX_LEN) else {
            return Err(FrameError::TooLarge {
                claimed,
                limit: self.limits.max_message_bytes,
            });
        };
        if self.buffer.len() < total {
            return Ok(None);
        }
        self.buffer.advance(PREFIX_LEN);
        Ok(Some(self.buffer.split_to(len).freeze()))
    }
}

/// Encodes one message with its prefix.
#[must_use]
pub fn frame<M: Message>(message: &M) -> Bytes {
    let len = message.encoded_len();
    let mut out = BytesMut::with_capacity(len.saturating_add(PREFIX_LEN));
    out.put_u8(0);
    out.put_u32(u32::try_from(len).unwrap_or(u32::MAX));
    // `encode` fails only when the buffer is too small, and the capacity
    // was reserved above; `encode_raw` has no failure path.
    message.encode_raw(&mut out);
    out.freeze()
}

enum Part {
    Data(Bytes),
    Trailers(HeaderMap),
}

/// A response body that streams gRPC messages and ends with the status
/// trailers. The sending half is a [`MessageSender`].
pub struct GrpcBody {
    parts: mpsc::Receiver<Part>,
    done: bool,
}

impl fmt::Debug for GrpcBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcBody")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl Body for GrpcBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        match self.parts.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Part::Data(data))) => Poll::Ready(Some(Ok(Frame::data(data)))),
            Poll::Ready(Some(Part::Trailers(trailers))) => {
                self.done = true;
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
            // The sender went away without finishing: end the stream. The
            // peer sees a stream without a status, which gRPC reads as
            // `INTERNAL`; that is the right reading of a handler that
            // stopped mid-stream.
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

/// The sending half of a [`GrpcBody`].
///
/// Dropping the sender without [`MessageSender::finish`] ends the stream
/// without a status.
#[derive(Debug)]
pub struct MessageSender {
    parts: mpsc::Sender<Part>,
}

/// The stream's reader has gone away: the connection closed or the peer
/// reset the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the gRPC stream's reader has gone away")]
pub struct StreamClosed;

impl MessageSender {
    /// Sends one message.
    ///
    /// # Errors
    /// [`StreamClosed`] when nothing reads the body any more.
    pub async fn send<M: Message>(&self, message: &M) -> Result<(), StreamClosed> {
        self.parts
            .send(Part::Data(frame(message)))
            .await
            .map_err(|_| StreamClosed)
    }

    /// Sends bytes as they are, without a prefix: for a client that stands
    /// in for Envoy and wants to send a frame the server should refuse.
    ///
    /// # Errors
    /// [`StreamClosed`] when nothing reads the body any more.
    pub async fn send_raw(&self, bytes: Bytes) -> Result<(), StreamClosed> {
        self.parts
            .send(Part::Data(bytes))
            .await
            .map_err(|_| StreamClosed)
    }

    /// Ends the stream with `status`.
    pub async fn finish(self, status: Status) {
        // Nothing to do if the reader is gone: the status had no reader.
        let _sent = self.parts.send(Part::Trailers(status.trailers())).await;
    }
}

/// A streaming response and the handle that feeds it.
///
/// `capacity` bounds how many parts may wait for the connection to take
/// them; a sender blocks beyond it, which is the backpressure a slow Envoy
/// connection exerts on the processing path.
#[must_use]
pub fn streaming_response(capacity: usize) -> (Response<GrpcBody>, MessageSender) {
    let (tx, rx) = mpsc::channel(capacity.max(1));
    let body = GrpcBody {
        parts: rx,
        done: false,
    };
    (grpc_headers(body), MessageSender { parts: tx })
}

/// A response that carries one message and ends `OK`.
#[must_use]
pub fn unary_response<M: Message>(message: &M) -> Response<GrpcBody> {
    let (response, sender) = streaming_response(2);
    // Capacity 2 holds both parts, so neither send waits for the reader.
    let _sent = sender.parts.try_send(Part::Data(frame(message)));
    let _sent = sender
        .parts
        .try_send(Part::Trailers(Status::ok().trailers()));
    response
}

/// A response that carries no message: the status is in the headers, as
/// gRPC's "trailers-only" form has it.
#[must_use]
pub fn status_response(status: Status) -> Response<GrpcBody> {
    let (_tx, rx) = mpsc::channel(1);
    let mut response = grpc_headers(GrpcBody {
        parts: rx,
        done: true,
    });
    response.headers_mut().extend(status.trailers());
    response
}

fn grpc_headers(body: GrpcBody) -> Response<GrpcBody> {
    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE_GRPC));
    response
}

/// Why a request is not a gRPC call this server can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotGrpc {
    /// The method is not `POST`.
    Method,
    /// The content type is not `application/grpc` or a `+proto` form of it.
    ContentType,
}

impl NotGrpc {
    /// The plain HTTP response such a request gets. It is not a gRPC
    /// status: a client that did not speak gRPC would not read one.
    #[must_use]
    pub fn response(self) -> Response<GrpcBody> {
        let (_tx, rx) = mpsc::channel(1);
        let mut response = Response::new(GrpcBody {
            parts: rx,
            done: true,
        });
        *response.status_mut() = match self {
            Self::Method => StatusCode::METHOD_NOT_ALLOWED,
            Self::ContentType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        };
        response
    }
}

/// Checks that `request` is a gRPC call.
///
/// # Errors
/// The method or the content type is not gRPC's.
pub fn expect_grpc<B>(request: &Request<B>) -> Result<(), NotGrpc> {
    if request.method() != Method::POST {
        return Err(NotGrpc::Method);
    }
    let content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let accepted = content_type == CONTENT_TYPE_GRPC
        || content_type
            .strip_prefix(CONTENT_TYPE_GRPC)
            .is_some_and(|rest| rest.starts_with('+') || rest.starts_with(';'));
    if accepted {
        Ok(())
    } else {
        Err(NotGrpc::ContentType)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_is_the_prefix_then_the_message() {
        let message = crate::proto::HttpBody {
            body: b"abc".to_vec(),
            end_of_stream: true,
        };
        let framed = frame(&message);
        assert_eq!(framed.first(), Some(&0));
        let len = framed.get(1..5).map_or(0, |len| (&*len).get_u32());
        assert_eq!(usize::try_from(len).unwrap_or(0), message.encoded_len());
        assert_eq!(framed.len(), PREFIX_LEN + message.encoded_len());
    }

    #[test]
    fn a_status_becomes_trailers() {
        let trailers = Status::new(Code::RESOURCE_EXHAUSTED, "message too large").trailers();
        assert_eq!(
            trailers.get(GRPC_STATUS).map(HeaderValue::as_bytes),
            Some(b"8".as_slice())
        );
        assert_eq!(
            trailers.get(GRPC_MESSAGE).map(HeaderValue::as_bytes),
            Some(b"message too large".as_slice())
        );
        assert!(Status::ok().trailers().get(GRPC_MESSAGE).is_none());
    }

    #[test]
    fn only_post_with_a_grpc_content_type_is_grpc() {
        let ok = Request::post("/x")
            .header(CONTENT_TYPE, "application/grpc+proto")
            .body(())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(expect_grpc(&ok), Ok(()));
        let get = Request::get("/x")
            .header(CONTENT_TYPE, CONTENT_TYPE_GRPC)
            .body(())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(expect_grpc(&get), Err(NotGrpc::Method));
        let json = Request::post("/x")
            .header(CONTENT_TYPE, "application/json")
            .body(())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(expect_grpc(&json), Err(NotGrpc::ContentType));
        let lookalike = Request::post("/x")
            .header(CONTENT_TYPE, "application/grpcx")
            .body(())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(expect_grpc(&lookalike), Err(NotGrpc::ContentType));
    }
}
