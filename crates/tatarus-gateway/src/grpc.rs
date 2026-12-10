//! gRPC over HTTP/2, server side, as far as Envoy's `ext_authz` and
//! `ext_proc` clients need it.
//!
//! A gRPC message on the wire is a five-byte prefix (one compression flag
//! byte, then the message length as a big-endian `u32`) followed by the
//! protobuf bytes. The call ends with trailers carrying `grpc-status` and,
//! on failure, `grpc-message`. A call the server refuses before reading it
//! gets a "trailers-only" reply: the status rides in the response headers
//! and the body is empty.
//!
//! The gateway never accepts a compressed message (it advertises no
//! `grpc-accept-encoding`, so a conforming client never sends one), never
//! buffers a message larger than its configured maximum, and reads the
//! call's deadline from `grpc-timeout`.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Response};
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::mpsc;

/// Length of the gRPC message prefix: compression flag plus `u32` length.
pub const PREFIX_LEN: usize = 5;

/// The `content-type` of a gRPC call.
pub const CONTENT_TYPE: &str = "application/grpc";

/// The gRPC status codes the gateway returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// `OK` (0).
    Ok,
    /// `INVALID_ARGUMENT` (3): the message could not be decoded.
    InvalidArgument,
    /// `DEADLINE_EXCEEDED` (4): the decision did not finish in time.
    DeadlineExceeded,
    /// `PERMISSION_DENIED` (7).
    PermissionDenied,
    /// `RESOURCE_EXHAUSTED` (8): a message over the size limit.
    ResourceExhausted,
    /// `FAILED_PRECONDITION` (9): a message out of order on a stream.
    FailedPrecondition,
    /// `UNIMPLEMENTED` (12): a method or encoding the gateway does not serve.
    Unimplemented,
    /// `INTERNAL` (13).
    Internal,
    /// `UNAVAILABLE` (14): the gateway is shutting down or overloaded.
    Unavailable,
}

impl Code {
    /// The numeric code carried in `grpc-status`.
    #[must_use]
    pub const fn value(self) -> u8 {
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

/// A gRPC status with a fixed message: the gateway never echoes request
/// content, key material or internal error text into `grpc-message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// The status code.
    pub code: Code,
    /// A fixed, percent-encoding-free message.
    pub message: &'static str,
}

impl Status {
    /// `OK`.
    pub const OK: Self = Self::new(Code::Ok, "");
    /// The method is not one the gateway serves.
    pub const UNIMPLEMENTED_METHOD: Self = Self::new(Code::Unimplemented, "method not served");
    /// The request is not `application/grpc`, or uses a compressed message.
    pub const UNSUPPORTED_ENCODING: Self = Self::new(Code::Unimplemented, "encoding not supported");
    /// A message prefix or protobuf body that could not be decoded.
    pub const MALFORMED: Self = Self::new(Code::InvalidArgument, "malformed message");
    /// A message over the configured size limit.
    pub const TOO_LARGE: Self = Self::new(Code::ResourceExhausted, "message too large");
    /// A unary call that carried no message, or more than one.
    pub const WRONG_MESSAGE_COUNT: Self = Self::new(
        Code::InvalidArgument,
        "unary call needs exactly one message",
    );
    /// The deadline passed before the decision was made.
    pub const DEADLINE: Self = Self::new(Code::DeadlineExceeded, "deadline exceeded");
    /// A `grpc-timeout` header that could not be read.
    pub const BAD_TIMEOUT: Self = Self::new(Code::InvalidArgument, "invalid grpc-timeout");
    /// A message that is not valid at this point of the stream.
    pub const OUT_OF_ORDER: Self = Self::new(Code::FailedPrecondition, "message out of order");
    /// The gateway is shutting down or out of capacity.
    pub const UNAVAILABLE: Self = Self::new(Code::Unavailable, "gateway unavailable");
    /// A failure inside the gateway.
    pub const INTERNAL: Self = Self::new(Code::Internal, "internal error");

    /// A status with `code` and the fixed `message`.
    #[must_use]
    pub const fn new(code: Code, message: &'static str) -> Self {
        Self { code, message }
    }

    /// The status as trailer (or trailers-only header) fields.
    #[must_use]
    pub fn to_headers(self) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(
            "grpc-status",
            HeaderValue::from(u16::from(self.code.value())),
        );
        if !self.message.is_empty()
            && let Ok(value) = HeaderValue::from_str(self.message)
        {
            map.insert("grpc-message", value);
        }
        map
    }
}

/// Encodes one protobuf message as an uncompressed, length-prefixed gRPC
/// message.
///
/// # Errors
/// [`Status::INTERNAL`] when the encoded message does not fit a `u32`
/// length, which the gateway's own replies never reach.
pub fn encode<M: prost::Message>(message: &M) -> Result<Bytes, Status> {
    let len = message.encoded_len();
    let prefix_len = u32::try_from(len).map_err(|_| Status::INTERNAL)?;
    let mut buf = BytesMut::with_capacity(len.saturating_add(PREFIX_LEN));
    buf.put_u8(0);
    buf.put_u32(prefix_len);
    message.encode(&mut buf).map_err(|_| Status::INTERNAL)?;
    Ok(buf.freeze())
}

/// Reassembles length-prefixed gRPC messages from HTTP/2 data frames.
///
/// It holds at most one message prefix plus `max_message` bytes, and fails
/// on the prefix of a message that is compressed or longer than
/// `max_message`, before buffering its body.
#[derive(Debug)]
pub struct Decoder {
    buf: BytesMut,
    max_message: usize,
}

impl Decoder {
    /// A decoder accepting messages of up to `max_message` bytes.
    #[must_use]
    pub fn new(max_message: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_message,
        }
    }

    /// Appends received bytes.
    ///
    /// # Errors
    /// [`Status::TOO_LARGE`] when the buffered bytes exceed one maximal
    /// message plus its prefix: a peer cannot make the gateway hold more.
    pub fn push(&mut self, data: &[u8]) -> Result<(), Status> {
        let limit = self.max_message.saturating_add(PREFIX_LEN);
        if self.buf.len().saturating_add(data.len()) > limit {
            // Look at the prefix first: a well-formed oversize message is
            // reported as such, anything else is the same refusal.
            return Err(Status::TOO_LARGE);
        }
        self.buf.extend_from_slice(data);
        self.check_prefix()
    }

    fn check_prefix(&self) -> Result<(), Status> {
        let Some(Ok([flag, a, b, c, d])) =
            self.buf.get(..PREFIX_LEN).map(<[u8; PREFIX_LEN]>::try_from)
        else {
            return Ok(());
        };
        match flag {
            0 => {}
            1 => return Err(Status::UNSUPPORTED_ENCODING),
            _ => return Err(Status::MALFORMED),
        }
        let len =
            usize::try_from(u32::from_be_bytes([a, b, c, d])).map_err(|_| Status::TOO_LARGE)?;
        if len > self.max_message {
            return Err(Status::TOO_LARGE);
        }
        Ok(())
    }

    /// The next complete message, if one has fully arrived.
    ///
    /// # Errors
    /// The same refusals as [`Decoder::push`].
    pub fn next_message(&mut self) -> Result<Option<Bytes>, Status> {
        self.check_prefix()?;
        let Some(prefix) = self.buf.get(1..PREFIX_LEN) else {
            return Ok(None);
        };
        let len_bytes: [u8; 4] = prefix.try_into().map_err(|_| Status::MALFORMED)?;
        let len = usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| Status::TOO_LARGE)?;
        let total = len.checked_add(PREFIX_LEN).ok_or(Status::TOO_LARGE)?;
        if self.buf.len() < total {
            return Ok(None);
        }
        self.buf.advance(PREFIX_LEN);
        Ok(Some(self.buf.split_to(len).freeze()))
    }

    /// Whether bytes of an incomplete message remain buffered.
    #[must_use]
    pub fn has_partial(&self) -> bool {
        !self.buf.is_empty()
    }
}

/// Decodes one protobuf message, mapping any failure to
/// [`Status::MALFORMED`].
///
/// # Errors
/// [`Status::MALFORMED`] when `bytes` is not a valid encoding of `M`.
pub fn decode<M: prost::Message + Default>(bytes: Bytes) -> Result<M, Status> {
    M::decode(bytes).map_err(|_| Status::MALFORMED)
}

/// Reads the `grpc-timeout` request header.
///
/// The value is one to eight ASCII digits followed by a unit: `H`ours,
/// `M`inutes, `S`econds, `m`illiseconds, `u`microseconds or `n`anoseconds.
///
/// # Errors
/// [`Status::BAD_TIMEOUT`] for any other value.
pub fn parse_timeout(value: &HeaderValue) -> Result<Duration, Status> {
    let bytes = value.as_bytes();
    let (unit, digits) = bytes.split_last().ok_or(Status::BAD_TIMEOUT)?;
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(Status::BAD_TIMEOUT);
    }
    let text = std::str::from_utf8(digits).map_err(|_| Status::BAD_TIMEOUT)?;
    let amount: u64 = text.parse().map_err(|_| Status::BAD_TIMEOUT)?;
    let duration = match unit {
        b'H' => Duration::from_secs(amount.saturating_mul(3_600)),
        b'M' => Duration::from_secs(amount.saturating_mul(60)),
        b'S' => Duration::from_secs(amount),
        b'm' => Duration::from_millis(amount),
        b'u' => Duration::from_micros(amount),
        b'n' => Duration::from_nanos(amount),
        _ => return Err(Status::BAD_TIMEOUT),
    };
    Ok(duration)
}

/// The body of a gRPC response: queued frames for a unary reply, or a
/// channel the stream handler writes messages and the closing trailers to.
#[derive(Debug)]
pub struct GrpcBody {
    queued: VecDeque<Frame<Bytes>>,
    channel: Option<mpsc::Receiver<Frame<Bytes>>>,
}

impl GrpcBody {
    /// An empty body, for a trailers-only reply.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            queued: VecDeque::new(),
            channel: None,
        }
    }

    /// A unary reply: one message, then trailers with `status`.
    #[must_use]
    pub fn unary(message: Bytes, status: Status) -> Self {
        let mut queued = VecDeque::with_capacity(2);
        queued.push_back(Frame::data(message));
        queued.push_back(Frame::trailers(status.to_headers()));
        Self {
            queued,
            channel: None,
        }
    }

    /// A streaming reply fed by `receiver`. The sender must end the stream
    /// with a trailers frame.
    #[must_use]
    pub fn streaming(receiver: mpsc::Receiver<Frame<Bytes>>) -> Self {
        Self {
            queued: VecDeque::new(),
            channel: Some(receiver),
        }
    }
}

impl Body for GrpcBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.queued.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        match self.channel.as_mut() {
            Some(receiver) => receiver.poll_recv(cx).map(|frame| frame.map(Ok)),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.queued.is_empty() && self.channel.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// A trailers-only reply carrying `status`.
#[must_use]
pub fn trailers_only(status: Status) -> Response<GrpcBody> {
    let mut response = Response::new(GrpcBody::empty());
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE),
    );
    headers.extend(status.to_headers());
    response
}

/// A reply with `body`, after the `content-type` response header.
#[must_use]
pub fn reply(body: GrpcBody) -> Response<GrpcBody> {
    let mut response = Response::new(body);
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_parse_every_unit() {
        let cases = [
            ("1H", Duration::from_secs(3_600)),
            ("2M", Duration::from_secs(120)),
            ("3S", Duration::from_secs(3)),
            ("250m", Duration::from_millis(250)),
            ("7u", Duration::from_micros(7)),
            ("99999999n", Duration::from_nanos(99_999_999)),
        ];
        for (text, want) in cases {
            assert_eq!(parse_timeout(&HeaderValue::from_static(text)), Ok(want));
        }
        for bad in ["", "S", "123456789S", "10x", "-1S", "1.5S"] {
            assert_eq!(
                parse_timeout(&HeaderValue::from_static(bad)),
                Err(Status::BAD_TIMEOUT),
                "{bad}"
            );
        }
    }

    #[test]
    fn decoder_reassembles_split_messages() {
        let message = crate::proto::RpcStatus {
            code: 7,
            message: "x".to_owned(),
        };
        let wire = encode(&message).unwrap();
        let mut decoder = Decoder::new(64);
        let (a, b) = wire.split_at(3);
        decoder.push(a).unwrap();
        assert_eq!(decoder.next_message().unwrap(), None);
        decoder.push(b).unwrap();
        let got: crate::proto::RpcStatus =
            decode(decoder.next_message().unwrap().unwrap()).unwrap();
        assert_eq!(got, message);
        assert!(!decoder.has_partial());
    }

    #[test]
    fn decoder_refuses_oversize_and_compressed_prefixes() {
        let mut decoder = Decoder::new(16);
        assert_eq!(decoder.push(&[0, 0, 0, 0, 17]), Err(Status::TOO_LARGE));
        let mut decoder = Decoder::new(16);
        assert_eq!(
            decoder.push(&[1, 0, 0, 0, 1]),
            Err(Status::UNSUPPORTED_ENCODING)
        );
        let mut decoder = Decoder::new(16);
        assert_eq!(decoder.push(&[9, 0, 0, 0, 1]), Err(Status::MALFORMED));
        let mut decoder = Decoder::new(4);
        assert_eq!(decoder.push(&[0; 10]), Err(Status::TOO_LARGE));
    }
}
