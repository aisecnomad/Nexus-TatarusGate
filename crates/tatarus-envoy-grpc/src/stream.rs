//! One `ext_proc` stream, as the enforcement sees it.
//!
//! Envoy opens a stream for each request it processes. On it Envoy sends the
//! request headers, then (in the governed mode) the whole buffered request
//! body, then, once the backend has answered, the response headers and the
//! whole buffered response body. For each message the server answers once,
//! and the answer decides what Envoy does with that part.
//!
//! [`Stream`] gives the enforcement those messages as [`Event`]s and takes its
//! answers, and it keeps the three bounds the enforcement must not have to
//! remember: every message is size-capped, no wait outlasts the stream's
//! deadline, and an answer that Envoy is not reading cannot be queued for
//! ever.
//!
//! What a stream says about itself is [`Observed`]: the body modes and the
//! observability flag Envoy reports. They are the only filter settings that
//! are on the wire, so they are the only ones the enforcement can check
//! against what it expects.

use std::fmt;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use hyper::body::Body;
use prost::Message;
use tatarus_net::BoxError;
use tokio::time::{Instant, timeout, timeout_at};

use crate::grpc::{self, Closed, MessageReader, ReadError, Status, Writer};
use crate::proto::{
    BodySendMode, HttpBody, Metadata, ProcessingRequest, ProcessingResponse, ProtocolConfiguration,
    processing_request::Request,
};
use crate::translate::{self, HeaderList};

/// The body of a call's request: a run of length-prefixed messages.
pub type RequestBody = Pin<Box<dyn Body<Data = Bytes, Error = BoxError> + Send>>;

/// How long [`Stream::finish`] waits for Envoy to take the closing status
/// before it gives the stream up.
const FINISH_GRACE: Duration = Duration::from_secs(2);

/// What went wrong on a stream. Each fault ends the stream: the enforcement
/// settles whatever the call holds and the stream closes with an error
/// status, which Envoy, configured to fail closed, turns into a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// A message could not be read from the stream.
    #[error("a message could not be read: {0}")]
    Read(ReadError),
    /// A message is not a well-formed processing request, or is one this
    /// server does not accept (a compressed body, no content).
    #[error("a message is not a processing request this server accepts")]
    Malformed,
    /// A message after the first said the filter is in observability mode, in
    /// which Envoy ignores the answers.
    #[error("a message reported observability mode")]
    Observability,
    /// The stream outlasted its deadline.
    #[error("the stream passed its deadline")]
    Deadline,
    /// Envoy stopped reading: it reset the stream or the connection ended.
    #[error("the peer closed the stream")]
    Closed,
    /// An answer could not be framed.
    #[error("an answer could not be encoded")]
    Encode,
}

/// One part of the exchange, as Envoy sent it.
///
/// `Debug` shows what kind of part it is and how big, never a header value or
/// a byte of a body.
pub enum Event {
    /// The request's headers. `end_of_stream` is set when the request has no
    /// body, so no body message follows.
    RequestHeaders {
        /// The headers, pseudo-headers included.
        headers: HeaderList,
        /// Whether the request ends here.
        end_of_stream: bool,
    },
    /// The request body. In the governed buffered mode it is all of it, and
    /// `end_of_stream` is set.
    RequestBody {
        /// The bytes.
        body: Vec<u8>,
        /// Whether the request ends here.
        end_of_stream: bool,
    },
    /// The request's trailers. Only their names are kept: a governed exchange
    /// carries no trailers, and the names are what is removed.
    RequestTrailers {
        /// The lowercase names of the trailers.
        names: Vec<String>,
    },
    /// The backend's response headers.
    ResponseHeaders {
        /// The headers, pseudo-headers included.
        headers: HeaderList,
        /// Whether the response ends here.
        end_of_stream: bool,
    },
    /// The backend's response body, all of it in the buffered mode.
    ResponseBody {
        /// The bytes.
        body: Vec<u8>,
        /// Whether the response ends here.
        end_of_stream: bool,
    },
    /// The response's trailers. Only their names are kept.
    ResponseTrailers {
        /// The lowercase names of the trailers.
        names: Vec<String>,
    },
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestHeaders {
                headers,
                end_of_stream,
            } => f
                .debug_struct("RequestHeaders")
                .field("headers", headers)
                .field("end_of_stream", end_of_stream)
                .finish(),
            Self::ResponseHeaders {
                headers,
                end_of_stream,
            } => f
                .debug_struct("ResponseHeaders")
                .field("headers", headers)
                .field("end_of_stream", end_of_stream)
                .finish(),
            Self::RequestBody {
                body,
                end_of_stream,
            } => f
                .debug_struct("RequestBody")
                .field("len", &body.len())
                .field("end_of_stream", end_of_stream)
                .finish(),
            Self::ResponseBody {
                body,
                end_of_stream,
            } => f
                .debug_struct("ResponseBody")
                .field("len", &body.len())
                .field("end_of_stream", end_of_stream)
                .finish(),
            Self::RequestTrailers { names } => f
                .debug_struct("RequestTrailers")
                .field("names", names)
                .finish(),
            Self::ResponseTrailers { names } => f
                .debug_struct("ResponseTrailers")
                .field("names", names)
                .finish(),
        }
    }
}

/// What Envoy says its filter is set to, from the first message of a stream.
///
/// A mode that is absent or that this server does not know is `None`, which
/// the enforcement treats as unverified and so as a violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Observed {
    /// Whether Envoy runs the filter in observability mode.
    pub observability_mode: bool,
    /// The request body mode in `protocol_config`.
    pub request_body_mode: Option<BodySendMode>,
    /// The response body mode in `protocol_config`.
    pub response_body_mode: Option<BodySendMode>,
}

impl Observed {
    /// What the first message of a stream says.
    pub(crate) fn of_first(
        observability_mode: bool,
        protocol: Option<ProtocolConfiguration>,
    ) -> Self {
        Self {
            observability_mode,
            request_body_mode: protocol
                .and_then(|p| BodySendMode::try_from(p.request_body_mode).ok()),
            response_body_mode: protocol
                .and_then(|p| BodySendMode::try_from(p.response_body_mode).ok()),
        }
    }
}

/// A message read, with the parts the shell needs besides the event.
pub(crate) struct Decoded {
    pub(crate) event: Event,
    pub(crate) observability_mode: bool,
    pub(crate) protocol: Option<ProtocolConfiguration>,
    pub(crate) metadata: Option<Metadata>,
}

/// The names of a message's trailers, lowercase. The values are wiped.
fn trailer_names(trailers: Option<crate::proto::HeaderMap>) -> Result<Vec<String>, Fault> {
    let mut map = trailers.unwrap_or_default();
    let list = HeaderList::from_map(&mut map).map_err(|_| Fault::Malformed)?;
    Ok(list.names().map(str::to_owned).collect())
}

/// Reads one framed message's payload.
pub(crate) fn decode(payload: &[u8]) -> Result<Decoded, Fault> {
    let ProcessingRequest {
        request,
        metadata_context,
        observability_mode,
        protocol_config,
    } = ProcessingRequest::decode(payload).map_err(|_| Fault::Malformed)?;
    let headers = |headers: Option<crate::proto::HeaderMap>| {
        let mut map = headers.unwrap_or_default();
        HeaderList::from_map(&mut map).map_err(|_| Fault::Malformed)
    };
    let body = |message: HttpBody| {
        if message.grpc_message_compressed {
            return Err(Fault::Malformed);
        }
        Ok((
            message.body,
            message.end_of_stream || message.end_of_stream_without_message,
        ))
    };
    let event = match request.ok_or(Fault::Malformed)? {
        Request::RequestHeaders(message) => Event::RequestHeaders {
            headers: headers(message.headers)?,
            end_of_stream: message.end_of_stream,
        },
        Request::ResponseHeaders(message) => Event::ResponseHeaders {
            headers: headers(message.headers)?,
            end_of_stream: message.end_of_stream,
        },
        Request::RequestBody(message) => {
            let (body, end_of_stream) = body(message)?;
            Event::RequestBody {
                body,
                end_of_stream,
            }
        }
        Request::ResponseBody(message) => {
            let (body, end_of_stream) = body(message)?;
            Event::ResponseBody {
                body,
                end_of_stream,
            }
        }
        Request::RequestTrailers(message) => Event::RequestTrailers {
            names: trailer_names(message.trailers)?,
        },
        Request::ResponseTrailers(message) => Event::ResponseTrailers {
            names: trailer_names(message.trailers)?,
        },
    };
    Ok(Decoded {
        event,
        observability_mode,
        protocol: protocol_config,
        metadata: metadata_context,
    })
}

/// Frames an answer for the wire and wipes what the message held.
///
/// An answer can carry the credential that was minted for the call and the
/// body the Engine released. They are zeroed once the framed copy exists,
/// whether or not framing succeeded, so the decoded message leaves nothing
/// behind. (The framed copy belongs to the HTTP/2 layer from then on.)
fn frame(response: &mut ProcessingResponse) -> Result<Bytes, Fault> {
    let framed = grpc::encode_message(response).map_err(|_| Fault::Encode);
    translate::wipe(response);
    framed
}

/// One `ext_proc` stream: its messages in, its answers out, under one
/// deadline.
///
/// Dropping a stream that has not been [finished](Stream::finish) ends the
/// call with an internal-error status, so a task that fails never leaves
/// Envoy waiting.
pub struct Stream {
    reader: MessageReader<RequestBody>,
    first: Option<Event>,
    observed: Observed,
    writer: Option<Writer>,
    deadline: Instant,
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("observed", &self.observed)
            .finish_non_exhaustive()
    }
}

impl Stream {
    /// A stream whose first message has been read. The shell builds it.
    pub(crate) const fn new(
        reader: MessageReader<RequestBody>,
        first: Event,
        observed: Observed,
        writer: Writer,
        deadline: Instant,
    ) -> Self {
        Self {
            reader,
            first: Some(first),
            observed,
            writer: Some(writer),
            deadline,
        }
    }

    /// What Envoy reported about its filter in the first message.
    #[must_use]
    pub const fn observed(&self) -> Observed {
        self.observed
    }

    /// When the stream ends whatever it is doing.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Whether Envoy has stopped reading answers.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.writer.as_ref().is_none_or(Writer::is_closed)
    }

    /// The next part of the exchange: the first one, already read, and then
    /// each message as it arrives. `None` when Envoy has finished sending.
    ///
    /// # Errors
    /// A [`Fault`] for a message that cannot be used, for a later message in
    /// observability mode and for the deadline. After a fault the stream is
    /// of no further use.
    pub async fn next(&mut self) -> Result<Option<Event>, Fault> {
        if let Some(first) = self.first.take() {
            return Ok(Some(first));
        }
        let payload = match timeout_at(self.deadline, self.reader.next()).await {
            Ok(Ok(Some(payload))) => payload,
            Ok(Ok(None)) => return Ok(None),
            Ok(Err(error)) => return Err(Fault::Read(error)),
            Err(_elapsed) => return Err(Fault::Deadline),
        };
        let decoded = decode(&payload)?;
        // Envoy ignores the answers to a stream in observability mode, so a
        // stream that turns it on part-way has stopped being enforced.
        if decoded.observability_mode {
            return Err(Fault::Observability);
        }
        Ok(Some(decoded.event))
    }

    /// Sends one answer.
    ///
    /// Header values and the body in `response` are wiped once it is encoded.
    ///
    /// # Errors
    /// [`Fault::Closed`] when Envoy has stopped reading, and
    /// [`Fault::Deadline`] when it did not take the answer before the
    /// stream's deadline.
    pub async fn send(&mut self, mut response: ProcessingResponse) -> Result<(), Fault> {
        let framed = frame(&mut response)?;
        let writer = self.writer.as_ref().ok_or(Fault::Closed)?;
        match timeout_at(self.deadline, writer.send(framed)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(Closed)) => Err(Fault::Closed),
            Err(_elapsed) => Err(Fault::Deadline),
        }
    }

    /// Ends the call with `status`. Best effort: Envoy that does not take the
    /// status within a short grace has stopped listening.
    pub async fn finish(mut self, status: Status) {
        if let Some(writer) = self.writer.take() {
            timeout(FINISH_GRACE, writer.finish(status)).await.ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use tokio::sync::mpsc;

    use super::*;
    use crate::grpc::{Code, encode_message};
    use crate::proto::{
        BodyResponse, CommonResponse, HeaderMap, HeaderValue, HttpHeaders, HttpTrailers,
        processing_response,
    };
    use crate::testing::ChannelBody;

    fn first_event() -> Event {
        Event::RequestHeaders {
            headers: HeaderList::default(),
            end_of_stream: false,
        }
    }

    /// A stream over a channel the test feeds, and the response the peer reads.
    fn stream_with(
        deadline: Duration,
    ) -> (
        Stream,
        mpsc::UnboundedSender<Result<Bytes, BoxError>>,
        http::Response<grpc::ResponseBody>,
    ) {
        let (feed, body) = ChannelBody::open();
        let (response, writer) = grpc::streaming();
        let stream = Stream::new(
            MessageReader::new(body, 1024),
            first_event(),
            Observed::default(),
            writer,
            Instant::now().checked_add(deadline).unwrap(),
        );
        (stream, feed, response)
    }

    fn framed<M: Message>(message: &M) -> Result<Bytes, BoxError> {
        Ok(encode_message(message).unwrap())
    }

    fn request(request: Request) -> ProcessingRequest {
        ProcessingRequest {
            request: Some(request),
            ..ProcessingRequest::default()
        }
    }

    fn headers_of(pairs: &[(&str, &str)]) -> HttpHeaders {
        HttpHeaders {
            headers: Some(HeaderMap {
                headers: pairs
                    .iter()
                    .map(|(k, v)| HeaderValue {
                        key: (*k).to_owned(),
                        value: String::new(),
                        raw_value: v.as_bytes().to_vec(),
                    })
                    .collect(),
            }),
            end_of_stream: false,
        }
    }

    #[test]
    fn every_kind_of_message_decodes_to_its_event() {
        let cases = [
            request(Request::RequestHeaders(headers_of(&[("a", "b")]))),
            request(Request::ResponseHeaders(headers_of(&[(":status", "200")]))),
            request(Request::RequestBody(HttpBody {
                body: b"abc".to_vec(),
                end_of_stream: true,
                ..HttpBody::default()
            })),
            request(Request::ResponseBody(HttpBody {
                body: b"abcd".to_vec(),
                end_of_stream: true,
                ..HttpBody::default()
            })),
            request(Request::RequestTrailers(HttpTrailers::default())),
            request(Request::ResponseTrailers(HttpTrailers::default())),
        ];
        let shown: Vec<String> = cases
            .iter()
            .map(|message| format!("{:?}", decode(&message.encode_to_vec()).unwrap().event))
            .collect();
        assert!(shown[0].starts_with("RequestHeaders"), "{shown:?}");
        assert!(shown[1].starts_with("ResponseHeaders"), "{shown:?}");
        assert!(
            shown[2].contains("len: 3") && shown[2].contains("true"),
            "{shown:?}"
        );
        assert!(shown[3].contains("len: 4"), "{shown:?}");
        assert!(shown[4].starts_with("RequestTrailers"), "{shown:?}");
        assert!(shown[5].starts_with("ResponseTrailers"), "{shown:?}");
    }

    #[test]
    fn an_empty_message_a_compressed_body_and_garbage_are_malformed() {
        assert_eq!(
            decode(&ProcessingRequest::default().encode_to_vec()).err(),
            Some(Fault::Malformed)
        );
        let compressed = request(Request::RequestBody(HttpBody {
            body: b"x".to_vec(),
            grpc_message_compressed: true,
            ..HttpBody::default()
        }));
        assert_eq!(
            decode(&compressed.encode_to_vec()).err(),
            Some(Fault::Malformed)
        );
        assert_eq!(decode(&[0xff, 0xff, 0xff]).err(), Some(Fault::Malformed));
    }

    #[test]
    fn a_body_that_ends_without_a_message_ends_the_request() {
        let message = request(Request::RequestBody(HttpBody {
            end_of_stream_without_message: true,
            ..HttpBody::default()
        }));
        let Event::RequestBody {
            body,
            end_of_stream,
        } = decode(&message.encode_to_vec()).unwrap().event
        else {
            panic!("not a body");
        };
        assert!(body.is_empty() && end_of_stream);
    }

    #[test]
    fn observed_settings_come_from_the_protocol_configuration_only() {
        let config = ProtocolConfiguration {
            request_body_mode: BodySendMode::Buffered as i32,
            response_body_mode: BodySendMode::Streamed as i32,
            send_body_without_waiting_for_header_response: false,
        };
        assert_eq!(
            Observed::of_first(true, Some(config)),
            Observed {
                observability_mode: true,
                request_body_mode: Some(BodySendMode::Buffered),
                response_body_mode: Some(BodySendMode::Streamed),
            }
        );
        // Absent, or a value this server does not know, is not a mode.
        assert_eq!(Observed::of_first(false, None), Observed::default());
        let unknown = ProtocolConfiguration {
            request_body_mode: 99,
            response_body_mode: -1,
            send_body_without_waiting_for_header_response: false,
        };
        assert_eq!(
            Observed::of_first(false, Some(unknown)),
            Observed::default()
        );
    }

    #[test]
    fn debug_shows_neither_header_values_nor_body_bytes() {
        let message = request(Request::RequestHeaders(headers_of(&[(
            "authorization",
            "Bearer t0k3n",
        )])));
        let headers = format!("{:?}", decode(&message.encode_to_vec()).unwrap().event);
        assert!(headers.contains("authorization") && !headers.contains("t0k3n"));
        let body = request(Request::RequestBody(HttpBody {
            body: b"sensitive".to_vec(),
            ..HttpBody::default()
        }));
        let body = format!("{:?}", decode(&body.encode_to_vec()).unwrap().event);
        assert!(
            !body.contains("sensitive") && !body.contains("115"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn the_first_message_comes_first_and_the_rest_follow_in_order() {
        let (mut stream, feed, _response) = stream_with(Duration::from_secs(5));
        feed.send(framed(&request(Request::RequestBody(HttpBody {
            body: b"one".to_vec(),
            end_of_stream: true,
            ..HttpBody::default()
        }))))
        .unwrap();
        feed.send(framed(&request(Request::ResponseTrailers(
            HttpTrailers::default(),
        ))))
        .unwrap();
        drop(feed);
        assert!(matches!(
            stream.next().await,
            Ok(Some(Event::RequestHeaders { .. }))
        ));
        assert!(matches!(
            stream.next().await,
            Ok(Some(Event::RequestBody {
                end_of_stream: true,
                ..
            }))
        ));
        assert!(matches!(
            stream.next().await,
            Ok(Some(Event::ResponseTrailers { .. }))
        ));
        // Envoy ended its side: that is not a fault.
        assert!(matches!(stream.next().await, Ok(None)));
    }

    #[tokio::test]
    async fn a_message_that_cannot_be_read_is_a_fault() {
        let (mut stream, feed, _response) = stream_with(Duration::from_secs(5));
        stream.next().await.ok();
        // Longer than the 1 KiB the stream was given.
        feed.send(Ok(Bytes::from_static(&[0, 0, 0, 0x10, 0])))
            .unwrap();
        assert_eq!(
            stream.next().await.err(),
            Some(Fault::Read(ReadError::TooLarge))
        );
    }

    #[tokio::test]
    async fn a_later_message_in_observability_mode_is_a_fault() {
        let (mut stream, feed, _response) = stream_with(Duration::from_secs(5));
        stream.next().await.ok();
        let mut message = request(Request::RequestTrailers(HttpTrailers::default()));
        message.observability_mode = true;
        feed.send(framed(&message)).unwrap();
        assert_eq!(stream.next().await.err(), Some(Fault::Observability));
    }

    #[tokio::test]
    async fn waiting_past_the_deadline_is_a_fault_not_a_hang() {
        let (mut stream, _feed, _response) = stream_with(Duration::from_millis(40));
        stream.next().await.ok();
        let started = Instant::now();
        assert_eq!(stream.next().await.err(), Some(Fault::Deadline));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn an_answer_is_framed_onto_the_response_and_ends_with_the_status() {
        let (mut stream, _feed, response) = stream_with(Duration::from_secs(5));
        stream
            .send(translate::continue_request_headers())
            .await
            .unwrap();
        stream.finish(Status::OK).await;
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let mut reader =
            MessageReader::new(crate::testing::ScriptedBytes::new(&[first.as_ref()]), 1024);
        let payload = reader.next().await.unwrap().unwrap();
        let answer = ProcessingResponse::decode(payload).unwrap();
        assert_eq!(
            answer.response,
            Some(processing_response::Response::RequestHeaders(
                crate::proto::HeadersResponse {
                    response: Some(CommonResponse::default())
                }
            ))
        );
        let trailers = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    }

    #[test]
    fn an_answer_is_wiped_once_it_is_framed() {
        let credential = tatarus_envoy::ExchangedCredential::bound(
            "minted-credential-0123",
            tatarus_core::ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap(),
            None,
            tatarus_core::Sha256Digest::from_bytes([0xAB; 32]),
        )
        .unwrap();
        let mut mutation = tatarus_envoy::HeaderMutation::strip_untrusted();
        mutation.set_authorization(&credential);
        let mut answer = translate::release_request_body(b"released-body-0123".to_vec(), &mutation);
        let framed = frame(&mut answer).unwrap();
        // The frame holds what was to be sent.
        for wanted in [&b"minted-credential-0123"[..], &b"released-body-0123"[..]] {
            assert!(framed.windows(wanted.len()).any(|window| window == wanted));
        }
        // The message the frame was made from holds none of it.
        let Some(processing_response::Response::RequestBody(BodyResponse {
            response: Some(common),
        })) = &answer.response
        else {
            panic!("not a request body answer");
        };
        let sent = &common.header_mutation.as_ref().unwrap().set_headers;
        assert!(!sent.is_empty());
        assert!(
            sent.iter()
                .filter_map(|option| option.header.as_ref())
                .all(|header| header.raw_value.is_empty() && header.value.is_empty())
        );
        let Some(crate::proto::BodyMutation {
            mutation: Some(crate::proto::body_mutation::Mutation::Body(released)),
        }) = &common.body_mutation
        else {
            panic!("no body mutation");
        };
        assert!(released.is_empty());
    }

    #[tokio::test]
    async fn sending_to_a_peer_that_went_away_is_a_fault() {
        let (mut stream, _feed, response) = stream_with(Duration::from_secs(5));
        assert!(!stream.is_closed());
        drop(response);
        assert!(stream.is_closed());
        assert_eq!(
            stream
                .send(translate::continue_request_headers())
                .await
                .err(),
            Some(Fault::Closed)
        );
    }

    #[tokio::test]
    async fn a_peer_that_never_reads_cannot_hold_the_stream_past_its_deadline() {
        let (mut stream, _feed, _response) = stream_with(Duration::from_millis(60));
        let mut outcome = Ok(());
        // The queue holds a few answers; a peer that reads none fills it.
        for _ in 0..16 {
            outcome = stream.send(translate::continue_request_headers()).await;
            if outcome.is_err() {
                break;
            }
        }
        assert_eq!(outcome, Err(Fault::Deadline));
    }

    #[tokio::test]
    async fn a_stream_dropped_without_a_status_ends_the_call_as_a_failure() {
        let (stream, _feed, response) = stream_with(Duration::from_secs(5));
        drop(stream);
        let mut body = response.into_body();
        let trailers = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(
            trailers.get("grpc-status").unwrap(),
            Code::Internal.number().to_string().as_str()
        );
    }

    #[tokio::test]
    async fn a_body_response_built_for_the_wire_is_the_one_that_is_sent() {
        // The answer that releases a request carries its replacement.
        let (mut stream, _feed, response) = stream_with(Duration::from_secs(5));
        let released = ProcessingResponse {
            response: Some(processing_response::Response::RequestBody(BodyResponse {
                response: Some(CommonResponse::default()),
            })),
        };
        stream.send(released).await.unwrap();
        let mut body = response.into_body();
        assert!(body.frame().await.unwrap().unwrap().is_data());
    }
}
