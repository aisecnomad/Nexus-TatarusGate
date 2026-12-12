//! Helpers the unit tests of several modules share.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::{Mutex, Once, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use prost::Message;
use tatarus_net::BoxError;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::grpc::{self, MessageReader, ResponseBody};
use crate::proto::{ProcessingRequest, ProcessingResponse};
use crate::stream::{self, Observed, RequestBody, Stream};

/// A request body the test feeds one chunk at a time. Dropping the sender
/// ends the body.
pub(crate) struct ChannelBody {
    chunks: mpsc::UnboundedReceiver<Result<Bytes, BoxError>>,
}

impl ChannelBody {
    /// The sender and the body, boxed as a stream expects it.
    pub(crate) fn open() -> (mpsc::UnboundedSender<Result<Bytes, BoxError>>, RequestBody) {
        let (sender, chunks) = mpsc::unbounded_channel();
        (sender, Box::pin(Self { chunks }))
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.chunks
            .poll_recv(cx)
            .map(|chunk| chunk.map(|chunk| chunk.map(Frame::data)))
    }
}

/// A body of fixed chunks that ends.
pub(crate) struct ScriptedBytes {
    chunks: VecDeque<Bytes>,
}

impl ScriptedBytes {
    pub(crate) fn new(chunks: &[&[u8]]) -> Self {
        Self {
            chunks: chunks.iter().map(|c| Bytes::copy_from_slice(c)).collect(),
        }
    }
}

impl Body for ScriptedBytes {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Poll::Ready(self.chunks.pop_front().map(|c| Ok(Frame::data(c))))
    }
}

/// The two ends of one `ext_proc` stream in a test: what Envoy sends, and
/// what it reads back.
pub(crate) struct Wire {
    feed: Option<mpsc::UnboundedSender<Result<Bytes, BoxError>>>,
    answers: Option<ResponseBody>,
    status: Option<i32>,
}

impl Wire {
    /// A stream, built as the shell builds one from its first message, and
    /// the other end of it.
    pub(crate) fn open(first: &ProcessingRequest, deadline: Duration) -> (Stream, Self) {
        let (feed, body) = ChannelBody::open();
        let (response, writer) = grpc::streaming();
        let decoded = stream::decode(&first.encode_to_vec()).unwrap();
        let observed = Observed::of_first(decoded.observability_mode, decoded.protocol);
        let stream = Stream::new(
            MessageReader::new(body, 1 << 20),
            decoded.event,
            observed,
            writer,
            Instant::now().checked_add(deadline).unwrap(),
        );
        (
            stream,
            Self {
                feed: Some(feed),
                answers: Some(response.into_body()),
                status: None,
            },
        )
    }

    /// Envoy sends a message. A stream that has already ended does not read
    /// it, which is not the test's concern.
    pub(crate) fn send(&self, message: &ProcessingRequest) {
        self.send_bytes(grpc::encode_message(message).unwrap());
    }

    /// Envoy sends raw bytes, framed or not.
    pub(crate) fn send_bytes(&self, bytes: Bytes) {
        if let Some(feed) = &self.feed {
            feed.send(Ok(bytes)).ok();
        }
    }

    /// Envoy finishes sending and goes on reading.
    pub(crate) fn half_close(&mut self) {
        self.feed = None;
    }

    /// Envoy stops reading answers and goes on sending.
    pub(crate) fn stop_reading(&mut self) {
        self.answers = None;
    }

    /// Envoy goes away: nothing more is sent and nothing more is read.
    pub(crate) fn hang_up(&mut self) {
        self.feed = None;
        self.answers = None;
    }

    /// The next answer, or `None` once the call has ended (its status is
    /// then in [`Wire::status`]). Fails the test if nothing comes in time.
    pub(crate) async fn answer(&mut self) -> Option<ProcessingResponse> {
        loop {
            let body = self.answers.as_mut()?;
            let frame = timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("an answer or the end of the call within 5 s");
            match frame {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        let mut reader =
                            MessageReader::new(ScriptedBytes::new(&[data.as_ref()]), 1 << 20);
                        let payload = reader.next().await.unwrap().unwrap();
                        return Some(ProcessingResponse::decode(payload).unwrap());
                    }
                    Err(frame) => {
                        let trailers = frame.into_trailers().unwrap();
                        self.status = trailers
                            .get("grpc-status")
                            .and_then(|status| status.to_str().ok())
                            .and_then(|status| status.parse().ok());
                        self.answers = None;
                    }
                },
                Some(Err(_)) | None => self.answers = None,
            }
        }
    }

    /// The gRPC status the call ended with, reading out whatever answers are
    /// still unread.
    pub(crate) async fn status(&mut self) -> Option<i32> {
        while self.answers.is_some() {
            self.answer().await;
        }
        self.status
    }
}

/// Every event the process logs, as text, from the first call of
/// [`logged`].
static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Records the events as one line of text each, for tests that check what is
/// never logged.
struct Capture;

struct Line<'a>(&'a mut String);

impl Visit for Line<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        write!(self.0, " {}={value:?}", field.name()).ok();
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _attributes: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut line = event.metadata().target().to_owned();
        event.record(&mut Line(&mut line));
        LOGGED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Starts recording the process's log events, once, and returns every line
/// recorded so far.
pub(crate) fn logged() -> Vec<String> {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Capture)
            .expect("no other log subscriber is installed in the tests");
    });
    LOGGED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}
