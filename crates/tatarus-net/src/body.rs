//! Reading a body up to a limit, and the response builders services share.
//!
//! Nothing here parses a body. A service reads the bytes with
//! [`read_limited`] and hands them to the strict parser of its own format.

use std::pin::pin;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Body;
use tokio::time::Instant;

/// The most memory reserved for a body before any of it has arrived. A peer
/// can announce a length it never sends, so the announcement alone reserves
/// little.
const INITIAL_CAPACITY_MAX: usize = 64 * 1024;

/// Why a body was not read.
#[derive(Debug, thiserror::Error)]
pub enum BodyError<E> {
    /// The body is, or announced itself to be, longer than the limit.
    #[error("the body is larger than the limit of {limit} bytes")]
    TooLarge {
        /// The limit that was exceeded, in bytes.
        limit: usize,
    },
    /// The transport failed, or the peer ended the body early.
    #[error("the body could not be read")]
    Read(#[source] E),
    /// The body was not complete at the deadline.
    #[error("the body was not complete at the deadline")]
    DeadlineExceeded,
}

/// Reads a whole body of at most `max_bytes` bytes.
///
/// A body that announces a longer length (`Content-Length`, or the length of
/// an HTTP/2 stream) is refused before a byte of it is read. A body that
/// announces nothing is read until it ends or passes the limit, and reading
/// stops at that point: no more than one frame beyond the limit is ever held.
/// Trailers are discarded.
///
/// # Errors
/// Returns [`BodyError::TooLarge`] for a body over the limit and
/// [`BodyError::Read`] when the body fails.
pub async fn read_limited<B>(body: B, max_bytes: usize) -> Result<Bytes, BodyError<B::Error>>
where
    B: Body,
{
    let too_large = || BodyError::TooLarge { limit: max_bytes };
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let announced = body.size_hint().lower();
    if announced > limit {
        return Err(too_large());
    }
    let reserve = usize::try_from(announced)
        .unwrap_or(usize::MAX)
        .min(INITIAL_CAPACITY_MAX);
    let mut collected = BytesMut::with_capacity(reserve);
    let mut body = pin!(body);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(BodyError::Read)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.remaining() > max_bytes.saturating_sub(collected.len()) {
            return Err(too_large());
        }
        collected.put(data);
    }
    Ok(collected.freeze())
}

/// As [`read_limited`], and gives up at `deadline`.
///
/// A response's headers can arrive in time and its body can still trickle in
/// for ever; this bounds the second half.
///
/// # Errors
/// As [`read_limited`], and [`BodyError::DeadlineExceeded`] when the body is
/// not complete at `deadline`.
pub async fn read_limited_within<B>(
    body: B,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Bytes, BodyError<B::Error>>
where
    B: Body,
{
    match tokio::time::timeout_at(deadline, read_limited(body, max_bytes)).await {
        Ok(result) => result,
        Err(_elapsed) => Err(BodyError::DeadlineExceeded),
    }
}

/// A response with a JSON body.
///
/// `body` is the serialised document; the caller serialises it. The response
/// is marked as not cacheable, because what services return through this
/// crate is a decision or a credential for one caller, and its content type
/// may not be guessed by the recipient.
#[must_use]
pub fn json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// A response with no body.
#[must_use]
pub fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use http::HeaderMap;
    use hyper::body::{Frame, SizeHint};

    use super::*;

    /// What a test body yields next.
    enum Step {
        Data(&'static [u8]),
        Trailers,
        Fail,
        Hang,
    }

    /// A body that plays a script, counts how often it is polled, and
    /// announces a length only when told to.
    struct Script {
        steps: VecDeque<Step>,
        polls: Arc<AtomicUsize>,
        announced: Option<u64>,
    }

    impl Script {
        fn new(steps: Vec<Step>) -> (Self, Arc<AtomicUsize>) {
            let polls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    steps: steps.into(),
                    polls: polls.clone(),
                    announced: None,
                },
                polls,
            )
        }
    }

    impl Body for Script {
        type Data = Bytes;
        type Error = &'static str;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            // A hanging body stays hanging: it is not consumed, so a second
            // poll cannot make it end.
            if matches!(self.steps.front(), Some(Step::Hang)) {
                return Poll::Pending;
            }
            match self.steps.pop_front() {
                None => Poll::Ready(None),
                Some(Step::Data(data)) => {
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(data)))))
                }
                Some(Step::Trailers) => Poll::Ready(Some(Ok(Frame::trailers(HeaderMap::new())))),
                Some(Step::Fail) => Poll::Ready(Some(Err("broken"))),
                Some(Step::Hang) => Poll::Pending,
            }
        }

        fn size_hint(&self) -> SizeHint {
            self.announced
                .map_or_else(SizeHint::default, SizeHint::with_exact)
        }
    }

    #[tokio::test]
    async fn a_body_exactly_at_the_limit_is_accepted() {
        let (body, _) = Script::new(vec![Step::Data(b"abcd"), Step::Data(b"efgh")]);
        assert_eq!(
            read_limited(body, 8).await.unwrap(),
            Bytes::from_static(b"abcdefgh")
        );

        let (mut body, _) = Script::new(vec![Step::Data(b"abcdefgh")]);
        body.announced = Some(8);
        assert_eq!(
            read_limited(body, 8).await.unwrap(),
            Bytes::from_static(b"abcdefgh")
        );

        let full = Full::new(Bytes::from_static(b"abcdefgh"));
        assert_eq!(read_limited(full, 8).await.unwrap().len(), 8);
    }

    #[tokio::test]
    async fn an_announced_length_one_byte_over_is_refused_before_anything_is_read() {
        let (mut body, polls) = Script::new(vec![Step::Data(b"abcdefghi")]);
        body.announced = Some(9);
        let error = read_limited(body, 8).await.unwrap_err();
        assert!(matches!(error, BodyError::TooLarge { limit: 8 }));
        assert_eq!(
            polls.load(Ordering::SeqCst),
            0,
            "the body must not be polled"
        );
    }

    #[tokio::test]
    async fn an_unannounced_body_one_byte_over_is_refused_and_reading_stops() {
        let (body, polls) = Script::new(vec![
            Step::Data(b"abcd"),
            Step::Data(b"efgh"),
            Step::Data(b"i"),
            Step::Data(b"never read"),
        ]);
        let error = read_limited(body, 8).await.unwrap_err();
        assert!(matches!(error, BodyError::TooLarge { limit: 8 }));
        assert_eq!(
            polls.load(Ordering::SeqCst),
            3,
            "reading stops at the frame that passes the limit"
        );
    }

    #[tokio::test]
    async fn a_single_oversized_frame_is_refused() {
        let (body, _) = Script::new(vec![Step::Data(b"abcdefghi")]);
        assert!(matches!(
            read_limited(body, 8).await,
            Err(BodyError::TooLarge { limit: 8 })
        ));
    }

    #[tokio::test]
    async fn a_zero_limit_accepts_only_an_empty_body() {
        let (body, _) = Script::new(vec![]);
        assert!(read_limited(body, 0).await.unwrap().is_empty());
        let (body, _) = Script::new(vec![Step::Data(b"a")]);
        assert!(matches!(
            read_limited(body, 0).await,
            Err(BodyError::TooLarge { limit: 0 })
        ));
    }

    #[tokio::test]
    async fn trailers_are_discarded_and_do_not_count() {
        let (body, _) = Script::new(vec![Step::Data(b"abcdefgh"), Step::Trailers]);
        assert_eq!(read_limited(body, 8).await.unwrap().len(), 8);
    }

    #[tokio::test]
    async fn a_failing_body_is_reported_as_a_read_error() {
        let (body, _) = Script::new(vec![Step::Data(b"ab"), Step::Fail]);
        assert!(matches!(
            read_limited(body, 8).await,
            Err(BodyError::Read("broken"))
        ));
    }

    #[tokio::test]
    async fn a_body_that_never_ends_is_cut_off_at_the_deadline() {
        let (body, _) = Script::new(vec![Step::Data(b"ab"), Step::Hang]);
        // A deadline that has already passed: no waiting, and the outcome
        // does not depend on timing.
        let result = read_limited_within(body, 8, Instant::now()).await;
        assert!(matches!(result, Err(BodyError::DeadlineExceeded)));
    }

    #[tokio::test]
    async fn a_complete_body_is_returned_within_the_deadline() {
        let (body, _) = Script::new(vec![Step::Data(b"ab")]);
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        assert_eq!(
            read_limited_within(body, 8, deadline).await.unwrap().len(),
            2
        );
    }

    #[test]
    fn a_json_response_is_typed_and_not_cacheable() {
        let response = json_response(StatusCode::FORBIDDEN, r#"{"ok":false}"#);
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            response.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(response.body().size_hint().exact(), Some(12));
    }

    #[test]
    fn an_empty_response_has_no_body_and_no_content_type() {
        let response = empty_response(StatusCode::NO_CONTENT);
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.body().size_hint().exact(), Some(0));
        assert!(response.headers().get(CONTENT_TYPE).is_none());
    }
}
