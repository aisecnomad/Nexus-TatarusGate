//! The exporter: spans go into a bounded queue and are sent to a collector
//! in batches, and nothing about that can block or fail a request.
//!
//! # The request path
//!
//! [`SpanSink::record`] puts a span in the queue or, if the queue is full,
//! drops it and counts it. It does not wait and has no error to return. The
//! queue takes its memory in blocks as it fills, up to its configured size,
//! and is the only memory the exporter holds beyond one batch.
//!
//! # The export
//!
//! [`ExportTask::run`] takes spans off the queue and sends a batch when it
//! is full or when the interval has passed since its first span. One batch
//! is one `POST /v1/traces` over mutual TLS to the collector that proved the
//! configured SPIFFE ID, inside the export deadline. A batch that is not
//! accepted is counted and dropped. It is not sent again: a collector that
//! is down costs the spans of the outage and nothing else.
//!
//! # Stopping
//!
//! The task stops when its shutdown signal completes or when every sink is
//! dropped. From that moment, what is still queued, and the batch in
//! flight, share one export deadline. An attempt that times out fails.
//! Spans still awaiting an attempt are abandoned. A task that is dropped
//! counts what it held as abandoned too.
//!
//! A trace is not evidence. What a call was and what was decided is in the
//! signed receipt, which is written before the answer and does not depend
//! on this.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_net::{Client, Destination, ExpectedServer};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::otlp::{MAX_ANSWER_BYTES, ServiceName, TRACES_PATH, export_request, rejected_spans};
use crate::span::Span;

/// The most spans a queue can be configured to hold.
pub const MAX_QUEUE_SPANS: usize = 65_536;
/// The most spans in one batch.
pub const MAX_BATCH_SPANS: usize = 1024;

/// Where spans go and how.
#[derive(Debug, Clone)]
pub struct ExporterConfig {
    /// The address of the collector's OTLP/HTTP listener, and the SPIFFE ID
    /// it must prove.
    pub collector: Destination,
    /// The service the spans are exported as.
    pub service: ServiceName,
    /// How many spans may wait to be sent: 1 to [`MAX_QUEUE_SPANS`].
    pub queue_spans: usize,
    /// How many spans go in one request: 1 to [`MAX_BATCH_SPANS`].
    pub batch_spans: usize,
    /// How long the task waits for a batch to fill once it has taken the
    /// batch's first span: 10 ms to 60 s. Time spent in the queue behind
    /// earlier batches is additional.
    pub batch_interval: Duration,
    /// How long one export may take: 100 ms to 30 s.
    pub export_deadline: Duration,
}

impl ExporterConfig {
    /// A configuration with a queue of 2048 spans, batches of 256, an
    /// interval of one second and an export deadline of five.
    #[must_use]
    pub const fn new(collector: Destination, service: ServiceName) -> Self {
        Self {
            collector,
            service,
            queue_spans: 2048,
            batch_spans: 256,
            batch_interval: Duration::from_secs(1),
            export_deadline: Duration::from_secs(5),
        }
    }
}

/// Why an exporter could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExporterError {
    /// The queue size is zero or over [`MAX_QUEUE_SPANS`].
    #[error("the queue holds 1 to 65536 spans")]
    Queue,
    /// The batch size is zero or over [`MAX_BATCH_SPANS`].
    #[error("a batch holds 1 to 1024 spans")]
    Batch,
    /// The batch interval is under 10 ms or over 60 s.
    #[error("the batch interval is 10 ms to 60 s")]
    Interval,
    /// The export deadline is under 100 ms or over 30 s.
    #[error("the export deadline is 100 ms to 30 s")]
    Deadline,
    /// The collector is to prove one of an empty set of SPIFFE IDs, so no
    /// server could ever be sent a span.
    #[error("the collector is named by no SPIFFE ID")]
    Collector,
}

#[derive(Debug, Default)]
struct Counters {
    queued: AtomicU64,
    dropped: AtomicU64,
    exported: AtomicU64,
    rejected: AtomicU64,
    failed: AtomicU64,
    abandoned: AtomicU64,
}

/// What became of the spans handed to a [`SpanSink`], since it was made.
///
/// Every queued span ends in exactly one of `exported`, `rejected`, `failed`
/// and `abandoned`, so once the task and concurrent calls to `record` have
/// returned, `queued` is their sum. The counts are read one at a time,
/// so a snapshot can be off by the spans in motion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExportStats {
    /// Spans that were put in the queue.
    pub queued: u64,
    /// Spans refused at [`SpanSink::record`]: the queue was full, or the
    /// task had stopped. They were never queued.
    pub dropped: u64,
    /// Spans a collector accepted.
    pub exported: u64,
    /// Spans a collector answered `200` for and said it rejected.
    pub rejected: u64,
    /// Spans in a batch that no collector accepted: no answer inside the
    /// deadline, no connection, a server that is not the collector, or a
    /// status other than `200`.
    pub failed: u64,
    /// Queued spans the task gave up on: those not sent by the deadline
    /// that began when the task was told to stop, and those it still held
    /// when it was dropped. A batch that was in flight when the task was
    /// dropped may have reached the collector all the same.
    pub abandoned: u64,
}

/// The request path's end of the exporter. Cloning it is cheap, and every
/// clone feeds the same queue.
#[derive(Debug, Clone)]
pub struct SpanSink {
    queue: mpsc::Sender<Span>,
    counters: Arc<Counters>,
}

impl SpanSink {
    /// Hands a finished span to the exporter. Returns at once: a span that
    /// does not fit in the queue is dropped and counted.
    pub fn record(&self, span: Span) {
        let counter = match self.queue.try_send(span) {
            Ok(()) => &self.counters.queued,
            Err(_) => &self.counters.dropped,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// The counts so far.
    #[must_use]
    pub fn stats(&self) -> ExportStats {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ExportStats {
            queued: read(&self.counters.queued),
            dropped: read(&self.counters.dropped),
            exported: read(&self.counters.exported),
            rejected: read(&self.counters.rejected),
            failed: read(&self.counters.failed),
            abandoned: read(&self.counters.abandoned),
        }
    }
}

/// The exporting end: a future to run beside the service.
#[derive(Debug)]
pub struct ExportTask {
    queue: mpsc::Receiver<Span>,
    /// The spans taken off the queue and not yet settled: the batch being
    /// filled, or the one in flight. Held here, and not in a local of
    /// [`ExportTask::run`], so that a task that is dropped counts them.
    batch: Vec<Span>,
    writer: BatchWriter,
    batch_spans: usize,
    batch_interval: Duration,
    export_deadline: Duration,
}

// Independent of the receiver so shutdown can close admission mid-export.
#[derive(Debug)]
struct BatchWriter {
    counters: Arc<Counters>,
    client: Client,
    collector: Destination,
    service: ServiceName,
}

/// Makes an exporter: the sink the request path records into, and the task
/// that sends what it holds.
///
/// `client` presents the workload's identity and verifies the collector
/// against its trust bundle. Nothing is sent until the task runs.
///
/// # Errors
/// Returns [`ExporterError`] for a configuration outside its limits.
pub fn exporter(
    config: ExporterConfig,
    client: Client,
) -> Result<(SpanSink, ExportTask), ExporterError> {
    if config.queue_spans == 0 || config.queue_spans > MAX_QUEUE_SPANS {
        return Err(ExporterError::Queue);
    }
    if config.batch_spans == 0 || config.batch_spans > MAX_BATCH_SPANS {
        return Err(ExporterError::Batch);
    }
    if config.batch_interval < Duration::from_millis(10)
        || config.batch_interval > Duration::from_secs(60)
    {
        return Err(ExporterError::Interval);
    }
    if config.export_deadline < Duration::from_millis(100)
        || config.export_deadline > Duration::from_secs(30)
    {
        return Err(ExporterError::Deadline);
    }
    if matches!(&config.collector.expected, ExpectedServer::AnyOf(ids) if ids.is_empty()) {
        return Err(ExporterError::Collector);
    }
    let (sender, receiver) = mpsc::channel(config.queue_spans);
    let counters = Arc::new(Counters::default());
    Ok((
        SpanSink {
            queue: sender,
            counters: counters.clone(),
        },
        ExportTask {
            queue: receiver,
            batch: Vec::new(),
            writer: BatchWriter {
                counters,
                client,
                collector: config.collector,
                service: config.service,
            },
            batch_spans: config.batch_spans,
            batch_interval: config.batch_interval,
            export_deadline: config.export_deadline,
        },
    ))
}

impl ExportTask {
    /// Sends batches until `shutdown` completes or every [`SpanSink`] is
    /// dropped. From that moment, the batch in flight and what is still
    /// queued share one export deadline. Unattempted spans remaining when
    /// the task returns count as abandoned.
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) {
        tokio::pin!(shutdown);
        let give_up = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break self.deadline(),
                ready = self.fill() => if !ready { break self.deadline(); },
            }
            let deadline = self.deadline();
            let stop = {
                let sending = self.writer.export(&self.batch, deadline);
                tokio::pin!(sending);
                tokio::select! {
                    biased;
                    () = &mut shutdown => {
                        let give_up = self.deadline();
                        self.queue.close();
                        // Finish the original attempt once, on its original deadline.
                        sending.await;
                        Some(give_up)
                    }
                    () = &mut sending => self.queue.is_closed().then_some(deadline),
                }
            };
            self.batch.clear();
            if let Some(stop) = stop {
                break stop;
            }
        };
        self.drain(give_up).await;
    }

    fn deadline(&self) -> Instant {
        let now = Instant::now();
        now.checked_add(self.export_deadline).unwrap_or(now)
    }

    /// Fills [`ExportTask::batch`] until it is full or its interval has
    /// passed. Returns `false` when every sink is gone: the task is to stop.
    /// The spans taken stay in the batch if this is cancelled.
    async fn fill(&mut self) -> bool {
        if self.queue.is_closed() {
            return false;
        }
        let Some(first) = self.queue.recv().await else {
            return false;
        };
        self.batch.push(first);
        let Some(full_at) = Instant::now().checked_add(self.batch_interval) else {
            return true;
        };
        while self.batch.len() < self.batch_spans && !self.queue.is_closed() {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(full_at) => break,
                span = self.queue.recv() => match span {
                    Some(span) => self.batch.push(span),
                    None => return false,
                },
            }
        }
        !self.queue.is_closed()
    }

    /// Sends the batch being filled and every queued batch, all inside one
    /// absolute deadline. Drop accounts for anything left at the deadline.
    async fn drain(&mut self, give_up: Instant) {
        self.queue.close();
        loop {
            while self.batch.len() < self.batch_spans {
                // A producer may hold a slot when the queue closes. Flush
                // ready spans first and bound the wait for publication too.
                if !self.batch.is_empty() && self.queue.is_empty() {
                    break;
                }
                let Ok(Some(span)) = tokio::time::timeout_at(give_up, self.queue.recv()).await
                else {
                    break;
                };
                self.batch.push(span);
            }
            if self.batch.is_empty() || Instant::now() >= give_up {
                return;
            }
            self.writer.export(&self.batch, give_up).await;
            self.batch.clear();
        }
    }
}

impl Drop for ExportTask {
    /// Account for any spans still held when the shutdown deadline expires
    /// or when a caller drops [`ExportTask::run`] early.
    fn drop(&mut self) {
        self.queue.close();
        // Only try_send writes here. Each slot acquired before close will
        // publish a span, even if it is still invisible to try_recv.
        let occupied = self
            .queue
            .max_capacity()
            .saturating_sub(self.queue.capacity());
        self.writer
            .abandon(self.batch.len().saturating_add(occupied));
    }
}

impl BatchWriter {
    fn abandon(&self, spans: usize) {
        if spans > 0 {
            let spans = u64::try_from(spans).unwrap_or(u64::MAX);
            self.counters.abandoned.fetch_add(spans, Ordering::Relaxed);
        }
    }

    async fn export(&self, batch: &[Span], deadline: Instant) {
        let spans = u64::try_from(batch.len()).unwrap_or(u64::MAX);
        let rejected = self.send(batch, deadline).await;
        match rejected {
            Some(rejected) => {
                let rejected = rejected.min(spans);
                self.counters
                    .rejected
                    .fetch_add(rejected, Ordering::Relaxed);
                self.counters
                    .exported
                    .fetch_add(spans.saturating_sub(rejected), Ordering::Relaxed);
            }
            None => {
                self.counters.failed.fetch_add(spans, Ordering::Relaxed);
            }
        }
    }

    /// Sends one batch. Returns how many of its spans the collector said it
    /// rejected, or `None` when the collector did not accept the batch.
    async fn send(&self, batch: &[Span], deadline: Instant) -> Option<u64> {
        let body = export_request(&self.service, batch)?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(TRACES_PATH)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(Full::new(Bytes::from(body)))
            .ok()?;
        let response = self
            .client
            .send_until(&self.collector, request, deadline)
            .await
            .ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        // The collector took the batch. Its answer only says how many spans
        // it rejected, and one that cannot be read says nothing.
        Some(
            tatarus_net::read_limited_within(response.into_body(), MAX_ANSWER_BYTES, deadline)
                .await
                .map_or(0, |body| rejected_spans(&body)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SpanContext, SpanKind, SpanName};
    use tatarus_core::{Clock, SpiffeId, SystemClock, TrustDomain};
    use tatarus_devpki::DevCa;
    use tatarus_net::{IdentitySource, WorkloadIdentity};

    fn pair() -> (SpanSink, ExportTask) {
        let ca = DevCa::generate(&TrustDomain::parse("dev.example").unwrap()).unwrap();
        let id = SpiffeId::parse("spiffe://dev.example/ns/test/sa/trace").unwrap();
        let cert = ca
            .issue_workload(&id, None, Duration::from_secs(3600), SystemClock.now())
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            cert.cert_chain_pem().as_bytes(),
            cert.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let client = Client::new(IdentitySource::fixed(identity, Arc::new(SystemClock)));
        let collector = Destination {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 4318)).into(),
            expected: ExpectedServer::Exact(id),
        };
        let mut config = ExporterConfig::new(collector, ServiceName::parse("gateway").unwrap());
        config.export_deadline = Duration::from_millis(100);
        exporter(config, client).unwrap()
    }

    // Complete a successful record paused between try_send acquiring a slot
    // and publishing its span. No network activity is needed for either test.
    fn finish_record(sink: &SpanSink, permit: mpsc::Permit<'_, Span>) {
        let now = SystemClock.now();
        permit.send(Span::new(
            SpanContext::accept(&[], &[]).unwrap().0,
            SpanName::EngineDecision,
            SpanKind::Internal,
            now,
            now,
        ));
        sink.counters.queued.fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            sink.stats(),
            ExportStats {
                queued: 1,
                abandoned: 1,
                ..ExportStats::default()
            }
        );
    }

    #[test]
    fn dropping_the_task_accounts_for_a_record_that_has_reserved_its_slot() {
        let (sink, task) = pair();
        let permit = sink.queue.try_reserve().unwrap();
        drop(task);
        finish_record(&sink, permit);
    }

    #[tokio::test]
    async fn an_unpublished_record_cannot_hold_shutdown_past_its_deadline() {
        let (sink, task) = pair();
        let permit = sink.queue.try_reserve().unwrap();
        tokio::time::timeout(Duration::from_secs(1), task.run(std::future::ready(())))
            .await
            .expect("shutdown waited for the producer beyond the export deadline");
        finish_record(&sink, permit);
    }
}
