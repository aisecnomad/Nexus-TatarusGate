//! The messages between a writer or reader and a replica.
//!
//! Every message is JSON, written as RFC 8785 canonical bytes and read with
//! the strict parser of `tatarus-canon` into a type that denies unknown
//! members (Architecture specification, record 0015). Nothing in a message
//! names who is calling: the replica takes that from the TLS session.

use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header::RETRY_AFTER};
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of};
use tatarus_core::{Refusal, Sha256Digest, SpiffeId};
use tatarus_crypto::dsse::Envelope;
use tatarus_net::json_response;
use tatarus_trust::NodeChain;

use crate::record::{RecordError, WalRecord};
use crate::store::{MAX_ENTRY_NODES, MAX_PAGE_RECORDS, StoredRecord};

/// The path of the collection of records: `POST` appends, `GET` reads.
pub const RECORDS_PATH: &str = "/v1/wal/records";
/// The path of the health report.
pub const HEALTH_PATH: &str = "/v1/wal/health";

/// The largest request body a replica reads: an envelope and a chain, with
/// room for the JSON around them.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// The largest response body a client reads: a full page of records.
pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// The limits for reading a request: depth and node counts are far above
/// what a record needs and far below what could cost anything.
pub(crate) const REQUEST_LIMITS: Limits = Limits::new(MAX_REQUEST_BYTES, 8, 1024);
/// Nodes of a page that are not records: the object, its members and the
/// array of records, with room to spare.
const PAGE_OVERHEAD_NODES: usize = 1024;

/// The limits for reading a response.
///
/// The budget is the most a page can hold: `MAX_PAGE_RECORDS` records of the
/// most nodes the store admits for one (`MAX_ENTRY_NODES`). An honest record
/// is about forty, but what the replica serves is what a writer got past the
/// append path, and a budget set by what is usual would be one that a writer
/// could make the client's own reads fail.
pub(crate) const RESPONSE_LIMITS: Limits = Limits::new(
    MAX_RESPONSE_BYTES,
    8,
    MAX_PAGE_RECORDS
        .saturating_mul(MAX_ENTRY_NODES)
        .saturating_add(PAGE_OVERHEAD_NODES),
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_of_the_largest_entries_the_store_admits_is_a_page_the_client_reads() {
        // F1 of the review of the log: a writer padded the signatures of the
        // two certificates and the page it was served in was one the client
        // refused to parse, because the budget was set by what a record
        // usually has.
        assert!(
            RESPONSE_LIMITS.max_nodes
                >= MAX_PAGE_RECORDS
                    .saturating_mul(MAX_ENTRY_NODES)
                    .saturating_add(PAGE_OVERHEAD_NODES)
        );
        assert!(RESPONSE_LIMITS.max_nodes > MAX_PAGE_RECORDS.saturating_mul(194));
    }
}

/// The body of `POST /v1/wal/records`: one envelope and the certificate
/// chain of the node audit key that signed it.
///
/// The chain is sent with every record. A replica that restarted, or a
/// writer that moved to another replica, then needs nothing it has not been
/// given, and a record can always be stored together with the proof that
/// attributes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendRequest {
    /// The signed statement.
    pub envelope: Envelope,
    /// The writer's node audit certificate and the enrolment certificate
    /// above it.
    pub node_chain: NodeChain,
}

/// The answer to an append that was stored, or was already stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppendAck {
    /// The digest of the record the replica holds.
    pub digest: Sha256Digest,
    /// The replica that answers. A client compares it with the identity the
    /// TLS session proved and with the one it expected.
    pub replica: SpiffeId,
    /// The position of the record on this replica's log.
    pub position: u64,
}

/// One record in a page read from a replica.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRecord {
    /// The position on the replica's log.
    pub position: u64,
    /// The signed statement.
    pub envelope: Envelope,
    /// The chain it was stored with.
    pub node_chain: NodeChain,
}

impl WireRecord {
    pub(crate) fn of(stored: &StoredRecord) -> Option<Self> {
        Some(Self {
            position: stored.position,
            envelope: stored.record.envelope().clone(),
            node_chain: stored.record.chain()?.as_ref().clone(),
        })
    }

    /// Reads the record. It is not verified: call
    /// [`WalRecord::verify_with_chain`].
    ///
    /// # Errors
    /// Returns [`RecordError`] when the envelope is not one the WAL stores.
    pub fn into_stored(self) -> Result<StoredRecord, RecordError> {
        let record = WalRecord::from_envelope(self.envelope)?.with_chain(Arc::new(self.node_chain));
        Ok(StoredRecord {
            position: self.position,
            record,
        })
    }
}

/// The body of the answer to `GET /v1/wal/records`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadResponse {
    /// The records, in position order.
    pub records: Vec<WireRecord>,
    /// Where the next read starts: pass it as `after`.
    pub next_after: u64,
    /// The position of the last durable record on the replica.
    pub last_position: u64,
}

/// The body of the answer to `GET /v1/wal/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthReport {
    /// The replica.
    pub replica: SpiffeId,
    /// The position of the last durable record.
    pub last_position: u64,
    /// The bytes of a torn tail the replica cut when it last opened its log.
    pub dropped_bytes_at_open: u64,
    /// How many contradicting statements the replica has refused since it
    /// started.
    pub conflicts_refused: u64,
}

/// A successful answer: `200` with the canonical JSON of `body`.
///
/// Serialising a type of this crate cannot fail for a reason a caller could
/// act on, so the failure is answered as an outage: nothing is claimed that
/// was not written.
pub(crate) fn ok_response<T: Serialize>(body: &T) -> Response<Full<Bytes>> {
    match canonical_bytes_of(body) {
        Ok(bytes) => json_response(StatusCode::OK, bytes),
        Err(_) => refusal_response(&Refusal::new(
            tatarus_core::Reason::RecordUnavailable,
            tatarus_core::Stage::Dispatch,
        )),
    }
}

/// The answer to a request that was not served: the refusal as the body, the
/// status its reason carries, and `Retry-After` where the reason invites a
/// retry.
pub(crate) fn refusal_response(refusal: &Refusal) -> Response<Full<Bytes>> {
    let status =
        StatusCode::from_u16(refusal.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    // A refusal is a short fixed-shape value; if it cannot be written the
    // status alone still says no.
    let body = canonical_bytes_of(refusal).unwrap_or_default();
    let mut response = json_response(status, body);
    if let Some(seconds) = refusal.retry_after_secs
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}
