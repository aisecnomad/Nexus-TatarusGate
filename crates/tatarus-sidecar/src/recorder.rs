//! The recorder port: every decision the proxy takes is written somewhere.
//!
//! A decision that is not recorded did not happen, as far as an audit is
//! concerned. The proxy therefore hands one [`DecisionRecord`] per accepted
//! connection to a [`Recorder`], whatever the outcome: an allowed tunnel, a
//! refusal, an outage, a request that could not even be parsed.
//!
//! A stream that stays open is put to the authority again at an interval. The
//! record says how many times that happened, and a stream the authority cut
//! ends in [`Outcome::ReauthorizationDenied`] or
//! [`Outcome::ReauthorizationUnavailable`].

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::authority::EgressRequest;

/// How a connection ended, as recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// The allowlist and the authority both allowed it and the destination
    /// was connected.
    Allowed,
    /// The destination is not in the compiled allowlist. Nothing was asked
    /// of the authority and nothing was connected.
    DeniedByRules,
    /// The authority refused.
    DeniedByAuthority {
        /// The authority's reason.
        reason: String,
    },
    /// The authority could not be consulted. Nothing was connected.
    AuthorityUnavailable {
        /// What failed, for operators.
        detail: String,
    },
    /// The request was not a well-formed proxy request. Nothing was consulted
    /// and nothing was connected.
    Malformed {
        /// What was wrong, for operators. Never echoes the request.
        detail: String,
    },
    /// The destination name resolved only to addresses the proxy may not
    /// reach (loopback, link-local, private, multicast or unspecified) and
    /// the rule does not mark it internal.
    AddressRefused,
    /// The destination was allowed but could not be resolved or connected.
    UpstreamUnreachable {
        /// What failed, for operators.
        detail: String,
    },
    /// The connection cap was reached. Nothing was read.
    Overloaded,
    /// The connection hit its lifetime or idle limit while relaying.
    TimedOut,
    /// The stream was open and allowed, and a later question to the authority
    /// was refused. The proxy cut both sockets at once and relayed nothing
    /// more in either direction.
    ReauthorizationDenied {
        /// The authority's reason, bounded like [`Outcome::DeniedByAuthority`].
        reason: String,
    },
    /// The stream was open and allowed, and a later question to the authority
    /// got no decision. The proxy cut both sockets at once, as it refuses a
    /// new connection when the authority cannot be consulted.
    ReauthorizationUnavailable {
        /// What failed, in the same words as [`Outcome::AuthorityUnavailable`].
        detail: String,
    },
    /// The proxy closed this connection after the shutdown grace period.
    Interrupted,
}

/// One recorded connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    /// The parsed request, when parsing got that far.
    pub request: Option<EgressRequest>,
    /// How it ended.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// The HTTP status written to the agent, or `None` when the connection
    /// was closed without a response (a tunnel that ended, or a peer that
    /// went away first).
    pub status: Option<u16>,
    /// Bytes relayed from the agent to the destination.
    pub bytes_up: u64,
    /// Bytes relayed from the destination to the agent.
    pub bytes_down: u64,
    /// How many times the authority was asked again about this stream while
    /// it was open, after the question that let it through. A question counts
    /// once it has an answer or has failed, and the one that cut the stream
    /// is included. A question still open when the connection ended is not
    /// counted. A record written before this field existed reads as zero.
    #[serde(default)]
    pub reauthorizations: u64,
}

/// Where decisions go.
pub trait Recorder: Send + Sync + 'static {
    /// Records one connection's decision. Must not block the runtime for
    /// long and must not fail: a recorder that cannot write says so on its
    /// own channel.
    fn record(&self, record: DecisionRecord);
}

/// Records every decision as a `tracing` event at `info`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TracingRecorder;

impl Recorder for TracingRecorder {
    fn record(&self, record: DecisionRecord) {
        let (host, port, kind) = match &record.request {
            Some(request) => (
                request.host.as_str(),
                Some(request.port),
                Some(request.kind.to_string()),
            ),
            None => ("", None, None),
        };
        tracing::info!(
            target: "tatarus_sidecar::decision",
            host,
            port,
            kind,
            outcome = ?record.outcome,
            status = record.status,
            bytes_up = record.bytes_up,
            bytes_down = record.bytes_down,
            reauthorizations = record.reauthorizations,
            "egress decision"
        );
    }
}

/// Keeps every record in memory, for tests and for the `check` commands.
#[derive(Debug, Default)]
pub struct MemoryRecorder {
    records: Mutex<Vec<DecisionRecord>>,
}

impl MemoryRecorder {
    /// An empty recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of every record so far, in order.
    #[must_use]
    pub fn records(&self) -> Vec<DecisionRecord> {
        match self.records.lock() {
            Ok(records) => records.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl Recorder for MemoryRecorder {
    fn record(&self, record: DecisionRecord) {
        match self.records.lock() {
            Ok(mut records) => records.push(record),
            Err(poisoned) => poisoned.into_inner().push(record),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_recorder_keeps_order() {
        let recorder = MemoryRecorder::new();
        recorder.record(DecisionRecord {
            request: None,
            outcome: Outcome::Overloaded,
            status: Some(503),
            bytes_up: 0,
            bytes_down: 0,
            reauthorizations: 0,
        });
        recorder.record(DecisionRecord {
            request: None,
            outcome: Outcome::DeniedByRules,
            status: Some(403),
            bytes_up: 0,
            bytes_down: 0,
            reauthorizations: 0,
        });
        let records = recorder.records();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].outcome, Outcome::Overloaded);
        assert_eq!(records[1].outcome, Outcome::DeniedByRules);
    }

    #[test]
    fn record_serialises_flat() {
        let record = DecisionRecord {
            request: None,
            outcome: Outcome::DeniedByAuthority {
                reason: "budget".to_owned(),
            },
            status: Some(403),
            bytes_up: 0,
            bytes_down: 0,
            reauthorizations: 0,
        };
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["outcome"], "denied_by_authority");
        assert_eq!(json["reason"], "budget");
        assert_eq!(json["status"], 403);
        assert_eq!(json["reauthorizations"], 0);
    }

    #[test]
    fn a_cut_by_reauthorization_serialises_flat_with_its_count() {
        let denied = DecisionRecord {
            request: None,
            outcome: Outcome::ReauthorizationDenied {
                reason: "workload killed".to_owned(),
            },
            status: Some(200),
            bytes_up: 4,
            bytes_down: 4,
            reauthorizations: 3,
        };
        let json = serde_json::to_value(&denied).unwrap();
        assert_eq!(json["outcome"], "reauthorization_denied");
        assert_eq!(json["reason"], "workload killed");
        assert_eq!(json["reauthorizations"], 3);
        let back: DecisionRecord = serde_json::from_value(json).unwrap();
        assert_eq!(back, denied);

        let unavailable = DecisionRecord {
            outcome: Outcome::ReauthorizationUnavailable {
                detail: "the authority did not answer in time".to_owned(),
            },
            ..denied
        };
        let json = serde_json::to_value(&unavailable).unwrap();
        assert_eq!(json["outcome"], "reauthorization_unavailable");
        assert_eq!(json["detail"], "the authority did not answer in time");
        assert_eq!(json["reauthorizations"], 3);
    }

    #[test]
    fn a_record_from_before_the_count_existed_reads_as_zero() {
        let old =
            r#"{"request":null,"outcome":"allowed","status":200,"bytes_up":1,"bytes_down":2}"#;
        let record: DecisionRecord = serde_json::from_str(old).unwrap();
        assert_eq!(record.outcome, Outcome::Allowed);
        assert_eq!(record.reauthorizations, 0);
    }
}
