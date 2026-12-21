//! The wire contracts of the two endpoints, as the clients in
//! `tatarus-inference` write their requests and read their answers.
//!
//! The request types refuse unknown members, as the clients' answer types do,
//! so a document of another shape is `400` and never a verdict. The types
//! that hold a window's text or the view's values implement no `Debug`:
//! nothing here can reach a log by accident.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tatarus_core::{Assurance, DataZone, ToolName};
use tatarus_inference::ModelPin;
use tatarus_inspection::{
    AuditorResponse, ContentClassifierVerdict, DeepPathMode, DetectorPin, GoalTurn,
    ReadSourceSummary,
};

/// A classification request, `tatarus/classify-request/v1`, as
/// `ClassifierClient` sends it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifyRequest {
    /// The schema name. Must be [`tatarus_inference::CLASSIFY_REQUEST_SCHEMA`].
    pub schema: String,
    /// The detector the caller expects to answer. Must be the served pin.
    pub pin: DetectorPin,
    /// The data zone of the content the windows were cut from.
    pub zone: DataZone,
    /// The caller's deadline for the whole exchange, in milliseconds. The
    /// scanners take far less; the caller enforces it on its side.
    pub deadline_ms: u64,
    /// The normalised windows the caller has no cached verdict for.
    pub windows: Vec<WindowWire>,
}

/// One normalised window.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowWire {
    /// The caller's index of the window, echoed in the verdict.
    pub index: usize,
    /// The normalised text. Never logged.
    pub text: String,
}

/// The answer to a classification request: the served pin and one verdict
/// for each window sent.
#[derive(Serialize)]
pub struct ClassifyEnvelope<'a> {
    /// The served detector pin, echoed.
    pub pin: &'a DetectorPin,
    /// One verdict per window, in request order.
    pub verdicts: Vec<VerdictWire>,
}

/// One window's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictWire {
    /// The window's index, as the caller sent it.
    pub index: usize,
    /// The verdict.
    pub verdict: ContentClassifierVerdict,
    /// The highest detector score on the window, in basis points.
    pub score_bps: u16,
}

/// One normalised window forwarded to an upstream classifier. Never logged.
#[derive(Serialize)]
pub struct UpstreamWindowWire<'a> {
    /// The window's index, echoed by the upstream classifier.
    pub index: usize,
    /// The normalised text. Never logged.
    pub text: &'a str,
}

/// The request this service sends to its pinned upstream fast-path classifier.
#[derive(Serialize)]
pub struct UpstreamClassifyRequest<'a> {
    /// [`tatarus_inference::CLASSIFY_REQUEST_SCHEMA`].
    pub schema: &'static str,
    /// The upstream detector pin, which it must echo verbatim.
    pub pin: &'a DetectorPin,
    /// The data zone of the content.
    pub zone: DataZone,
    /// The remaining budget for the upstream, in milliseconds.
    pub deadline_ms: u64,
    /// The cache-miss windows to classify.
    pub windows: Vec<UpstreamWindowWire<'a>>,
}

/// The envelope an upstream fast-path classifier answers with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamClassifyEnvelope {
    /// The detector pin the upstream claims to have answered under.
    pub pin: DetectorPin,
    /// One verdict per requested window.
    pub verdicts: Vec<VerdictWire>,
}

/// An audit request, `tatarus/audit-request/v1`, as `AuditorClient` sends it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRequest {
    /// The schema name. Must be [`tatarus_inference::AUDIT_REQUEST_SCHEMA`].
    pub schema: String,
    /// The model the caller expects to answer. Must be the served pin.
    pub pin: ModelPin,
    /// Inline or hold.
    pub mode: DeepPathMode,
    /// The caller's deadline, in milliseconds.
    pub deadline_ms: u64,
    /// The structured view.
    pub view: ViewWire,
}

/// The public fields of an auditor view (`INS-140`, `INS-141`): goal turns,
/// the approved purpose, the tool, argument zones (never values), the
/// sources read and the goal's assurance. Never logged.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewWire {
    /// The authenticated user's goal turns.
    pub goal_turns: Vec<GoalTurn>,
    /// The Registry-approved purpose statement, when the tree has one.
    pub approved_purpose: Option<String>,
    /// The proposed tool.
    pub tool: ToolName,
    /// The zone of each proposed argument.
    pub arg_zones: BTreeMap<String, DataZone>,
    /// The zone and identifier of each source read.
    pub read_sources: Vec<ReadSourceSummary>,
    /// How far the goal's provenance can be relied on.
    pub goal_assurance: Assurance,
}

/// The request this service sends to its upstream auditor: the same view,
/// under the upstream's pin and with the budget that remains.
#[derive(Serialize)]
pub struct UpstreamRequest<'a> {
    /// [`tatarus_inference::AUDIT_REQUEST_SCHEMA`].
    pub schema: &'static str,
    /// The upstream's pin, which it must echo.
    pub pin: &'a ModelPin,
    /// The caller's mode, passed on.
    pub mode: DeepPathMode,
    /// The budget left for the upstream, in milliseconds.
    pub deadline_ms: u64,
    /// The view as received.
    pub view: &'a ViewWire,
}

/// The envelope an auditor answers with: its pin and the verdict document.
#[derive(Serialize)]
pub struct AuditEnvelope<'a> {
    /// The served model pin, echoed.
    pub pin: &'a ModelPin,
    /// The verdict in the fixed schema.
    pub audit: &'a AuditorResponse,
}

/// The upstream's envelope, read exactly as the client reads this service's:
/// the pin, and the verdict document for the fail-closed parser.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamEnvelope {
    /// The pin the upstream claims to have answered under.
    pub pin: ModelPin,
    /// The verdict document, parsed by the inspection crate's own parser.
    pub audit: serde_json::Value,
}

/// An error answer: a fixed code and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ErrorWire {
    /// The reason, from a fixed vocabulary.
    pub error: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid audit request document.
    fn request() -> serde_json::Value {
        let pin = ModelPin::new(
            "a-model",
            tatarus_crypto::sha256(b"weights"),
            tatarus_crypto::sha256(b"prompt"),
            "a-family",
        )
        .unwrap();
        serde_json::json!({
            "schema": "tatarus/audit-request/v1",
            "pin": pin,
            "mode": "hold",
            "deadline_ms": 1000,
            "view": {
                "goal_turns": [{"turn": 1, "text": "refund it", "captured_by": "gateway"}],
                "approved_purpose": null,
                "tool": "billing.issue-refund.v2",
                "arg_zones": {"invoice_id": 2},
                "read_sources": [{"source": "mail:inbox", "zone": 3}],
                "goal_assurance": "boundary",
            },
        })
    }

    fn parses(document: &serde_json::Value) -> bool {
        let bytes = serde_json::to_vec(document).unwrap();
        tatarus_canon::parse_as::<AuditRequest>(&bytes, &tatarus_canon::Limits::DEFAULT).is_ok()
    }

    #[test]
    fn an_unknown_member_of_the_request_or_the_view_is_refused() {
        assert!(parses(&request()));
        let mut document = request();
        document["extra"] = serde_json::json!(1);
        assert!(!parses(&document));
        let mut document = request();
        document["view"]["extra"] = serde_json::json!(1);
        assert!(!parses(&document));
    }

    /// A tripwire for the how-to, which says these two nested members are not
    /// strict. `GoalTurn` and `ReadSourceSummary` belong to `tatarus-inspection`
    /// and do not set `deny_unknown_fields`, so a member they do not know is
    /// dropped, not refused. When that crate refuses it, this test fails: make
    /// it assert the refusal and take the sentence out of the how-to.
    #[test]
    fn an_unknown_member_of_a_goal_turn_or_a_read_source_is_ignored_for_now() {
        let mut document = request();
        document["view"]["goal_turns"][0]["extra"] = serde_json::json!(1);
        assert!(parses(&document));
        let mut document = request();
        document["view"]["read_sources"][0]["extra"] = serde_json::json!(1);
        assert!(parses(&document));
    }
}
