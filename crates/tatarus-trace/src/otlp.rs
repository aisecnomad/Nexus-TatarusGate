//! The OTLP/HTTP JSON encoding of a batch of spans, and what a collector's
//! answer says.
//!
//! The request is an `ExportTraceServiceRequest` in the JSON mapping of the
//! OpenTelemetry protocol: member names in lower camel case, trace and span
//! IDs as hexadecimal text, enumerations as numbers, and 64-bit integers as
//! decimal text.

use serde::Serialize;
use tatarus_canon::{Limits, canonical_bytes_of, parse};
use tatarus_core::UnixMillis;

use crate::context::Origin;
use crate::span::{Attributes, Span, SpanKind, SpanStatus};

/// The request path of the OTLP/HTTP trace endpoint.
pub const TRACES_PATH: &str = "/v1/traces";

/// The most bytes of a collector's answer that are read.
pub const MAX_ANSWER_BYTES: usize = 16 * 1024;

const ANSWER_LIMITS: Limits = Limits::new(MAX_ANSWER_BYTES, 8, 64);
const SCOPE_NAME: &str = "tatarus-trace";

/// The name is not one a service can have here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a service name is 1 to 63 characters of a-z, 0-9 and '-', starting with a letter")]
pub struct InvalidServiceName;

/// The `service.name` every span of one process is exported under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceName(String);

impl ServiceName {
    /// Checks a service name.
    ///
    /// # Errors
    /// Returns [`InvalidServiceName`] unless the name is 1 to 63 characters
    /// of `a-z`, `0-9` and `-` and starts with a letter.
    pub fn parse(name: &str) -> Result<Self, InvalidServiceName> {
        let mut bytes = name.bytes();
        let starts = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
        if !starts
            || name.len() > 63
            || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(InvalidServiceName);
        }
        Ok(Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum AnyValue {
    StringValue(String),
    IntValue(String),
}

#[derive(Serialize)]
struct KeyValue {
    key: &'static str,
    value: AnyValue,
}

fn text(key: &'static str, value: &str) -> KeyValue {
    KeyValue {
        key,
        value: AnyValue::StringValue(value.to_owned()),
    }
}

#[derive(Serialize)]
struct Status {
    code: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OtlpSpan {
    trace_id: String,
    span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<String>,
    name: &'static str,
    kind: u8,
    start_time_unix_nano: String,
    end_time_unix_nano: String,
    attributes: Vec<KeyValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<Status>,
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct ScopeSpans {
    scope: Scope,
    spans: Vec<OtlpSpan>,
}

#[derive(Serialize)]
struct Resource {
    attributes: Vec<KeyValue>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans {
    resource: Resource,
    scope_spans: [ScopeSpans; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportRequest {
    resource_spans: [ResourceSpans; 1],
}

/// Nanoseconds since the epoch as decimal text. A time before the epoch is
/// the epoch. Later times saturate at the largest OTLP fixed64 value.
fn nanos(time: UnixMillis) -> String {
    u64::try_from(time.0)
        .unwrap_or(0)
        .saturating_mul(1_000_000)
        .to_string()
}

fn attributes_of(attributes: &Attributes) -> Vec<KeyValue> {
    let Attributes {
        stage,
        reason,
        outcome,
        http_status,
        workload,
        user,
        tenant,
        route,
        backend,
        tool,
        trace_origin,
    } = attributes;
    let mut list = Vec::new();
    if let Some(stage) = stage {
        list.push(text("tatarus.stage", stage.as_str()));
    }
    if let Some(reason) = reason {
        list.push(text("tatarus.reason", reason.as_str()));
    }
    if let Some(outcome) = outcome {
        list.push(text("tatarus.outcome", outcome.as_str()));
    }
    if let Some(status) = http_status {
        list.push(KeyValue {
            key: "http.response.status_code",
            value: AnyValue::IntValue(status.as_u16().to_string()),
        });
    }
    if let Some(workload) = workload {
        list.push(text("tatarus.workload", workload.as_str()));
    }
    if let Some(user) = user {
        list.push(text("user.id", user.as_str()));
    }
    if let Some(tenant) = tenant {
        list.push(text("tatarus.tenant", tenant.as_str()));
    }
    if let Some(route) = route {
        list.push(text("tatarus.route", route.as_str()));
    }
    if let Some(backend) = backend {
        list.push(text("tatarus.backend", backend.as_str()));
    }
    if let Some(tool) = tool {
        list.push(text("tatarus.tool", tool.as_str()));
    }
    if let Some(origin) = trace_origin {
        list.push(text(
            "tatarus.trace.origin",
            match origin {
                Origin::Continued => "continued",
                Origin::StartedWithout => "started",
                Origin::StartedInvalid => "started_invalid_inbound",
            },
        ));
    }
    list
}

fn span_of(span: &Span) -> OtlpSpan {
    OtlpSpan {
        trace_id: span.context.trace_id().as_str().to_owned(),
        span_id: span.context.span_id().to_hex(),
        parent_span_id: span.context.parent().map(|parent| parent.to_hex()),
        name: span.name.as_str(),
        kind: match span.kind {
            SpanKind::Internal => 1,
            SpanKind::Server => 2,
            SpanKind::Client => 3,
        },
        start_time_unix_nano: nanos(span.start),
        end_time_unix_nano: nanos(span.end),
        attributes: attributes_of(&span.attributes),
        status: match span.status {
            SpanStatus::Unset => None,
            SpanStatus::Ok => Some(Status { code: 1 }),
            SpanStatus::Error => Some(Status { code: 2 }),
        },
    }
}

/// The body of one export: `spans`, as the spans of `service`.
///
/// Returns `None` if the batch cannot be written, which the types here rule
/// out. The batch is then counted as failed and nothing is sent.
#[must_use]
pub fn export_request(service: &ServiceName, spans: &[Span]) -> Option<Vec<u8>> {
    canonical_bytes_of(&ExportRequest {
        resource_spans: [ResourceSpans {
            resource: Resource {
                attributes: vec![text("service.name", service.as_str())],
            },
            scope_spans: [ScopeSpans {
                scope: Scope {
                    name: SCOPE_NAME,
                    version: env!("CARGO_PKG_VERSION"),
                },
                spans: spans.iter().map(span_of).collect(),
            }],
        }],
    })
    .ok()
}

/// How many spans a collector says it rejected, from the body of a `200`
/// answer.
///
/// A collector that accepted every span answers `{}` or an empty body, and
/// one that accepted some names the count in
/// `partialSuccess.rejectedSpans`, as a number or as decimal text. An answer
/// that cannot be read says nothing, which is zero: the collector took the
/// batch with a `200`, and this count is for an operator, not for a
/// decision.
#[must_use]
pub fn rejected_spans(body: &[u8]) -> u64 {
    let Ok(document) = parse(body, &ANSWER_LIMITS) else {
        return 0;
    };
    let Some(rejected) = document
        .get("partialSuccess")
        .and_then(|partial| partial.get("rejectedSpans"))
    else {
        return 0;
    };
    rejected
        .as_u64()
        .or_else(|| rejected.as_str().and_then(|text| text.parse().ok()))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nanoseconds_fit_otlp_fixed64_at_both_ends_of_the_clock() {
        assert_eq!(nanos(UnixMillis(-1)), "0");
        assert_eq!(
            nanos(UnixMillis(18_446_744_073_709)),
            "18446744073709000000"
        );
        assert_eq!(nanos(UnixMillis(18_446_744_073_710)), u64::MAX.to_string());
        assert_eq!(nanos(UnixMillis(i64::MAX)), u64::MAX.to_string());
    }
}
