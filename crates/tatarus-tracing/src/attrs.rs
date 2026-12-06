//! Attribute constants for OpenTelemetry GenAI semantic conventions and
//! TatarusGate-specific fields.
//!
//! The values follow the OpenTelemetry GenAI semantic conventions
//! (v1.29.0+). An OpenTelemetry subscriber exports `tracing` spans with
//! these field names as span attributes, so downstream collectors and
//! dashboards can query them without mapping.
//!
//! TatarusGate fields use the `tatarus.` namespace to avoid collision with
//! community conventions.

/// The AI model provider (e.g. `"openai"`, `"anthropic"`).
pub const GEN_AI_SYSTEM: &str = "gen_ai.system";

/// The model name the request targets (e.g. `"gpt-4o"`, `"claude-sonnet-4-20250514"`).
pub const GEN_AI_REQUEST_MODEL: &str = "gen_ai.request.model";

/// The semantic operation name (e.g. `"chat"`, `"tool_call"`).
pub const GEN_AI_OPERATION_NAME: &str = "gen_ai.operation.name";

/// The gate number, 1 through 8.
pub const TATARUS_GATE: &str = "tatarus.gate";

/// The gate's human-readable name (e.g. `"authenticate"`, `"authorize"`).
pub const TATARUS_GATE_NAME: &str = "tatarus.gate.name";

/// The decision at this gate: `"allow"`, `"deny"` or `"outage"`.
pub const TATARUS_DECISION: &str = "tatarus.decision";

/// The reason code on a denial, from the closed [`Reason`](tatarus_core::Reason) list.
pub const TATARUS_REASON: &str = "tatarus.reason";

/// The delegation-tree transaction identifier.
pub const TATARUS_TXN: &str = "tatarus.txn";

/// The route that the call matched.
pub const TATARUS_ROUTE: &str = "tatarus.route";

/// The enforcement mode: `"gateway"`, `"sidecar"`, `"middleware"` or `"hook"`.
pub const TATARUS_MODE: &str = "tatarus.mode";

/// The trace identifier carried by the call, for correlation with the
/// caller's distributed trace.
pub const TATARUS_TRACE_ID: &str = "tatarus.trace_id";

/// The SPIFFE ID of the calling workload, when gate 1 established one.
pub const TATARUS_CALLER: &str = "tatarus.caller";

/// Whether the call was forwarded (`true`) or not.
pub const TATARUS_FORWARDED: &str = "tatarus.forwarded";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen_ai_attributes_follow_convention_prefix() {
        assert!(GEN_AI_SYSTEM.starts_with("gen_ai."));
        assert!(GEN_AI_REQUEST_MODEL.starts_with("gen_ai."));
        assert!(GEN_AI_OPERATION_NAME.starts_with("gen_ai."));
    }

    #[test]
    fn tatarus_attributes_follow_namespace_prefix() {
        for attr in [
            TATARUS_GATE,
            TATARUS_GATE_NAME,
            TATARUS_DECISION,
            TATARUS_REASON,
            TATARUS_TXN,
            TATARUS_ROUTE,
            TATARUS_MODE,
            TATARUS_TRACE_ID,
            TATARUS_CALLER,
            TATARUS_FORWARDED,
        ] {
            assert!(attr.starts_with("tatarus."), "{attr} missing namespace");
        }
    }

    #[test]
    fn no_attribute_name_contains_whitespace() {
        for attr in [
            GEN_AI_SYSTEM,
            GEN_AI_REQUEST_MODEL,
            GEN_AI_OPERATION_NAME,
            TATARUS_GATE,
            TATARUS_GATE_NAME,
            TATARUS_DECISION,
            TATARUS_REASON,
            TATARUS_TXN,
            TATARUS_ROUTE,
            TATARUS_MODE,
            TATARUS_TRACE_ID,
            TATARUS_CALLER,
            TATARUS_FORWARDED,
        ] {
            assert!(
                !attr.chars().any(|c| c.is_whitespace()),
                "{attr} contains whitespace",
            );
        }
    }
}
