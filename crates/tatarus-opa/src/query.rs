//! OPA query types.
//!
//! An [`OpaQuery`] is the input sent to OPA for evaluation. It carries
//! everything the Rego policy needs to advise on a request, without coupling
//! OPA to the Cedar decision that runs first.

use serde::{Deserialize, Serialize};

/// The risk category of an action, mirroring the gateway's action classes.
///
/// Serialised as `snake_case` so Rego policies can match without conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Running arbitrary code: shells, interpreters, eval.
    CodeExecution,
    /// Payment, transfer, billing mutation.
    Financial,
    /// Filesystem, database, or config writes in production.
    ProductionWrite,
    /// Sending data to external services, emails, webhooks.
    ExternalSink,
    /// Reading internal records (lowest risk).
    InternalRead,
    /// Writing internal records (moderate risk).
    InternalWrite,
    /// Catch-all for unrecognised actions. Highest risk.
    HighImpact,
}

/// Input sent to OPA for advisory evaluation.
///
/// Every field that the Rego policy may inspect is a named key. Fields that
/// the gateway cannot fill are `None` and serialise as `null`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaQuery {
    /// The action being evaluated, e.g. `"tool/execute"` or `"model/chat"`.
    pub action: String,
    /// The risk class of the action.
    pub action_class: ActionClass,
    /// The authenticated subject identifier.
    pub subject: String,
    /// The target resource URI.
    pub resource: String,
    /// The tenant namespace.
    pub namespace: String,
    /// Arbitrary additional context the adapter passes through.
    #[serde(default)]
    pub context: serde_json::Value,
}

/// A parsed OPA evaluation response.
///
/// The structure matches a convention where the Rego policy returns a JSON
/// object with a `result` field holding the advisory verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaResponse {
    /// The advisory verdict from the Rego policy.
    pub result: OpaResult,
}

/// The advisory result object returned by an OPA policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaResult {
    /// Whether the advisor has a restriction to add. When `true`, the advisor
    /// has nothing further to say (equivalent to [`OpaVerdict::Allow`]).
    #[serde(default = "default_allow")]
    pub allow: bool,
    /// A reason string when the advisor denies or escalates.
    #[serde(default)]
    pub reason: Option<String>,
    /// The kind of restriction: `"deny"`, `"require_approval"`, or `"raise_taint"`.
    /// When absent or empty and `allow` is `false`, defaults to deny.
    #[serde(default)]
    pub restriction: Option<String>,
    /// Taint flags to add when the restriction is `"raise_taint"`.
    #[serde(default)]
    pub taint_flags: Vec<String>,
}

fn default_allow() -> bool {
    false
}

use crate::verdict::OpaVerdict;

impl OpaResult {
    /// Convert the parsed result into a typed verdict.
    pub fn into_verdict(self) -> OpaVerdict {
        if self.allow {
            return OpaVerdict::Allow;
        }

        let reason = self
            .reason
            .unwrap_or_else(|| "OPA policy restriction".into());

        match self.restriction.as_deref() {
            Some("require_approval") => OpaVerdict::RequireApproval(reason),
            Some("raise_taint") => OpaVerdict::RaiseTaint(self.taint_flags),
            // Default to deny for absent, empty, or "deny" restriction.
            _ => OpaVerdict::Deny(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_serialises_to_json() {
        let q = OpaQuery {
            action: "tool/execute".into(),
            action_class: ActionClass::CodeExecution,
            subject: "usr_abc123".into(),
            resource: "https://api.example.com".into(),
            namespace: "prod-tenant".into(),
            context: serde_json::json!({"tool": "bash"}),
        };
        let json = serde_json::to_string(&q).unwrap_or_default();
        assert!(json.contains("\"action_class\":\"code_execution\""));
        assert!(json.contains("\"tool\":\"bash\""));
    }

    #[test]
    fn response_round_trips() {
        let json = r#"{"result":{"allow":false,"reason":"blocked by policy","restriction":"deny"}}"#;
        let resp: OpaResponse = serde_json::from_str(json).unwrap_or_else(|_| OpaResponse {
            result: OpaResult {
                allow: false,
                reason: None,
                restriction: None,
                taint_flags: Vec::new(),
            },
        });
        assert!(!resp.result.allow);
        assert_eq!(resp.result.reason.as_deref(), Some("blocked by policy"));
    }

    #[test]
    fn allow_true_becomes_allow_verdict() {
        let result = OpaResult {
            allow: true,
            reason: None,
            restriction: None,
            taint_flags: Vec::new(),
        };
        assert_eq!(result.into_verdict(), OpaVerdict::Allow);
    }

    #[test]
    fn deny_false_no_restriction_becomes_deny() {
        let result = OpaResult {
            allow: false,
            reason: Some("nope".into()),
            restriction: None,
            taint_flags: Vec::new(),
        };
        let v = result.into_verdict();
        match v {
            OpaVerdict::Deny(ref reason) => assert_eq!(reason, "nope"),
            OpaVerdict::Allow
            | OpaVerdict::RequireApproval(_)
            | OpaVerdict::RaiseTaint(_) => panic!("expected Deny, got {v:?}"),
        }
    }

    #[test]
    fn require_approval_restriction() {
        let result = OpaResult {
            allow: false,
            reason: Some("needs human".into()),
            restriction: Some("require_approval".into()),
            taint_flags: Vec::new(),
        };
        let v = result.into_verdict();
        match v {
            OpaVerdict::RequireApproval(ref reason) => assert_eq!(reason, "needs human"),
            OpaVerdict::Allow
            | OpaVerdict::Deny(_)
            | OpaVerdict::RaiseTaint(_) => panic!("expected RequireApproval, got {v:?}"),
        }
    }

    #[test]
    fn raise_taint_restriction() {
        let result = OpaResult {
            allow: false,
            reason: None,
            restriction: Some("raise_taint".into()),
            taint_flags: vec!["pii".into(), "financial".into()],
        };
        let v = result.into_verdict();
        match v {
            OpaVerdict::RaiseTaint(ref flags) => {
                assert_eq!(*flags, vec!["pii", "financial"]);
            }
            OpaVerdict::Allow
            | OpaVerdict::Deny(_)
            | OpaVerdict::RequireApproval(_) => panic!("expected RaiseTaint, got {v:?}"),
        }
    }
}
