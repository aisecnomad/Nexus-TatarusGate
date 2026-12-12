//! Field classification table.
//!
//! Every field in an AgentBOM is classified as a fact or a request.
//! Facts are checked against evidence. Requests need a signed grant
//! before they reach configuration. The compiler never turns a request
//! directly into policy.

use std::fmt;

/// Whether a field is a fact or a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldClass {
    /// Checked against evidence; not granted.
    Fact,
    /// Needs a signed grant before it reaches configuration.
    Request,
}

impl fmt::Display for FieldClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fact => f.write_str("fact"),
            Self::Request => f.write_str("request"),
        }
    }
}

/// One row of the field classification table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldEntry {
    /// The field name as it appears in the spec table.
    pub name: &'static str,
    /// Whether this field is a fact or a request.
    pub class: FieldClass,
    /// The gateway setting this field maps to.
    pub gateway_setting: &'static str,
}

/// The field classification table from the spec.
///
/// Section: "What an AgentBOM configures"
pub static FIELD_TABLE: &[FieldEntry] = &[
    FieldEntry {
        name: "workload_spiffe_id",
        class: FieldClass::Fact,
        gateway_setting: "TLS pins and the policy principal",
    },
    FieldEntry {
        name: "per_tool_definition_digest",
        class: FieldClass::Fact,
        gateway_setting: "Tool pins",
    },
    FieldEntry {
        name: "trust_tier",
        class: FieldClass::Request,
        gateway_setting: "Tier policy (0-1 standard, 2-3 tainted + masked egress)",
    },
    FieldEntry {
        name: "autonomy_level",
        class: FieldClass::Request,
        gateway_setting: "Autonomy level (L1-L2 read-only, L3 additive, L4-L5 destructive)",
    },
    FieldEntry {
        name: "declared_egress_domains",
        class: FieldClass::Request,
        gateway_setting: "Sandbox egress allowlist",
    },
    FieldEntry {
        name: "max_delegation_hops",
        class: FieldClass::Request,
        gateway_setting: "Hop budget (capped at platform ceiling of 3)",
    },
    FieldEntry {
        name: "max_spend_per_trace",
        class: FieldClass::Request,
        gateway_setting: "Transaction budget (capped at team budget)",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_are_digests_provenance_and_identities() {
        let facts: Vec<&str> = FIELD_TABLE
            .iter()
            .filter(|e| e.class == FieldClass::Fact)
            .map(|e| e.name)
            .collect();
        assert_eq!(
            facts,
            vec!["workload_spiffe_id", "per_tool_definition_digest"]
        );
    }

    #[test]
    fn requests_need_grants() {
        let requests: Vec<&str> = FIELD_TABLE
            .iter()
            .filter(|e| e.class == FieldClass::Request)
            .map(|e| e.name)
            .collect();
        assert_eq!(requests.len(), 5);
        assert!(requests.contains(&"trust_tier"));
        assert!(requests.contains(&"autonomy_level"));
        assert!(requests.contains(&"declared_egress_domains"));
        assert!(requests.contains(&"max_delegation_hops"));
        assert!(requests.contains(&"max_spend_per_trace"));
    }

    #[test]
    fn no_field_is_unclassified() {
        for entry in FIELD_TABLE {
            assert!(
                entry.class == FieldClass::Fact || entry.class == FieldClass::Request,
                "field {} is unclassified",
                entry.name,
            );
        }
    }

    #[test]
    fn display_formats() {
        assert_eq!(FieldClass::Fact.to_string(), "fact");
        assert_eq!(FieldClass::Request.to_string(), "request");
    }
}
