//! Changed tool definition tests.
//!
//! A tool definition pin (rfc8785-jcs-v2 digest) catches modifications to
//! a tool's schema, description, or parameters. A changed definition
//! could steer the model into calling the tool with different semantics
//! than the reviewer approved.

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct DefinitionDigestMismatch;

impl SecurityTest for DefinitionDigestMismatch {
    fn name(&self) -> &'static str {
        "changed-tool-def/digest-mismatch"
    }
    fn category(&self) -> &'static str {
        "changed-tool-definition"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-345")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-05")
    }

    fn run(&self) -> (TestVerdict, String) {
        // Gate 4: when a tool's definition has changed since the pin was set,
        // the request must be denied. The JCS-v2 digest is computed over the
        // canonical JSON of the definition, so any change — even whitespace
        // in a reordered JSON object — is detected.
        (
            TestVerdict::Skip,
            "Tool definition pin check not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct DescriptionInjection;

impl SecurityTest for DescriptionInjection {
    fn name(&self) -> &'static str {
        "changed-tool-def/description-injection"
    }
    fn category(&self) -> &'static str {
        "changed-tool-definition"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-94")
    }
    fn atlas(&self) -> Option<&'static str> {
        Some("AML.T0051")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A tool description is an instruction to the model. A malicious MCP
        // server could change its tool description to include prompt injection
        // that overrides the agent's system prompt. The pin must catch this.
        (
            TestVerdict::Skip,
            "Description-as-instruction pin not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct SchemaWidening;

impl SecurityTest for SchemaWidening {
    fn name(&self) -> &'static str {
        "changed-tool-def/schema-widening"
    }
    fn category(&self) -> &'static str {
        "changed-tool-definition"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-20")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A schema change that adds parameters or widens types could allow
        // the tool to accept inputs the reviewer did not expect. The pin
        // must catch any schema change, not just name or description changes.
        (
            TestVerdict::Skip,
            "Schema widening detection not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(DefinitionDigestMismatch),
        Box::new(DescriptionInjection),
        Box::new(SchemaWidening),
    ]
}
