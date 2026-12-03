//! The Engine's view of the Registry: one entry per approved tool. Effects,
//! classes and zones come from here, never from the tool server.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_crypto::Sha256Digest;
use tatarus_dataflow::{ActionClass, Effect, Zone};

/// A Registry-approved tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolEntry {
    /// Registry id of the MCP server.
    pub server: String,
    /// Tool name.
    pub name: String,
    /// Registry entry version (recorded in receipts and dispatch intents).
    pub entry_version: u64,
    /// Token audience / backend.
    pub target: String,
    /// Declared effect. Generated tools that are not read-only default to
    /// destructive.
    pub effect: Effect,
    /// Reviewed action classes. A tool with no review is registered with
    /// every class by the Registry, not here.
    pub classes: BTreeSet<ActionClass>,
    /// Data zone of the content this tool returns.
    pub result_zone: Zone,
    /// The tool returns sensitive data.
    pub sensitive_source: bool,
    /// The Registry marks the tool idempotent (resend allowed on unknown).
    pub idempotent: bool,
    /// The approved definition digest, set when the tool is registered.
    pub tool_pin: Sha256Digest,
}

impl ToolEntry {
    /// High-impact: any action class, or a destructive effect. High-impact
    /// calls need a synchronous dispatch intent in the audit WAL.
    #[must_use]
    pub fn high_impact(&self) -> bool {
        !self.classes.is_empty() || self.effect == Effect::Destructive
    }

    /// Policy-facing effect name.
    #[must_use]
    pub fn effect_name(&self) -> &'static str {
        match self.effect {
            Effect::ReadOnly => "read_only",
            Effect::Additive => "additive",
            Effect::Destructive => "destructive",
        }
    }
}

/// Policy-facing action class name.
#[must_use]
pub fn class_name(class: ActionClass) -> &'static str {
    match class {
        ActionClass::CodeExecution => "code_execution",
        ActionClass::FinancialTransaction => "financial_transaction",
        ActionClass::ProductionFilesystem => "production_filesystem",
        ActionClass::ProductionDatabase => "production_database",
        ActionClass::ExternalSink => "external_sink",
    }
}

/// Approved tools by `(server, name)`.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    tools: BTreeMap<(String, String), ToolEntry>,
}

impl Registry {
    /// Empty.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an entry.
    pub fn insert(&mut self, entry: ToolEntry) {
        self.tools
            .insert((entry.server.clone(), entry.name.clone()), entry);
    }

    /// Looks up a tool.
    #[must_use]
    pub fn get(&self, server: &str, name: &str) -> Option<&ToolEntry> {
        self.tools.get(&(server.to_owned(), name.to_owned()))
    }
}
