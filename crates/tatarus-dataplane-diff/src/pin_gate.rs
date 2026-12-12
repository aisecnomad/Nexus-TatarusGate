//! Gateway pin-drift mediation for `tools/list` and `tools/call` (`RMP-063`).
//!
//! Combines [`tatarus_registry::Registry::check_tools_list_at`] (`rfc8785-jcs-v2` pin check over
//! the seven covered tool-definition members, and the review quarantine) with
//! [`tatarus_mcp::filter_tools_list`] and pre-dispatch `tools/call` verification so that any
//! server-side change to a pinned tool's definition is caught, hidden from `tools/list`, and
//! refused on `tools/call`.
//!
//! Both gates take the time of the question. A backend whose review has lapsed is quarantined
//! (`MED-026`, `MED-027`): its tools are hidden and denied even when every definition it serves
//! still matches its pin, because the pin says what the reviewers approved and the review says
//! whether that approval still stands.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_canon::Value;
use tatarus_core::{BackendName, Reason, Refusal, RouteId, Stage, ToolName, TraceId, UnixMillis};
use tatarus_mcp::{Era, FilteredToolsList, HeaderBindings, ToolsListError, filter_tools_list};
use tatarus_registry::{Registry, ToolEntry, ToolVerdict};

/// The authenticated route and the backend whose live pins are being checked.
/// Backend-only callers can check ordinary reads, but cannot establish
/// authority for a write, financial transaction or external sink.
#[derive(Debug, Clone, Copy)]
pub struct PinGateTarget<'a> {
    backend: &'a BackendName,
    route: Option<&'a RouteId>,
}

impl<'a> PinGateTarget<'a> {
    /// Bind both the list and direct calls to the route the request arrived on.
    #[must_use]
    pub const fn on_route(route: &'a RouteId, backend: &'a BackendName) -> Self {
        Self {
            backend,
            route: Some(route),
        }
    }

    fn admits(self, registry: &Registry, tool: &ToolName, now: UnixMillis) -> bool {
        match self.route {
            Some(id) => {
                registry
                    .route(id)
                    .is_some_and(|route| &route.backend == self.backend)
                    && registry.assure_tool_call(id, tool, now).is_ok()
            }
            None => registry
                .tool_at(self.backend, tool, now)
                .is_some_and(|entry| !entry.is_irreversible()),
        }
    }
}

impl<'a> From<&'a BackendName> for PinGateTarget<'a> {
    fn from(backend: &'a BackendName) -> Self {
        Self {
            backend,
            route: None,
        }
    }
}

/// Classification of a non-visible or missing tool detected at the gateway (`RMP-063`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    /// Registered tool's live `rfc8785-jcs-v2` pin differed from the reviewer-signed pin.
    DriftedFromApprovedPin,
    /// Unregistered tool offered by the server.
    UnregisteredAtBackend,
    /// Malformed, unpinnable, or duplicate tool entry in the server's list.
    MalformedOrDuplicate,
    /// Registered tool was omitted from the server's `tools/list` response.
    MissingRegisteredTool,
    /// The backend's review schedule has quarantined it (`MED-026`, `MED-027`): every tool it
    /// serves is hidden and denied whatever its definition says. One finding per list, with no
    /// tool name; a drifted, unregistered or malformed definition at the same backend is
    /// reported separately, as it would be at any other backend.
    BackendQuarantined,
}

/// Structured finding recorded whenever an MCP server's `tools/list` diverges from [`Registry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftFinding {
    /// Backend that served the list.
    pub backend: BackendName,
    /// Tool name, when extractable.
    pub tool: Option<ToolName>,
    /// Why the tool was hidden or flagged.
    pub kind: DriftKind,
}

/// Result of mediating an MCP server's `tools/list` response through [`Registry`] + [`tatarus_mcp`].
#[derive(Debug, Clone)]
pub struct MediatedToolsList {
    /// Rebuilt client-safe `tools/list` carrying **only** pin-verified `Visible` tools.
    pub filtered: FilteredToolsList,
    /// Exact set of approved, pin-verified tool names served to the caller.
    pub approved_visible_tools: BTreeSet<ToolName>,
    /// Every drifted, unregistered, invalid, or missing tool detected during mediation.
    pub findings: Vec<DriftFinding>,
}

/// Errors returned when mediating `tools/list` or `tools/call` against pinned definitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PinGateError {
    /// Server response was not a valid MCP `tools/list` result or contained a malformed visible tool.
    #[error("tools/list response failed MCP wire filtering: {0}")]
    InvalidToolsList(#[from] ToolsListError),
    /// Requested tool is unregistered, omitted, or drifted from its pinned definition (`RMP-063`).
    #[error(
        "tool `{tool}` on backend `{backend}` is not approved or drifted from its pinned definition"
    )]
    ToolNotApprovedOrDrifted {
        /// Target backend.
        backend: BackendName,
        /// Target tool.
        tool: ToolName,
        /// Standard gateway refusal returned to the caller (`403 tool_unavailable` at `Stage::Validate`).
        refusal: Refusal,
    },
}

/// Mediates a raw MCP `tools/list` result against `registry` (`RMP-063`).
/// Only tools admitted for the [target](PinGateTarget) may be listed, even
/// if their pins match and the caller's allowlist names them.
///
/// Any tool whose `description` (or `title`, `inputSchema`, `outputSchema`, `annotations`, `_meta`)
/// differs from its `rfc8785-jcs-v2` pin in `registry` receives [`ToolVerdict::HiddenDrifted`], is
/// recorded in [`MediatedToolsList::findings`], and is excluded from the [`FilteredToolsList`]
/// served to the caller.
///
/// A backend that the review schedule has quarantined at `now` (`MED-026`, `MED-027`) serves
/// nothing, however well the definitions match their pins: the filtered list is empty and one
/// [`DriftKind::BackendQuarantined`] finding without a tool name is recorded, even when the
/// server's list is empty. A definition that has drifted, is not registered or cannot be pinned
/// is still recorded as such, because a change at a backend under review is the case an alert is
/// for.
///
/// # Errors
/// Returns [`PinGateError::InvalidToolsList`] if `served_result` is not an object with a `tools` array.
pub fn mediate_tools_list<'a>(
    registry: &Registry,
    target: impl Into<PinGateTarget<'a>>,
    served_result: &Value,
    caller_allowed: Option<&BTreeSet<ToolName>>,
    era: Era,
    now: UnixMillis,
) -> Result<MediatedToolsList, PinGateError> {
    let Value::Object(obj) = served_result else {
        return Err(PinGateError::InvalidToolsList(ToolsListError::NotAToolList));
    };
    let Some(Value::Array(raw_tools)) = obj.get("tools") else {
        return Err(PinGateError::InvalidToolsList(ToolsListError::NotAToolList));
    };

    let target = target.into();
    let backend = target.backend;
    let list_verdict = registry.check_tools_list_at(backend, raw_tools, now);
    let mut approved_visible = BTreeSet::new();
    let mut findings = Vec::new();

    if list_verdict.quarantined() {
        findings.push(DriftFinding {
            backend: backend.clone(),
            tool: None,
            kind: DriftKind::BackendQuarantined,
        });
    }

    for entry in list_verdict.served() {
        match entry.verdict {
            // A definition that matches its pin at a quarantined backend: hidden, and the
            // finding for the backend is recorded above.
            ToolVerdict::HiddenQuarantined => {}
            // Not reachable while `check_tools_list_at` answers `HiddenQuarantined` for every
            // such definition. If that ever changed, a quarantined backend still serves nothing.
            ToolVerdict::Visible if list_verdict.quarantined() => {}
            ToolVerdict::Visible => {
                if let Some(name) = &entry.name {
                    let invalid_modern_header_binding = era == Era::Modern
                        && registry.tool(backend, name).is_some_and(|reg_tool| {
                            let Value::Object(def_obj) = &reg_tool.definition else {
                                return true;
                            };
                            def_obj.get("inputSchema").is_none_or(|schema| {
                                HeaderBindings::from_input_schema(schema).is_err()
                            })
                        });
                    if invalid_modern_header_binding {
                        findings.push(DriftFinding {
                            backend: backend.clone(),
                            tool: Some(name.clone()),
                            kind: DriftKind::MalformedOrDuplicate,
                        });
                    } else {
                        let allowed_for_caller =
                            caller_allowed.is_none_or(|set| set.contains(name));
                        if allowed_for_caller && target.admits(registry, name, now) {
                            approved_visible.insert(name.clone());
                        }
                    }
                }
            }
            ToolVerdict::HiddenDrifted => {
                findings.push(DriftFinding {
                    backend: backend.clone(),
                    tool: entry.name.clone(),
                    kind: DriftKind::DriftedFromApprovedPin,
                });
            }
            ToolVerdict::HiddenUnregistered => {
                findings.push(DriftFinding {
                    backend: backend.clone(),
                    tool: entry.name.clone(),
                    kind: DriftKind::UnregisteredAtBackend,
                });
            }
            ToolVerdict::HiddenInvalid(_) => {
                findings.push(DriftFinding {
                    backend: backend.clone(),
                    tool: entry.name.clone(),
                    kind: DriftKind::MalformedOrDuplicate,
                });
            }
        }
    }

    for missing in list_verdict.not_served() {
        findings.push(DriftFinding {
            backend: backend.clone(),
            tool: Some(missing.clone()),
            kind: DriftKind::MissingRegisteredTool,
        });
    }

    let filtered = filter_tools_list(served_result, &approved_visible, era)?;
    Ok(MediatedToolsList {
        filtered,
        approved_visible_tools: approved_visible,
        findings,
    })
}

/// Validates an inbound `tools/call` for `(backend, tool)` against `registry` AND the server's
/// live observed tool descriptors (`live_served_tools`) before allowing Gate 4 to proceed (`RMP-063`).
///
/// Fails closed with [`Reason::ToolUnavailable`] (`Stage::Validate`) whenever:
/// 1. `(backend, tool)` is not registered in `registry`, OR
/// 2. the review schedule has quarantined `backend` at `now` (`MED-026`, `MED-027`), OR
/// 3. `live_served_tools` is empty/missing `tool`, OR
/// 4. `tool`'s live descriptor on the server differs from its pinned `rfc8785-jcs-v2` form, OR
/// 5. `tool`'s pinned `inputSchema` carries malformed, duplicate, or unreachable `x-mcp-header`
///    bindings (`NTG-SWARM-017`), OR
/// 6. the signed route or tool fails the same [assurance check](PinGateTarget) as discovery.
///
/// # Errors
/// Returns [`PinGateError::ToolNotApprovedOrDrifted`] when the tool is unregistered, missing,
/// drifted, quarantined, denied for this route or has invalid `x-mcp-header` bindings.
pub fn mediate_tool_call<'a, 'b>(
    registry: &'a Registry,
    target: impl Into<PinGateTarget<'b>>,
    tool: &ToolName,
    live_served_tools: &[Value],
    trace_id: &TraceId,
    now: UnixMillis,
) -> Result<&'a ToolEntry, PinGateError> {
    let target = target.into();
    let backend = target.backend;
    let deny = || PinGateError::ToolNotApprovedOrDrifted {
        backend: backend.clone(),
        tool: tool.clone(),
        refusal: Refusal::new(Reason::ToolUnavailable, Stage::Validate)
            .with_trace(trace_id.clone()),
    };

    // The review decides first: a quarantined backend runs nothing, whatever the live
    // definitions say (`MED-026`, `MED-027`).
    if !target.admits(registry, tool, now) {
        return Err(deny());
    }

    let Some(registered) = registry.tool(backend, tool) else {
        return Err(deny());
    };

    let Value::Object(def_obj) = &registered.definition else {
        return Err(deny());
    };
    let Some(input_schema) = def_obj.get("inputSchema") else {
        return Err(deny());
    };
    if HeaderBindings::from_input_schema(input_schema).is_err() {
        return Err(deny());
    }

    let verdict = registry.check_tools_list_at(backend, live_served_tools, now);
    let is_live_and_unmodified = verdict
        .served()
        .iter()
        .any(|s| s.name.as_ref() == Some(tool) && s.verdict == ToolVerdict::Visible);

    if !is_live_and_unmodified {
        return Err(deny());
    }

    Ok(registered)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
    use tatarus_core::{
        ActionClass, Effect, KeyCustody, Namespace, PersonId, ResourceUri, ScopeName, SpiffeId,
        TrustDomain, TrustTier, UnixMillis,
    };
    use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
    use tatarus_registry::pin::pin_tool_definition;
    use tatarus_registry::{BackendEntry, RegistryFile, sign_registry};
    use tatarus_trust::{
        Role, TRUST_ROOTS_SCHEMA, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard,
    };
    use tempfile::TempDir;

    use super::*;

    const T0: UnixMillis = UnixMillis(1_800_000_000_000);
    const DOMAIN: &str = "prod.tatarus.internal";

    fn build_registry_with_tool(tool_def: &Value) -> (TempDir, Registry) {
        let dir = TempDir::new().unwrap();
        let root_issuer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

        let roots_doc = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            custody: KeyCustody::Hardware,
            roots: vec![tatarus_trust::TrustRoot {
                class: tatarus_crypto::RootKeyClass::Issuer,
                key: root_issuer.public_key(),
                not_before: T0,
                not_after: T0.plus(Duration::from_secs(30 * 24 * 60 * 60)),
            }],
            signers: vec![
                TrustSigner {
                    subject: PersonId::parse("person:7f3a9c01").unwrap(),
                    key: reviewer_a.public_key(),
                    roles: BTreeSet::from([Role::RegistryReviewer]),
                    not_after: T0.plus(Duration::from_secs(30 * 24 * 60 * 60)),
                },
                TrustSigner {
                    subject: PersonId::parse("person:7f3a9c02").unwrap(),
                    key: reviewer_b.public_key(),
                    roles: BTreeSet::from([Role::RegistryReviewer]),
                    not_after: T0.plus(Duration::from_secs(30 * 24 * 60 * 60)),
                },
            ],
        };
        let roots_bytes = canonical_bytes_of(&roots_doc).unwrap();
        let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

        let pin = pin_tool_definition(tool_def).unwrap();
        let entry = ToolEntry::new(
            ToolName::parse("charge_card").unwrap(),
            tool_def.clone(),
            pin,
            ScopeName::parse("payments:charge").unwrap(),
        )
        .with_action_classes(vec![ActionClass::InternalRecord])
        .with_effect(Effect::ReadOnly);

        let mut backend = BackendEntry::new(
            BackendName::parse("erp").unwrap(),
            Namespace::parse("finance").unwrap(),
            SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/finance/sa/erp")).unwrap(),
            "erp.finance.svc.cluster.local:8443",
            ResourceUri::parse("https://erp.internal/mcp").unwrap(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap());
        backend.tools = vec![entry];

        let reg_file =
            RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0).with_backend(backend);
        let signers: [&dyn tatarus_crypto::Signer; 2] = [&reviewer_a, &reviewer_b];
        let signed_envelope = sign_registry(&reg_file, &signers).unwrap();
        let signed_bytes = canonical_bytes_of(&signed_envelope).unwrap();
        let guard = VersionGuard::open(&dir.path().join("versions")).unwrap();
        let registry = Registry::load(&signed_bytes, &roots, &guard, T0).unwrap();
        (dir, registry)
    }

    #[test]
    fn modern_header_binding_defects_fail_closed_on_both_tools_list_and_tools_call() {
        let backend = BackendName::parse("erp").unwrap();
        let tool = ToolName::parse("charge_card").unwrap();
        let trace_id = TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap();

        // 1. Valid `x-mcp-header` binding passes both `mediate_tools_list(..., Era::Modern)` and `mediate_tool_call`.
        let valid_def: Value = parse_as(
            br#"{
                "name": "charge_card",
                "description": "Read charge status with bound tenant header.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tenant": { "type": "string", "x-mcp-header": "tenant" }
                    }
                }
            }"#,
            &Limits::DEFAULT,
        )
        .unwrap();
        let (_dir_ok, reg_ok) = build_registry_with_tool(&valid_def);
        let mut valid_obj = tatarus_canon::Object::new();
        valid_obj
            .insert(
                "tools".to_owned(),
                Value::Array(std::slice::from_ref(&valid_def).to_vec()),
            )
            .unwrap();
        let valid_list = Value::Object(valid_obj);
        let mediated = mediate_tools_list(&reg_ok, &backend, &valid_list, None, Era::Modern, T0)
            .expect("valid x-mcp-header tool must pass Modern tools/list");
        assert!(mediated.approved_visible_tools.contains(&tool));
        assert!(
            mediate_tool_call(
                &reg_ok,
                &backend,
                &tool,
                std::slice::from_ref(&valid_def),
                &trace_id,
                T0
            )
            .is_ok()
        );

        // 2. Malformed, duplicate, unsupported-type, and unreachable `x-mcp-header` annotations MUST
        //    fail closed on BOTH `mediate_tools_list(..., Era::Modern)` and `mediate_tool_call(...)` (`NTG-SWARM-017`).
        let invalid_cases: [&[u8]; 4] = [
            // Invalid header token characters (`BindingError::InvalidName`)
            br#"{
                "name": "charge_card",
                "description": "Invalid header binding token.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "auth": { "type": "string", "x-mcp-header": "bad header:smuggle" }
                    }
                }
            }"#,
            // Case-insensitive duplicate header suffix across two properties (`BindingError::Duplicate`)
            br#"{
                "name": "charge_card",
                "description": "Duplicate header binding target.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "a": { "type": "string", "x-mcp-header": "Shared" },
                        "b": { "type": "string", "x-mcp-header": "shared" }
                    }
                }
            }"#,
            // Unreachable `x-mcp-header` annotation under array `items` (`BindingError::NotReachable`)
            br#"{
                "name": "charge_card",
                "description": "Unreachable array items header binding.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tags": {
                            "type": "array",
                            "items": { "type": "string", "x-mcp-header": "tag" }
                        }
                    }
                }
            }"#,
            // `x-mcp-header` on an unsupported non-scalar property (`BindingError::UnsupportedType`)
            br#"{
                "name": "charge_card",
                "description": "Object property annotated with x-mcp-header.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "meta": {
                            "type": "object",
                            "x-mcp-header": "meta",
                            "properties": { "k": { "type": "string" } }
                        }
                    }
                }
            }"#,
        ];

        for raw in invalid_cases {
            let bad_def: Value = parse_as(raw, &Limits::DEFAULT).unwrap();
            let (_dir_bad, reg_bad) = build_registry_with_tool(&bad_def);
            let mut bad_obj = tatarus_canon::Object::new();
            bad_obj
                .insert(
                    "tools".to_owned(),
                    Value::Array(std::slice::from_ref(&bad_def).to_vec()),
                )
                .unwrap();
            let bad_list = Value::Object(bad_obj);
            let bad_mediated =
                mediate_tools_list(&reg_bad, &backend, &bad_list, None, Era::Modern, T0).expect(
                    "Modern mediate_tools_list hides defective tool while keeping page valid",
                );
            assert_eq!(bad_mediated.filtered.kept(), 0);
            assert_eq!(bad_mediated.filtered.hidden(), 1);
            assert!(!bad_mediated.approved_visible_tools.contains(&tool));
            assert!(bad_mediated.findings.iter().any(|f| {
                f.tool.as_ref() == Some(&tool) && f.kind == DriftKind::MalformedOrDuplicate
            }));
            assert!(
                matches!(
                    mediate_tool_call(
                        &reg_bad,
                        &backend,
                        &tool,
                        std::slice::from_ref(&bad_def),
                        &trace_id,
                        T0,
                    ),
                    Err(PinGateError::ToolNotApprovedOrDrifted { .. })
                ),
                "expected mediate_tool_call to fail closed on invalid x-mcp-header"
            );
        }
    }
}
