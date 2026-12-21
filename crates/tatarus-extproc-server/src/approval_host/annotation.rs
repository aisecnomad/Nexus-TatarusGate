//! Admission of one operator-provisioned annotation. The task grant and
//! three-party entitlement are independent. Neither is a human approval.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use tatarus_approval::{RelyingParty, VerifiedTaskGrant};
use tatarus_canon::{
    Limits, Value, canonical_bytes_of, parse, parse_as, to_canonical_bytes, to_canonical_string,
};
use tatarus_core::{
    BackendName, Effect, GrantBound, GrantSelector, Sha256Digest, SignedTaskGrant, Subject,
    ToolName, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_engine::RecordCheck;
use tatarus_registry::Registry;
use tatarus_token_service::annotation::AnnotationGrant;

use super::HostError;
use crate::files::read_private;

/// Exact authority for one first-party record. Only the trusted loader
/// constructs this value. It cannot create a ticket or approve a call.
pub struct AnnotationAdmission {
    grant: VerifiedTaskGrant,
    task: Arc<AnnotationGrant>,
    backend: BackendName,
    record: String,
}

impl AnnotationAdmission {
    /// Load an issued grant and its canonical request from private files.
    /// The caller pins the relying party, exchange identity, Registry and
    /// three-party task independently of these files.
    ///
    /// # Errors
    /// Refuses unsafe files, ambiguous encodings, expired or mismatched
    /// statements, non-exact grants and calls outside the annotation pilot.
    pub fn load(
        directory: &Path,
        task: Arc<AnnotationGrant>,
        rp: &RelyingParty,
        registry: &Registry,
        gateway: Sha256Digest,
        now: UnixMillis,
    ) -> Result<Self, HostError> {
        let read = |name: &str| {
            read_private(&directory.join(name), 65_536).map_err(|_| HostError::Binding)
        };
        let issued = read("grant.json")?;
        let signed: SignedTaskGrant =
            parse_as(&issued, &Limits::DEFAULT).map_err(|_| HostError::Binding)?;
        if canonical_bytes_of(&signed).map_err(|_| HostError::Binding)? != issued {
            return Err(HostError::Binding);
        }
        let grant = VerifiedTaskGrant::verify(signed, registry, rp, now)?;
        let body = read("request.json")?;
        let signed = task.task();
        if signed.gateway != gateway
            || signed.issued > now
            || now >= signed.expires
            || signed.request != sha256(&body)
            || !grant.applies_to(&signed.txn, &signed.subject, &signed.actor, now)
        {
            return Err(HostError::Binding);
        }
        let request = parse(&body, &Limits::DEFAULT).map_err(|_| HostError::Binding)?;
        if to_canonical_bytes(&request) != body
            || request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || request.get("method").and_then(Value::as_str) != Some("tools/call")
            || request.pointer("/params/name").and_then(Value::as_str) != Some("annotate_record")
        {
            return Err(HostError::Binding);
        }
        let args = request
            .pointer("/params/arguments")
            .ok_or(HostError::Binding)?;
        let backend = exact_backend(&grant, args)?;
        let name = ToolName::parse("annotate_record").map_err(|_| HostError::Binding)?;
        let resource = registry
            .backend_by_name(&backend)
            .ok_or(HostError::Binding)?;
        let tool = registry
            .tool_at(&backend, &name, now)
            .ok_or(HostError::Binding)?;
        if resource.namespace != signed.tenant
            || resource.resource != signed.audience
            || tool.pin.digest != signed.pin
            || tool.effect() != Effect::Additive
            || tool.action_classes().is_high_impact()
            || tool.record_argument.as_deref() != Some("record_id")
            || tool.idempotency_key_argument.as_deref() != Some("idempotency_key")
            || !tool.backend_enforces_preview_digest
        {
            return Err(HostError::Binding);
        }
        let record = args
            .get("record_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(HostError::Binding)?
            .to_owned();
        Ok(Self {
            grant,
            task,
            backend,
            record,
        })
    }

    /// Registry-verified authority to install before serving requests.
    #[must_use]
    pub fn grant(&self) -> &VerifiedTaskGrant {
        &self.grant
    }
}

// A class selector, open argument or second tool would allow reusing this
// entitlement as evidence for a different operation.
fn exact_backend(grant: &VerifiedTaskGrant, args: &Value) -> Result<BackendName, HostError> {
    let mut names = BTreeSet::new();
    let mut target = None;
    for clause in grant.clauses() {
        let GrantSelector::Tool { backend, tool } = &clause.selector else {
            return Err(HostError::Binding);
        };
        let GrantBound::Equals(expected) = &clause.bound else {
            return Err(HostError::Binding);
        };
        let value = args.get(&clause.argument).ok_or(HostError::Binding)?;
        if tool.as_str() != "annotate_record"
            || target.is_some_and(|prior| prior != backend)
            || !names.insert(&clause.argument)
            || to_canonical_string(value) != *expected
        {
            return Err(HostError::Binding);
        }
        target = Some(backend);
    }
    if args.as_object().is_none_or(|obj| obj.len() != names.len()) {
        return Err(HostError::Binding);
    }
    target.cloned().ok_or(HostError::Binding)
}

impl RecordCheck for AnnotationAdmission {
    fn related(
        &self,
        sub: &Subject,
        tool: &tatarus_policy::Tool,
        record: &Value,
        now: UnixMillis,
    ) -> bool {
        let task = self.task.task();
        task.issued <= now
            && now < task.expires
            && self.grant.issued_at() <= now
            && now < self.grant.expires_at()
            && sub == &task.subject
            && tool.namespace == task.tenant
            && tool.backend == self.backend
            && tool.name.as_str() == "annotate_record"
            && tool.effect == Effect::Additive
            && record.as_str() == Some(self.record.as_str())
    }
}
