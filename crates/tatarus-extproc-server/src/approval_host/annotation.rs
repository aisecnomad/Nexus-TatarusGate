//! Admission of one operator-provisioned annotation. The task grant and
//! three-party entitlement are independent. Neither is a human approval.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use tatarus_approval::{
    ApprovalSubject, ApproverCount, Approvers, CodeMode, DisplayInput, ExclusionContext,
    HoldingRule, PreviewBinding, RelyingParty, SINGLE_APPROVER_TTL, TicketSpec, VerifiedTaskGrant,
};
use tatarus_canon::{
    Limits, Value, canonical_bytes_of, parse, parse_as, to_canonical_bytes, to_canonical_string,
};
use tatarus_core::{
    BackendName, Effect, GrantBound, GrantSelector, Namespace, RuleId, Sha256Digest,
    SignedTaskGrant, Subject, TicketId, ToolName, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_engine::RecordCheck;
use tatarus_registry::Registry;
use tatarus_token_service::annotation::AnnotationGrant;

use super::{ApprovalHost, ExchangeSource, HostError, RegisteredApproval};
use crate::files::read_private;
use tatarus_crypto::random::random_array;

/// Exact authority for one first-party record. Only the trusted loader
/// constructs this value. It cannot create a ticket or approve a call.
pub struct AnnotationAdmission {
    grant: VerifiedTaskGrant,
    task: Arc<AnnotationGrant>,
    backend: BackendName,
    record: String,
    body: Vec<u8>,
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
            body,
        })
    }

    /// Sole tenant pinned by the independently signed task.
    #[must_use]
    pub fn tenant(&self) -> &Namespace {
        &self.task.task().tenant
    }

    /// Upper bound on the lifetime of the co-hosted pilot.
    #[must_use]
    pub fn expires_at(&self) -> UnixMillis {
        self.task.task().expires.min(self.grant.expires_at())
    }

    /// Check again after interaction with the signing application.
    #[must_use]
    pub fn current(&self, now: UnixMillis) -> bool {
        let task = self.task.task();
        task.issued <= now
            && now < task.expires
            && self
                .grant
                .applies_to(&task.txn, &task.subject, &task.actor, now)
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

impl<X: ExchangeSource> ApprovalHost<X> {
    /// Request one supplemental self-confirmation. The supervisor cannot
    /// supply a rule ID, policy version, scope, recipient, or display text.
    /// No policy hold is discharged by this engineering ceremony.
    ///
    /// # Errors
    /// Refuses stale or mixed authorities, non-user roots, an ambiguous
    /// policy snapshot, a different record or an invalid registration.
    pub fn register_annotation(
        &mut self,
        admission: &AnnotationAdmission,
        preview: &[u8],
        proof: String,
    ) -> Result<(RegisteredApproval, RuleId), HostError> {
        let task = admission.task.task();
        let now = self.clock.now();
        let trust = self.deployment.trust();
        if !matches!(task.subject, Subject::User(_))
            || !admission.current(now)
            || admission.grant.registry_digest() != *trust.registry.digest()
            || trust.registry.agent_by_spiffe_id(&task.actor).is_none()
        {
            return Err(HostError::Binding);
        }
        let platform = Namespace::parse("platform").map_err(|_| HostError::Binding)?;
        if platform == task.tenant {
            return Err(HostError::Binding);
        }
        let versions = self
            .deployment
            .try_with_engine(|engine| {
                let policy = engine.policy_store();
                Some(BTreeMap::from([
                    (platform, policy.floor_version().0),
                    (task.tenant.clone(), policy.team_version(&task.tenant)?.0),
                ]))
            })
            .flatten()
            .ok_or(HostError::Binding)?;
        let policy = canonical_bytes_of(&versions).map_err(|_| HostError::Binding)?;
        let summary = preview_summary(preview, &admission.record)?;
        let request = parse(&admission.body, &Limits::DEFAULT).map_err(|_| HostError::Binding)?;
        let arguments = request
            .pointer("/params/arguments")
            .ok_or(HostError::Binding)?;
        let key = arguments
            .get("idempotency_key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(HostError::Binding)?;
        let name = ToolName::parse("annotate_record").map_err(|_| HostError::Binding)?;
        let tool = trust
            .registry
            .tool_at(&admission.backend, &name, now)
            .ok_or(HostError::Binding)?;
        let rule = RuleId::parse("pilot::confirm-annotation").map_err(|_| HostError::Binding)?;
        let subject = ApprovalSubject {
            backend: admission.backend.clone(),
            tool: name,
            tool_pin: task.pin,
            arguments: arguments.clone(),
            idempotency_key: Some(key.to_owned()),
            target: task.audience.clone(),
            sub: task.subject.clone(),
            actor_chain: vec![task.actor.clone()],
            txn: task.txn.clone(),
            policy_version: sha256(&policy).to_prefixed(),
            holding_rules: BTreeSet::from([rule.clone()]),
            scopes: BTreeSet::from([tool.scope.clone()]),
            ticket_nonce: random_array().map_err(|_| HostError::Binding)?,
            // tatarus-approval requires subject.expires_at == created_at + effective_ttl;
            // admission.expires_at() is checked at registration (line 217), mint, and dispatch.
            expires_at: now.plus(SINGLE_APPROVER_TTL),
            preview: PreviewBinding::Digest {
                digest: sha256(preview),
                enforced_at_commit: true,
            },
        };
        let spec = TicketSpec {
            ticket_id: TicketId::from_random(random_array().map_err(|_| HostError::Binding)?),
            tenant: task.tenant.clone(),
            subject,
            action_classes: tool.action_classes(),
            effect: tool.effect(),
            holds: vec![HoldingRule {
                rule: rule.clone(),
                approvers: Approvers::SelfUser,
                approver_count: ApproverCount::One,
                code_mode: CodeMode::Compare,
            }],
            created_at: now,
            async_ttl: None,
            max_wrong_code_attempts: tatarus_approval::MAX_WRONG_CODE_ATTEMPTS,
            min_read_duration: tatarus_approval::DEFAULT_MIN_READ_DURATION,
            distinct_person_across_rules: true,
        };
        let registered = self.register(
            spec,
            DisplayInput {
                preview_summary: Some(summary),
                ..DisplayInput::default()
            },
            admission.grant.record().clone(),
            admission.body.clone(),
            proof,
            &ExclusionContext::default(),
        )?;
        self.pending
            .get_mut(&registered.ticket_id)
            .ok_or(HostError::Unavailable)?
            .supplemental = true;
        Ok((registered, rule))
    }
}

fn preview_summary(bytes: &[u8], record: &str) -> Result<String, HostError> {
    let value = parse(bytes, &Limits::DEFAULT).map_err(|_| HostError::Binding)?;
    if value.get("id").and_then(Value::as_str) != Some(record)
        || value.get("body").and_then(Value::as_str).is_none()
        || value.get("notes").and_then(Value::as_array).is_none()
        || value.as_object().is_none_or(|map| map.len() != 3)
        || to_canonical_bytes(&value) != bytes
    {
        return Err(HostError::Binding);
    }
    Ok(to_canonical_string(&value))
}
