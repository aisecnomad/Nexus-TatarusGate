//! Same-origin Secure Payment Confirmation for the pinned USD transfer schema.
//! The Token Service derives the browser display from the same arguments as H.
//! A page has no authority to select a route, payee, total or credential list.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_canon::{Value, from_serde_json, to_canonical_bytes};
use tatarus_core::{
    ActionClass, BackendName, KeyId, Namespace, PersonId, ResourceUri, Sha256Digest, ToolName,
};
use tatarus_crypto::sha256;
use tatarus_registry::{CredentialId, Registry};

use crate::webauthn::{SignedDecision, VerifiedDenial, verify_bound};
use crate::{
    ApprovalError, ApprovalSubject, AssertionError, AssertionResponse, Ceremony, RelyingParty,
    Ticket, TicketSpec, VerifiedAssertion,
};

/// Trusted deployment configuration for one transfer route. Supply only from
/// authenticated policy, never from browser or tool input.
pub struct PaymentRoute {
    /// Tenant served by this route.
    pub tenant: Namespace,
    /// Pinned backend.
    pub backend: BackendName,
    /// Pinned transfer tool.
    pub tool: ToolName,
    /// Digest of its exact definition.
    pub tool_pin: Sha256Digest,
    /// Pinned resource server.
    pub target: ResourceUri,
    /// Approval Verifier origin and relying party.
    pub rp: RelyingParty,
    /// Operator-controlled label for this funding instrument.
    pub instrument: String,
    /// Enrolled payment credentials for this instrument.
    pub credential_ids: BTreeSet<CredentialId>,
}

/// Registration-time constraints, immutable for the lifetime of the ticket.
#[derive(Debug, PartialEq, Eq)]
pub struct PaymentConfirmation {
    rp: RelyingParty,
    display: Value,
    credentials: BTreeMap<CredentialId, (PersonId, KeyId)>,
}

impl PaymentRoute {
    /// Recompute the ceremony the service requires from its own policy,
    /// current Registry and the held ticket. A Verifier cannot weaken the
    /// required instrument, RP or credential list by registering another route.
    #[must_use]
    pub fn matches_ticket(&self, ticket: &Ticket, registry: &Registry) -> bool {
        ticket.payment().is_some_and(|payment| {
            PaymentConfirmation::expected(ticket.tenant(), ticket.subject(), self, registry)
                .is_ok_and(|expected| &expected == payment)
        })
    }
}

impl PaymentConfirmation {
    pub(crate) const fn relying_party(&self) -> &RelyingParty {
        &self.rp
    }

    pub(crate) fn bind(
        spec: &TicketSpec,
        route: &PaymentRoute,
        registry: &Registry,
    ) -> Result<Self, ApprovalError> {
        if !spec
            .action_classes
            .contains(ActionClass::FinancialTransaction)
        {
            return Err(ApprovalError::Invalid(
                "payment requires a financial transaction",
            ));
        }
        Self::expected(&spec.tenant, &spec.subject, route, registry)
    }

    fn expected(
        tenant: &Namespace,
        subject: &ApprovalSubject,
        route: &PaymentRoute,
        registry: &Registry,
    ) -> Result<Self, ApprovalError> {
        if &route.tenant != tenant
            || route.backend != subject.backend
            || route.tool != subject.tool
            || route.tool_pin != subject.tool_pin
            || route.target != subject.target
        {
            return Err(ApprovalError::Invalid("payment route mismatch"));
        }
        if route.instrument.is_empty()
            || route.instrument.len() > 48
            || route.instrument.trim() != route.instrument
            || !route
                .instrument
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
            || !(1..=64).contains(&route.credential_ids.len())
        {
            return Err(ApprovalError::Invalid(
                "invalid payment instrument or credential",
            ));
        }
        let mut credentials = BTreeMap::new();
        for id in &route.credential_ids {
            let (entry, cred) = registry
                .approver_by_credential_id(id)
                .filter(|(entry, cred)| !entry.revoked && cred.rp_id == route.rp.rp_id())
                .ok_or(ApprovalError::Invalid("unavailable payment credential"))?;
            credentials.insert(id.clone(), (entry.person.clone(), cred.public_key.key_id()));
        }
        let invalid = || ApprovalError::Invalid("invalid USD transfer arguments");
        let args = subject.arguments.as_object().ok_or_else(invalid)?;
        let amount = args
            .get("amount_minor")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        let payee = args
            .get("destination")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        let key = args
            .get("idempotencyKey")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        if args.len() != 4
            || args.get("currency").and_then(Value::as_str) != Some("USD")
            || key.is_empty()
            || Some(key) != subject.idempotency_key.as_deref()
            || !(1..=32).contains(&payee.len())
            || !payee
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(invalid());
        }
        let display = from_serde_json(&serde_json::json!({
            "rpId": route.rp.rp_id(),
            "topOrigin": route.rp.origin(),
            "payeeName": payee,
            "total": { "currency": "USD", "value": format!("{}.{:02}", amount / 100, amount % 100) },
            "instrument": {
                "displayName": route.instrument,
                "icon": format!("{}/spc-instrument.png", route.rp.origin())
            }
        })).map_err(|_| invalid())?;
        Ok(Self {
            rp: route.rp.clone(),
            display,
            credentials,
        })
    }

    /// Exact required signed `clientDataJSON.payment` object.
    #[must_use]
    pub const fn display(&self) -> &Value {
        &self.display
    }

    /// Credential allowlist for the browser request and ticket acceptance.
    pub fn credential_ids(&self) -> impl ExactSizeIterator<Item = &CredentialId> {
        self.credentials.keys()
    }

    pub(crate) fn accepts(&self, verified: &VerifiedAssertion) -> bool {
        self.credentials
            .get(verified.credential_id())
            .is_some_and(|(person, key)| {
                person
                    .as_str()
                    .eq_ignore_ascii_case(verified.person().as_str())
                    && key == verified.key_id()
            })
    }

    pub(crate) fn binding(&self) -> Sha256Digest {
        sha256(&to_canonical_bytes(&self.display))
    }

    /// Verify signed payment data using the registered RP and a current Registry
    /// credential. Persist the counter together with successful ticket recording.
    ///
    /// # Errors
    /// Returns [`AssertionError`] for an unrequested credential, display mismatch
    /// or any failure of the standard assertion checks.
    pub fn verify(
        &self,
        registry: &Registry,
        stored_sign_count: u32,
        ceremony: &Ceremony<'_>,
        response: &AssertionResponse<'_>,
    ) -> Result<VerifiedAssertion, AssertionError> {
        self.verify_for(
            SignedDecision::Approve,
            registry,
            stored_sign_count,
            ceremony,
            response,
        )
    }

    /// Verify signed payment data made **to deny**: every check of
    /// [`Self::verify`], against the denial challenge of the ceremony.
    ///
    /// # Errors
    /// Those of [`Self::verify`]; [`AssertionError::ChallengeMismatch`] when
    /// the signature covers the approval challenge.
    pub fn verify_denial(
        &self,
        registry: &Registry,
        stored_sign_count: u32,
        ceremony: &Ceremony<'_>,
        response: &AssertionResponse<'_>,
    ) -> Result<VerifiedDenial, AssertionError> {
        self.verify_for(
            SignedDecision::Deny,
            registry,
            stored_sign_count,
            ceremony,
            response,
        )
        .map(VerifiedDenial::from_denial_challenge)
    }

    fn verify_for(
        &self,
        decision: SignedDecision,
        registry: &Registry,
        stored_sign_count: u32,
        ceremony: &Ceremony<'_>,
        response: &AssertionResponse<'_>,
    ) -> Result<VerifiedAssertion, AssertionError> {
        let id = CredentialId::parse(response.credential_id)
            .map_err(|_| AssertionError::UnknownCredential)?;
        let (person, key) = self
            .credentials
            .get(&id)
            .ok_or(AssertionError::UnknownCredential)?;
        let (approver, credential) = registry
            .approver_by_credential_id(&id)
            .ok_or(AssertionError::UnknownCredential)?;
        if !approver
            .person
            .as_str()
            .eq_ignore_ascii_case(person.as_str())
            || credential.public_key.key_id() != *key
        {
            return Err(AssertionError::UnknownCredential);
        }
        verify_bound(
            &self.rp,
            approver,
            credential,
            stored_sign_count,
            ceremony,
            response,
            Some(self),
            decision,
        )
    }
}
