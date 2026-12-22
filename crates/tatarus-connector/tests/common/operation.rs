//! Issue real operation credentials. The gateway proves the agent's key on
//! a write. The Token Service reads the WAL intent and redeems a ticket
//! signed with the user's authenticator under its own Registry.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::Duration;

use http::Method;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tatarus_approval::{
    ApprovalSubject, AssertionResponse, Ceremony, CodeMode, ExclusionContext, OwnerGrantTicket,
    PreviewBinding, RelyingParty, SINGLE_APPROVER_TTL, Ticket, TicketProgress, TicketSpec,
    VerifiedTaskGrant, verify_assertion,
};
use tatarus_canon::{
    Limits, Value, canonical_bytes_of, from_serde_json, parse, to_canonical_bytes,
};
use tatarus_connector::tools::Tool;
use tatarus_core::{
    ActionClasses, AutonomyLevel, BackendName, GrantBound, GrantClause, GrantSelector, Jti,
    Namespace, OperationId, PersonId, ResourceUri, Sha256Digest, SpiffeId, Subject, TicketId,
    ToolName, TrustTier, UnixMillis, UserHandle,
};
use tatarus_crypto::{
    SignatureAlgorithm, Signer, SigningKey, b64url_encode, random::random_array, sha256,
};
use tatarus_exchange_proof::{ExchangeRequest as ProofRequest, ReplayError, ReplayStore, sign};
use tatarus_net::PeerIdentity;
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    AgentEntry, ApproverEntry, BackendEntry, Credential, CredentialId, Grant, Registry,
    RegistryFile, ToolEntry, sign_registry,
};
use tatarus_token_service::{
    ApprovalEvidence, ExchangeCaller, ExchangeRequest, ForwardedProof, IntentRegistration,
    MintedToken, RevocationSet, TokenService,
};
use tatarus_trust::VersionGuard;
use tatarus_wal::statement::{BundleVersions, DispatchIntent};

use super::{AGENT_NAME, AGENT_RESOURCE, CONNECTOR_NAME, World, domain, versions, wal, webauthn};

#[derive(Default)]
pub(super) struct Nonces(Mutex<BTreeSet<(SpiffeId, Jti)>>);

impl ReplayStore for Nonces {
    fn consume(&self, actor: &SpiffeId, nonce: &Jti, _: UnixMillis) -> Result<(), ReplayError> {
        self.0
            .lock()
            .unwrap()
            .insert((actor.clone(), nonce.clone()))
            .then_some(())
            .ok_or(ReplayError::AlreadyUsed)
    }
}

fn finance() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn user() -> UserHandle {
    UserHandle::from_bytes([0x12; 8])
}

fn tool_entry(tool: Tool) -> ToolEntry {
    let definition = from_serde_json(&tool.definition()).unwrap();
    let pin = pin_tool_definition(&definition).unwrap();
    let mut entry = ToolEntry::new(
        ToolName::parse(tool.name()).unwrap(),
        definition,
        pin,
        tool.scope().unwrap(),
    )
    .with_effect(tool.effect())
    .with_action_classes(vec![tool.class()])
    .with_idempotent(true);
    if tool.effect().is_write() {
        entry.record_argument = Some("record_id".to_owned());
        entry.idempotency_key_argument = Some("idempotency_key".to_owned());
        entry.preview_supported = Some(true);
        entry.backend_enforces_preview_digest = true;
    }
    entry
}

impl World {
    fn approver_registry(&self) -> Registry {
        let name = BackendName::parse(CONNECTOR_NAME).unwrap();
        let mut backend = BackendEntry::new(
            name.clone(),
            finance(),
            self.connector.clone(),
            "records.finance.svc.cluster.local:8443",
            self.resource(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap());
        backend.tools = Tool::ALL.into_iter().map(tool_entry).collect();
        let owner = PersonId::parse("person:owner").unwrap();
        let mut agent = AgentEntry::new(
            BackendName::parse(AGENT_NAME).unwrap(),
            self.agent.clone(),
            ResourceUri::parse(AGENT_RESOURCE).unwrap(),
            owner.clone(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(AutonomyLevel::L4);
        agent.grants = vec![Grant {
            backend: name,
            scopes: Tool::ALL.into_iter().map(|t| t.scope().unwrap()).collect(),
        }];
        let credential = |seed: u8, key: &SigningKey| Credential {
            credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
            public_key: key.public_key(),
            rp_id: webauthn::RP_ID.to_owned(),
            enrolled_at: self.now,
        };
        let file = RegistryFile::new(versions().registry_version, domain(), self.now)
            .with_backend(backend)
            .with_agent(agent)
            .with_approver(ApproverEntry {
                person: PersonId::parse("person:requester").unwrap(),
                user: Some(user()),
                credentials: vec![credential(1, &self.user_key)],
                revoked: false,
            })
            .with_approver(ApproverEntry {
                person: owner,
                user: None,
                credentials: vec![credential(2, &self.owner_key)],
                revoked: false,
            });
        let signers: [&dyn Signer; 2] = [&self.reviewer_a, &self.reviewer_b];
        let bytes = canonical_bytes_of(&sign_registry(&file, &signers).unwrap()).unwrap();
        let guard = VersionGuard::open(&self._dir.path().join("versions.json")).unwrap();
        Registry::load(&bytes, &self.roots, &guard, self.now).unwrap()
    }

    // The Engine evaluates the same Registry and exact owner-approved task
    // as the tool call. The per-write approval below is a separate ceremony.
    pub fn dispatch_authority(
        &self,
        claims: &tatarus_token::DelegationClaims,
        arguments: &Value,
    ) -> (Registry, VerifiedTaskGrant) {
        let registry = self.approver_registry();
        let op = claims.operation.as_ref().unwrap();
        let clauses = arguments
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| GrantClause {
                selector: GrantSelector::Tool {
                    backend: op.backend.clone(),
                    tool: op.tool.clone(),
                },
                argument: name.to_owned(),
                bound: GrantBound::Equals(tatarus_canon::to_canonical_string(value)),
            })
            .collect();
        let ticket = OwnerGrantTicket::open(
            &registry,
            claims.txn.clone(),
            claims.sub.clone(),
            self.agent.clone(),
            self.now,
            self.now.plus(webauthn::HOUR),
            clauses,
        )
        .unwrap();
        let (challenge, digest) = ticket.challenge();
        let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
        let assertion =
            webauthn::build_es256_assertion(&rp, &self.user_key, &challenge, &digest, 0x05, 2);
        let entry = registry
            .approver_by_person(&PersonId::parse("person:requester").unwrap())
            .unwrap();
        let response = AssertionResponse {
            credential_id: entry.credentials[0].credential_id.as_str(),
            authenticator_data: &assertion.auth_data,
            client_data_json: &assertion.client_data_json,
            signature: &assertion.signature_der,
        };
        let (grant, _) = ticket
            .approve(&registry, &rp, &response, 1, self.now)
            .unwrap();
        (registry, grant)
    }

    fn approve(
        &self,
        svc: &mut TokenService,
        intent: &DispatchIntent,
        arguments: Value,
        preview: Sha256Digest,
    ) -> ApprovalEvidence {
        let registry = self.approver_registry();
        let hold = webauthn::self_hold("finance::approve-note", CodeMode::Compare);
        let rule = hold.rule.clone();
        let subject = ApprovalSubject {
            backend: intent.backend.clone(),
            tool: intent.tool.clone(),
            tool_pin: intent.tool_pin,
            idempotency_key: arguments
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::to_owned),
            arguments,
            target: self.resource(),
            sub: Subject::User(user()),
            actor_chain: vec![self.agent.clone()],
            txn: intent.txn.clone(),
            policy_version: sha256(&canonical_bytes_of(&intent.policy_bundle_versions).unwrap())
                .to_prefixed(),
            holding_rules: BTreeSet::from([rule.clone()]),
            scopes: BTreeSet::from([Tool::AnnotateRecord.scope().unwrap()]),
            ticket_nonce: random_array().unwrap(),
            expires_at: self.now.plus(SINGLE_APPROVER_TTL),
            preview: PreviewBinding::Digest {
                digest: preview,
                enforced_at_commit: true,
            },
        };
        let spec = TicketSpec {
            ticket_id: TicketId::from_random(random_array().unwrap()),
            tenant: finance(),
            subject: subject.clone(),
            action_classes: ActionClasses::try_from(vec![Tool::AnnotateRecord.class()]).unwrap(),
            effect: Tool::AnnotateRecord.effect(),
            holds: vec![hold],
            created_at: self.now,
            async_ttl: None,
            max_wrong_code_attempts: 3,
            min_read_duration: Duration::from_secs(3),
            distinct_person_across_rules: true,
        };
        let exclusions = ExclusionContext::default();
        let mut ticket = Ticket::register(spec, &registry, &exclusions).unwrap();
        let (challenge_id, _) = ticket.issue_challenge(&rule, self.now).unwrap();
        let entry = registry
            .approver_by_person(&PersonId::parse("person:requester").unwrap())
            .unwrap();
        let credential = &entry.credentials[0];
        let rp = RelyingParty::new(webauthn::ORIGIN, webauthn::RP_ID).unwrap();
        let assertion = webauthn::build_es256_assertion(
            &rp,
            &self.user_key,
            &challenge_id,
            ticket.h(),
            0x05,
            1,
        );
        let verified = verify_assertion(
            &rp,
            entry,
            credential,
            0,
            &Ceremony {
                challenge_id,
                h: ticket.h(),
                rule_id: &rule,
            },
            &AssertionResponse {
                credential_id: credential.credential_id.as_str(),
                authenticator_data: &assertion.auth_data,
                client_data_json: &assertion.client_data_json,
                signature: &assertion.signature_der,
            },
        )
        .unwrap();
        assert_eq!(
            ticket
                .record_assertion(
                    verified,
                    None,
                    None,
                    &registry,
                    &exclusions,
                    self.now.plus(Duration::from_secs(4))
                )
                .unwrap(),
            TicketProgress::AllRulesApproved,
        );
        let ticket_id = ticket.ticket_id().clone();
        svc.set_approver_registry(registry);
        svc.hold_approval_ticket(ticket).unwrap();
        ApprovalEvidence { ticket_id, subject }
    }

    fn caller(
        &self,
        gateway: &PeerIdentity,
        agent: &PeerIdentity,
        root: &MintedToken,
        body: &[u8],
        tool: Tool,
        now: UnixMillis,
    ) -> ExchangeCaller {
        let source = self.source(&self.token_service, None);
        let pod = agent.pod_uid().unwrap();
        let identities = self.identities.lock().unwrap();
        let issued = &identities
            .get(&(agent.spiffe_id().clone(), Some(pod.clone())))
            .unwrap()
            .1;
        let chain = vec![CertificateDer::from(issued.certificate_der().to_vec())];
        let actor = source
            .current()
            .verify_forwarded_svid(&chain, agent.spiffe_id(), pod, now)
            .unwrap()
            .actor()
            .clone();
        if tool == Tool::GetRecord {
            return ExchangeCaller::Gateway {
                peer: gateway.clone(),
                actor,
            };
        }
        let key = PrivatePkcs8KeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap();
        let signer =
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, key.secret_pkcs8_der()).unwrap();
        let target = self.resource();
        let request = ProofRequest::new(&target, &Method::POST, body, &root.compact_jws).unwrap();
        let compact_proof = sign(&signer, &chain[0], &request, now).unwrap();
        ExchangeCaller::GatewayWithProof {
            peer: gateway.clone(),
            actor,
            proof: ForwardedProof {
                chain,
                compact_proof,
                method: Method::POST,
                body: body.to_vec(),
            },
        }
    }

    pub fn bound(
        &self,
        svc: &mut TokenService,
        gateway: &PeerIdentity,
        agent: &PeerIdentity,
        body: &str,
        approved_preview: Option<Sha256Digest>,
    ) -> MintedToken {
        self.bound_with_parent(svc, gateway, agent, body, approved_preview)
            .0
    }

    pub fn bound_with_parent(
        &self,
        svc: &mut TokenService,
        gateway: &PeerIdentity,
        agent: &PeerIdentity,
        body: &str,
        approved_preview: Option<Sha256Digest>,
    ) -> (MintedToken, Sha256Digest) {
        let now = self.now.plus(Duration::from_secs(5));
        self.clock.set(now);
        let root = self.root(svc, agent, self.now);
        let request = parse(body.as_bytes(), &Limits::DEFAULT).unwrap();
        let params = request.get("params").unwrap();
        let name = ToolName::parse(params.get("name").unwrap().as_str().unwrap()).unwrap();
        let tool = Tool::by_name(&name).unwrap();
        let arguments = params.get("arguments").unwrap();
        let mut intent = DispatchIntent {
            operation_id: OperationId::from_random(random_array().unwrap()),
            node: wal::engine(),
            time: now,
            txn: root.claims.txn.clone(),
            sub: root.claims.sub.clone(),
            actor: self.agent.clone(),
            backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
            tool: name,
            target: self.resource(),
            request_digest: sha256(body.as_bytes()),
            idempotency_key_digest: arguments
                .get("idempotency_key")
                .map(|k| sha256(&to_canonical_bytes(k))),
            tool_pin: tool_entry(tool).pin.digest,
            registry_version: versions().registry_version,
            policy_bundle_versions: BundleVersions::new(versions().policy_bundle_versions).unwrap(),
            revocation_seq: 1,
            call_deadline: self.now.plus(wal::MINUTE),
            high_impact: tool.effect().is_write(),
            approval_h: None,
            task_grant_digest: None,
        };
        let approval =
            approved_preview.map(|preview| self.approve(svc, &intent, arguments.clone(), preview));
        intent.approval_h = approval.as_ref().map(|a| a.subject.digest().unwrap());
        let attested = wal::ReceiptWal::at(self, self.now).attest(intent.clone());
        assert_eq!(
            svc.register_durable_intent(&attested, now),
            Ok(IntentRegistration::Stored)
        );
        let caller = self.caller(gateway, agent, &root, body.as_bytes(), tool, now);
        let parent = sha256(root.compact_jws.as_bytes());
        let minted = svc
            .exchange_with_proof(
                ExchangeRequest {
                    subject_token: root.compact_jws,
                    caller,
                    target_backend: intent.backend,
                    target_tool: Some(intent.tool),
                    requested_scopes: BTreeSet::from([tool.scope().unwrap()]),
                    operation_binding: Some((intent.operation_id.clone(), intent.request_digest)),
                    canonical_request: Some(body.as_bytes().to_vec()),
                    approval,
                },
                &self.roots,
                &RevocationSet::new(),
                &self.source(&self.token_service, None),
                &self.nonces,
                now,
            )
            .unwrap();
        let op = minted.claims.operation.as_ref().unwrap();
        assert_eq!(op.operation_id, intent.operation_id);
        assert_eq!(op.intent_digest, attested.digest());
        assert_eq!(op.expected_preview, approved_preview);
        assert_eq!(minted.claims.approval, intent.approval_h);
        (minted, parent)
    }
}
