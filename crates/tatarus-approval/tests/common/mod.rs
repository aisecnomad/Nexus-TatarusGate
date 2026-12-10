#![allow(dead_code)]
#![cfg(test)]

//! Shared deterministic test world for `tatarus-approval`: a two-reviewer-signed
//! `Registry` loaded through `VersionGuard`, real ES256 and Ed25519 keys, and a
//! minimal-DER WebAuthn assertion builder.

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_approval::display::{Displayable, ensure_displayable};
use tatarus_approval::{
    ApprovalSubject, ApproverCount, Approvers, ChallengeId, CodeMode,
    DEFAULT_DISTINCT_PERSON_ACROSS_RULES, DisplayInput, HoldingRule, PreviewBinding, RelyingParty,
    SINGLE_APPROVER_TTL, TicketSpec, encoded_webauthn_challenge,
};
use tatarus_canon::{Limits, Object, Value, canonical_bytes_of, parse};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, DataZone, Effect, GroupName,
    KeyCustody, Namespace, PersonId, ResourceUri, RouteId, RuleId, ScopeName, Sha256Digest,
    SpiffeId, Subject, TicketId, ToolName, TrustDomain, TrustTier, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, Signer, SigningKey, b64url_encode, sha256};
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    AgentEntry, ApproverEntry, BackendEntry, Credential, CredentialId, EdgeEntry, Grant,
    GroupEntry, Registry, RegistryFile, RotaEntry, RotaSchedule, RouteEntry, Shift, SourceLabels,
    StateIsolation, ToolEntry, sign_registry,
};
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard};
use tempfile::TempDir;

pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub(crate) const HOUR: Duration = Duration::from_secs(60 * 60);
pub(crate) const DAY: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const DOMAIN: &str = "eval.example";
pub(crate) const ORIGIN: &str = "https://approve.eval.example";
pub(crate) const RP_ID: &str = "approve.eval.example";

pub(crate) struct ApproverKeys {
    pub(crate) requester: SigningKey,
    pub(crate) alice_primary: SigningKey,
    pub(crate) alice_secondary: SigningKey,
    pub(crate) bob: SigningKey,
    pub(crate) carol: SigningKey,
    pub(crate) owner_reconciler: SigningKey,
    pub(crate) linked_user: SigningKey,
    pub(crate) owner_linked: SigningKey,
    pub(crate) revoked_dave: SigningKey,
}

pub(crate) struct TestWorld {
    pub(crate) registry: Registry,
    pub(crate) keys: ApproverKeys,
    pub(crate) rp: RelyingParty,
    pub(crate) requester_user: UserHandle,
    pub(crate) alice_user: UserHandle,
    pub(crate) bob_user: UserHandle,
    pub(crate) linked_user_handle: UserHandle,
    file: RegistryFile,
    roots: TrustRoots,
    reviewers: [SigningKey; 2],
    _dir: TempDir,
}

impl TestWorld {
    pub(crate) fn new() -> Self {
        let requester_user = UserHandle::from_bytes([0x11; 8]);
        let alice_user = UserHandle::from_bytes([0x22; 8]);
        let bob_user = UserHandle::from_bytes([0x33; 8]);
        let linked_user_handle = UserHandle::from_bytes([0x66; 8]);

        let keys = ApproverKeys {
            requester: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            alice_primary: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            alice_secondary: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            bob: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            carol: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            owner_reconciler: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            linked_user: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            owner_linked: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            revoked_dave: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        };

        let rev_a_id = PersonId::parse("person:reviewer-a").unwrap();
        let rev_a_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let rev_b_id = PersonId::parse("person:reviewer-b").unwrap();
        let rev_b_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

        let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let roles: BTreeSet<Role> = [Role::RegistryReviewer].into_iter().collect();
        let doc = TrustRootsDocument::new(
            TrustDomain::parse(DOMAIN).unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Issuer,
                key: root_key.public_key(),
                not_before: T0.minus(DAY),
                not_after: T0.plus(DAY.saturating_mul(30)),
            }],
            vec![
                TrustSigner {
                    subject: rev_a_id,
                    key: rev_a_key.public_key(),
                    roles: roles.clone(),
                    not_after: T0.plus(DAY.saturating_mul(7)),
                },
                TrustSigner {
                    subject: rev_b_id,
                    key: rev_b_key.public_key(),
                    roles,
                    not_after: T0.plus(DAY.saturating_mul(7)),
                },
            ],
        );
        let root_bytes = doc.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&root_bytes, &sha256(&root_bytes)).unwrap();

        let mut ledger = BackendEntry::new(
            BackendName::parse("ledger").unwrap(),
            Namespace::parse("finance").unwrap(),
            SpiffeId::parse("spiffe://eval.example/ns/finance/sa/ledger").unwrap(),
            "ledger.finance.svc.cluster.local:8443",
            ResourceUri::parse("https://mcp.eval.example/ledger").unwrap(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap());

        let preview_def = tool_def("preview_transfer", "Preview a transfer.");
        let preview_pin = pin_tool_definition(&preview_def).unwrap();
        let preview_tool = ToolEntry::new(
            ToolName::parse("preview_transfer").unwrap(),
            preview_def,
            preview_pin,
            ScopeName::parse("ledger:read").unwrap(),
        )
        .with_effect(Effect::ReadOnly)
        .with_action_classes(vec![ActionClass::InternalRecord])
        .with_source_labels(SourceLabels::new(false, false))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(true);

        let status_def = tool_def("transfer_status", "Check transfer status.");
        let status_pin = pin_tool_definition(&status_def).unwrap();
        let status_tool = ToolEntry::new(
            ToolName::parse("transfer_status").unwrap(),
            status_def,
            status_pin,
            ScopeName::parse("ledger:read").unwrap(),
        )
        .with_effect(Effect::ReadOnly)
        .with_action_classes(vec![ActionClass::InternalRecord])
        .with_source_labels(SourceLabels::new(false, false))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(true);

        let transfer_def = tool_def("transfer_funds", "Execute wire transfer.");
        let transfer_pin = pin_tool_definition(&transfer_def).unwrap();
        let mut transfer_tool = ToolEntry::new(
            ToolName::parse("transfer_funds").unwrap(),
            transfer_def,
            transfer_pin,
            ScopeName::parse("ledger:transfer").unwrap(),
        )
        .with_effect(Effect::Destructive)
        .with_action_classes(vec![ActionClass::FinancialTransaction])
        .with_source_labels(SourceLabels::new(false, true))
        .with_output_zone(DataZone::Zone2)
        .with_idempotent(false);
        transfer_tool.preview_tool = Some(ToolName::parse("preview_transfer").unwrap());
        transfer_tool.status_tool = Some(ToolName::parse("transfer_status").unwrap());
        transfer_tool.idempotency_key_argument = Some("idempotencyKey".to_owned());
        transfer_tool.backend_enforces_preview_digest = true;

        ledger.tools = vec![preview_tool, status_tool, transfer_tool];

        let mut reconciler = AgentEntry::new(
            BackendName::parse("reconciler").unwrap(),
            SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap(),
            ResourceUri::parse("https://agents.eval.example/reconciler").unwrap(),
            PersonId::parse("person:owner-reconciler").unwrap(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(AutonomyLevel::L4)
        .with_state_isolation(StateIsolation::PerRequest);
        reconciler.grants = vec![Grant {
            backend: BackendName::parse("ledger").unwrap(),
            scopes: vec![
                ScopeName::parse("ledger:read").unwrap(),
                ScopeName::parse("ledger:transfer").unwrap(),
            ],
        }];

        let mut linked_worker = AgentEntry::new(
            BackendName::parse("linked-worker").unwrap(),
            SpiffeId::parse("spiffe://eval.example/ns/finance/sa/linked-worker").unwrap(),
            ResourceUri::parse("https://agents.eval.example/linked-worker").unwrap(),
            PersonId::parse("person:owner-linked").unwrap(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(AutonomyLevel::L2)
        .with_state_isolation(StateIsolation::PerTxnPod);
        linked_worker.grants = vec![Grant {
            backend: BackendName::parse("ledger").unwrap(),
            scopes: vec![ScopeName::parse("ledger:read").unwrap()],
        }];

        let mut edge = EdgeEntry::new(
            BackendName::parse("edge-main").unwrap(),
            SpiffeId::parse("spiffe://eval.example/ns/tatarus-system/sa/edge").unwrap(),
            "https://idp.eval.example",
        );
        edge.client_ids = vec!["web-app".to_owned()];
        edge.may_start = vec![
            BackendName::parse("reconciler").unwrap(),
            BackendName::parse("linked-worker").unwrap(),
        ];

        let cred = |seed: u8, key: &SigningKey| Credential {
            credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
            public_key: key.public_key(),
            rp_id: RP_ID.to_owned(),
            enrolled_at: T0,
        };

        let requester_entry = ApproverEntry {
            person: PersonId::parse("person:requester").unwrap(),
            user: Some(requester_user.clone()),
            credentials: vec![cred(0x01, &keys.requester)],
            revoked: false,
        };
        let alice_entry = ApproverEntry {
            person: PersonId::parse("person:alice").unwrap(),
            user: Some(alice_user.clone()),
            credentials: vec![
                cred(0x02, &keys.alice_primary),
                cred(0x03, &keys.alice_secondary),
            ],
            revoked: false,
        };
        let bob_entry = ApproverEntry {
            person: PersonId::parse("person:bob").unwrap(),
            user: Some(bob_user.clone()),
            credentials: vec![cred(0x04, &keys.bob)],
            revoked: false,
        };
        let carol_entry = ApproverEntry {
            person: PersonId::parse("person:carol").unwrap(),
            user: Some(UserHandle::from_bytes([0x44; 8])),
            credentials: vec![cred(0x05, &keys.carol)],
            revoked: false,
        };
        let owner_rec_entry = ApproverEntry {
            person: PersonId::parse("person:owner-reconciler").unwrap(),
            user: Some(UserHandle::from_bytes([0x55; 8])),
            credentials: vec![cred(0x06, &keys.owner_reconciler)],
            revoked: false,
        };
        let linked_user_entry = ApproverEntry {
            person: PersonId::parse("person:linked-user").unwrap(),
            user: Some(linked_user_handle.clone()),
            credentials: vec![cred(0x07, &keys.linked_user)],
            revoked: false,
        };
        let owner_linked_entry = ApproverEntry {
            person: PersonId::parse("person:owner-linked").unwrap(),
            user: Some(UserHandle::from_bytes([0x77; 8])),
            credentials: vec![cred(0x08, &keys.owner_linked)],
            revoked: false,
        };
        let dave_entry = ApproverEntry {
            person: PersonId::parse("person:revoked-dave").unwrap(),
            user: None,
            credentials: vec![cred(0x09, &keys.revoked_dave)],
            revoked: true,
        };
        let headless_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let headless_entry = ApproverEntry {
            person: PersonId::parse("person:headless").unwrap(),
            user: None,
            credentials: vec![cred(0x0a, &headless_key)],
            revoked: false,
        };

        let mut file = RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0)
            .with_backend(ledger)
            .with_agent(reconciler)
            .with_agent(linked_worker)
            .with_edge(edge)
            .with_route(RouteEntry {
                id: RouteId::parse("ledger-route").unwrap(),
                namespace: Namespace::parse("finance").unwrap(),
                backend: BackendName::parse("ledger").unwrap(),
                asynchronous: false,
                rate_per_minute: Some(600),
            })
            .with_approver(requester_entry)
            .with_approver(alice_entry)
            .with_approver(bob_entry)
            .with_approver(carol_entry)
            .with_approver(owner_rec_entry)
            .with_approver(linked_user_entry)
            .with_approver(owner_linked_entry)
            .with_approver(dave_entry)
            .with_approver(headless_entry)
            .with_group(GroupEntry {
                name: GroupName::parse("finance-approvers").unwrap(),
                members: vec![
                    PersonId::parse("person:requester").unwrap(),
                    PersonId::parse("person:alice").unwrap(),
                    PersonId::parse("person:bob").unwrap(),
                    PersonId::parse("person:owner-reconciler").unwrap(),
                    PersonId::parse("person:linked-user").unwrap(),
                    PersonId::parse("person:owner-linked").unwrap(),
                ],
            })
            .with_group(GroupEntry {
                name: GroupName::parse("audit-leads").unwrap(),
                members: vec![PersonId::parse("person:carol").unwrap()],
            })
            .with_group(GroupEntry {
                name: GroupName::parse("headless-only").unwrap(),
                members: vec![PersonId::parse("person:headless").unwrap()],
            })
            .with_rota(RotaEntry {
                name: GroupName::parse("finance-oncall").unwrap(),
                schedule: RotaSchedule::Shifts(vec![
                    Shift {
                        person: PersonId::parse("person:alice").unwrap(),
                        from: T0.minus(HOUR),
                        until: T0.plus(HOUR.saturating_mul(12)),
                    },
                    Shift {
                        person: PersonId::parse("person:bob").unwrap(),
                        from: T0.minus(HOUR),
                        until: T0.plus(HOUR.saturating_mul(12)),
                    },
                    Shift {
                        person: PersonId::parse("person:owner-reconciler").unwrap(),
                        from: T0.minus(HOUR),
                        until: T0.plus(HOUR.saturating_mul(24)),
                    },
                    Shift {
                        person: PersonId::parse("person:linked-user").unwrap(),
                        from: T0.minus(HOUR),
                        until: T0.plus(HOUR.saturating_mul(12)),
                    },
                    Shift {
                        person: PersonId::parse("person:owner-linked").unwrap(),
                        from: T0.minus(HOUR),
                        until: T0.plus(HOUR.saturating_mul(12)),
                    },
                ]),
            })
            .with_rota(RotaEntry {
                name: GroupName::parse("audit-oncall").unwrap(),
                schedule: RotaSchedule::AlwaysOn(vec![PersonId::parse("person:carol").unwrap()]),
            })
            .with_rota(RotaEntry {
                name: GroupName::parse("headless-oncall").unwrap(),
                schedule: RotaSchedule::AlwaysOn(vec![PersonId::parse("person:headless").unwrap()]),
            });
        file.generated_at = T0;

        let reviewers = [rev_a_key, rev_b_key];
        let signers: [&dyn Signer; 2] = [&reviewers[0], &reviewers[1]];
        let envelope = sign_registry(&file, &signers).unwrap();
        let env_bytes = canonical_bytes_of(&envelope).unwrap();

        let dir = TempDir::new().unwrap();
        let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
        let registry = Registry::load(&env_bytes, &roots, &guard, T0).unwrap();
        let rp = RelyingParty::new(ORIGIN, RP_ID).unwrap();

        Self {
            registry,
            keys,
            rp,
            requester_user,
            alice_user,
            bob_user,
            linked_user_handle,
            file,
            roots,
            reviewers,
            _dir: dir,
        }
    }

    /// Loads a successor Registry (next version, same reviewers and roots) after
    /// `edit` changed the file, so a test can model an operator removing or
    /// rebinding an approver's credential while a ticket is in flight.
    pub(crate) fn registry_with(&self, edit: impl FnOnce(&mut RegistryFile)) -> Registry {
        let mut file = self.file.clone();
        file.version = file.version.saturating_add(1);
        edit(&mut file);
        let signers: [&dyn Signer; 2] = [&self.reviewers[0], &self.reviewers[1]];
        let envelope = sign_registry(&file, &signers).unwrap();
        let env_bytes = canonical_bytes_of(&envelope).unwrap();
        let dir = TempDir::new().unwrap();
        let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
        Registry::load(&env_bytes, &self.roots, &guard, T0).unwrap()
    }

    pub(crate) fn sample_subject(
        &self,
        rule_ids: &[&str],
        expires_at: UnixMillis,
    ) -> ApprovalSubject {
        let args = parse(
            br#"{"amount_minor":250000,"currency":"USD","destination":"acct_991","idempotencyKey":"idem-001"}"#,
            &Limits::DEFAULT,
        )
        .unwrap();
        ApprovalSubject {
            backend: BackendName::parse("ledger").unwrap(),
            tool: ToolName::parse("transfer_funds").unwrap(),
            tool_pin: sha256(b"pinned-tool-def-v2"),
            arguments: args,
            idempotency_key: Some("idem-001".to_owned()),
            target: ResourceUri::parse("https://mcp.eval.example/ledger").unwrap(),
            sub: Subject::User(self.requester_user.clone()),
            actor_chain: vec![
                SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap(),
            ],
            txn: Txn::from_random([0xab; 16]),
            policy_version: "floor:v1+finance:v4".to_owned(),
            holding_rules: rule_ids.iter().map(|r| RuleId::parse(r).unwrap()).collect(),
            ticket_nonce: [0x5a; 32],
            expires_at,
            preview: PreviewBinding::Digest {
                digest: sha256(b"preview-rows-v1"),
                enforced_at_commit: true,
            },
        }
    }

    pub(crate) fn default_spec(&self, holds: Vec<HoldingRule>) -> TicketSpec {
        let ttl = if holds.iter().any(|h| h.approver_count == ApproverCount::Two) {
            tatarus_approval::TWO_APPROVER_TTL
        } else {
            SINGLE_APPROVER_TTL
        };
        let rule_strs: Vec<String> = holds.iter().map(|h| h.rule.as_str().to_owned()).collect();
        let rule_refs: Vec<&str> = rule_strs.iter().map(String::as_str).collect();
        let subject = self.sample_subject(&rule_refs, T0.plus(ttl));
        TicketSpec {
            ticket_id: TicketId::from_random([0x42; 16]),
            tenant: Namespace::parse("finance").unwrap(),
            subject,
            action_classes: ActionClasses::try_from(vec![ActionClass::FinancialTransaction])
                .unwrap(),
            effect: Effect::Destructive,
            holds,
            created_at: T0,
            async_ttl: None,
            max_wrong_code_attempts: 3,
            min_read_duration: Duration::from_secs(3),
            distinct_person_across_rules: DEFAULT_DISTINCT_PERSON_ACROSS_RULES,
            // EM-03a: the annotations are fixed at registration. A test that shows some
            // sets them on the spec before it registers.
            display: DisplayInput::default(),
        }
    }
}

pub(crate) fn group_hold(rule: &str, group: &str, rota: &str, count: ApproverCount) -> HoldingRule {
    HoldingRule {
        rule: RuleId::parse(rule).unwrap(),
        approvers: Approvers::Group {
            group: GroupName::parse(group).unwrap(),
            rota: GroupName::parse(rota).unwrap(),
        },
        approver_count: count,
        code_mode: CodeMode::Compare,
    }
}

/// The witness admission takes for a real request (`EM-03a`): a self-approved subject whose
/// only argument `tag` is `tag` in hexadecimal, checked by `ensure_displayable` as
/// registration checks it. A test of the throughput governor takes the request key of a
/// request from here ([`witnessed_key`]), so one tag gives one key and two tags give two.
pub(crate) fn display_witness(tag: &[u8]) -> Displayable {
    let mut arguments = Object::new();
    arguments
        .insert("tag", Value::from(hex::encode(tag)))
        .unwrap();
    let subject = ApprovalSubject {
        backend: BackendName::parse("ledger").unwrap(),
        tool: ToolName::parse("transfer_funds").unwrap(),
        tool_pin: sha256(b"pinned-tool-def-v2"),
        arguments: Value::Object(arguments),
        idempotency_key: None,
        target: ResourceUri::parse("https://mcp.eval.example/ledger").unwrap(),
        sub: Subject::User(UserHandle::from_bytes([0x07; 8])),
        actor_chain: vec![
            SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap(),
        ],
        txn: Txn::from_random([0xab; 16]),
        policy_version: "floor:v1+finance:v4".to_owned(),
        holding_rules: [RuleId::parse("finance::self_hold").unwrap()].into(),
        ticket_nonce: [0x5a; 32],
        expires_at: T0.plus(SINGLE_APPROVER_TTL),
        preview: PreviewBinding::NotRequired,
    };
    ensure_displayable(&subject, &DisplayInput::default()).unwrap()
}

/// The request key of the request [`display_witness`] builds for `tag`.
pub(crate) fn witnessed_key(tag: &[u8]) -> Sha256Digest {
    *display_witness(tag).request_key()
}

pub(crate) fn self_hold(rule: &str, mode: CodeMode) -> HoldingRule {
    HoldingRule {
        rule: RuleId::parse(rule).unwrap(),
        approvers: Approvers::SelfUser,
        approver_count: ApproverCount::One,
        code_mode: mode,
    }
}

/// Converts a 64-byte fixed `r || s` ECDSA P-256 signature into minimal ASN.1 DER `ECDSA-Sig-Value`.
pub(crate) fn fixed_es256_to_der(fixed: &[u8]) -> Vec<u8> {
    assert_eq!(fixed.len(), 64);
    let r = encode_der_int(&fixed[..32]);
    let s = encode_der_int(&fixed[32..]);
    let seq_len = u8::try_from(r.len().saturating_add(s.len())).unwrap();
    let mut out = Vec::with_capacity(2_usize.saturating_add(r.len()).saturating_add(s.len()));
    out.push(0x30);
    out.push(seq_len);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    out
}

fn encode_der_int(raw_32: &[u8]) -> Vec<u8> {
    let first_non_zero = raw_32.iter().position(|&b| b != 0).unwrap_or(31);
    let trimmed = &raw_32[first_non_zero..];
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let len = u8::try_from(trimmed.len().saturating_add(usize::from(needs_pad))).unwrap();
    let mut out = Vec::with_capacity(2_usize.saturating_add(usize::from(len)));
    out.push(0x02);
    out.push(len);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

pub(crate) struct BuiltAssertion {
    pub(crate) auth_data: Vec<u8>,
    pub(crate) client_data_json: Vec<u8>,
    pub(crate) signature_der: Vec<u8>,
}

/// Builds a valid WebAuthn Level 2 ES256 assertion for `(rp, challenge_id, h)`.
pub(crate) fn build_es256_assertion(
    rp: &RelyingParty,
    signing_key: &SigningKey,
    challenge_id: &ChallengeId,
    h: &Sha256Digest,
    flags: u8,
    sign_count: u32,
) -> BuiltAssertion {
    let challenge_b64 = encoded_webauthn_challenge(challenge_id, h);
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
        challenge_b64,
        rp.origin()
    )
    .into_bytes();

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(rp.rp_id_hash());
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let client_hash = sha256(&client_data_json);
    let mut signed = Vec::with_capacity(auth_data.len().saturating_add(32));
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(client_hash.as_bytes());

    let fixed_sig = signing_key.sign(&signed).unwrap();
    let signature_der = fixed_es256_to_der(&fixed_sig);

    BuiltAssertion {
        auth_data,
        client_data_json,
        signature_der,
    }
}

fn tool_def(name: &str, description: &str) -> Value {
    let mut obj = Object::new();
    obj.insert("name", Value::from(name)).unwrap();
    obj.insert("description", Value::from(description)).unwrap();
    let mut schema = Object::new();
    schema.insert("type", Value::from("object")).unwrap();
    obj.insert("inputSchema", Value::Object(schema)).unwrap();
    Value::Object(obj)
}
