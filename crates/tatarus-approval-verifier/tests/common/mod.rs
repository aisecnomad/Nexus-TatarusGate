#![allow(dead_code, unreachable_pub, clippy::arithmetic_side_effects)]
#![cfg(test)]

//! Shared deterministic test world for the Approval Verifier, adapted from the
//! `tatarus-approval` harness: a two-reviewer-signed
//! `Registry` loaded through `VersionGuard`, real ES256 and Ed25519 keys, and a
//! minimal-DER WebAuthn assertion builder.

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_approval::{
    ApprovalSubject, ApproverCount, Approvers, ChallengeId, CodeMode,
    DEFAULT_DISTINCT_PERSON_ACROSS_RULES, HoldingRule, PreviewBinding, RelyingParty,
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

pub const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub const HOUR: Duration = Duration::from_secs(60 * 60);
pub const DAY: Duration = Duration::from_secs(24 * 60 * 60);
pub const DOMAIN: &str = "eval.example";
pub const ORIGIN: &str = "https://approve.eval.example";
pub const RP_ID: &str = "approve.eval.example";

pub struct ApproverKeys {
    pub requester: SigningKey,
    pub alice_primary: SigningKey,
    pub alice_secondary: SigningKey,
    pub bob: SigningKey,
    pub carol: SigningKey,
    pub owner_reconciler: SigningKey,
    pub linked_user: SigningKey,
    pub owner_linked: SigningKey,
    pub revoked_dave: SigningKey,
}

pub struct TestWorld {
    pub registry: Registry,
    pub keys: ApproverKeys,
    pub rp: RelyingParty,
    pub requester_user: UserHandle,
    pub alice_user: UserHandle,
    pub bob_user: UserHandle,
    pub linked_user_handle: UserHandle,
    file: RegistryFile,
    roots: TrustRoots,
    reviewers: [SigningKey; 2],
    _dir: TempDir,
}

impl TestWorld {
    pub fn new() -> Self {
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
            .with_route({
                let mut route = RouteEntry::new(
                    RouteId::parse("ledger-route").unwrap(),
                    Namespace::parse("finance").unwrap(),
                    BackendName::parse("ledger").unwrap(),
                    false,
                );
                route.rate_per_minute = Some(600);
                route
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
    pub fn registry_with(&self, edit: impl FnOnce(&mut RegistryFile)) -> Registry {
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

    pub fn sample_subject(&self, rule_ids: &[&str], expires_at: UnixMillis) -> ApprovalSubject {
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

    pub fn default_spec(&self, holds: Vec<HoldingRule>) -> TicketSpec {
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
        }
    }
}

pub fn group_hold(rule: &str, group: &str, rota: &str, count: ApproverCount) -> HoldingRule {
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

pub fn self_hold(rule: &str, mode: CodeMode) -> HoldingRule {
    HoldingRule {
        rule: RuleId::parse(rule).unwrap(),
        approvers: Approvers::SelfUser,
        approver_count: ApproverCount::One,
        code_mode: mode,
    }
}

/// Converts a 64-byte fixed `r || s` ECDSA P-256 signature into minimal ASN.1 DER `ECDSA-Sig-Value`.
pub fn fixed_es256_to_der(fixed: &[u8]) -> Vec<u8> {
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

pub struct BuiltAssertion {
    pub auth_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature_der: Vec<u8>,
}

/// Builds a valid WebAuthn Level 2 ES256 assertion for `(rp, challenge_id, h)`.
pub fn build_es256_assertion(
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

use std::net::Ipv4Addr;

use tatarus_approval_verifier::wire::{
    ApproversWire, CodeModeWire, DisplayWire, ExclusionsWire, HoldIntake, PreviewBindingWire,
    SubjectWire, TicketIntake,
};
use tatarus_core::{ActionClass as Ac, Effect as Ef, PodUid};
use tatarus_net::{IdentitySource, WorkloadIdentity};
use tokio::net::TcpListener;

pub const PREVIEW_SUMMARY: &str = "1 row: acct_991 +250000 USD";
pub const TICKET_ID: &str = "apr-42424242-4242-4242-8242-424242424242";

/// A hold as the intake wire carries it.
pub fn group_hold_wire(rule: &str, group: &str, rota: &str, count: u8) -> HoldIntake {
    HoldIntake {
        rule: rule.to_owned(),
        approvers: ApproversWire::Group {
            group: group.to_owned(),
            rota: rota.to_owned(),
        },
        approver_count: count,
        code_mode: CodeModeWire::Compare,
    }
}

pub fn self_hold_wire(rule: &str, mode: CodeModeWire) -> HoldIntake {
    HoldIntake {
        rule: rule.to_owned(),
        approvers: ApproversWire::SelfUser,
        approver_count: 1,
        code_mode: mode,
    }
}

impl TestWorld {
    /// The sample subject and holds as an intake document, for the ticket
    /// identifier `ticket_id`. `destructive` selects the destructive transfer
    /// (entry mode by the platform floor) or a read-only status check (compare
    /// mode).
    pub fn intake(
        &self,
        ticket_id: &str,
        holds: Vec<HoldIntake>,
        destructive: bool,
    ) -> TicketIntake {
        let two = holds.iter().any(|h| h.approver_count == 2);
        let ttl = if two {
            tatarus_approval::TWO_APPROVER_TTL
        } else {
            SINGLE_APPROVER_TTL
        };
        let (tool, classes, effect) = if destructive {
            (
                "transfer_funds",
                vec![Ac::FinancialTransaction],
                Ef::Destructive,
            )
        } else {
            ("transfer_status", vec![Ac::InternalRecord], Ef::ReadOnly)
        };
        TicketIntake {
            ticket_id: ticket_id.to_owned(),
            tenant: "finance".to_owned(),
            subject: SubjectWire {
                backend: "ledger".to_owned(),
                tool: tool.to_owned(),
                tool_pin: sha256(b"pinned-tool-def-v2"),
                arguments: serde_json::json!({
                    "amount_minor": 250000,
                    "currency": "USD",
                    "destination": "acct_991",
                    "idempotencyKey": "idem-001"
                }),
                idempotency_key: Some("idem-001".to_owned()),
                target: ResourceUri::parse("https://mcp.eval.example/ledger").unwrap(),
                sub: Subject::User(self.requester_user.clone()),
                actor_chain: vec![
                    SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap(),
                ],
                txn: Txn::from_random([0xab; 16]).as_str().to_owned(),
                policy_version: "floor:v1+finance:v4".to_owned(),
                holding_rules: holds
                    .iter()
                    .map(|h| RuleId::parse(&h.rule).unwrap())
                    .collect(),
                ticket_nonce: "5a".repeat(32),
                expires_at: T0.plus(ttl),
                preview: PreviewBindingWire::Digest {
                    digest: sha256(PREVIEW_SUMMARY.as_bytes()),
                    enforced_at_commit: true,
                },
            },
            action_classes: classes,
            effect,
            holds,
            created_at: T0,
            async_ttl_ms: None,
            max_wrong_code_attempts: Some(3),
            min_read_ms: Some(3_000),
            distinct_person_across_rules: None,
            display: DisplayWire {
                preview_summary: Some(PREVIEW_SUMMARY.to_owned()),
                ..DisplayWire::default()
            },
            exclusions: ExclusionsWire::default(),
        }
    }

    /// A signing key by person, for the approvers of the finance group.
    pub fn key_of(&self, person: &str) -> &SigningKey {
        match person {
            "person:requester" => &self.keys.requester,
            "person:alice" => &self.keys.alice_primary,
            "person:bob" => &self.keys.bob,
            "person:carol" => &self.keys.carol,
            "person:revoked-dave" => &self.keys.revoked_dave,
            _ => panic!("no key for {person}"),
        }
    }

    /// The credential ID enrolled for `person`'s first key.
    pub fn credential_of(&self, person: &str) -> String {
        self.registry
            .approver_by_person(&PersonId::parse(person).unwrap())
            .unwrap()
            .credentials[0]
            .credential_id
            .as_str()
            .to_owned()
    }
}

/// A software authenticator's answer to an issued challenge, as the page would
/// submit it.
pub fn sign_challenge(
    rp: &RelyingParty,
    key: &SigningKey,
    challenge_id_b64: &str,
    h_prefixed: &str,
    sign_count: u32,
) -> BuiltAssertion {
    let id: [u8; 32] = tatarus_crypto::b64url_decode_strict(challenge_id_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let h = Sha256Digest::from_prefixed(h_prefixed).unwrap();
    build_es256_assertion(rp, key, &ChallengeId::from_bytes(id), &h, 0x05, sign_count)
}

/// Transport identities from a development CA in the eval trust domain.
pub struct Transport {
    pub ca: tatarus_devpki::DevCa,
    pub clock: Arc<ManualClock>,
}

use std::sync::Arc;
use tatarus_core::ManualClock;

impl Transport {
    pub fn new() -> Self {
        Self {
            ca: tatarus_devpki::DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap(),
            clock: Arc::new(ManualClock::new(T0)),
        }
    }

    pub fn spiffe(&self, sa: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{sa}")).unwrap()
    }

    pub fn source(&self, sa: &str) -> Arc<IdentitySource> {
        let id = self.spiffe(sa);
        let pod = PodUid::parse("pod-00000000-0000-4000-8000-0000000000a1").unwrap();
        let issued = self
            .ca
            .issue_workload(&id, Some(&pod), Duration::from_secs(3_600), T0)
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, self.clock.clone())
    }

    /// A server certificate for `dns_name`, as PEM chain and key, valid at
    /// the wall clock: the browser-side client in the tests verifies with the
    /// real time, as a browser would.
    pub fn server_pem(&self, dns_name: &str) -> (String, String) {
        let now = tatarus_core::Clock::now(&tatarus_core::SystemClock);
        let issued = self
            .ca
            .issue_server(&[dns_name], Duration::from_secs(3_600), now)
            .unwrap();
        (
            issued.cert_chain_pem().to_owned(),
            issued.private_key_pem().to_owned(),
        )
    }
}

pub async fn loopback() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

// ---------------------------------------------------------------------------
// Enrolment (`APR-017`) and Secure Payment Confirmation (`APR-077`) helpers.

use std::sync::OnceLock;

use tatarus_approval_verifier::wire::PaymentWire;
use tatarus_approval_verifier::{ENROLMENT_GRANT_PAYLOAD_TYPE, EnrolmentGrant};
use tatarus_canon::{from_serde_json, to_canonical_bytes};
use tatarus_crypto::{b64url_decode_strict, dsse};

/// A minimal CBOR writer for what a software authenticator emits (RFC 8949):
/// definite lengths and shortest integer forms.
pub mod cbor {
    fn head(major: u8, value: u64, out: &mut Vec<u8>) {
        let major = major << 5;
        if value < 24 {
            out.push(major | u8::try_from(value).unwrap());
        } else if let Ok(byte) = u8::try_from(value) {
            out.push(major | 24);
            out.push(byte);
        } else if let Ok(short) = u16::try_from(value) {
            out.push(major | 25);
            out.extend_from_slice(&short.to_be_bytes());
        } else {
            out.push(major | 26);
            out.extend_from_slice(&u32::try_from(value).unwrap().to_be_bytes());
        }
    }

    pub fn int(value: i64, out: &mut Vec<u8>) {
        if value >= 0 {
            head(0, u64::try_from(value).unwrap(), out);
        } else {
            head(
                1,
                u64::try_from((-1_i64).saturating_sub(value)).unwrap(),
                out,
            );
        }
    }

    pub fn bytes(data: &[u8], out: &mut Vec<u8>) {
        head(2, u64::try_from(data.len()).unwrap(), out);
        out.extend_from_slice(data);
    }

    pub fn text(text: &str, out: &mut Vec<u8>) {
        head(3, u64::try_from(text.len()).unwrap(), out);
        out.extend_from_slice(text.as_bytes());
    }

    pub fn map(entries: usize, out: &mut Vec<u8>) {
        head(5, u64::try_from(entries).unwrap(), out);
    }
}

/// The AAGUID every software authenticator in the tests reports.
pub const AAGUID: [u8; 16] = [0xa1; 16];

pub struct BuiltAttestation {
    pub attestation_object: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

/// How a software authenticator answers a registration challenge. The
/// defaults are a conforming answer; a test changes one field to get one
/// refusal.
pub struct AttestationOptions<'a> {
    /// The issued challenge, raw.
    pub challenge: &'a [u8],
    /// `authenticatorData` flags; `0x45` is UP, UV and AT.
    pub flags: u8,
    /// `none` or `packed` (self-attestation); another value is written as is.
    pub format: &'a str,
    pub origin: &'a str,
    pub ceremony_type: &'a str,
    /// The COSE algorithm of the key: `-7` writes a real ES256 key, another
    /// value an OKP-shaped key carrying that algorithm.
    pub cose_alg: i64,
}

impl<'a> AttestationOptions<'a> {
    pub fn standard(challenge: &'a [u8]) -> Self {
        Self {
            challenge,
            flags: 0x45,
            format: "none",
            origin: ORIGIN,
            ceremony_type: "webauthn.create",
            cose_alg: -7,
        }
    }
}

/// A COSE_Key for `key`.
pub fn cose_key(key: &SigningKey, alg: i64) -> Vec<u8> {
    let point = key.public_key().as_bytes().to_vec();
    assert_eq!(point.len(), 65);
    let x = &point[1..33];
    let y = &point[33..65];
    let mut out = Vec::new();
    if alg == -7 {
        cbor::map(5, &mut out);
        cbor::int(1, &mut out);
        cbor::int(2, &mut out);
        cbor::int(3, &mut out);
        cbor::int(-7, &mut out);
        cbor::int(-1, &mut out);
        cbor::int(1, &mut out);
        cbor::int(-2, &mut out);
        cbor::bytes(x, &mut out);
        cbor::int(-3, &mut out);
        cbor::bytes(y, &mut out);
    } else {
        cbor::map(4, &mut out);
        cbor::int(1, &mut out);
        cbor::int(1, &mut out);
        cbor::int(3, &mut out);
        cbor::int(alg, &mut out);
        cbor::int(-1, &mut out);
        cbor::int(6, &mut out);
        cbor::int(-2, &mut out);
        cbor::bytes(x, &mut out);
    }
    out
}

/// Builds a WebAuthn Level 2 registration answer for `rp`: `clientDataJSON`
/// of the given type and origin, and an `attestationObject` whose
/// `authenticatorData` attests `credential_id` with `key`.
pub fn build_es256_attestation(
    rp: &RelyingParty,
    key: &SigningKey,
    credential_id: &[u8],
    options: &AttestationOptions<'_>,
) -> BuiltAttestation {
    let client_data_json = format!(
        r#"{{"type":"{}","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
        options.ceremony_type,
        b64url_encode(options.challenge),
        options.origin
    )
    .into_bytes();
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(rp.rp_id_hash());
    auth_data.push(options.flags);
    auth_data.extend_from_slice(&0_u32.to_be_bytes());
    auth_data.extend_from_slice(&AAGUID);
    auth_data.extend_from_slice(&u16::try_from(credential_id.len()).unwrap().to_be_bytes());
    auth_data.extend_from_slice(credential_id);
    auth_data.extend_from_slice(&cose_key(key, options.cose_alg));

    let mut object = Vec::new();
    cbor::map(3, &mut object);
    cbor::text("fmt", &mut object);
    cbor::text(options.format, &mut object);
    cbor::text("attStmt", &mut object);
    if options.format == "packed" {
        let mut signed = auth_data.clone();
        signed.extend_from_slice(sha256(&client_data_json).as_bytes());
        let signature = fixed_es256_to_der(&key.sign(&signed).unwrap());
        cbor::map(2, &mut object);
        cbor::text("alg", &mut object);
        cbor::int(-7, &mut object);
        cbor::text("sig", &mut object);
        cbor::bytes(&signature, &mut object);
    } else {
        cbor::map(0, &mut object);
    }
    cbor::text("authData", &mut object);
    cbor::bytes(&auth_data, &mut object);
    BuiltAttestation {
        attestation_object: object,
        client_data_json,
    }
}

/// A DSSE envelope of `payload_type` over `payload`, signed by `bridge`, as
/// JSON bytes. The payload is not checked for canonical form here, so a test
/// can present one that is not.
pub fn signed_grant(bridge: &SigningKey, payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let envelope = dsse::sign(payload_type, payload, &[bridge as &dyn Signer]).unwrap();
    serde_json::to_vec(&envelope).unwrap()
}

/// Entry `number` of a table of 16-byte nonces drawn at random once per
/// process. The same number gives the same nonce for the life of a test
/// binary, so a test that presents one grant twice still replays it, and
/// different numbers give different nonces. No literal is ever a nonce.
pub fn nonce_of(number: u8) -> [u8; 16] {
    static NONCES: OnceLock<Vec<[u8; 16]>> = OnceLock::new();
    let table = NONCES.get_or_init(|| {
        (0..=u8::MAX)
            .map(|_| tatarus_crypto::random::random_array::<16>().unwrap())
            .collect()
    });
    *table.get(usize::from(number)).unwrap()
}

/// What the IdP bridge issues after a sign-in: a grant for `person` to enrol
/// at `origin`, signed by `bridge`, with the nonce that `nonce_of(number)`
/// names.
pub fn enrolment_grant(
    bridge: &SigningKey,
    person: &str,
    origin: &str,
    issued_at: UnixMillis,
    expires_at: UnixMillis,
    number: u8,
) -> Vec<u8> {
    grant_for(bridge, person, origin, issued_at, expires_at, number, false)
}

/// The same grant for an authenticator that is to confirm payments.
pub fn payment_enrolment_grant(
    bridge: &SigningKey,
    person: &str,
    origin: &str,
    issued_at: UnixMillis,
    expires_at: UnixMillis,
    number: u8,
) -> Vec<u8> {
    grant_for(bridge, person, origin, issued_at, expires_at, number, true)
}

fn grant_for(
    bridge: &SigningKey,
    person: &str,
    origin: &str,
    issued_at: UnixMillis,
    expires_at: UnixMillis,
    number: u8,
    payment: bool,
) -> Vec<u8> {
    let grant = EnrolmentGrant {
        person: PersonId::parse(person).unwrap(),
        user: None,
        origin: origin.to_owned(),
        issued_at,
        expires_at,
        nonce: b64url_encode(&nonce_of(number)),
        payment,
    };
    signed_grant(
        bridge,
        ENROLMENT_GRANT_PAYLOAD_TYPE,
        &canonical_bytes_of(&grant).unwrap(),
    )
}

/// The payment data the browser signs into the client data of a Secure
/// Payment Confirmation, built from what the page shows.
pub fn payment_display(rp: &RelyingParty, payment: &PaymentWire) -> serde_json::Value {
    serde_json::json!({
        "rpId": rp.rp_id(),
        "topOrigin": rp.origin(),
        "payeeName": payment.payee,
        "total": { "currency": payment.currency, "value": payment.amount },
        "instrument": { "displayName": payment.instrument, "icon": payment.instrument_icon }
    })
}

/// Signs `client_data_json` with `key` as an assertion for `rp`.
pub fn sign_client_data(
    rp: &RelyingParty,
    key: &SigningKey,
    client_data_json: Vec<u8>,
    flags: u8,
    sign_count: u32,
) -> BuiltAssertion {
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(rp.rp_id_hash());
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(sha256(&client_data_json).as_bytes());
    let signature_der = fixed_es256_to_der(&key.sign(&signed).unwrap());
    BuiltAssertion {
        auth_data,
        client_data_json,
        signature_der,
    }
}

/// A software authenticator's answer to an issued challenge through the
/// browser's payment confirmation: client data of type `payment.get` carrying
/// the payment the page shows.
pub fn sign_payment_challenge(
    rp: &RelyingParty,
    key: &SigningKey,
    challenge_id_b64: &str,
    h_prefixed: &str,
    sign_count: u32,
    payment: &PaymentWire,
) -> BuiltAssertion {
    let id: [u8; 32] = b64url_decode_strict(challenge_id_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let h = Sha256Digest::from_prefixed(h_prefixed).unwrap();
    let client = serde_json::json!({
        "type": "payment.get",
        "challenge": encoded_webauthn_challenge(&ChallengeId::from_bytes(id), &h),
        "origin": rp.origin(),
        "crossOrigin": false,
        "payment": payment_display(rp, payment),
    });
    let client_data_json = to_canonical_bytes(&from_serde_json(&client).unwrap());
    sign_client_data(rp, key, client_data_json, 0x05, sign_count)
}
