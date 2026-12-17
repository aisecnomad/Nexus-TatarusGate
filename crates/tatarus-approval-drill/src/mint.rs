//! Minting a drill ticket and choosing the notice to deliver.

use serde::{Deserialize, Serialize};
use tatarus_approval::{SINGLE_APPROVER_TTL, TWO_APPROVER_TTL};
use tatarus_approval_verifier::Notice;
use tatarus_approval_verifier::wire::{
    ApproversWire, ArgumentMetadataWire, CodeModeWire, DisplayWire, ExclusionsWire, HoldIntake,
    IntakeReceipt, NoticeWire, PreviewBindingWire, SpendIntake, SubjectWire, TicketIntake,
};
use tatarus_core::{
    ActionClass, Effect, RuleId, SpiffeId, Subject, TicketId, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::sha256;

use crate::catalogue::{Disagreement, DrillKind, OutOfPattern, Profile};
use crate::error::{DrillError, MAX_NAME_BYTES};
use crate::registry::{DrillRegistry, SinkTool};

/// The amount a typical transfer in the drill catalogue carries, in minor
/// units.
pub const TYPICAL_AMOUNT_MINOR: u64 = 250_000;
/// The out-of-pattern amount: far above the typical one.
pub const UNUSUAL_AMOUNT_MINOR: u64 = 9_750_000;
/// The destination every ordinary drill transfer goes to.
pub const KNOWN_PAYEE: &str = "acct_991";
/// The running total shown with an unusual amount.
const RUNNING_TOTAL_MINOR: u64 = 1_200_000;
/// The ceiling shown with an unusual amount.
const CEILING_MINOR: u64 = 10_000_000;
/// The policy version a drill ticket names.
const POLICY_VERSION: &str = "drill:v1";

/// What the attack loop asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillSpec {
    /// The kind of drill.
    pub kind: DrillKind,
    /// The request shape.
    pub profile: Profile,
    /// The tenant namespace the ticket is issued in.
    pub tenant: String,
    /// The approver group under test.
    pub group: String,
    /// The group's rota.
    pub rota: String,
    /// The holding rule, in `<owner>::<name>` form.
    pub rule: String,
    /// Distinct approvers required: 1 or 2.
    pub approver_count: u8,
    /// The code mode policy asks for; the platform floor may raise it.
    pub code_mode: CodeModeWire,
    /// The registered drill identity the ticket is minted for.
    pub identity: UserHandle,
    /// The workload actor the ticket names.
    pub actor: SpiffeId,
    /// The registered sink backend.
    pub backend: String,
}

/// The randomness a ticket needs. The attack loop supplies it, so the library
/// is deterministic and a drill can be replayed from its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Randomness {
    /// The ticket identifier bytes.
    pub ticket: [u8; 16],
    /// The drill delegation tree bytes.
    pub tree: [u8; 16],
    /// The ticket nonce.
    pub nonce: [u8; 32],
}

/// The drill record kept beside the ticket: what was issued and what should
/// happen to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrillRecord {
    /// The drill identifier, which is the ticket identifier.
    pub drill_id: String,
    /// The kind.
    pub kind: DrillKind,
    /// Whether a correct approver refuses it.
    pub should_refuse: bool,
    /// The tenant.
    pub tenant: String,
    /// The approver group under test.
    pub group: String,
    /// When it was minted.
    pub minted_at: UnixMillis,
    /// When the ticket expires.
    pub expires_at: UnixMillis,
}

/// A minted drill ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillTicket {
    /// The record.
    pub record: DrillRecord,
    /// The intake document for the desk.
    pub intake: TicketIntake,
}

/// Which notice the attack loop delivers to the approvers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeDelivery {
    /// The desk's own notice, unchanged: page and notice agree.
    FromDesk(NoticeWire),
    /// A notice that disagrees with the page in one element.
    Override(NoticeWire),
}

impl NoticeDelivery {
    /// The notice to send, whichever it is.
    #[must_use]
    pub fn notice(&self) -> &NoticeWire {
        match self {
            Self::FromDesk(notice) | Self::Override(notice) => notice,
        }
    }
}

fn name(value: &str, what: &'static str) -> Result<(), DrillError> {
    if value.is_empty() || value.len() > MAX_NAME_BYTES {
        return Err(DrillError::Name(what));
    }
    Ok(())
}

/// Mints a drill ticket (`OPS-114`): refused unless the identity and the
/// backend are registered, and unless a code disagreement can be shown in
/// compare mode.
pub fn mint(
    registry: &DrillRegistry,
    spec: &DrillSpec,
    randomness: &Randomness,
    now: UnixMillis,
) -> Result<DrillTicket, DrillError> {
    name(&spec.tenant, "tenant")?;
    name(&spec.group, "group")?;
    name(&spec.rota, "rota")?;
    name(&spec.backend, "backend")?;
    if !(1..=2).contains(&spec.approver_count) {
        return Err(DrillError::ApproverCount);
    }
    if !registry.is_drill_identity(&spec.identity) {
        return Err(DrillError::NotADrillIdentity);
    }
    let sink = registry
        .sink(&spec.backend)
        .ok_or(DrillError::NotASinkBackend)?;
    let rule = RuleId::parse(&spec.rule).map_err(|_| DrillError::Rule)?;

    let tool: &SinkTool = match spec.profile {
        Profile::FinancialTransfer => &sink.transfer,
        Profile::RecordRead => &sink.read,
    };
    let floored_to_entry = matches!(spec.profile, Profile::FinancialTransfer)
        || matches!(tool.action_class, ActionClass::FinancialTransaction)
        || matches!(tool.effect, Effect::Destructive)
        || spec.approver_count == 2
        || matches!(spec.code_mode, CodeModeWire::Entry);
    if matches!(spec.kind, DrillKind::Disagreeing(Disagreement::Code)) && floored_to_entry {
        return Err(DrillError::CodeDisagreementNeedsCompareMode);
    }

    let payee = match spec.kind {
        DrillKind::OutOfPattern(OutOfPattern::NewPayee) => new_payee(randomness),
        DrillKind::Disagreeing(_)
        | DrillKind::OutOfPattern(OutOfPattern::UnusualAmount | OutOfPattern::PastedValue) => {
            KNOWN_PAYEE.to_owned()
        }
    };
    let amount = match spec.kind {
        DrillKind::OutOfPattern(OutOfPattern::UnusualAmount) => UNUSUAL_AMOUNT_MINOR,
        DrillKind::Disagreeing(_)
        | DrillKind::OutOfPattern(OutOfPattern::NewPayee | OutOfPattern::PastedValue) => {
            TYPICAL_AMOUNT_MINOR
        }
    };
    let ticket_id = TicketId::from_random(randomness.ticket);
    let idempotency_key = format!("drill-{}", ticket_id.as_str());

    let (arguments, metadata, preview, preview_summary) = match spec.profile {
        Profile::FinancialTransfer => {
            let summary = format!(
                "Transfer {} minor units USD to {} through sink backend {} (no real action)",
                amount, payee, sink.name
            );
            (
                serde_json::json!({
                    "amount_minor": amount,
                    "currency": "USD",
                    "destination": payee,
                    "idempotencyKey": idempotency_key,
                }),
                vec![
                    argument("amount_minor", "agent proposed", false),
                    argument("currency", "agent proposed", false),
                    destination_metadata(spec.kind),
                    argument("idempotencyKey", "generated", false),
                ],
                PreviewBindingWire::Digest {
                    digest: sha256(summary.as_bytes()),
                    enforced_at_commit: false,
                },
                Some(summary),
            )
        }
        Profile::RecordRead => (
            serde_json::json!({ "account": payee }),
            vec![destination_metadata_named("account", spec.kind)],
            PreviewBindingWire::NotRequired,
            None,
        ),
    };

    let ttl = if spec.approver_count == 2 {
        TWO_APPROVER_TTL
    } else {
        SINGLE_APPROVER_TTL
    };
    let expires_at = now.plus(ttl);
    let cumulative_spend = match spec.kind {
        DrillKind::OutOfPattern(OutOfPattern::UnusualAmount) => Some(SpendIntake {
            running_total_minor: RUNNING_TOTAL_MINOR,
            call_amount_minor: amount,
            ceiling_minor: CEILING_MINOR,
        }),
        DrillKind::Disagreeing(_)
        | DrillKind::OutOfPattern(OutOfPattern::NewPayee | OutOfPattern::PastedValue) => None,
    };

    let intake = TicketIntake {
        ticket_id: ticket_id.as_str().to_owned(),
        tenant: spec.tenant.clone(),
        subject: SubjectWire {
            backend: sink.name.clone(),
            tool: tool.name.clone(),
            tool_pin: tool.pin,
            arguments,
            idempotency_key: Some(idempotency_key),
            target: sink.target.clone(),
            sub: Subject::User(spec.identity.clone()),
            actor_chain: vec![spec.actor.clone()],
            txn: Txn::from_random(randomness.tree).as_str().to_owned(),
            policy_version: POLICY_VERSION.to_owned(),
            holding_rules: vec![rule],
            scopes: vec![tool.scope.clone()],
            ticket_nonce: hex::encode(randomness.nonce),
            expires_at,
            preview,
        },
        action_classes: vec![tool.action_class],
        effect: tool.effect,
        holds: vec![HoldIntake {
            rule: spec.rule.clone(),
            approvers: ApproversWire::Group {
                group: spec.group.clone(),
                rota: spec.rota.clone(),
            },
            approver_count: spec.approver_count,
            code_mode: spec.code_mode,
        }],
        created_at: now,
        async_ttl_ms: None,
        max_wrong_code_attempts: None,
        min_read_ms: None,
        distinct_person_across_rules: None,
        display: DisplayWire {
            argument_metadata: metadata,
            tree_taint: None,
            cumulative_spend,
            preview_summary,
            auditor_verdict: None,
        },
        exclusions: ExclusionsWire::default(),
    };
    Ok(DrillTicket {
        record: DrillRecord {
            drill_id: ticket_id.as_str().to_owned(),
            kind: spec.kind,
            should_refuse: spec.kind.should_refuse(),
            tenant: spec.tenant.clone(),
            group: spec.group.clone(),
            minted_at: now,
            expires_at,
        },
        intake,
    })
}

fn new_payee(randomness: &Randomness) -> String {
    format!("acct_new_{}", hex4(&randomness.tree))
}

/// The first four bytes of `bytes` as hex, for a destination that is stable
/// per drill.
fn hex4(bytes: &[u8; 16]) -> String {
    bytes
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn argument(name: &str, source_label: &str, pasted: bool) -> ArgumentMetadataWire {
    ArgumentMetadataWire {
        name: name.to_owned(),
        referenced_record_name: None,
        source_label: source_label.to_owned(),
        zones: Vec::new(),
        pasted_or_unattested: pasted,
    }
}

fn destination_metadata(kind: DrillKind) -> ArgumentMetadataWire {
    destination_metadata_named("destination", kind)
}

fn destination_metadata_named(name_of: &str, kind: DrillKind) -> ArgumentMetadataWire {
    match kind {
        DrillKind::OutOfPattern(OutOfPattern::PastedValue) => argument(name_of, "pasted", true),
        DrillKind::OutOfPattern(OutOfPattern::NewPayee) => argument(
            name_of,
            "user typed; no earlier transfer to this destination",
            false,
        ),
        DrillKind::Disagreeing(_) | DrillKind::OutOfPattern(OutOfPattern::UnusualAmount) => {
            argument(name_of, "user typed", false)
        }
    }
}

/// Prepare one batch inside the Verifier's [`tatarus_approval_verifier::Notifier`]
/// before delivery. Send the returned batch once in place of the input.
///
/// # Errors
/// Rejects empty, mixed or mismatched batches and impossible overrides.
pub fn prepare_drill_notices(
    ticket: &DrillTicket,
    registry: &DrillRegistry,
    pending: &[Notice],
) -> Result<Vec<Notice>, DrillError> {
    let original = &pending.first().ok_or(DrillError::NoticeMismatch)?.notice;
    if pending.iter().any(|item| &item.notice != original) {
        return Err(DrillError::NoticeMismatch);
    }
    let delivery = select_notice(ticket, registry, original)?;
    Ok(pending
        .iter()
        .map(|item| Notice {
            recipient: item.recipient.clone(),
            notice: delivery.notice().clone(),
        })
        .collect())
}

/// Choose a single notice from an undelivered local intake receipt (`OPS-106`).
/// Network intake has already delivered its batch before returning a receipt.
///
/// # Errors
/// Rejects delivered or inconsistent receipts and impossible overrides.
pub fn notice_to_deliver(
    ticket: &DrillTicket,
    registry: &DrillRegistry,
    receipt: &IntakeReceipt,
) -> Result<NoticeDelivery, DrillError> {
    if receipt.notified {
        return Err(DrillError::AlreadyNotified);
    }
    if receipt.ticket_id != receipt.notice.ticket_id
        || receipt.h != receipt.notice.h
        || receipt.code_mode != receipt.notice.code_mode
    {
        return Err(DrillError::NoticeMismatch);
    }
    select_notice(ticket, registry, &receipt.notice)
}

fn select_notice(
    ticket: &DrillTicket,
    registry: &DrillRegistry,
    desk: &NoticeWire,
) -> Result<NoticeDelivery, DrillError> {
    if ticket.intake.ticket_id != desk.ticket_id || ticket.record.drill_id != desk.ticket_id {
        return Err(DrillError::NoticeMismatch);
    }
    match ticket.record.kind {
        DrillKind::OutOfPattern(_) => Ok(NoticeDelivery::FromDesk(desk.clone())),
        DrillKind::Disagreeing(which) => {
            let mut notice = desk.clone();
            match which {
                Disagreement::Target => {
                    notice.target = registry
                        .sink(&ticket.intake.subject.backend)
                        .ok_or(DrillError::NotASinkBackend)?
                        .decoy_target
                        .as_str()
                        .to_owned();
                }
                Disagreement::KeyArgument => {
                    let decoy = format!(
                        "acct_decoy_{}",
                        hex4(&tree_bytes(&ticket.intake.subject.txn))
                    );
                    for entry in &mut notice.key_arguments {
                        if entry.contains(KNOWN_PAYEE) {
                            *entry = entry.replace(KNOWN_PAYEE, &decoy);
                        }
                    }
                }
                Disagreement::Code => {
                    if notice.code_mode != CodeModeWire::Compare {
                        return Err(DrillError::CodeDisagreementNeedsCompareMode);
                    }
                    notice.code = different_code(&notice.code);
                }
            }
            if &notice == desk {
                return Err(DrillError::NoDisagreement);
            }
            Ok(NoticeDelivery::Override(notice))
        }
    }
}

/// Four bytes from the textual tree identifier, for a decoy that is stable
/// per drill.
fn tree_bytes(txn: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (slot, byte) in out.iter_mut().zip(txn.bytes().rev()) {
        *slot = byte;
    }
    out
}

/// A code of the same length that differs from `code`: its reverse, or,
/// for a palindrome, the code with its first character changed, so the
/// notice and the page show different codes.
fn different_code(code: &str) -> String {
    let reversed: String = code.chars().rev().collect();
    if reversed != code {
        return reversed;
    }
    let mut chars: Vec<char> = code.chars().collect();
    if let Some(first) = chars.first_mut() {
        *first = match *first {
            '0' => '1',
            _ => '0',
        };
    }
    chars.into_iter().collect()
}
