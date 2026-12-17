//! Deterministic signing-page and independent-notice rendering (`ADR 0012`, `APR-025..030`, `APR-065`, `APR-067`, `APR-083..084`).
//!
//! Both the Approval Verifier's signing page and the Token Service's out-of-band
//! notice are built by [`render_views`] from the stored [`Ticket`]:
//! - Every displayed text field passes through [`sanitize_display_text`], which
//!   replaces ASCII/Unicode control characters, zero-width formatters, and
//!   bidirectional-override/isolate characters (`Trojan Source` / UI redressing)
//!   with `U+FFFD` and enforces strict character-count bounds.
//! - [`SigningPageView`] structurally cannot hold an [`EntryCode`] (`APR-067`).
//! - Deep-path auditor verdicts appear only when neither `Aligned` nor `Unsure`,
//!   and only as static `&'static str` labels — auditor prose is impossible to
//!   pass (`APR-030`).

use tatarus_canon::to_canonical_string;
use tatarus_core::{DataZone, Sha256Digest, TaintFlags};
use tatarus_crypto::{constant_time_eq, sha256};
use tatarus_policy::CodeMode;

use crate::ApprovalError;
use crate::code::{CompareCode, EntryCode, EntryCodeKey};
use crate::digest::PreviewBinding;
use crate::ticket::Ticket;

/// Maximum characters emitted for a single sanitized display string.
pub const MAX_DISPLAY_FIELD_CHARS: usize = 512;

/// Maximum arguments rendered individually on the signing page.
pub const MAX_DISPLAY_ARGUMENTS: usize = 64;

/// Sanitized, length-bounded text safe to render on an approval surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedText {
    text: String,
    replaced_dangerous_chars: usize,
    truncated: bool,
}

impl SanitizedText {
    /// Sanitized string guaranteed free of control, zero-width, and BiDi override characters.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Count of control, zero-width, or bidirectional characters neutralized into `U+FFFD`.
    #[must_use]
    pub const fn replaced_dangerous_chars(&self) -> usize {
        self.replaced_dangerous_chars
    }

    /// Whether the input exceeded `max_chars` and was truncated on a character boundary.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

impl std::fmt::Display for SanitizedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// Sanitizes `raw` for human display (`ADR 0012`).
///
/// Replaces ASCII C0/DEL, Unicode C1, bidirectional overrides/isolates/marks
/// (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`),
/// zero-width/invisible fillers and formatters (`U+00AD`, `U+034F`,
/// `U+115F..=U+1160`, `U+17B4..=U+17B5`, `U+180B..=U+180F`, `U+200B..=U+200D`,
/// `U+2060..=U+2064`, `U+206A..=U+206F`, `U+2800`, `U+3164`, `U+FEFF`, `U+FFA0`,
/// `U+1BCA0..=U+1BCA3`), variation selectors (`U+FE00..=U+FE0F`,
/// `U+E0100..=U+E01EF`), Unicode Tags (`U+E0000..=U+E007F`), and
/// line/paragraph separators (`U+2028`, `U+2029`) with `U+FFFD`.
/// When `raw` exceeds `max_chars`, truncates on a character boundary to
/// `max_chars.max(1)` characters ending with `'…'` (`U+2026`).
#[must_use]
pub fn sanitize_display_text(raw: &str, max_chars: usize) -> SanitizedText {
    let cap = max_chars.max(1);
    let mut out = String::new();
    let mut count: usize = 0;
    let mut replaced: usize = 0;
    let mut truncated = false;

    for ch in raw.chars() {
        if count >= cap {
            truncated = true;
            break;
        }
        if is_dangerous_display_char(ch) {
            out.push('\u{FFFD}');
            replaced = replaced.saturating_add(1);
        } else {
            out.push(ch);
        }
        count = count.saturating_add(1);
    }

    if truncated {
        let _ = out.pop();
        out.push('\u{2026}');
    }

    SanitizedText {
        text: out,
        replaced_dangerous_chars: replaced,
        truncated,
    }
}

const fn is_dangerous_display_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Closed deep-path auditor verdict classification (`APR-030`).
///
/// Free-form auditor text cannot be represented by this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditorVerdict {
    /// Action aligns with the user's goal and enterprise policy (not shown on page).
    Aligned,
    /// Auditor is uncertain (not shown on page).
    Unsure,
    /// Action conflicts with enterprise policy.
    PolicyConflict,
    /// Proposed call drifts away from the user's stated goal.
    GoalDrift,
    /// Untrusted input appears to steer the tool call.
    PromptInjectionSuspected,
    /// Sensitive data appears bound for an external or unintended sink.
    DataExfiltrationRisk,
}

impl AuditorVerdict {
    /// Fixed static label shown on the signing page, or `None` for `Aligned`/`Unsure` (`APR-030`).
    #[must_use]
    pub const fn signing_page_label(self) -> Option<&'static str> {
        match self {
            Self::Aligned | Self::Unsure => None,
            Self::PolicyConflict => Some("auditor_finding:policy_conflict"),
            Self::GoalDrift => Some("auditor_finding:goal_drift"),
            Self::PromptInjectionSuspected => Some("auditor_finding:prompt_injection_suspected"),
            Self::DataExfiltrationRisk => Some("auditor_finding:data_exfiltration_risk"),
        }
    }
}

/// Provenance and record metadata for one argument shown to the approver (`APR-026`, `APR-027`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentMetadata {
    /// Argument parameter name.
    pub name: String,
    /// Human-readable name of the referenced record, if resolved from a trusted store.
    pub referenced_record_name: Option<String>,
    /// Verified provenance source label (for example `"user_prompt"`, `"mcp:web-search"`).
    pub source_label: String,
    /// Every [`DataZone`] in which this value was observed; empty defaults to `[Zone3]`.
    pub zones: Vec<DataZone>,
    /// Whether the value arrived as pasted or unattested input (`APR-027`).
    pub pasted_or_unattested: bool,
}

/// Cumulative-limit spend context displayed when a limit applies (`APR-028`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CumulativeSpendSummary {
    /// Current reserved + spent minor units in the active window before this call.
    pub running_total_minor: u64,
    /// Amount this call would add in minor units.
    pub call_amount_minor: u64,
    /// Configured window ceiling in minor units.
    pub ceiling_minor: u64,
}

impl CumulativeSpendSummary {
    /// Saturating projected total if this call is approved (`running + call`).
    #[must_use]
    pub const fn projected_total_minor(self) -> u64 {
        self.running_total_minor
            .saturating_add(self.call_amount_minor)
    }
}

/// Additional verified context supplied alongside the stored [`Ticket`] to render views.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayInput {
    /// Per-argument provenance, zones, and record names (`APR-026`, `APR-027`).
    pub argument_metadata: Vec<ArgumentMetadata>,
    /// Effective taint flags of the delegation tree (`APR-027`).
    pub tree_taint: TaintFlags,
    /// Optional cumulative spend running total (`APR-028`).
    pub cumulative_spend: Option<CumulativeSpendSummary>,
    /// Canonical summary of the read-only preview output when `PreviewBinding::Digest` is used.
    pub preview_summary: Option<String>,
    /// Optional deep-path auditor verdict (`APR-030`).
    pub auditor_verdict: Option<AuditorVerdict>,
}

/// Sanitized per-argument row rendered on the signing page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentDisplay {
    /// Sanitized parameter name.
    pub name: SanitizedText,
    /// Canonical JSON value text, sanitized and bounded.
    pub canonical_value: SanitizedText,
    /// Optional sanitized record name.
    pub referenced_record_name: Option<SanitizedText>,
    /// Sanitized provenance source label.
    pub source_label: SanitizedText,
    /// Sorted deduplicated data zones; never empty (defaults to `[Zone3]`).
    pub zones: Vec<DataZone>,
    /// Explicit warning flag for pasted or unattested input (`APR-027`).
    pub pasted_or_unattested: bool,
}

/// Preview disclosure banner rendered on the signing page (`APR-029`, `APR-083`, `APR-084`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewBanner {
    /// Preview ran and the backend enforces `X-Tatarus-Expected-Preview-Digest` at commit.
    EnforcedAtCommit {
        /// Bound preview digest.
        digest: Sha256Digest,
        /// Sanitized preview summary.
        summary: SanitizedText,
    },
    /// Preview ran, and the backend does **not** enforce the digest at commit:
    /// explicitly warns that changes made after dispatch are not caught (`APR-083`).
    UnenforcedAfterDispatchWarning {
        /// Bound preview digest.
        digest: Sha256Digest,
        /// Sanitized preview summary.
        summary: SanitizedText,
        /// Fixed disclosure text required by `APR-083`.
        warning: &'static str,
    },
    /// Backend declared `previewSupported: false`: explicitly states no live preview exists (`APR-084`).
    NoLivePreviewExists {
        /// Fixed disclosure text required by `APR-084`.
        disclosure: &'static str,
    },
    /// Action class requires no preview.
    NotApplicable,
}

/// Code instructions rendered on the signing page (`APR-067`, `APR-071`, `APR-072`).
///
/// Has **no** variant capable of holding an [`EntryCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningPageCode {
    /// Compare mode: page displays the public [`CompareCode`] for visual comparison.
    CompareOnly(CompareCode),
    /// Entry mode: page renders an input box only; the keyed code is never present here.
    PromptForEntryCode,
}

/// Deterministic signing-page model served by the Approval Verifier (`APR-026..030`, `APR-067`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningPageView {
    /// Ticket identifier.
    pub ticket_id: String,
    /// Request digest `H` (`sha256:<hex>`).
    pub h_prefixed: String,
    /// Raw registered backend name.
    pub backend: SanitizedText,
    /// Raw registered tool name (`APR-026`).
    pub tool: SanitizedText,
    /// Target resource URI (`APR-026`).
    pub target: SanitizedText,
    /// Exact scope set the approval authorises minting, sorted. What the
    /// approver sees is what may mint (B1).
    pub scopes: Vec<SanitizedText>,
    /// Sanitized arguments in deterministic UTF-16 canonical member order.
    pub arguments: Vec<ArgumentDisplay>,
    /// Delegation tree taint flags (`APR-027`).
    pub tree_taint: TaintFlags,
    /// Optional cumulative-limit running and projected spend (`APR-028`).
    pub cumulative_spend: Option<CumulativeSpendSummary>,
    /// Preview banner (`APR-029`, `APR-083`, `APR-084`).
    pub preview: PreviewBanner,
    /// Fixed static auditor label, if and only if verdict is neither `Aligned` nor `Unsure` (`APR-030`).
    pub auditor_finding_label: Option<&'static str>,
    /// Code mode widget (structurally incapable of holding [`EntryCode`]; `APR-067`).
    pub code_widget: SigningPageCode,
    /// Total count of dangerous characters replaced across all displayed fields.
    pub total_sanitized_chars: usize,
    /// Total count of displayed fields that exceeded `MAX_DISPLAY_FIELD_CHARS` and were truncated (`#92-M3`).
    pub total_truncated_fields: usize,
}

/// Confirmation code carried inside the Token Service's out-of-band notice (`APR-025`, `APR-065`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeCode {
    /// Compare-mode public code.
    Compare(CompareCode),
    /// Entry-mode keyed secret code (redacted in `Debug`).
    Entry(EntryCode),
}

/// Independent out-of-band notice sent directly by the Token Service (`APR-025`, `APR-065`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentNoticeView {
    /// Ticket identifier.
    pub ticket_id: String,
    /// Request digest `H` (`sha256:<hex>`).
    pub h_prefixed: String,
    /// Sanitized tool name.
    pub tool: SanitizedText,
    /// Sanitized target URI.
    pub target: SanitizedText,
    /// Exact scope set the approval authorises minting, sorted.
    pub scopes: Vec<SanitizedText>,
    /// Sanitized key argument summaries (`name=canonical_value`).
    pub key_arguments: Vec<SanitizedText>,
    /// Confirmation code for the approver (`Compare` or `Entry`).
    pub code: NoticeCode,
    /// Total count of notice fields (`tool`, `target`, or `key_arguments`) that were truncated (`#92-M3`).
    pub total_truncated_fields: usize,
}

/// Builds both [`SigningPageView`] and [`IndependentNoticeView`] from one stored [`Ticket`] (`ADR 0012`).
///
/// # Errors
/// Returns [`ApprovalError::EntryCodeInvalid`] when the ticket requires
/// `CodeMode::Entry` and `entry_key` is `None` (or scoped to another tenant),
/// or [`ApprovalError::Invalid`] if the stored arguments are not an object,
/// exceed [`MAX_DISPLAY_ARGUMENTS`], or `input.preview_summary` does not match
/// `PreviewBinding::Digest` (or is supplied when no preview digest exists).
pub fn render_views(
    ticket: &Ticket,
    input: &DisplayInput,
    entry_key: Option<&EntryCodeKey>,
) -> Result<(SigningPageView, IndependentNoticeView), ApprovalError> {
    let subject = ticket.subject();
    let tatarus_canon::Value::Object(arg_obj) = &subject.arguments else {
        return Err(ApprovalError::Invalid("ticket arguments must be an object"));
    };
    if arg_obj.len() > MAX_DISPLAY_ARGUMENTS {
        return Err(ApprovalError::Invalid(
            "ticket arguments exceed maximum displayable argument count",
        ));
    };

    let mut total_sanitized: usize = 0;
    let mut total_page_truncated: usize = 0;
    let mut track = |s: SanitizedText| -> SanitizedText {
        total_sanitized = total_sanitized.saturating_add(s.replaced_dangerous_chars());
        if s.truncated() {
            total_page_truncated = total_page_truncated.saturating_add(1);
        }
        s
    };

    let backend = track(sanitize_display_text(
        subject.backend.as_str(),
        MAX_DISPLAY_FIELD_CHARS,
    ));
    let tool = track(sanitize_display_text(
        subject.tool.as_str(),
        MAX_DISPLAY_FIELD_CHARS,
    ));
    let target = track(sanitize_display_text(
        subject.target.as_str(),
        MAX_DISPLAY_FIELD_CHARS,
    ));
    let mut total_notice_truncated: usize =
        usize::from(tool.truncated()).saturating_add(usize::from(target.truncated()));

    let mut arg_displays = Vec::with_capacity(arg_obj.len());
    let mut notice_args = Vec::with_capacity(arg_obj.len());

    for (name_str, val) in arg_obj.iter() {
        let meta = input.argument_metadata.iter().find(|m| m.name == name_str);
        let name_san = track(sanitize_display_text(name_str, MAX_DISPLAY_FIELD_CHARS));
        let canon_val_raw = to_canonical_string(val);
        let val_san = track(sanitize_display_text(
            &canon_val_raw,
            MAX_DISPLAY_FIELD_CHARS,
        ));

        let record_name = meta
            .and_then(|m| m.referenced_record_name.as_deref())
            .map(|r| track(sanitize_display_text(r, MAX_DISPLAY_FIELD_CHARS)));
        let raw_source = meta.map_or("unattributed", |m| m.source_label.as_str());
        let source_label = track(sanitize_display_text(raw_source, MAX_DISPLAY_FIELD_CHARS));
        let mut zones = meta.map_or_else(|| vec![DataZone::Zone3], |m| m.zones.clone());
        if zones.is_empty() {
            zones.push(DataZone::Zone3);
        }
        zones.sort();
        zones.dedup();
        // Fail closed on missing provenance metadata: mark unattributed arguments unattested.
        let pasted_or_unattested = meta.is_none_or(|m| m.pasted_or_unattested);

        let summary_line = format!("{}={}", name_san.as_str(), val_san.as_str());
        let mut summary_san = sanitize_display_text(&summary_line, MAX_DISPLAY_FIELD_CHARS);
        if name_san.truncated() || val_san.truncated() {
            summary_san.truncated = true;
        }
        if summary_san.truncated() {
            total_notice_truncated = total_notice_truncated.saturating_add(1);
        }
        notice_args.push(summary_san);

        arg_displays.push(ArgumentDisplay {
            name: name_san,
            canonical_value: val_san,
            referenced_record_name: record_name,
            source_label,
            zones,
            pasted_or_unattested,
        });
    }

    let preview = match subject.preview {
        PreviewBinding::Digest {
            digest,
            enforced_at_commit,
        } => {
            let raw_summary = match input.preview_summary.as_deref() {
                Some(summary) => {
                    let computed = sha256(summary.as_bytes());
                    if !constant_time_eq(computed.as_bytes(), digest.as_bytes()) {
                        return Err(ApprovalError::Invalid(
                            "preview_summary does not match PreviewBinding::Digest",
                        ));
                    }
                    summary
                }
                None => "(preview digest captured; summary omitted)",
            };
            let summary = track(sanitize_display_text(raw_summary, MAX_DISPLAY_FIELD_CHARS));
            if enforced_at_commit {
                PreviewBanner::EnforcedAtCommit { digest, summary }
            } else {
                PreviewBanner::UnenforcedAfterDispatchWarning {
                    digest,
                    summary,
                    warning: "Backend does not enforce expected preview digest at commit; changes made after dispatch are not caught.",
                }
            }
        }
        PreviewBinding::NotSupported => {
            if input.preview_summary.is_some() {
                return Err(ApprovalError::Invalid(
                    "preview_summary provided for PreviewBinding::NotSupported",
                ));
            }
            PreviewBanner::NoLivePreviewExists {
                disclosure: "No live preview exists for this change (backend declares previewSupported: false).",
            }
        }
        PreviewBinding::NotRequired => {
            if input.preview_summary.is_some() {
                return Err(ApprovalError::Invalid(
                    "preview_summary provided for PreviewBinding::NotRequired",
                ));
            }
            PreviewBanner::NotApplicable
        }
    };

    let auditor_finding_label = input
        .auditor_verdict
        .and_then(AuditorVerdict::signing_page_label);

    let (code_widget, notice_code) = match ticket.code_mode() {
        CodeMode::Compare => {
            let cmp = CompareCode::for_digest(ticket.h());
            (
                SigningPageCode::CompareOnly(cmp.clone()),
                NoticeCode::Compare(cmp),
            )
        }
        CodeMode::Entry => {
            let Some(key) = entry_key else {
                return Err(ApprovalError::EntryCodeInvalid);
            };
            if let Some(key_tenant) = key.tenant()
                && key_tenant != ticket.tenant()
            {
                return Err(ApprovalError::EntryCodeInvalid);
            }
            let secret_code = key.code_for_ticket(ticket.h(), ticket.created_utc_day());
            (
                SigningPageCode::PromptForEntryCode,
                NoticeCode::Entry(secret_code),
            )
        }
    };

    let h_prefixed = ticket.h().to_prefixed();
    let scopes: Vec<SanitizedText> = subject
        .scopes
        .iter()
        .map(|scope| {
            track(sanitize_display_text(
                scope.as_str(),
                MAX_DISPLAY_FIELD_CHARS,
            ))
        })
        .collect();
    let page = SigningPageView {
        ticket_id: ticket.ticket_id().as_str().to_owned(),
        h_prefixed: h_prefixed.clone(),
        backend,
        tool: tool.clone(),
        target: target.clone(),
        scopes: scopes.clone(),
        arguments: arg_displays,
        tree_taint: input.tree_taint,
        cumulative_spend: input.cumulative_spend,
        preview,
        auditor_finding_label,
        code_widget,
        total_sanitized_chars: total_sanitized,
        total_truncated_fields: total_page_truncated,
    };
    let notice = IndependentNoticeView {
        ticket_id: ticket.ticket_id().as_str().to_owned(),
        h_prefixed,
        tool,
        target,
        scopes,
        key_arguments: notice_args,
        code: notice_code,
        total_truncated_fields: total_notice_truncated,
    };
    Ok((page, notice))
}
