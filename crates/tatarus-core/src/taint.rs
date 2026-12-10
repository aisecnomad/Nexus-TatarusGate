//! Taint: what a delegation tree has been exposed to.
//!
//! Taint is live state kept per delegation tree. It is looked up when a
//! decision is made and is never frozen into a token. Three properties are
//! built into the types:
//!
//! - **Taint only rises.** [`TaintFlags`] has a join and no way to clear a
//!   flag. Only the Token Service can open a tree as clean, and nothing can
//!   make a tainted tree clean again.
//! - **Missing means tainted.** A taint record that is absent, unsigned or
//!   older than the tree's watermark is read through [`TaintView::Unknown`],
//!   whose effective value has every flag set.
//! - **Taint is typed, scoped, and expirable.** [`ScopedTaint`] carries
//!   per-field [`TaintLabel`]s with a [`TaintCategory`], an origin timestamp,
//!   an optional TTL, and [`DeclassificationRule`]s that state when a label
//!   may be removed. The summary [`TaintFlags`] is derived from active labels
//!   so existing Cedar policy continues to work unchanged.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::UnixMillis;

/// The taint flags of a delegation tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TaintFlags {
    /// The tree has taken in content that nobody trusted to instruct it:
    /// Zone 3 content such as a web page, an inbound e-mail or the output of
    /// an unreviewed tool.
    pub untrusted_content: bool,
    /// The tree has taken in data that must not leave: personal data, secrets
    /// or the output of a source the Registry labels sensitive.
    pub sensitive_data: bool,
}

impl TaintFlags {
    /// A tree that has taken in nothing yet. Only the Token Service may open a
    /// tree in this state.
    pub const CLEAN: Self = Self {
        untrusted_content: false,
        sensitive_data: false,
    };

    /// Every flag set: the reading of a record that cannot be trusted.
    pub const ALL: Self = Self {
        untrusted_content: true,
        sensitive_data: true,
    };

    /// The least upper bound of two flag sets. Flags are only ever added.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        Self {
            untrusted_content: self.untrusted_content || other.untrusted_content,
            sensitive_data: self.sensitive_data || other.sensitive_data,
        }
    }

    /// Whether any flag is set.
    #[must_use]
    pub const fn is_tainted(self) -> bool {
        self.untrusted_content || self.sensitive_data
    }

    /// Whether the tree holds both untrusted content and sensitive data: the
    /// state in which sending anything to an external sink needs approval.
    #[must_use]
    pub const fn is_exfiltration_risk(self) -> bool {
        self.untrusted_content && self.sensitive_data
    }

    /// Whether every flag set in `self` is also set in `other`.
    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (!self.untrusted_content || other.untrusted_content)
            && (!self.sensitive_data || other.sensitive_data)
    }
}

/// What a reader knows about a tree's taint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaintView {
    /// An authentic, current record was read.
    Known(TaintFlags),
    /// The state store was unreachable but the tree existed in a recent
    /// snapshot.  Treated as fully tainted for decisions, but distinguished
    /// from [`Unknown`](Self::Unknown) so the Engine can route to approval
    /// instead of hard-denying.
    Assumed,
    /// No record, an unsigned record, a record that failed verification or
    /// one older than the tree's watermark.
    Unknown,
}

impl TaintView {
    /// The flags a decision must use.  Both `Assumed` and `Unknown` are
    /// fully tainted; policy can read `context.tree.assumed` to tell them
    /// apart.
    #[must_use]
    pub const fn effective(self) -> TaintFlags {
        match self {
            Self::Known(flags) => flags,
            Self::Assumed | Self::Unknown => TaintFlags::ALL,
        }
    }

    /// Whether the view comes from a failover snapshot rather than a live
    /// read.
    #[must_use]
    pub const fn is_assumed(self) -> bool {
        matches!(self, Self::Assumed)
    }

    /// Lattice join over views: `Known < Assumed < Unknown`.
    #[must_use]
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Assumed, _) | (_, Self::Assumed) => Self::Assumed,
            (Self::Known(a), Self::Known(b)) => Self::Known(a.join(b)),
        }
    }
}

// ---------------------------------------------------------------------------
// T-011: Scoped, typed, expirable taint with declassification
// ---------------------------------------------------------------------------

/// Fine-grained taint category that distinguishes why data is tainted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TaintCategory {
    /// Content from an untrusted source (web page, inbound email, unreviewed
    /// tool output). Maps to `TaintFlags::untrusted_content`.
    UntrustedContent,
    /// Personal identifiable information.
    Pii,
    /// Credentials, tokens, or secrets.
    Credentials,
    /// Output from an AI model that has not been human-reviewed.
    ModelOutput,
    /// Data the Registry labels sensitive. Maps to `TaintFlags::sensitive_data`.
    SensitiveData,
}

impl TaintCategory {
    /// Which summary flag this category sets when active.
    #[must_use]
    pub const fn to_flags(self) -> TaintFlags {
        match self {
            Self::UntrustedContent | Self::ModelOutput => TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
            Self::Pii | Self::Credentials | Self::SensitiveData => TaintFlags {
                untrusted_content: false,
                sensitive_data: true,
            },
        }
    }
}

/// A single taint label with category, origin time, and optional expiry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaintLabel {
    /// What kind of taint.
    pub category: TaintCategory,
    /// When this label was applied.
    pub applied_at: UnixMillis,
    /// The label is considered expired after this time. `None` means permanent
    /// until explicitly declassified.
    pub expires_at: Option<UnixMillis>,
    /// An opaque tag identifying the source (tool name, URL, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl TaintLabel {
    /// Whether this label has expired at the given time.
    #[must_use]
    pub fn is_expired(&self, now: UnixMillis) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    /// Whether this label is active (not expired) at the given time.
    #[must_use]
    pub fn is_active(&self, now: UnixMillis) -> bool {
        !self.is_expired(now)
    }
}

/// A rule under which a taint label may be removed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeclassificationRule {
    /// A human reviewed and approved the data.
    HumanReview,
    /// An approved sanitizer processed the data.
    Sanitized {
        /// The identifier of the sanitizer that was applied.
        sanitizer: String,
    },
    /// The data was re-validated against a fresh, trusted source.
    Revalidated,
    /// A Cedar policy rule explicitly declassifies this category.
    PolicyDeclassified {
        /// The rule that authorises the declassification.
        rule_id: String,
    },
    /// The label's TTL has elapsed.
    Expired,
}

/// A declassification event that records the removal of a taint label.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Declassification {
    /// Which label was removed.
    pub label: TaintLabel,
    /// Under which rule the removal was authorised.
    pub rule: DeclassificationRule,
    /// When the declassification happened.
    pub declassified_at: UnixMillis,
    /// Who or what performed the declassification.
    pub actor: String,
}

/// Per-field taint tracking for a delegation tree.
///
/// `ScopedTaint` carries both tree-level and field-level labels. The summary
/// [`TaintFlags`] is derived from the set of active labels so that existing
/// Cedar policy, which reads `context.tree.untrusted_content` and
/// `context.tree.sensitive_data`, continues to work unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedTaint {
    /// Labels that apply to the entire delegation tree.
    pub tree_labels: BTreeSet<TaintLabel>,
    /// Labels scoped to specific fields (`"arg.prompt"`, `"response.body"`, …).
    pub field_labels: BTreeMap<String, BTreeSet<TaintLabel>>,
    /// Declassification log (append-only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declassifications: Vec<Declassification>,
}

impl ScopedTaint {
    /// An empty scope with no labels.
    pub const EMPTY: Self = Self {
        tree_labels: BTreeSet::new(),
        field_labels: BTreeMap::new(),
        declassifications: Vec::new(),
    };

    /// Applies a tree-level label.
    pub fn apply_tree_label(&mut self, label: TaintLabel) {
        self.tree_labels.insert(label);
    }

    /// Applies a field-scoped label.
    pub fn apply_field_label(&mut self, field: String, label: TaintLabel) {
        self.field_labels.entry(field).or_default().insert(label);
    }

    /// Removes a label through a declassification rule, recording the event.
    pub fn declassify(
        &mut self,
        label: &TaintLabel,
        rule: DeclassificationRule,
        now: UnixMillis,
        actor: String,
    ) -> bool {
        let removed_tree = self.tree_labels.remove(label);
        let mut removed_field = false;
        for labels in self.field_labels.values_mut() {
            if labels.remove(label) {
                removed_field = true;
            }
        }
        let removed = removed_tree || removed_field;
        if removed {
            self.declassifications.push(Declassification {
                label: label.clone(),
                rule,
                declassified_at: now,
                actor,
            });
        }
        removed
    }

    /// Garbage-collects expired labels at the given time, recording each as
    /// an [`DeclassificationRule::Expired`] declassification.
    pub fn expire_labels(&mut self, now: UnixMillis) {
        let expired_tree: Vec<TaintLabel> = self
            .tree_labels
            .iter()
            .filter(|l| l.is_expired(now))
            .cloned()
            .collect();
        for label in expired_tree {
            self.tree_labels.remove(&label);
            self.declassifications.push(Declassification {
                label,
                rule: DeclassificationRule::Expired,
                declassified_at: now,
                actor: String::from("system"),
            });
        }

        let mut expired_field = Vec::new();
        for (field, labels) in &self.field_labels {
            for label in labels.iter().filter(|l| l.is_expired(now)) {
                expired_field.push((field.clone(), label.clone()));
            }
        }
        for (field, label) in expired_field {
            if let Some(labels) = self.field_labels.get_mut(&field) {
                labels.remove(&label);
            }
            self.declassifications.push(Declassification {
                label,
                rule: DeclassificationRule::Expired,
                declassified_at: now,
                actor: String::from("system"),
            });
        }

        self.field_labels.retain(|_, labels| !labels.is_empty());
    }

    /// Derives the summary [`TaintFlags`] from all active labels at the given
    /// time. This is the bridge to the existing decision path.
    #[must_use]
    pub fn effective_flags(&self, now: UnixMillis) -> TaintFlags {
        let mut flags = TaintFlags::CLEAN;
        for label in &self.tree_labels {
            if label.is_active(now) {
                flags = flags.join(label.category.to_flags());
            }
        }
        for labels in self.field_labels.values() {
            for label in labels {
                if label.is_active(now) {
                    flags = flags.join(label.category.to_flags());
                }
            }
        }
        flags
    }

    /// All active categories at the given time, across all scopes.
    #[must_use]
    pub fn active_categories(&self, now: UnixMillis) -> BTreeSet<TaintCategory> {
        let mut cats = BTreeSet::new();
        for label in &self.tree_labels {
            if label.is_active(now) {
                cats.insert(label.category);
            }
        }
        for labels in self.field_labels.values() {
            for label in labels {
                if label.is_active(now) {
                    cats.insert(label.category);
                }
            }
        }
        cats
    }

    /// Categories active on a specific field at the given time.
    #[must_use]
    pub fn field_categories(&self, field: &str, now: UnixMillis) -> BTreeSet<TaintCategory> {
        let mut cats = BTreeSet::new();
        // Tree-level labels apply to every field.
        for label in &self.tree_labels {
            if label.is_active(now) {
                cats.insert(label.category);
            }
        }
        if let Some(labels) = self.field_labels.get(field) {
            for label in labels {
                if label.is_active(now) {
                    cats.insert(label.category);
                }
            }
        }
        cats
    }

    /// Whether any label is active at the given time.
    #[must_use]
    pub fn is_tainted(&self, now: UnixMillis) -> bool {
        self.effective_flags(now).is_tainted()
    }

    /// Whether the given taint-derived authority permits the operation.
    ///
    /// A benign classifier verdict never widens the authority: the effective
    /// flags are always at least as restrictive as the granted ceiling.
    #[must_use]
    pub fn permits(&self, authority: &TaintAuthority, now: UnixMillis) -> bool {
        let effective = self.effective_flags(now);
        authority.permits(effective)
    }

    /// Lattice join: merges another scope's labels into this one.
    pub fn join(&mut self, other: &Self) {
        for label in &other.tree_labels {
            self.tree_labels.insert(label.clone());
        }
        for (field, labels) in &other.field_labels {
            let entry = self.field_labels.entry(field.clone()).or_default();
            for label in labels {
                entry.insert(label.clone());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Issue #247: Authority, not instruction — taint can tighten, never widen
// ---------------------------------------------------------------------------

/// Explicit authority ceiling for a task.
///
/// A `TaintAuthority` bounds what a task may do regardless of what any model
/// or classifier concludes. A benign inspection verdict cannot widen these
/// bounds: a task that holds `allow_untrusted_content: false` cannot perform
/// operations on untrusted data even if every classifier says the content is
/// safe. Taint can only tighten the authority (by raising flags that make the
/// effective permissions a subset of the ceiling); it can never widen it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaintAuthority {
    /// Whether operations on trees with `untrusted_content` are permitted.
    pub allow_untrusted_content: bool,
    /// Whether operations on trees with `sensitive_data` are permitted.
    pub allow_sensitive_data: bool,
}

impl TaintAuthority {
    /// A fully restricted authority: no operations on tainted data.
    pub const RESTRICTED: Self = Self {
        allow_untrusted_content: false,
        allow_sensitive_data: false,
    };

    /// A fully permissive ceiling (operations on any taint state allowed).
    pub const PERMISSIVE: Self = Self {
        allow_untrusted_content: true,
        allow_sensitive_data: true,
    };

    /// Whether the given effective taint flags are within this authority.
    ///
    /// Returns `false` when the tree has taint that this authority does not
    /// allow. A benign classifier verdict does not change the flags (taint
    /// only rises), so it can never cause this to return `true` when it
    /// previously returned `false`.
    #[must_use]
    pub const fn permits(self, flags: TaintFlags) -> bool {
        (self.allow_untrusted_content || !flags.untrusted_content)
            && (self.allow_sensitive_data || !flags.sensitive_data)
    }

    /// Tighten this authority by intersecting it with another.
    ///
    /// The result permits only what both authorities permit. This is the
    /// mechanism by which taint-derived restrictions flow: an inspection
    /// outcome tightens the authority, never widens it.
    #[must_use]
    pub const fn tighten(self, restriction: Self) -> Self {
        Self {
            allow_untrusted_content: self.allow_untrusted_content
                && restriction.allow_untrusted_content,
            allow_sensitive_data: self.allow_sensitive_data && restriction.allow_sensitive_data,
        }
    }
}

impl Default for TaintAuthority {
    fn default() -> Self {
        Self::RESTRICTED
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_STATES: [TaintFlags; 4] = [
        TaintFlags {
            untrusted_content: false,
            sensitive_data: false,
        },
        TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        },
        TaintFlags {
            untrusted_content: false,
            sensitive_data: true,
        },
        TaintFlags {
            untrusted_content: true,
            sensitive_data: true,
        },
    ];

    #[test]
    fn join_never_clears_a_flag() {
        for a in ALL_STATES {
            for b in ALL_STATES {
                let joined = a.join(b);
                assert!(a.is_subset_of(joined) && b.is_subset_of(joined));
                assert_eq!(joined, b.join(a), "join is commutative");
                assert_eq!(joined.join(a), joined, "join is idempotent");
            }
        }
    }

    #[test]
    fn a_missing_record_is_fully_tainted() {
        assert_eq!(TaintView::Unknown.effective(), TaintFlags::ALL);
        assert!(TaintView::Unknown.effective().is_exfiltration_risk());
        assert_eq!(
            TaintView::Known(TaintFlags::CLEAN).effective(),
            TaintFlags::CLEAN
        );
    }

    #[test]
    fn assumed_is_fully_tainted_but_distinguishable() {
        assert_eq!(TaintView::Assumed.effective(), TaintFlags::ALL);
        assert!(TaintView::Assumed.is_assumed());
        assert!(!TaintView::Unknown.is_assumed());
        assert!(!TaintView::Known(TaintFlags::ALL).is_assumed());
    }

    #[test]
    fn combine_lattice_ordering() {
        let clean = TaintView::Known(TaintFlags::CLEAN);
        let dirty = TaintView::Known(TaintFlags::ALL);

        assert_eq!(clean.combine(clean), clean);
        assert_eq!(clean.combine(dirty), dirty);
        assert_eq!(clean.combine(TaintView::Assumed), TaintView::Assumed);
        assert_eq!(clean.combine(TaintView::Unknown), TaintView::Unknown);
        assert_eq!(
            TaintView::Assumed.combine(TaintView::Assumed),
            TaintView::Assumed
        );
        assert_eq!(
            TaintView::Assumed.combine(TaintView::Unknown),
            TaintView::Unknown
        );
        assert_eq!(
            TaintView::Unknown.combine(TaintView::Assumed),
            TaintView::Unknown
        );
        assert_eq!(TaintView::Assumed.combine(clean), TaintView::Assumed);
    }

    #[test]
    fn exfiltration_risk_needs_both_flags() {
        let risky: Vec<bool> = ALL_STATES
            .iter()
            .map(|f| f.is_exfiltration_risk())
            .collect();
        assert_eq!(risky, [false, false, false, true]);
    }

    // --- T-011: ScopedTaint tests ---

    fn label(cat: TaintCategory, at_ms: i64, expires_ms: Option<i64>) -> TaintLabel {
        TaintLabel {
            category: cat,
            applied_at: UnixMillis(at_ms),
            expires_at: expires_ms.map(UnixMillis),
            source: None,
        }
    }

    #[test]
    fn scoped_taint_derives_flags_from_active_labels() {
        let now = UnixMillis(10_000);
        let mut st = ScopedTaint::default();
        assert_eq!(st.effective_flags(now), TaintFlags::CLEAN);

        st.apply_tree_label(label(TaintCategory::UntrustedContent, 1_000, None));
        assert!(st.effective_flags(now).untrusted_content);
        assert!(!st.effective_flags(now).sensitive_data);

        st.apply_tree_label(label(TaintCategory::Pii, 2_000, None));
        assert!(st.effective_flags(now).is_exfiltration_risk());
    }

    #[test]
    fn expired_labels_do_not_contribute_to_flags() {
        let now = UnixMillis(10_000);
        let mut st = ScopedTaint::default();
        st.apply_tree_label(label(TaintCategory::Credentials, 1_000, Some(5_000)));
        assert!(!st.effective_flags(now).sensitive_data);
        assert!(!st.is_tainted(now));
    }

    #[test]
    fn field_scoped_labels_contribute_to_summary() {
        let now = UnixMillis(10_000);
        let mut st = ScopedTaint::default();
        st.apply_field_label(
            "arg.prompt".into(),
            label(TaintCategory::ModelOutput, 1_000, None),
        );
        assert!(st.effective_flags(now).untrusted_content);
        assert!(!st.effective_flags(now).sensitive_data);
    }

    #[test]
    fn field_categories_include_tree_labels() {
        let now = UnixMillis(10_000);
        let mut st = ScopedTaint::default();
        st.apply_tree_label(label(TaintCategory::UntrustedContent, 1_000, None));
        st.apply_field_label(
            "response.body".into(),
            label(TaintCategory::Pii, 2_000, None),
        );
        let cats = st.field_categories("response.body", now);
        assert!(cats.contains(&TaintCategory::UntrustedContent));
        assert!(cats.contains(&TaintCategory::Pii));

        let other = st.field_categories("arg.prompt", now);
        assert!(other.contains(&TaintCategory::UntrustedContent));
        assert!(!other.contains(&TaintCategory::Pii));
    }

    #[test]
    fn expire_labels_gc_and_records_declassification() {
        let mut st = ScopedTaint::default();
        st.apply_tree_label(label(TaintCategory::Credentials, 1_000, Some(5_000)));
        st.apply_tree_label(label(TaintCategory::UntrustedContent, 1_000, None));
        st.apply_field_label(
            "arg.secret".into(),
            label(TaintCategory::Pii, 1_000, Some(3_000)),
        );

        st.expire_labels(UnixMillis(6_000));

        assert_eq!(st.tree_labels.len(), 1);
        assert!(st.field_labels.is_empty());
        assert_eq!(st.declassifications.len(), 2);
        assert!(
            st.declassifications
                .iter()
                .all(|d| d.rule == DeclassificationRule::Expired)
        );
    }

    #[test]
    fn declassify_removes_and_logs() {
        let mut st = ScopedTaint::default();
        let lbl = label(TaintCategory::Pii, 1_000, None);
        st.apply_tree_label(lbl.clone());
        assert!(st.is_tainted(UnixMillis(2_000)));

        let removed = st.declassify(
            &lbl,
            DeclassificationRule::HumanReview,
            UnixMillis(3_000),
            "reviewer@example.com".into(),
        );
        assert!(removed);
        assert!(!st.is_tainted(UnixMillis(4_000)));
        assert_eq!(st.declassifications.len(), 1);
        assert_eq!(
            st.declassifications[0].rule,
            DeclassificationRule::HumanReview
        );
    }

    #[test]
    fn declassify_nonexistent_returns_false() {
        let mut st = ScopedTaint::default();
        let lbl = label(TaintCategory::Pii, 1_000, None);
        let removed = st.declassify(
            &lbl,
            DeclassificationRule::Revalidated,
            UnixMillis(2_000),
            "system".into(),
        );
        assert!(!removed);
        assert!(st.declassifications.is_empty());
    }

    #[test]
    fn join_merges_labels_from_both_scopes() {
        let mut a = ScopedTaint::default();
        a.apply_tree_label(label(TaintCategory::UntrustedContent, 1_000, None));

        let mut b = ScopedTaint::default();
        b.apply_tree_label(label(TaintCategory::Pii, 2_000, None));
        b.apply_field_label(
            "output".into(),
            label(TaintCategory::ModelOutput, 3_000, None),
        );

        a.join(&b);
        let now = UnixMillis(5_000);
        assert!(a.effective_flags(now).is_exfiltration_risk());
        assert_eq!(a.active_categories(now).len(), 3);
    }

    #[test]
    fn category_to_flags_mapping() {
        assert!(TaintCategory::UntrustedContent.to_flags().untrusted_content);
        assert!(!TaintCategory::UntrustedContent.to_flags().sensitive_data);
        assert!(TaintCategory::ModelOutput.to_flags().untrusted_content);
        assert!(TaintCategory::Pii.to_flags().sensitive_data);
        assert!(TaintCategory::Credentials.to_flags().sensitive_data);
        assert!(TaintCategory::SensitiveData.to_flags().sensitive_data);
    }

    #[test]
    fn label_expiry_boundary() {
        let lbl = label(TaintCategory::Pii, 1_000, Some(5_000));
        assert!(lbl.is_active(UnixMillis(4_999)));
        assert!(!lbl.is_active(UnixMillis(5_000)));
        assert!(!lbl.is_active(UnixMillis(5_001)));
    }

    #[test]
    fn sanitizer_declassification_rule_round_trips() {
        let rule = DeclassificationRule::Sanitized {
            sanitizer: "html-sanitize-v2".into(),
        };
        let json = serde_json::to_string(&rule).unwrap();
        let back: DeclassificationRule = serde_json::from_str(&json).unwrap();
        assert_eq!(rule, back);
    }

    // --- Issue #247: TaintAuthority tests ---

    #[test]
    fn restricted_authority_denies_all_taint() {
        let auth = TaintAuthority::RESTRICTED;
        assert!(auth.permits(TaintFlags::CLEAN));
        assert!(!auth.permits(TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        }));
        assert!(!auth.permits(TaintFlags {
            untrusted_content: false,
            sensitive_data: true,
        }));
        assert!(!auth.permits(TaintFlags::ALL));
    }

    #[test]
    fn permissive_authority_allows_all_taint() {
        let auth = TaintAuthority::PERMISSIVE;
        for flags in ALL_STATES {
            assert!(auth.permits(flags));
        }
    }

    #[test]
    fn tighten_never_widens() {
        let wide = TaintAuthority::PERMISSIVE;
        let narrow = TaintAuthority {
            allow_untrusted_content: false,
            allow_sensitive_data: true,
        };
        let tightened = wide.tighten(narrow);
        assert!(!tightened.allow_untrusted_content);
        assert!(tightened.allow_sensitive_data);

        let tighter = tightened.tighten(TaintAuthority::RESTRICTED);
        assert_eq!(tighter, TaintAuthority::RESTRICTED);
    }

    #[test]
    fn tighten_is_monotonic() {
        for &a_uc in &[true, false] {
            for &a_sd in &[true, false] {
                let a = TaintAuthority {
                    allow_untrusted_content: a_uc,
                    allow_sensitive_data: a_sd,
                };
                for &b_uc in &[true, false] {
                    for &b_sd in &[true, false] {
                        let b = TaintAuthority {
                            allow_untrusted_content: b_uc,
                            allow_sensitive_data: b_sd,
                        };
                        let t = a.tighten(b);
                        for flags in ALL_STATES {
                            if t.permits(flags) {
                                assert!(a.permits(flags), "tighten widened for {flags:?}");
                                assert!(b.permits(flags), "tighten widened for {flags:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn default_authority_is_restricted() {
        assert_eq!(TaintAuthority::default(), TaintAuthority::RESTRICTED);
    }

    #[test]
    fn scoped_taint_permits_checks_authority() {
        let now = UnixMillis(10_000);
        let mut st = ScopedTaint::default();
        let auth = TaintAuthority {
            allow_untrusted_content: true,
            allow_sensitive_data: false,
        };
        assert!(st.permits(&auth, now));

        st.apply_tree_label(label(TaintCategory::UntrustedContent, 1_000, None));
        assert!(st.permits(&auth, now));

        st.apply_tree_label(label(TaintCategory::Pii, 2_000, None));
        assert!(!st.permits(&auth, now));
    }
}
