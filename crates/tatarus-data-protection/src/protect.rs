//! The protection pipeline: from content and its destination to what leaves
//! (`DAT-012`..`DAT-017`, `DAT-034`..`DAT-037`, `SUP-065`, `LIFE-062`,
//! `PRIN-111`, `PRIN-114`, `PRIN-115`, `RMP-085`).
//!
//! # What one call does
//!
//! 1. Reads the destination into a [`Boundary`] and the route's policy into
//!    the profiles that run ([`plan_profiles`]).
//! 2. Walks the JSON value and finds the values in every key, string and
//!    number with [`locate_member`], which is given the name of the member
//!    that holds the value.
//! 3. Puts the serialised content to the scanners ([`Oracle`]) to learn what
//!    they see. What is present is what either found.
//!
//!    Only then, and only where policy asks for it, is the named-entity
//!    engine asked. A **request** in which a credential was found is
//!    refused for the credential without asking it. An **answer** is shown
//!    to it with each credential overwritten by stars of the same length,
//!    and is refused without asking it if a scanner saw a credential the
//!    locator could not place: an engine that is a model, or a service,
//!    must not be handed one.
//! 4. Decides ([`decide`]), and refuses if the decision is to block.
//! 5. Where the decision is to cut, cuts, then **verifies**: the scanners
//!    and the locator are run on the cut content, and if either still sees a
//!    value of a class that was to be cut, the content is refused. A value
//!    the locator cannot place but a scanner sees (written with stealth
//!    characters, say) therefore blocks a request and withholds an answer;
//!    it does not leave.
//!
//! Every failure is a refusal: content over a limit, an engine that gives no
//! answer, a span that cannot be trusted, a scanner that errs. There is no
//! way out of [`Protector::protect_request`] or
//! [`Protector::protect_answer`] with content except [`Outcome::Forward`],
//! and that is only returned after the steps above.
//!
//! # What leaves, and what does not
//!
//! The content of a [`Forward`] is what to send on: with values replaced
//! where the decision was to cut, and unchanged where it was to label. A
//! [`Refusal`] carries no content. Neither prints content in `Debug`.
//!
//! # What this does not do
//!
//! It writes no receipt, raises no taint in any store and pages nobody: it
//! returns the taint to raise, the data classes to add and the page to send,
//! and the caller does them (`DAT-014`, `DAT-037`). It runs no named-entity
//! model and does not tokenise. It does not look inside a value that is
//! encoded (base64, hexadecimal) or split across fields.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value;
use tatarus_core::{BackendName, Clock, PersonId, Reason, TaintFlags};
use tatarus_inspection::{DataClass, FastPathError};

use crate::cut::{InvalidSpan, cut_text, mask_credentials, transform};
use crate::decide::{Decision, Direction, Presence, SecretAction, decide};
use crate::destination::{Boundary, Destination};
use crate::limits::Limits;
use crate::locate::{Class, Found, Kind, locate_member};
use crate::profile::{
    EntitySpan, NamedEntityProfile, NamedEntitySetting, ProfilePlan, plan_profiles,
};
use crate::setting::{PersonalAction, Setting};
use crate::verify::{Oracle, Seen};

/// What a route is configured to do: the two actions and what policy says
/// about the named-entity profile. It comes from signed configuration, never
/// from the content or the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// The action for personal data inside an approved domain and across a
    /// boundary.
    pub setting: Setting,
    /// Whether policy asks for the named-entity profile.
    pub named_entity: NamedEntitySetting,
}

impl Route {
    /// A route with `setting` and no override of the named-entity profile.
    #[must_use]
    pub const fn new(setting: Setting) -> Self {
        Self {
            setting,
            named_entity: NamedEntitySetting::Default,
        }
    }
}

/// What kind of answer a backend gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnswerKind {
    /// A tool result (`DAT-035`).
    ToolResult,
    /// A JSON-RPC error payload (`DAT-036`).
    ErrorPayload,
}

/// The backend an answer came from, as the Registry records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend {
    /// The backend's name.
    pub name: BackendName,
    /// Its owner. `None` when the Registry records none, which the page
    /// then says, so that somebody else is told.
    pub owner: Option<PersonId>,
}

/// A page to send to the owner of a backend whose answer held a credential
/// (`DAT-037`). This crate pages nobody; it says whom to page and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerPage {
    /// The backend that returned the credential.
    pub backend: BackendName,
    /// Whom to page. `None` means the Registry records no owner for the
    /// backend and the caller pages whoever answers for backends with none.
    pub owner: Option<PersonId>,
    /// Whether the credential was in a result or in an error.
    pub kind: AnswerKind,
}

/// What was found, cut and run for one message. Counts and names only: no
/// value, no span, no digest of a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    plan: ProfilePlan,
    pattern_ran: bool,
    named_entity_ran: bool,
    scanner_saw: Seen,
    found: BTreeMap<Kind, u32>,
    cut: BTreeMap<Kind, u32>,
}

impl Report {
    fn new(plan: ProfilePlan) -> Self {
        Self {
            plan,
            pattern_ran: false,
            named_entity_ran: false,
            scanner_saw: Seen::default(),
            found: BTreeMap::new(),
            cut: BTreeMap::new(),
        }
    }

    /// Which profiles the route's policy called for.
    #[must_use]
    pub const fn plan(&self) -> ProfilePlan {
        self.plan
    }

    /// Whether the pattern profile ran on the message (`DAT-004`). It does
    /// unless the message was refused before it could be read.
    #[must_use]
    pub const fn pattern_ran(&self) -> bool {
        self.pattern_ran
    }

    /// Whether the named-entity profile ran and answered (`DAT-009`).
    #[must_use]
    pub const fn named_entity_ran(&self) -> bool {
        self.named_entity_ran
    }

    /// Which classes the scanners of `tatarus-inspection` saw in the message
    /// as it came in.
    #[must_use]
    pub const fn scanner_saw(&self) -> Seen {
        self.scanner_saw
    }

    /// How many values of each kind were found before any cut.
    #[must_use]
    pub const fn found(&self) -> &BTreeMap<Kind, u32> {
        &self.found
    }

    /// How many cuts of each kind were made.
    #[must_use]
    pub const fn cut(&self) -> &BTreeMap<Kind, u32> {
        &self.cut
    }
}

/// Why a message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cause {
    /// A credential in a request that may not carry one (`DAT-034`).
    Credential,
    /// The route's setting blocks personal data here.
    PersonalData,
    /// The content is over a limit.
    TooLarge,
    /// Policy asks for the named-entity profile and no engine answered, or
    /// the engine's answer cannot be used.
    ProfileUnavailable,
    /// The content could not be scanned, or a cut could not be applied.
    Uninspectable,
    /// After the cut, the scanners or the locator still saw a value of a
    /// class that was to be cut.
    ResidueAfterCut,
}

/// A message that does not go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What the caller is told (`InspectionBlocked` for a request,
    /// `ResponseWithheld` for an answer, and for a request that is too large
    /// or waits on an unavailable engine, `TooLarge` or
    /// `DependencyUnavailable`).
    pub reason: Reason,
    /// Why, for the receipt.
    pub cause: Cause,
    /// What was decided, when it got that far.
    pub decision: Option<Decision>,
    /// The taint the message raises on its tree even though it is refused.
    pub taint: TaintFlags,
    /// The data classes it adds to its tree's label.
    pub data_classes: Vec<DataClass>,
    /// What was found.
    pub report: Report,
    /// The page to send, when the message was an answer with a credential.
    pub page: Option<OwnerPage>,
}

/// A message that goes on.
#[derive(Clone, PartialEq)]
pub struct Forward {
    content: Value,
    decision: Decision,
    taint: TaintFlags,
    data_classes: Vec<DataClass>,
    report: Report,
    page: Option<OwnerPage>,
}

impl Forward {
    /// The content to send on: cut where the decision was to cut, and as it
    /// came where it was to label or where nothing was found.
    #[must_use]
    pub const fn content(&self) -> &Value {
        &self.content
    }

    /// The content, by value.
    #[must_use]
    pub fn into_content(self) -> Value {
        self.content
    }

    /// What was decided.
    #[must_use]
    pub const fn decision(&self) -> Decision {
        self.decision
    }

    /// The taint to raise on the message's tree (`DAT-014`).
    #[must_use]
    pub const fn taint(&self) -> TaintFlags {
        self.taint
    }

    /// The data classes to add to the tree's label.
    #[must_use]
    pub fn data_classes(&self) -> &[DataClass] {
        &self.data_classes
    }

    /// What was found and cut.
    #[must_use]
    pub const fn report(&self) -> &Report {
        &self.report
    }

    /// The page to send to the backend's owner (`DAT-037`).
    #[must_use]
    pub const fn page(&self) -> Option<&OwnerPage> {
        self.page.as_ref()
    }
}

impl fmt::Debug for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The content may hold personal data that a route chose to pass.
        f.debug_struct("Forward")
            .field("content", &"(not shown)")
            .field("decision", &self.decision)
            .field("taint", &self.taint)
            .field("data_classes", &self.data_classes)
            .field("report", &self.report)
            .field("page", &self.page)
            .finish()
    }
}

/// The result of protecting one message.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Send this on.
    Forward(Forward),
    /// Do not.
    Refuse(Refusal),
}

impl Outcome {
    /// The message to send on, if it goes on.
    #[must_use]
    pub const fn forward(&self) -> Option<&Forward> {
        match self {
            Self::Forward(forward) => Some(forward),
            Self::Refuse(_) => None,
        }
    }

    /// The refusal, if the message does not go on.
    #[must_use]
    pub const fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::Forward(_) => None,
            Self::Refuse(refusal) => Some(refusal),
        }
    }

    /// The taint to raise on the message's tree, whether or not it goes on.
    #[must_use]
    pub const fn taint(&self) -> TaintFlags {
        match self {
            Self::Forward(forward) => forward.taint,
            Self::Refuse(refusal) => refusal.taint,
        }
    }

    /// What was found and cut.
    #[must_use]
    pub const fn report(&self) -> &Report {
        match self {
            Self::Forward(forward) => &forward.report,
            Self::Refuse(refusal) => &refusal.report,
        }
    }

    /// The page to send to the backend's owner, if there is one.
    #[must_use]
    pub const fn page(&self) -> Option<&OwnerPage> {
        match self {
            Self::Forward(forward) => forward.page.as_ref(),
            Self::Refuse(refusal) => refusal.page.as_ref(),
        }
    }
}

/// What a call is about.
struct Call<'a> {
    clock: &'a dyn Clock,
    route: &'a Route,
    direction: Direction,
    destination: &'a Destination,
    content: &'a Value,
    answer: Option<(&'a Backend, AnswerKind)>,
}

/// Protects content at gates 6 and 8.
pub struct Protector {
    limits: Limits,
    oracle: Oracle,
    engine: Option<Box<dyn NamedEntityProfile>>,
}

impl fmt::Debug for Protector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Protector")
            .field("limits", &self.limits)
            .field("engine", &self.engine.is_some())
            .finish_non_exhaustive()
    }
}

impl Protector {
    /// A protector with the default limits and no named-entity engine.
    ///
    /// # Errors
    /// [`FastPathError`] if the scanners' verification pin is refused, which
    /// a test rules out.
    pub fn new() -> Result<Self, FastPathError> {
        Ok(Self {
            limits: Limits::DEFAULT,
            oracle: Oracle::new()?,
            engine: None,
        })
    }

    /// Replaces the limits.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Supplies the named-entity engine that routes whose policy asks for the
    /// profile use. Without one, such a route refuses its messages
    /// ([`Cause::ProfileUnavailable`]).
    #[must_use]
    pub fn with_named_entity_engine(mut self, engine: Box<dyn NamedEntityProfile>) -> Self {
        self.engine = Some(engine);
        self
    }

    /// Protects a request at gate 6: content bound for `destination`.
    #[must_use]
    pub fn protect_request(
        &self,
        clock: &dyn Clock,
        route: &Route,
        destination: &Destination,
        content: &Value,
    ) -> Outcome {
        self.run(&Call {
            clock,
            route,
            direction: Direction::Request,
            destination,
            content,
            answer: None,
        })
    }

    /// Protects an answer at gate 8: a tool result or a JSON-RPC error that
    /// `backend` gave, on its way to the model route `destination`.
    #[must_use]
    pub fn protect_answer(
        &self,
        clock: &dyn Clock,
        route: &Route,
        destination: &Destination,
        content: &Value,
        backend: &Backend,
        kind: AnswerKind,
    ) -> Outcome {
        self.run(&Call {
            clock,
            route,
            direction: Direction::Response,
            destination,
            content,
            answer: Some((backend, kind)),
        })
    }

    fn run(&self, call: &Call<'_>) -> Outcome {
        let boundary = Boundary::of(call.destination);
        let plan = plan_profiles(&boundary, call.route.named_entity);
        let mut report = Report::new(plan);

        // The text in every key, string and number, in a fixed order.
        let mut leaves: Vec<String> = Vec::new();
        let mut names: Vec<Option<String>> = Vec::new();
        if transform(call.content, &self.limits, &mut |_, name, text| {
            leaves.push(text.to_owned());
            names.push(name.map(str::to_owned));
            None
        })
        .is_err()
        {
            return refuse(call, Cause::TooLarge, Known::Nothing, report);
        }

        let mut per_leaf: Vec<Vec<Found>> = leaves
            .iter()
            .zip(&names)
            .map(|(text, name)| locate_member(name.as_deref(), text))
            .collect();
        report.pattern_ran = true;
        report.found = tally(&per_leaf);

        // The scanners read the message before any engine does: what is
        // known about credentials decides what the engine is shown.
        let seen = match self.scan(call.clock, call.content) {
            Ok(seen) => seen,
            Err(cause) => {
                return refuse(
                    call,
                    cause,
                    Known::Found(presence_of(&per_leaf, Seen::default())),
                    report,
                );
            }
        };
        report.scanner_saw = seen;
        let credential = seen.secret || has_class(&per_leaf, Class::Secret);

        if plan.named_entity() && engine_may_be_asked(call.direction, credential) {
            let asked = if credential {
                self.credentials_out_of_sight(call, &leaves, &per_leaf)
                    .and_then(|()| self.name_entities(&leaves, &mut per_leaf))
            } else {
                self.name_entities(&leaves, &mut per_leaf)
            };
            match asked {
                Ok(()) => report.named_entity_ran = true,
                Err(cause) => {
                    return refuse(
                        call,
                        cause,
                        Known::Found(presence_of(&per_leaf, seen)),
                        report,
                    );
                }
            }
            report.found = tally(&per_leaf);
        }
        let presence = presence_of(&per_leaf, seen);
        if count(&per_leaf) > self.limits.max_findings() {
            return refuse(call, Cause::TooLarge, Known::Found(presence), report);
        }

        let decision = decide(call.direction, &boundary, &call.route.setting, presence);

        if decision.blocks() {
            let cause = if decision.secret() == Some(SecretAction::Block) {
                Cause::Credential
            } else {
                Cause::PersonalData
            };
            return refuse(call, cause, Known::Decided(decision, presence), report);
        }

        let content = if decision.cuts() {
            match self.cut(call, decision, &leaves, &per_leaf, &mut report) {
                Ok(content) => content,
                Err(cause) => {
                    return refuse(call, cause, Known::Decided(decision, presence), report);
                }
            }
        } else {
            call.content.clone()
        };

        Outcome::Forward(Forward {
            content,
            decision,
            taint: decision.taint(),
            data_classes: decision.data_classes(),
            report,
            page: page_for(call, presence),
        })
    }

    /// The serialised content, put to the scanners.
    fn scan(&self, clock: &dyn Clock, content: &Value) -> Result<Seen, Cause> {
        let wire = serde_json::to_string(content).map_err(|_| Cause::Uninspectable)?;
        if wire.len() > self.limits.max_bytes() {
            return Err(Cause::TooLarge);
        }
        self.oracle
            .scan(clock, &wire)
            .map_err(|_| Cause::Uninspectable)
    }

    /// The answer's credentials, out of the engine's sight: the content with
    /// the credentials that were placed overwritten (the form the engine is
    /// given), put to the scanners once more. The scanners read through
    /// views the locator does not, so a credential that the locator did not
    /// place can still be there; the answer is then refused now, before the
    /// engine is asked, as it is refused after the cut.
    fn credentials_out_of_sight(
        &self,
        call: &Call<'_>,
        leaves: &[String],
        per_leaf: &[Vec<Found>],
    ) -> Result<(), Cause> {
        let shown = self.rewrite(call.content, leaves, per_leaf, mask_credentials)?;
        if self.scan(call.clock, &shown)?.secret {
            return Err(Cause::ResidueAfterCut);
        }
        Ok(())
    }

    /// Asks the engine for the names and addresses in all the text at once
    /// and files each under the leaf it is in. The engine is shown the text
    /// with the credentials that were placed overwritten by `*` of the same
    /// length, so that its spans are offsets in the text as it is.
    fn name_entities(&self, leaves: &[String], per_leaf: &mut [Vec<Found>]) -> Result<(), Cause> {
        let engine = self.engine.as_deref().ok_or(Cause::ProfileUnavailable)?;
        let mut joined = String::new();
        let mut shown = String::new();
        let mut offsets: Vec<(usize, usize)> = Vec::with_capacity(leaves.len());
        for (i, leaf) in leaves.iter().enumerate() {
            if i > 0 {
                joined.push('\n');
                shown.push('\n');
            }
            let start = joined.len();
            joined.push_str(leaf);
            let found = per_leaf.get(i).map_or(&[][..], Vec::as_slice);
            match mask_credentials(leaf, found).map_err(|_| Cause::Uninspectable)? {
                Some(masked) => shown.push_str(&masked),
                None => shown.push_str(leaf),
            }
            offsets.push((start, joined.len()));
        }
        let spans = engine.find(&shown).map_err(|_| Cause::ProfileUnavailable)?;
        if spans.len() > self.limits.max_findings() {
            return Err(Cause::TooLarge);
        }
        for span in spans {
            file_entity(span, &joined, &offsets, per_leaf)?;
        }
        Ok(())
    }

    /// Walks `content` a second time, in the order of the first, and gives
    /// `per_text` each piece of text with what was found in it; the text it
    /// returns replaces the piece. The walk is refused if it does not meet
    /// the same texts as the first, or if `per_text` cannot trust a span.
    fn rewrite(
        &self,
        content: &Value,
        leaves: &[String],
        per_leaf: &[Vec<Found>],
        mut per_text: impl FnMut(&str, &[Found]) -> Result<Option<String>, InvalidSpan>,
    ) -> Result<Value, Cause> {
        let mut index = 0usize;
        let mut broken = false;
        let rewritten = transform(content, &self.limits, &mut |_, _, text| {
            let i = index;
            index = index.saturating_add(1);
            let (Some(leaf), Some(found)) = (leaves.get(i), per_leaf.get(i)) else {
                broken = true;
                return None;
            };
            if leaf != text {
                broken = true;
                return None;
            }
            per_text(text, found).unwrap_or_else(|InvalidSpan| {
                broken = true;
                None
            })
        })
        .map_err(|_| Cause::TooLarge)?;
        if broken || index != leaves.len() {
            return Err(Cause::Uninspectable);
        }
        Ok(rewritten)
    }

    /// Cuts, then checks that nothing of the cut classes is left.
    fn cut(
        &self,
        call: &Call<'_>,
        decision: Decision,
        leaves: &[String],
        per_leaf: &[Vec<Found>],
        report: &mut Report,
    ) -> Result<Value, Cause> {
        let personal = decision.personal() == Some(PersonalAction::Redact);
        let secret = decision.secret() == Some(SecretAction::Cut);

        let mut kinds: Vec<Kind> = Vec::new();
        let cut = self.rewrite(call.content, leaves, per_leaf, |text, found| {
            let done = cut_text(text, found, personal, secret)?;
            if done.kinds.is_empty() {
                return Ok(None);
            }
            kinds.extend(done.kinds);
            Ok(Some(done.text))
        })?;
        for kind in kinds {
            let slot = report.cut.entry(kind).or_insert(0);
            *slot = slot.saturating_add(1);
        }

        let boundary = Boundary::of(call.destination);
        let (personal_guard, secret_guard) =
            classes_that_must_not_remain(call.direction, &boundary, &call.route.setting);
        self.check_cut(call.clock, &cut, personal_guard, secret_guard)?;
        Ok(cut)
    }

    /// The check after a cut: nothing of the cut classes may be left, as the
    /// scanners read the content and as the locator reads it.
    ///
    /// The scanners go first because they have rules the locator does not.
    /// The locator goes second, on the cut content, because it has rules the
    /// scanners do not (a random value assigned to a name that ends in
    /// `secret`, for one) and because it catches a value that the cut left or
    /// joined together. A cut that works never gives either of them anything
    /// to find, so the tests of this function hand it cuts that failed.
    fn check_cut(
        &self,
        clock: &dyn Clock,
        cut: &Value,
        personal: bool,
        secret: bool,
    ) -> Result<(), Cause> {
        let seen = self.scan(clock, cut)?;
        if (personal && seen.personal) || (secret && seen.secret) {
            return Err(Cause::ResidueAfterCut);
        }
        let mut after: Vec<(Option<String>, String)> = Vec::new();
        transform(cut, &self.limits, &mut |_, name, text| {
            after.push((name.map(str::to_owned), text.to_owned()));
            None
        })
        .map_err(|_| Cause::TooLarge)?;
        let left = after
            .iter()
            .flat_map(|(name, text)| locate_member(name.as_deref(), text))
            .any(|found| match found.kind.class() {
                Class::Personal => personal,
                Class::Secret => secret,
            });
        if left {
            return Err(Cause::ResidueAfterCut);
        }
        Ok(())
    }
}

/// The classes that must not be in content after it was cut, whether or not
/// they were found before: `(personal data, credentials)`.
///
/// A cut can leave a value of the other class where it was not seen before:
/// text glued to the value that was cut (`jane@example.org` in front of a
/// private key) can read as a value once what was glued to it is gone. So the
/// check after a cut does not ask only for the classes that were found. A
/// credential never leaves. Personal data does not leave where it would have
/// been cut or blocked at this destination, which is what the setting says
/// when personal data is present.
fn classes_that_must_not_remain(
    direction: Direction,
    boundary: &Boundary,
    setting: &Setting,
) -> (bool, bool) {
    let at_most = decide(
        direction,
        boundary,
        setting,
        Presence {
            personal: true,
            secret: true,
        },
    );
    let personal = matches!(
        at_most.personal(),
        Some(PersonalAction::Redact | PersonalAction::Block)
    );
    (personal, true)
}

/// Files one span of the engine's answer under the leaves it covers.
fn file_entity(
    span: EntitySpan,
    joined: &str,
    offsets: &[(usize, usize)],
    per_leaf: &mut [Vec<Found>],
) -> Result<(), Cause> {
    if span.start >= span.end
        || span.end > joined.len()
        || !joined.is_char_boundary(span.start)
        || !joined.is_char_boundary(span.end)
    {
        return Err(Cause::ProfileUnavailable);
    }
    let first = offsets.partition_point(|&(_, end)| end <= span.start);
    for (index, &(leaf_start, leaf_end)) in offsets.iter().enumerate().skip(first) {
        if leaf_start >= span.end {
            break;
        }
        let from = span.start.max(leaf_start);
        let to = span.end.min(leaf_end);
        if from < to
            && let Some(found) = per_leaf.get_mut(index)
        {
            found.push(Found {
                kind: Kind::NamedEntity,
                start: from.saturating_sub(leaf_start),
                end: to.saturating_sub(leaf_start),
            });
        }
    }
    Ok(())
}

/// Whether the named-entity engine may be asked about a message. It may not
/// be asked about a request that holds a credential: such a request is
/// refused whatever else is in it ([`decide`] gives `Block` for every
/// destination), and the engine runs wherever the deployment put it, which
/// can be another service.
const fn engine_may_be_asked(direction: Direction, credential: bool) -> bool {
    match direction {
        Direction::Request => !credential,
        Direction::Response => true,
    }
}

fn count(per_leaf: &[Vec<Found>]) -> usize {
    per_leaf
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add)
}

fn has_class(per_leaf: &[Vec<Found>], class: Class) -> bool {
    per_leaf
        .iter()
        .flatten()
        .any(|found| found.kind.class() == class)
}

fn page_for(call: &Call<'_>, presence: Presence) -> Option<OwnerPage> {
    let (backend, kind) = call.answer?;
    presence.secret.then(|| OwnerPage {
        backend: backend.name.clone(),
        owner: backend.owner.clone(),
        kind,
    })
}

/// The reason a caller is given for a refusal.
fn reason_for(direction: Direction, cause: Cause) -> Reason {
    match direction {
        // The call has run: whatever the cause, the answer is not passed on,
        // and the receipt says what the backend did.
        Direction::Response => Reason::ResponseWithheld,
        Direction::Request => match cause {
            Cause::TooLarge => Reason::TooLarge,
            Cause::ProfileUnavailable => Reason::DependencyUnavailable,
            Cause::Credential
            | Cause::PersonalData
            | Cause::Uninspectable
            | Cause::ResidueAfterCut => Reason::InspectionBlocked,
        },
    }
}

/// What a refusal knows about the message it refuses.
#[derive(Debug, Clone, Copy)]
enum Known {
    /// Nothing: the message was refused before anything was read in it.
    Nothing,
    /// What had been found when it was refused, before anything was decided.
    Found(Presence),
    /// What was found, and what was decided about it.
    Decided(Decision, Presence),
}

/// What was found, as far as the decision is concerned: by the locator and
/// the engine, and by the scanners.
fn presence_of(per_leaf: &[Vec<Found>], seen: Seen) -> Presence {
    Presence {
        personal: seen.personal || has_class(per_leaf, Class::Personal),
        secret: seen.secret || has_class(per_leaf, Class::Secret),
    }
}

/// How many values of each kind were found.
fn tally(per_leaf: &[Vec<Found>]) -> BTreeMap<Kind, u32> {
    let mut found: BTreeMap<Kind, u32> = BTreeMap::new();
    for f in per_leaf.iter().flatten() {
        let slot = found.entry(f.kind).or_insert(0);
        *slot = slot.saturating_add(1);
    }
    found
}

/// A refusal. Its taint and label are those of what had been found when the
/// message was refused: a message refused because the engine was down, say,
/// still held the card that the locator had found, and a tree that read it
/// held the card (`DAT-014`). A message refused before anything was read in
/// it raises nothing.
fn refuse(call: &Call<'_>, cause: Cause, known: Known, report: Report) -> Outcome {
    let (decision, presence) = match known {
        Known::Nothing => (None, None),
        Known::Found(presence) => (None, Some(presence)),
        Known::Decided(decision, presence) => (Some(decision), Some(presence)),
    };
    let (taint, data_classes) = match (decision, presence) {
        (Some(decision), _) => (decision.taint(), decision.data_classes()),
        (None, Some(presence)) => (presence.taint(), presence.data_classes()),
        (None, None) => (TaintFlags::CLEAN, Vec::new()),
    };
    Outcome::Refuse(Refusal {
        reason: reason_for(call.direction, cause),
        cause,
        decision,
        taint,
        data_classes,
        report,
        page: presence.and_then(|p| page_for(call, p)),
    })
}

#[cfg(test)]
mod tests {
    use tatarus_core::{ManualClock, TrustTier, UnixMillis};

    use super::*;
    use crate::destination::Target;
    use crate::locate::locate;
    use crate::setting::Edition;

    fn destination(target: Target, approved: bool, tier: u8) -> Destination {
        Destination {
            target,
            domain_approved: approved,
            tier: TrustTier::new(tier).ok(),
        }
    }

    #[test]
    fn a_credential_never_leaves_and_personal_data_does_not_where_it_is_cut_or_blocked() {
        use crate::setting::{CrossingAction, InternalAction};
        let inside = Boundary::of(&destination(Target::InternalTool, true, 1));
        let across = Boundary::of(&destination(Target::ExternalEgress, true, 1));
        for edition in [Edition::Core, Edition::Enterprise] {
            let setting = Setting::defaults(edition);
            for direction in [Direction::Request, Direction::Response] {
                // Inside, personal data is labelled and stays: it is not asked for.
                assert_eq!(
                    classes_that_must_not_remain(direction, &inside, &setting),
                    (false, true),
                    "{edition:?} {direction:?} inside"
                );
                // Across, it is cut (Core) or blocks (Enterprise).
                assert_eq!(
                    classes_that_must_not_remain(direction, &across, &setting),
                    (true, true),
                    "{edition:?} {direction:?} across"
                );
            }
        }
        // A route that redacts inside, or blocks there, asks for it too.
        for action in [InternalAction::Redact, InternalAction::Block] {
            let setting = Setting::new(action, CrossingAction::Redact);
            assert_eq!(
                classes_that_must_not_remain(Direction::Request, &inside, &setting),
                (true, true),
                "{action:?}"
            );
        }
        // A crossing set to block asks for it as well.
        let blocking = Setting::new(InternalAction::LabelAndTaint, CrossingAction::Block);
        assert_eq!(
            classes_that_must_not_remain(Direction::Request, &across, &blocking),
            (true, true)
        );
    }

    #[test]
    fn a_protector_can_be_built() {
        assert!(Protector::new().is_ok());
    }

    #[test]
    fn the_reason_of_a_refused_answer_is_always_that_it_was_withheld() {
        for cause in [
            Cause::Credential,
            Cause::PersonalData,
            Cause::TooLarge,
            Cause::ProfileUnavailable,
            Cause::Uninspectable,
            Cause::ResidueAfterCut,
        ] {
            assert_eq!(
                reason_for(Direction::Response, cause),
                Reason::ResponseWithheld,
                "{cause:?}"
            );
        }
    }

    #[test]
    fn the_reason_of_a_refused_request_follows_its_cause() {
        assert_eq!(
            reason_for(Direction::Request, Cause::TooLarge),
            Reason::TooLarge
        );
        assert_eq!(
            reason_for(Direction::Request, Cause::ProfileUnavailable),
            Reason::DependencyUnavailable
        );
        for cause in [
            Cause::Credential,
            Cause::PersonalData,
            Cause::Uninspectable,
            Cause::ResidueAfterCut,
        ] {
            assert_eq!(
                reason_for(Direction::Request, cause),
                Reason::InspectionBlocked,
                "{cause:?}"
            );
        }
    }

    #[test]
    fn a_span_of_the_engine_is_filed_under_each_leaf_it_covers() {
        // Leaves "ab", "cde", "f" joined by newlines: "ab\ncde\nf".
        let joined = "ab\ncde\nf";
        let offsets = [(0, 2), (3, 6), (7, 8)];
        let mut per_leaf = vec![Vec::new(), Vec::new(), Vec::new()];
        // From inside the first leaf to inside the second, across a newline.
        file_entity(
            EntitySpan { start: 1, end: 5 },
            joined,
            &offsets,
            &mut per_leaf,
        )
        .unwrap();
        assert_eq!(
            per_leaf[0],
            [Found {
                kind: Kind::NamedEntity,
                start: 1,
                end: 2
            }]
        );
        assert_eq!(
            per_leaf[1],
            [Found {
                kind: Kind::NamedEntity,
                start: 0,
                end: 2
            }]
        );
        assert!(per_leaf[2].is_empty());
    }

    #[test]
    fn a_span_that_covers_only_a_separator_files_nothing() {
        let joined = "ab\ncd";
        let offsets = [(0, 2), (3, 5)];
        let mut per_leaf = vec![Vec::new(), Vec::new()];
        file_entity(
            EntitySpan { start: 2, end: 3 },
            joined,
            &offsets,
            &mut per_leaf,
        )
        .unwrap();
        assert!(per_leaf.iter().all(Vec::is_empty));
    }

    // The check after a cut gets cuts that failed. A cut that works never
    // leaves it anything to find, so the pipeline alone cannot show that the
    // check is there.

    fn clock() -> ManualClock {
        ManualClock::new(UnixMillis::EPOCH)
    }

    /// A value the locator has a rule for and the scanners do not: a random
    /// value assigned to a name that ends in `secret`. Assembled here so that
    /// the source holds no whole value.
    fn value_only_the_locator_knows() -> String {
        ["session_", "secret", " = \"", "q7Zk9vLm", "2xTa", "\""].concat()
    }

    /// A value the scanners have a rule for and the locator does not: an
    /// access key with a word joiner inside, which the scanners read through
    /// and the locator, which reads the text as it is, does not.
    fn value_only_the_scanners_know() -> String {
        ["AK", "\u{2060}", "IA", "IOSFODNN7EXAMPLE"].concat()
    }

    #[test]
    fn the_locator_is_asked_again_after_a_cut() {
        let protector = Protector::new().unwrap();
        let clock = clock();
        let value = Value::String(value_only_the_locator_knows());
        // The test shows nothing unless the scanners are blind to the value.
        assert_eq!(
            protector.scan(&clock, &value),
            Ok(Seen::default()),
            "the scanners have learned this value; use another"
        );
        assert_eq!(
            protector.check_cut(&clock, &value, false, true),
            Err(Cause::ResidueAfterCut)
        );
    }

    #[test]
    fn the_scanners_are_asked_again_after_a_cut() {
        let protector = Protector::new().unwrap();
        let clock = clock();
        let text = value_only_the_scanners_know();
        // The test shows nothing unless the locator is blind to the value.
        assert!(
            locate(&text).is_empty(),
            "the locator has learned this value; use another"
        );
        let value = Value::String(text);
        assert_eq!(
            protector.check_cut(&clock, &value, false, true),
            Err(Cause::ResidueAfterCut)
        );
    }

    #[test]
    fn a_class_that_is_not_being_cut_is_not_a_residue() {
        let protector = Protector::new().unwrap();
        let clock = clock();
        let address = serde_json::json!({ "note": "write to ada@example.com" });
        assert_eq!(
            protector.check_cut(&clock, &address, true, false),
            Err(Cause::ResidueAfterCut)
        );
        assert_eq!(protector.check_cut(&clock, &address, false, true), Ok(()));
        assert_eq!(protector.check_cut(&clock, &address, false, false), Ok(()));
        // Each pass reads the flags in the same way.
        for secret in [
            value_only_the_locator_knows(),
            value_only_the_scanners_know(),
        ] {
            let secret = Value::String(secret);
            assert_eq!(protector.check_cut(&clock, &secret, true, false), Ok(()));
            assert_eq!(
                protector.check_cut(&clock, &secret, false, true),
                Err(Cause::ResidueAfterCut)
            );
        }
    }

    // The cut walks the content a second time and trusts nothing about the
    // first walk: the lists it is given have to match what it reads. They
    // always do when the pipeline made them, so the tests make them differ.

    /// What `cut` is given for an address in a message that leaves for an
    /// external destination in the Core edition, which cuts the address.
    fn cutting_call_parts() -> (Route, Destination, Decision) {
        let route = Route::new(Setting::defaults(Edition::Core));
        let destination = Destination {
            target: Target::ExternalEgress,
            domain_approved: true,
            tier: TrustTier::new(3).ok(),
        };
        let decision = decide(
            Direction::Request,
            &Boundary::of(&destination),
            &route.setting,
            Presence {
                personal: true,
                secret: false,
            },
        );
        assert!(decision.cuts());
        (route, destination, decision)
    }

    #[test]
    fn a_walk_that_does_not_match_the_one_before_it_is_refused() {
        let protector = Protector::new().unwrap();
        let clock = clock();
        let (route, destination, decision) = cutting_call_parts();
        let content = serde_json::json!({ "a": "ada@example.com" });
        let call = Call {
            clock: &clock,
            route: &route,
            direction: Direction::Request,
            destination: &destination,
            content: &content,
            answer: None,
        };
        let cut = |leaves: &[&str], lists: usize| {
            let leaves: Vec<String> = leaves.iter().map(|t| (*t).to_owned()).collect();
            let per_leaf: Vec<Vec<Found>> =
                leaves.iter().take(lists).map(|text| locate(text)).collect();
            let mut report = Report::new(plan_profiles(
                &Boundary::of(&destination),
                NamedEntitySetting::Off,
            ));
            protector.cut(&call, decision, &leaves, &per_leaf, &mut report)
        };

        // The walk reads the key `a` and the value, in that order. With lists
        // that match it the address is cut, which shows the setup works.
        assert_eq!(
            cut(&["a", "ada@example.com"], 2),
            Ok(serde_json::json!({ "a": "[redacted:email]" }))
        );
        // A string that is not the one the first walk read.
        assert_eq!(cut(&["a", "bob@example.com"], 2), Err(Cause::Uninspectable));
        // A string more than the second walk reads.
        assert_eq!(
            cut(&["a", "ada@example.com", "more"], 3),
            Err(Cause::Uninspectable)
        );
        // A string fewer.
        assert_eq!(cut(&["a"], 1), Err(Cause::Uninspectable));
        // A list of findings fewer than the strings.
        assert_eq!(cut(&["a", "ada@example.com"], 1), Err(Cause::Uninspectable));
    }

    #[test]
    fn a_cut_that_left_only_placeholders_passes_the_check() {
        let protector = Protector::new().unwrap();
        let clock = clock();
        let cut = serde_json::json!({
            "note": "write to [redacted:email] about [removed:credential]",
            "[redacted:payment_card]": 1,
        });
        assert_eq!(protector.check_cut(&clock, &cut, true, true), Ok(()));
    }

    #[test]
    fn a_span_that_cannot_be_trusted_is_refused() {
        let joined = "héllo";
        let offsets = [(0, joined.len())];
        for span in [
            EntitySpan { start: 2, end: 3 },
            EntitySpan { start: 0, end: 99 },
            EntitySpan { start: 3, end: 3 },
            EntitySpan { start: 4, end: 1 },
        ] {
            let mut per_leaf = vec![Vec::new()];
            assert_eq!(
                file_entity(span, joined, &offsets, &mut per_leaf),
                Err(Cause::ProfileUnavailable),
                "{span:?}"
            );
            assert!(per_leaf[0].is_empty());
        }
    }
}
