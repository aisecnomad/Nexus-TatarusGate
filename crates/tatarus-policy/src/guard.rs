//! Static analysis of policy conditions: which attributes a restricting rule
//! tests with `has`, and what a condition is guaranteed to evaluate to when
//! those attributes are present or missing, or when nothing is known at all.
//!
//! The analysis reads Cedar's JSON policy form (the same form `bundle` uses
//! for the approval clause) and never the policy text. It is a three-valued
//! constant evaluator: an expression is guaranteed true, guaranteed false or
//! "not decided by anything this analysis understands". The last answer is
//! always the safe one for the caller that asks "is this rule guaranteed to
//! be inert?", because the caller refuses a bundle only on a guarantee. The
//! analysis therefore has no false positives for "guaranteed", and any rule
//! it cannot decide is left to the validator and the evaluator.
//!
//! The evaluator answers for every combination of present and missing
//! attributes at once. An attribute that a rule tests with `has` is either
//! present or missing, which makes 2^n combinations for n tested attributes.
//! Each expression gets two bit sets over those combinations, one for those in
//! which it is guaranteed true and one for those in which it is guaranteed
//! false, so a rule is read once and not once per combination.
//!
//! What it does not do is prove that a condition is true or false in general.
//! `context.hops_left >= 0` is always true for a request this library builds,
//! and `context.mode == "a" || context.mode != "a"` is a tautology, but both
//! are undecided here: deciding them takes the value ranges of the schema and
//! a solver, and a rule that depends on either is not caught. The values that
//! an attribute has when it is present are not known either, so
//! `(has a && a > 5) || context.boundary` is not guaranteed inert: it matches
//! when `boundary` is true, although a request without `a` and without
//! `boundary` is not stopped by it. That rule is the business of the second
//! analysis below, and it is refused there.
//!
//! The second analysis asks another question: can a restricting rule match
//! less when an attribute is left out than when it is there? Whoever composes a
//! call chooses which optional arguments it carries, so a rule that can is a
//! way past itself. This one is structural and needs neither the combinations
//! nor a solver. It reads a condition from the bottom and keeps three facts
//! about it: whether it holds a `has` test at all, whether a true condition
//! stays true when an attribute is left out, and whether a false one stays
//! false. It accepts the forms it can show by cases, which are listed at
//! [`shape`], and treats every other form that holds a `has` test as one it
//! cannot show. The cost is that some rules that are correct are refused, such
//! as `(has a && c) || !(has a)`: they are written as
//! `if has a then c else true`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use tatarus_core::AutonomyLevel;

use crate::schema::PolicySchema;

/// The deepest expression nesting the analysis follows. The parser already
/// bounds expression depth ([`MAX_POLICY_DEPTH`](crate::MAX_POLICY_DEPTH)),
/// so a well-formed policy never reaches this. A policy that does is refused
/// by the caller: a rule the analysis could not finish reading is not one it
/// may accept.
const MAX_EXPRESSION_DEPTH: usize = 512;

/// The most distinct attributes one rule may test with `has`. The analysis
/// covers every combination of present and missing, so the cost grows with
/// two to the power of this number. A rule over the bound is refused: it is
/// not one the analysis could finish reading, and a rule that tests so many
/// attributes can be split.
pub(crate) const MAX_TESTED_PATHS: usize = 10;

/// The number of combinations of present and missing for
/// [`MAX_TESTED_PATHS`] attributes, and the number of 64-bit words that hold
/// one bit for each.
const COMBINATIONS: usize = 1024;
const WORDS: usize = COMBINATIONS / 64;
const _: () = assert!(COMBINATIONS == 1 << MAX_TESTED_PATHS);

/// Why a policy could not be analysed. The caller refuses the bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// An expression is nested deeper than [`MAX_EXPRESSION_DEPTH`].
    TooDeep,
    /// A `has` test whose subject is not a variable or a chain of attribute
    /// reads on one, such as a record or an `if` expression. Whether the
    /// attribute is the one a rule reads cannot be told.
    UntrackedHas,
    /// The condition list or one of its entries does not have the shape
    /// Cedar produces.
    Shape,
    /// The rule tests more than [`MAX_TESTED_PATHS`] distinct attributes with
    /// `has`.
    TooManyTests,
}

/// An attribute path such as `context.input.amount_usd`, from a variable
/// (`principal`, `action`, `resource`, `context`) through attribute names.
type Path = Vec<String>;

/// A set of combinations of present and missing attributes, as a bit for
/// each. Bit `c` stands for the combination numbered `c`: bit `i` of the
/// number `c` says that the `i`-th tested attribute is missing.
///
/// The words are on the heap so that a recursive call of [`truth`], which
/// holds several sets at once, costs a few pointers of call stack and not
/// kilobytes.
#[derive(Clone, PartialEq, Eq)]
struct Mask(Box<[u64; WORDS]>);

impl Mask {
    fn empty() -> Self {
        Self(Box::new([0; WORDS]))
    }

    /// The set of the combinations for which `member` holds.
    fn of(mut member: impl FnMut(usize) -> bool) -> Self {
        let mut mask = Self::empty();
        for combination in 0..COMBINATIONS {
            if !member(combination) {
                continue;
            }
            let bit = u32::try_from(combination % 64)
                .ok()
                .and_then(|position| 1_u64.checked_shl(position));
            if let (Some(word), Some(bit)) = (mask.0.get_mut(combination / 64), bit) {
                *word |= bit;
            }
        }
        mask
    }

    fn zip(&self, other: &Self, combine: impl Fn(u64, u64) -> u64) -> Self {
        let mut mask = Self::empty();
        for (slot, (left, right)) in mask.0.iter_mut().zip(self.0.iter().zip(other.0.iter())) {
            *slot = combine(*left, *right);
        }
        mask
    }

    fn and(&self, other: &Self) -> Self {
        self.zip(other, |left, right| left & right)
    }

    fn or(&self, other: &Self) -> Self {
        self.zip(other, |left, right| left | right)
    }

    /// The members of `self` that are not members of `other`.
    fn without(&self, other: &Self) -> Self {
        self.zip(other, |left, right| left & !right)
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(|word| *word == 0)
    }

    /// Whether the combination is in the set.
    #[cfg(test)]
    fn contains(&self, combination: usize) -> bool {
        u32::try_from(combination % 64)
            .ok()
            .and_then(|position| self.0.get(combination / 64)?.checked_shr(position))
            .is_some_and(|rest| rest % 2 == 1)
    }
}

/// What an expression is guaranteed to be, for each combination: `t` holds
/// the combinations in which it is the boolean true, `f` those in which it is
/// the boolean false. The two never overlap. A combination in neither is one
/// in which the analysis does not know.
///
/// "Guaranteed" means: whenever evaluation gives a value and not an error,
/// the value is that boolean. An error is never reported as a value, and an
/// unknown never hides one: the evaluator treats an error as a deny.
#[derive(Clone)]
struct Tri {
    t: Mask,
    f: Mask,
}

impl Tri {
    fn unknown() -> Self {
        Self {
            t: Mask::empty(),
            f: Mask::empty(),
        }
    }

    fn constant(value: bool, all: &Mask) -> Self {
        if value {
            Self {
                t: all.clone(),
                f: Mask::empty(),
            }
        } else {
            Self {
                t: Mask::empty(),
                f: all.clone(),
            }
        }
    }

    fn not(self) -> Self {
        Self {
            t: self.f,
            f: self.t,
        }
    }
}

/// The combinations the analysis ranges over, and what each says about every
/// tested path.
struct Space {
    /// Every combination there is.
    all: Mask,
    /// For each tested path, the combinations in which it is missing: those in
    /// which it or a tested prefix of it is.
    missing: BTreeMap<Path, Mask>,
}

impl Space {
    /// No attribute is known, and a single combination stands for the one
    /// situation. A `has` test is undecided.
    fn nothing() -> Self {
        Self {
            all: Mask::of(|combination| combination == 0),
            missing: BTreeMap::new(),
        }
    }

    /// Every combination of present and missing for the tested paths. The
    /// caller has checked that there are at most [`MAX_TESTED_PATHS`].
    fn of_paths(tested: &BTreeSet<Path>) -> Self {
        let paths: Vec<&Path> = tested.iter().collect();
        let count = u32::try_from(paths.len()).unwrap_or(u32::MAX);
        let combinations = 1_usize.checked_shl(count).unwrap_or(COMBINATIONS);
        let all = Mask::of(|combination| combination < combinations);
        // The combinations in which the `index`-th path is itself missing.
        let own = |index: usize| {
            Mask::of(|combination| {
                u32::try_from(index)
                    .ok()
                    .and_then(|position| combination.checked_shr(position))
                    .is_some_and(|rest| rest % 2 == 1)
            })
            .and(&all)
        };
        let mut missing = BTreeMap::new();
        for path in &paths {
            let mut mask = Mask::empty();
            for (index, prefix) in paths.iter().enumerate() {
                if path.starts_with(prefix.as_slice()) {
                    mask = mask.or(&own(index));
                }
            }
            missing.insert((*path).clone(), mask);
        }
        Self { all, missing }
    }
}

/// The `when` and `unless` bodies of a policy, in the order written.
pub(crate) struct Conditions<'a> {
    when: Vec<&'a Value>,
    unless: Vec<&'a Value>,
}

impl<'a> Conditions<'a> {
    /// Reads the conditions of a policy in Cedar's JSON policy form.
    pub(crate) fn of(policy_json: &'a Value) -> Result<Self, Fault> {
        let list = policy_json
            .get("conditions")
            .and_then(Value::as_array)
            .ok_or(Fault::Shape)?;
        let mut conditions = Self {
            when: Vec::new(),
            unless: Vec::new(),
        };
        for condition in list {
            let body = condition.get("body").ok_or(Fault::Shape)?;
            match condition.get("kind").and_then(Value::as_str) {
                Some("when") => conditions.when.push(body),
                Some("unless") => conditions.unless.push(body),
                Some(_) | None => return Err(Fault::Shape),
            }
        }
        Ok(conditions)
    }

    /// The paths that a `has` test names anywhere in the conditions. An
    /// extended test `x has a.b.c` names `x.a`, `x.a.b` and `x.a.b.c`,
    /// because it is false when any of them is missing.
    pub(crate) fn tested_paths(&self) -> Result<BTreeSet<Path>, Fault> {
        let mut paths = BTreeSet::new();
        // The stack is explicit so that nesting depth costs heap and not call
        // stack. It visits every JSON value, so an operator this code has
        // never seen is still searched.
        let mut pending: Vec<&Value> = self.when.iter().chain(&self.unless).copied().collect();
        while let Some(value) = pending.pop() {
            match value {
                Value::Object(members) => {
                    if members.len() == 1
                        && let Some(node) = members.get("has").and_then(Value::as_object)
                        && node.contains_key("left")
                        && node.contains_key("attr")
                    {
                        let subject = node
                            .get("left")
                            .and_then(path_of)
                            .ok_or(Fault::UntrackedHas)?;
                        match node.get("attr") {
                            Some(Value::String(name)) => {
                                let mut path = subject;
                                path.push(name.clone());
                                paths.insert(path);
                            }
                            Some(Value::Array(names)) => {
                                let mut path = subject;
                                for name in names {
                                    path.push(name.as_str().ok_or(Fault::Shape)?.to_owned());
                                    paths.insert(path.clone());
                                }
                            }
                            Some(_) | None => return Err(Fault::Shape),
                        }
                    }
                    pending.extend(members.values());
                }
                Value::Array(items) => pending.extend(items.iter()),
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }
        Ok(paths)
    }

    /// The values that the conditions use whole although a request may leave
    /// out an attribute inside them: a record that the schema declares with an
    /// optional attribute, or a record or a set that holds such a record at any
    /// depth. Each is returned as its path from a variable, such as
    /// `context.input.from`.
    ///
    /// Cedar compares records by their attributes, so `a == b`, `a != b` and
    /// the set tests `contains`, `containsAll` and `containsAny` read which
    /// optional attributes of their operands are there, and no `has` test
    /// says so. A forbid `when { context.input.from == context.input.to }`
    /// stops matching when a request leaves out an optional attribute of one
    /// of the two, and a permit `when { context.input.from != context.input.to
    /// }` starts to. The two analyses of missing values do not see that: both
    /// follow `has` tests.
    ///
    /// A value is used whole wherever it stands, except as the subject of an
    /// attribute read or a `has` test, which read one attribute and not the
    /// value, and as the subject of `isEmpty`, which reads no attribute at
    /// all. The walk does not interpret any other operator, so one that this
    /// code has never seen counts as a use. A variable is never reported:
    /// `principal` and `resource` are entities, which are equal when their
    /// identifiers are, and `context` as a whole value is refused by the
    /// loader for every policy.
    pub(crate) fn whole_values_with_an_optional_attribute(
        &self,
        schema: &PolicySchema,
        tools_list: bool,
    ) -> BTreeSet<Path> {
        let mut found = BTreeSet::new();
        // The stack is explicit so that nesting depth costs heap and not call
        // stack. The flag says that the value is the subject of a node that
        // does not read it whole.
        let mut pending: Vec<(&Value, bool)> = self
            .when
            .iter()
            .chain(&self.unless)
            .map(|body| (*body, false))
            .collect();
        while let Some((value, is_subject)) = pending.pop() {
            match value {
                Value::Object(members) => {
                    if let Some(path) = path_of(value) {
                        // The prefixes of a path are subjects of its own
                        // attribute reads, so only the whole path is a use.
                        if !is_subject
                            && path.len() > 1
                            && if tools_list {
                                schema.holds_an_optional_attribute_on_list(&path)
                            } else {
                                schema.holds_an_optional_attribute(&path)
                            }
                        {
                            found.insert(path);
                        }
                        continue;
                    }
                    for (operator, operand) in members {
                        let subject = match operator.as_str() {
                            "." | "has" => "left",
                            "isEmpty" => "arg",
                            _ => {
                                pending.push((operand, false));
                                continue;
                            }
                        };
                        match operand {
                            Value::Object(fields) => pending.extend(
                                fields
                                    .iter()
                                    .map(|(field, inner)| (inner, field == subject)),
                            ),
                            Value::Array(_)
                            | Value::Null
                            | Value::Bool(_)
                            | Value::Number(_)
                            | Value::String(_) => pending.push((operand, false)),
                        }
                    }
                }
                Value::Array(items) => pending.extend(items.iter().map(|item| (item, false))),
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }
        found
    }

    /// Whether the conditions are such that the rule cannot match for some
    /// request that leaves out one or more of the attributes the rule tests
    /// with `has`, whatever the other facts of the request are.
    ///
    /// A rule matches when every `when` body is true and every `unless` body
    /// is false. It is inert in a situation when some `when` body is false,
    /// or some `unless` body is true, whatever the other values of the
    /// request are. An evaluation error is not inert: the evaluator denies on
    /// it.
    ///
    /// The situations are all the ways in which the tested attributes can be
    /// present or missing, except the one in which none is missing. The
    /// check must range over all of them and not only over the one in which
    /// everything is missing: `(has a && a > 5) || !(has b)` matches when
    /// both are missing, and it does not match a request that leaves out `a`
    /// and has `b`.
    pub(crate) fn inert_when_tested_attributes_are_missing(&self) -> Result<bool, Fault> {
        let tested = self.tested_paths()?;
        if tested.is_empty() {
            return Ok(false);
        }
        if tested.len() > MAX_TESTED_PATHS {
            return Err(Fault::TooManyTests);
        }
        let space = Space::of_paths(&tested);
        let mut inert = Mask::empty();
        for body in &self.when {
            inert = inert.or(&truth(body, &space, None, 0)?.f);
        }
        for body in &self.unless {
            inert = inert.or(&truth(body, &space, None, 0)?.t);
        }
        // Combination 0 is the one in which nothing is missing. What the rule
        // does then is not a question about missing values.
        let nothing_missing = Mask::of(|combination| combination == 0);
        Ok(!inert.without(&nothing_missing).is_empty())
    }

    /// Whether the rule can fail to match a request that leaves out an
    /// attribute it tests with `has`, although the same request with the
    /// attribute would match.
    ///
    /// This looks at the shape of the rule and not at what it means. A `when`
    /// body passes if leaving an attribute out can never turn it from true to
    /// false, and an `unless` body if leaving one out can never turn it from
    /// false to true. [`shape`] lists the forms that give that guarantee: a
    /// `has` test counts only as the condition of an `if` whose `else` is the
    /// literal `true` (`false` in an `unless` body), and everything else a
    /// body is made of is a condition with no `has` test in it, or `&&`, `||`
    /// or `!` over such parts. That holds whatever the other facts of the
    /// request are, which the check of
    /// [`inert_when_tested_attributes_are_missing`](Self::inert_when_tested_attributes_are_missing)
    /// cannot say: it refuses only a rule that is certainly inert, and
    /// `(has a && a > 5) || context.boundary` is not.
    ///
    /// The cost is that a correct rule outside those forms is refused too,
    /// for example `(has a && a > 5) || !(has a)`. Telling that it is correct
    /// takes a solver, and the one form the specification prescribes passes.
    pub(crate) fn can_match_less_when_an_attribute_is_missing(&self) -> Result<bool, Fault> {
        // Every body is read, so that a body the analysis cannot finish is a
        // fault whatever the bodies before it were.
        let mut closed = true;
        for body in &self.when {
            closed &= shape(body, 0)?.stays_true;
        }
        for body in &self.unless {
            closed &= shape(body, 0)?.stays_false;
        }
        Ok(!closed)
    }

    /// Whether a permit's `unless` clauses can lose their restriction when
    /// an attribute tested with `has` is missing, widening the permit to
    /// requests the clause was meant to hold back.
    ///
    /// Each `unless` body must keep its truth when an attribute is left out:
    /// a `has` test is accepted only as the condition of an `if` whose `else`
    /// is `true`, the same form the `when` clause of a restricting rule needs.
    /// Any other form that holds a `has` test is not shown to be safe.
    pub(crate) fn permit_unless_can_be_bypassed(&self) -> Result<bool, Fault> {
        for body in &self.unless {
            if !shape(body, 0)?.stays_true {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a request can slip past the rule by leaving an attribute out:
    /// the rule is certainly inert for some set of missing attributes, or it
    /// is not written in a form that rules the possibility out.
    pub(crate) fn fails_open_on_a_missing_value(&self) -> Result<bool, Fault> {
        Ok(self.inert_when_tested_attributes_are_missing()?
            || self.can_match_less_when_an_attribute_is_missing()?)
    }

    /// Whether the conditions hold for every request, as far as constant
    /// folding and schema invariants can tell: every `when` body is guaranteed
    /// true (including schema-guaranteed `principal is Agent`, `resource is
    /// Tool`, full `action in [...]`, and reflexive variable equality) and
    /// every `unless` body is guaranteed false. A policy without conditions
    /// qualifies.
    ///
    /// The publish-time check uses [`Self::team_permit_conditions_restrict`],
    /// which fails closed on shapes this folder does not classify. This
    /// method remains for the guard's own tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn always_hold(&self, schema: Option<&PolicySchema>) -> Result<bool, Fault> {
        let space = Space::nothing();
        for body in &self.when {
            if truth(body, &space, schema, 0)?.t != space.all {
                return Ok(false);
            }
        }
        for body in &self.unless {
            if truth(body, &space, schema, 0)?.f != space.all {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether a team permit's conditions narrow it, failing closed.
    ///
    /// A `when` body counts only when this crate can show it does not hold for
    /// every request: a comparison, membership, boolean attribute or method
    /// call on the request that is not a folded tautology, or a boolean
    /// combination of those. Anything else — including a shape the analysis
    /// does not recognise — does not count. An `unless` body counts on the
    /// same terms, and only when the permit also has a `when` (an `unless`
    /// alone has never scoped a permit).
    pub(crate) fn team_permit_conditions_restrict(
        &self,
        schema: Option<&PolicySchema>,
    ) -> Result<bool, Fault> {
        let mut restricts = false;
        for body in &self.when {
            if clause_restricts(body, schema, 0, Clause::When)? {
                restricts = true;
            }
        }
        if !self.when.is_empty() {
            for body in &self.unless {
                if clause_restricts(body, schema, 0, Clause::Unless)? {
                    restricts = true;
                }
            }
        }
        Ok(restricts)
    }
}

/// Which clause a condition sits in. The two clauses narrow a permit in
/// opposite directions: a `when` that is always true does not, and an
/// `unless` that is always false does not.
#[derive(Clone, Copy)]
enum Clause {
    When,
    Unless,
}

impl Clause {
    /// Negation swaps which constant value is vacuous: a `when { !e }` is
    /// vacuous iff `e` is always false, which is the same polarity as
    /// `unless { e }`.
    const fn flip(self) -> Self {
        match self {
            Self::When => Self::Unless,
            Self::Unless => Self::When,
        }
    }
}

/// Whether `expression` narrows a permit in `clause`.
///
/// A shape this analysis cannot classify does not, so an unmodelled
/// always-true `when` cannot scope a permit.
fn clause_restricts(
    expression: &Value,
    schema: Option<&PolicySchema>,
    depth: usize,
    clause: Clause,
) -> Result<bool, Fault> {
    let mut assumptions = Vec::new();
    clause_restricts_with_assumptions(expression, schema, depth, clause, &mut assumptions)
}

fn clause_restricts_with_assumptions<'a>(
    expression: &'a Value,
    schema: Option<&PolicySchema>,
    depth: usize,
    clause: Clause,
    assumptions: &mut Vec<(&'a Value, bool)>,
) -> Result<bool, Fault> {
    if depth > MAX_EXPRESSION_DEPTH {
        return Err(Fault::TooDeep);
    }
    let space = Space::nothing();
    let tri = truth_with_assumptions(expression, &space, schema, depth, assumptions)?;
    match clause {
        // A `when` that holds for every request adds nothing. One that never
        // holds permits nothing.
        Clause::When if tri.t == space.all => return Ok(false),
        Clause::When if tri.f == space.all => return Ok(true),
        // An `unless` that is false for every request adds nothing. One that
        // holds for every request permits nothing.
        Clause::Unless if tri.f == space.all => return Ok(false),
        Clause::Unless if tri.t == space.all => return Ok(true),
        Clause::When | Clause::Unless => {}
    }
    let Some(node) = expression.as_object() else {
        return Ok(false);
    };
    let (Some((operator, body)), 1) = (node.iter().next(), node.len()) else {
        return Ok(false);
    };
    let below = depth.saturating_add(1);
    Ok(match operator.as_str() {
        "!" => match body.get("arg") {
            Some(inner) => {
                clause_restricts_with_assumptions(inner, schema, below, clause.flip(), assumptions)?
            }
            None => false,
        },
        "&&" | "||" => {
            let left = match body.get("left") {
                Some(inner) => {
                    clause_restricts_with_assumptions(inner, schema, below, clause, assumptions)?
                }
                None => false,
            };
            let right = match body.get("right") {
                Some(inner) => {
                    clause_restricts_with_assumptions(inner, schema, below, clause, assumptions)?
                }
                None => false,
            };
            // A disjunction scopes a `when` only when both sides can refuse:
            // one unclassified side can be always true. A conjunction scopes
            // an `unless` only when both sides can hold, for the same reason.
            match (operator.as_str(), clause) {
                ("&&", Clause::When) | ("||", Clause::Unless) => left || right,
                ("||", Clause::When) | ("&&", Clause::Unless) => left && right,
                _ => false,
            }
        }
        "if-then-else" => {
            let cond_expr = body.get("if").unwrap_or(&Value::Null);
            let condition = truth_with_assumptions(cond_expr, &space, schema, below, assumptions)?;
            let then_branch = match body.get("then") {
                Some(t) => {
                    assumptions.push((cond_expr, true));
                    let res =
                        clause_restricts_with_assumptions(t, schema, below, clause, assumptions);
                    assumptions.pop();
                    res?
                }
                None => false,
            };
            let else_branch = match body.get("else") {
                Some(e) => {
                    assumptions.push((cond_expr, false));
                    let res =
                        clause_restricts_with_assumptions(e, schema, below, clause, assumptions);
                    assumptions.pop();
                    res?
                }
                None => false,
            };
            if condition.t == space.all {
                then_branch
            } else if condition.f == space.all {
                else_branch
            } else {
                then_branch && else_branch
            }
        }
        "==" | "!=" | "<" | "<=" | ">" | ">=" => comparison_can_fail(body),
        "in" => in_restricts(body, schema),
        "has" => true,
        "like" => like_restricts(body),
        "contains" | "containsAny" | "containsAll" => method_call_can_fail(operator.as_str(), body),
        // A boolean attribute of the request (`context.boundary`,
        // `resource.agentic`) can be false. A non-boolean use is a type error
        // at validation, which also refuses the bundle.
        "." => path_of(expression).is_some(),
        _ => false,
    })
}

/// A comparison can fail only when both sides are classified (request values
/// or literal constants), at least one side is a request value, and the two
/// sides are not identical. Rejecting unclassified compound expressions (e.g.,
/// `context.hops_left + 0 == context.hops_left` or conditional branches)
/// prevents arithmetic/conditional tautologies from passing as scoping guards.
fn comparison_can_fail(body: &Value) -> bool {
    let (Some(left), Some(right)) = (body.get("left"), body.get("right")) else {
        return false;
    };
    if left == right {
        return false;
    }
    let left_req = request_value(left);
    let right_req = request_value(right);
    if !left_req && !right_req {
        return false;
    }
    (left_req || is_classified_constant(left, 0)) && (right_req || is_classified_constant(right, 0))
}

fn is_classified_constant(expr: &Value, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    if scalar(Some(expr)).is_some() || entity_uid_literal(expr).is_some() {
        return true;
    }
    let Some(obj) = expr.as_object().filter(|o| o.len() == 1) else {
        return false;
    };
    let Some((op, body)) = obj.iter().next() else {
        return false;
    };
    match op.as_str() {
        "decimal" => extract_valid_decimal_arg(body).is_some(),
        "ip" => match body {
            Value::Array(items) if items.len() == 1 => {
                scalar(items.first()).and_then(Value::as_str).is_some()
            }
            Value::Object(map) => map
                .get("args")
                .and_then(Value::as_array)
                .is_some_and(|args| {
                    args.len() == 1 && scalar(args.first()).and_then(Value::as_str).is_some()
                }),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => false,
        },
        "Set" => body.as_array().is_some_and(|items| {
            items
                .iter()
                .all(|item| is_classified_constant(item, depth.saturating_add(1)))
        }),
        _ => false,
    }
}

fn request_value(expression: &Value) -> bool {
    path_of(expression).is_some() || scope_var(Some(expression)).is_some()
}

fn in_restricts(body: &Value, schema: Option<&PolicySchema>) -> bool {
    let left = body.get("left");
    let Some(right) = body.get("right") else {
        return false;
    };
    if scope_var(left) == Some("action") {
        return match schema {
            Some(schema) => !covers_all_schema_actions(right, schema),
            None => false,
        };
    }
    if let Some(variable) = scope_var(left) {
        return scope_var(Some(right)) != Some(variable);
    }
    request_value(left.unwrap_or(&Value::Null))
}

fn like_restricts(body: &Value) -> bool {
    match body.get("pattern") {
        Some(pattern) if !is_all_star_like_pattern(pattern) => {
            body.get("left").is_some_and(request_value)
        }
        Some(_) | None => false,
    }
}

fn method_call_can_fail(operator: &str, body: &Value) -> bool {
    let Some(left) = body.get("left") else {
        return false;
    };
    if !request_value(left) {
        return false;
    }
    // `containsAll([])` and reflexive `s.containsAll(s)` hold for every set.
    match body.get("right") {
        Some(right)
            if operator == "containsAll" && (is_empty_set_literal(right) || right == left) =>
        {
            false
        }
        Some(right) if is_empty_set_literal(right) => false,
        Some(_) => true,
        None => false,
    }
}

/// The path of an expression made of a variable and attribute reads on it.
fn path_of(expression: &Value) -> Option<Path> {
    let mut names = Vec::new();
    let mut current = expression;
    loop {
        let node = current.as_object()?;
        if node.len() != 1 {
            return None;
        }
        if let Some(Value::String(variable)) = node.get("Var") {
            let mut path = vec![variable.clone()];
            path.extend(names.into_iter().rev());
            return Some(path);
        }
        let read = node.get(".")?.as_object()?;
        names.push(read.get("attr")?.as_str()?.to_owned());
        current = read.get("left")?;
    }
}

/// What an expression is guaranteed to be in each combination of the space.
fn truth(
    expression: &Value,
    space: &Space,
    schema: Option<&PolicySchema>,
    depth: usize,
) -> Result<Tri, Fault> {
    let mut assumptions = Vec::new();
    truth_with_assumptions(expression, space, schema, depth, &mut assumptions)
}

fn truth_with_assumptions<'a>(
    expression: &'a Value,
    space: &Space,
    schema: Option<&PolicySchema>,
    depth: usize,
    assumptions: &mut Vec<(&'a Value, bool)>,
) -> Result<Tri, Fault> {
    if depth > MAX_EXPRESSION_DEPTH {
        return Err(Fault::TooDeep);
    }
    for &(cond, assumed) in assumptions.iter().rev() {
        if expression == cond {
            return Ok(Tri::constant(assumed, &space.all));
        }
        if are_complementary_exprs(expression, cond) {
            return Ok(Tri::constant(!assumed, &space.all));
        }
    }
    let Some(node) = expression.as_object() else {
        return Ok(Tri::unknown());
    };
    let (Some((operator, body)), 1) = (node.iter().next(), node.len()) else {
        return Ok(Tri::unknown());
    };
    let below = depth.saturating_add(1);
    Ok(match operator.as_str() {
        "Value" => match body.as_bool() {
            Some(value) => Tri::constant(value, &space.all),
            None => Tri::unknown(),
        },
        "!" => match body.get("arg") {
            Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?.not(),
            None => Tri::unknown(),
        },
        "&&" => {
            if schema.is_some() && is_and_contradiction(expression, schema) {
                return Ok(Tri::constant(false, &space.all));
            }
            let left = match body.get("left") {
                Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?,
                None => Tri::unknown(),
            };
            let right = match body.get("right") {
                Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?,
                None => Tri::unknown(),
            };
            Tri {
                t: left.t.and(&right.t),
                f: left.f.or(&right.f),
            }
        }
        "||" => {
            if schema.is_some() && is_or_tautology(expression, schema) {
                return Ok(Tri::constant(true, &space.all));
            }
            let left = match body.get("left") {
                Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?,
                None => Tri::unknown(),
            };
            let right = match body.get("right") {
                Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?,
                None => Tri::unknown(),
            };
            Tri {
                t: left.t.or(&right.t),
                f: left.f.and(&right.f),
            }
        }
        "if-then-else" => {
            let condition = match body.get("if") {
                Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?,
                None => Tri::unknown(),
            };
            let (then, otherwise) = if let Some(cond_expr) = body.get("if") {
                let then_val = match body.get("then") {
                    Some(t) => {
                        assumptions.push((cond_expr, true));
                        let res = truth_with_assumptions(t, space, schema, below, assumptions);
                        assumptions.pop();
                        res?
                    }
                    None => Tri::unknown(),
                };
                let else_val = match body.get("else") {
                    Some(e) => {
                        assumptions.push((cond_expr, false));
                        let res = truth_with_assumptions(e, space, schema, below, assumptions);
                        assumptions.pop();
                        res?
                    }
                    None => Tri::unknown(),
                };
                (then_val, else_val)
            } else {
                let then_val = match body.get("then") {
                    Some(inner) => {
                        truth_with_assumptions(inner, space, schema, below, assumptions)?
                    }
                    None => Tri::unknown(),
                };
                let else_val = match body.get("else") {
                    Some(inner) => {
                        truth_with_assumptions(inner, space, schema, below, assumptions)?
                    }
                    None => Tri::unknown(),
                };
                (then_val, else_val)
            };
            // Where the condition is unknown, the result is known only if
            // both branches agree.
            let unknown = space.all.without(&condition.t.or(&condition.f));
            Tri {
                t: condition
                    .t
                    .and(&then.t)
                    .or(&condition.f.and(&otherwise.t))
                    .or(&unknown.and(&then.t).and(&otherwise.t)),
                f: condition
                    .t
                    .and(&then.f)
                    .or(&condition.f.and(&otherwise.f))
                    .or(&unknown.and(&then.f).and(&otherwise.f)),
            }
        }
        // `x has a` is false when `x.a` is missing. It is also false when a
        // prefix of `x.a` is missing: the validator makes a rule guard that
        // first, and an unguarded read is an error and not a value. It is
        // true in every combination in which neither is missing.
        "has" => match (body.get("left").and_then(path_of), body.get("attr")) {
            (Some(subject), Some(attr)) => {
                let mut tested = subject;
                match attr {
                    Value::String(name) => tested.push(name.clone()),
                    Value::Array(names) => {
                        if names.iter().any(|n| !n.is_string()) {
                            return Ok(Tri::unknown());
                        }
                        tested.extend(names.iter().filter_map(Value::as_str).map(str::to_owned));
                    }
                    Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => {
                        return Ok(Tri::unknown());
                    }
                }
                match space.missing.get(&tested) {
                    Some(missing) => Tri {
                        t: space.all.without(missing),
                        f: missing.clone(),
                    },
                    None if schema.is_some_and(|s| {
                        s.is_always_present(&tested) || is_always_present_path(&tested)
                    }) =>
                    {
                        Tri::constant(true, &space.all)
                    }
                    None => Tri::unknown(),
                }
            }
            (Some(_) | None, _) => Tri::unknown(),
        },
        // Under this library's schema, `principal` is always an Agent and
        // `resource` is always a Tool. A bare `is` check in `when`/`unless`
        // therefore holds (or fails) on every request without restricting it.
        "is" => match (
            schema,
            scope_var(body.get("left")),
            body.get("entity_type").and_then(Value::as_str),
            body.get("in"),
        ) {
            (Some(schema), Some("principal"), Some(ty), None) => {
                Tri::constant(ty == schema.agent_type().to_string(), &space.all)
            }
            (Some(schema), Some("resource"), Some(ty), None) => {
                Tri::constant(ty == schema.tool_type().to_string(), &space.all)
            }
            (Some(schema), Some(var @ ("principal" | "resource")), Some(ty), Some(in_rhs))
                if scope_var(Some(in_rhs)) == Some(var) =>
            {
                let expected = if var == "principal" {
                    schema.agent_type().to_string()
                } else {
                    schema.tool_type().to_string()
                };
                Tri::constant(ty == expected, &space.all)
            }
            _ => Tri::unknown(),
        },
        // Under this library's schema, `action` is always one of the two
        // declared actions (`tools/call`, `tools/list`), and `x in x` is
        // reflexive on entity variables (`principal`, `action`, `resource`).
        "in" => match (schema, scope_var(body.get("left")), body.get("right")) {
            (Some(schema), Some("action"), Some(right))
                if covers_all_schema_actions(right, schema) =>
            {
                Tri::constant(true, &space.all)
            }
            (Some(_), Some(left_var), Some(right)) if scope_var(Some(right)) == Some(left_var) => {
                Tri::constant(true, &space.all)
            }
            _ => Tri::unknown(),
        },
        "like" => match (schema, body.get("left"), body.get("pattern")) {
            (Some(_), Some(left), Some(pattern))
                if is_total_pure_expr(left, 0) && is_all_star_like_pattern(pattern) =>
            {
                Tri::constant(true, &space.all)
            }
            _ => Tri::unknown(),
        },
        "containsAll" => match (schema, body.get("left"), body.get("right")) {
            (Some(_), Some(left), Some(right))
                if is_total_pure_expr(left, 0)
                    && (is_empty_set_literal(right) || left == right) =>
            {
                Tri::constant(true, &space.all)
            }
            _ => Tri::unknown(),
        },
        "==" | "!=" => {
            let left = match body.get("left") {
                Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?,
                None => Tri::unknown(),
            };
            let right = match body.get("right") {
                Some(inner) => truth_with_assumptions(inner, space, schema, below, assumptions)?,
                None => Tri::unknown(),
            };
            let mut equal = Tri {
                t: left.t.and(&right.t).or(&left.f.and(&right.f)),
                f: left.t.and(&right.f).or(&left.f.and(&right.t)),
            };
            // Two literals are equal or not in every combination.
            if let (Some(left), Some(right)) = (scalar(body.get("left")), scalar(body.get("right")))
            {
                equal = Tri::constant(left == right, &space.all);
            } else if let (Some(l_node), Some(r_node)) = (body.get("left"), body.get("right"))
                && l_node == r_node
                && ((scope_var(Some(l_node)).is_some())
                    || (schema.is_some() && is_total_pure_expr(l_node, 0)))
            {
                // Reflexive equality on any total, error-free pure expression
                // (`principal == principal`, `principal.namespace == principal.namespace`,
                // `decimal("1.0") == decimal("1.0")`, etc.) holds on every request.
                equal = Tri::constant(true, &space.all);
            } else if schema.is_some()
                && let Some(val) =
                    eval_bounded_int_comparison("==", body.get("left"), body.get("right"))
            {
                equal = Tri::constant(val, &space.all);
            }
            if operator == "==" { equal } else { equal.not() }
        }
        "<" | "<=" | ">" | ">=" => {
            match (
                scalar(body.get("left")).and_then(Value::as_i64),
                scalar(body.get("right")).and_then(Value::as_i64),
            ) {
                (Some(left), Some(right)) => Tri::constant(
                    match operator.as_str() {
                        "<" => left < right,
                        "<=" => left <= right,
                        ">" => left > right,
                        _ => left >= right,
                    },
                    &space.all,
                ),
                _ if schema.is_some() => {
                    match eval_bounded_int_comparison(
                        operator.as_str(),
                        body.get("left"),
                        body.get("right"),
                    ) {
                        Some(val) => Tri::constant(val, &space.all),
                        None => Tri::unknown(),
                    }
                }
                _ => Tri::unknown(),
            }
        }
        _ => Tri::unknown(),
    })
}

/// If `expression` is a Cedar scope variable (`principal`, `action`, `resource`),
/// returns its name.
fn scope_var(expression: Option<&Value>) -> Option<&str> {
    let node = expression?.as_object()?;
    if node.len() != 1 {
        return None;
    }
    match node.get("Var")?.as_str()? {
        name @ ("principal" | "action" | "resource") => Some(name),
        _ => None,
    }
}

/// Whether `path` names a base attribute guaranteed to be present on every
/// request under `tatarus-policy`'s Cedar schema (never raising `AttrDoesNotExist`).
fn is_always_present_path(path: &[String]) -> bool {
    match path {
        [v] => matches!(v.as_str(), "principal" | "action" | "resource" | "context"),
        [root, attr] => match root.as_str() {
            "principal" => matches!(
                attr.as_str(),
                "namespace" | "trust_domain" | "entry" | "trust_tier" | "autonomy_level"
            ),
            "resource" => matches!(
                attr.as_str(),
                "namespace"
                    | "backend"
                    | "audience"
                    | "name"
                    | "classes"
                    | "effect"
                    | "high_impact"
                    | "server_trust_tier"
                    | "agentic"
            ),
            "context" => matches!(
                attr.as_str(),
                "sub"
                    | "sub_is_user"
                    | "scope"
                    | "tree"
                    | "input"
                    | "arg_zones"
                    | "record_in_task_scope"
                    | "task_grant_digest"
                    | "task_grant_clauses"
                    | "task_grant_covered"
                    | "mode"
                    | "boundary"
                    | "high_assurance"
                    | "hops_left"
                    | "key_custody"
                    | "approved_rules"
            ),
            _ => false,
        },
        [root, mid, leaf] => {
            root == "context"
                && mid == "tree"
                && matches!(
                    leaf.as_str(),
                    "untrusted_content" | "sensitive_data" | "assumed"
                )
        }
        _ => false,
    }
}

/// Known inclusive `[min, max]` integer bounds enforced by Rust domain types
/// (`u8` for `hops_left`, `TrustTier` `0..=3`, `AutonomyLevel` `1..=5`).
fn known_int_bounds(path: &[String]) -> Option<(i64, i64)> {
    match path {
        [root, attr] if root == "context" && attr == "hops_left" => Some((0, 255)),
        [root, attr] if root == "principal" && attr == "trust_tier" => Some((0, 3)),
        [root, attr] if root == "resource" && attr == "server_trust_tier" => Some((0, 3)),
        [root, attr] if root == "principal" && attr == "autonomy_level" => Some((
            i64::from(AutonomyLevel::LOWEST.as_number()),
            i64::from(AutonomyLevel::L5.as_number()),
        )),
        _ => None,
    }
}

fn eval_bounded_int_comparison(
    op: &str,
    left: Option<&Value>,
    right: Option<&Value>,
) -> Option<bool> {
    if let (Some(path), Some(lit)) = (
        left.and_then(path_of),
        scalar(right).and_then(Value::as_i64),
    ) && let Some((min_v, max_v)) = known_int_bounds(&path)
    {
        return match op {
            ">=" => {
                if min_v >= lit {
                    Some(true)
                } else if max_v < lit {
                    Some(false)
                } else {
                    None
                }
            }
            ">" => {
                if min_v > lit {
                    Some(true)
                } else if max_v <= lit {
                    Some(false)
                } else {
                    None
                }
            }
            "<=" => {
                if max_v <= lit {
                    Some(true)
                } else if min_v > lit {
                    Some(false)
                } else {
                    None
                }
            }
            "<" => {
                if max_v < lit {
                    Some(true)
                } else if min_v >= lit {
                    Some(false)
                } else {
                    None
                }
            }
            "==" => {
                if lit < min_v || lit > max_v {
                    Some(false)
                } else if min_v == max_v && min_v == lit {
                    Some(true)
                } else {
                    None
                }
            }
            "!=" => {
                if lit < min_v || lit > max_v {
                    Some(true)
                } else if min_v == max_v && min_v == lit {
                    Some(false)
                } else {
                    None
                }
            }
            _ => None,
        };
    }
    if scalar(left).and_then(Value::as_i64).is_some() && right.and_then(path_of).is_some() {
        let flipped = match op {
            "<" => ">",
            "<=" => ">=",
            ">" => "<",
            ">=" => "<=",
            "==" => "==",
            "!=" => "!=",
            _ => return None,
        };
        return eval_bounded_int_comparison(flipped, right, left);
    }
    None
}

/// Checks whether `expr` is deterministic and guaranteed never to raise an
/// evaluation error (reads only always-present schema attributes or literals).
fn is_total_pure_expr(expr: &Value, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    if scalar(Some(expr)).is_some() || entity_uid_literal(expr).is_some() {
        return true;
    }
    if let Some(path) = path_of(expr) {
        return is_always_present_path(&path);
    }
    let Some(obj) = expr.as_object() else {
        return false;
    };
    if obj.len() != 1 {
        return false;
    }
    let Some((op, body)) = obj.iter().next() else {
        return false;
    };
    let next = depth.saturating_add(1);
    match op.as_str() {
        "!" => body.get("arg").is_some_and(|a| is_total_pure_expr(a, next)),
        "&&" | "||" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "in" | "contains" | "containsAll"
        | "containsAny" => {
            body.get("left")
                .is_some_and(|l| is_total_pure_expr(l, next))
                && body
                    .get("right")
                    .is_some_and(|r| is_total_pure_expr(r, next))
        }
        "has" => body
            .get("left")
            .and_then(path_of)
            .is_some_and(|p| is_always_present_path(&p)),
        "is" => body
            .get("left")
            .and_then(path_of)
            .is_some_and(|p| is_always_present_path(&p)),
        "like" => body
            .get("left")
            .is_some_and(|l| is_total_pure_expr(l, next)),
        "Set" => body
            .as_array()
            .is_some_and(|items| items.iter().all(|i| is_total_pure_expr(i, next))),
        "decimal" => extract_valid_decimal_arg(body).is_some(),
        _ => false,
    }
}

fn extract_valid_decimal_arg(body: &Value) -> Option<&str> {
    let s = match body {
        Value::Array(items) if items.len() == 1 => scalar(items.first())?.as_str()?,
        Value::Object(map) => {
            let args = map.get("args")?.as_array()?;
            if args.len() != 1 {
                return None;
            }
            scalar(args.first())?.as_str()?
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return None;
        }
    };
    let rest = s.strip_prefix('-').unwrap_or(s);
    let (whole, frac) = rest.split_once('.')?;
    (!whole.is_empty()
        && whole.chars().all(|c| c.is_ascii_digit())
        && !frac.is_empty()
        && frac.len() <= 4
        && frac.chars().all(|c| c.is_ascii_digit())
        && whole.parse::<i64>().is_ok())
    .then_some(s)
}

fn is_all_star_like_pattern(pattern: &Value) -> bool {
    match pattern {
        Value::String(s) => !s.is_empty() && s.chars().all(|c| c == '*'),
        Value::Array(elems) => {
            !elems.is_empty()
                && elems.iter().all(|el| {
                    el == &Value::String("Wildcard".to_owned())
                        || el
                            .as_object()
                            .is_some_and(|m| m.len() == 1 && m.contains_key("Wildcard"))
                })
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => false,
    }
}

fn is_empty_set_literal(expr: &Value) -> bool {
    let Some(obj) = expr.as_object() else {
        return false;
    };
    if obj.len() != 1 {
        return false;
    }
    obj.get("Set")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
        || obj
            .get("Value")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
}

fn flatten_or<'a>(expr: &'a Value, out: &mut Vec<&'a Value>, depth: usize) {
    if depth <= 64
        && let Some(obj) = expr.as_object()
        && obj.len() == 1
        && let Some(or_body) = obj.get("||").and_then(Value::as_object)
        && let (Some(l), Some(r)) = (or_body.get("left"), or_body.get("right"))
    {
        flatten_or(l, out, depth.saturating_add(1));
        flatten_or(r, out, depth.saturating_add(1));
        return;
    }
    out.push(expr);
}

/// Detects structural boolean tautologies across flattened `||` disjuncts:
/// - `P || !P` for total error-free `P`
/// - `A == B || A != B` for total error-free `A, B`
/// - `A < B || A >= B` and `A <= B || A > B` for total error-free `A, B`
/// - Exhaustive `action == tools/call || action == tools/list` (or mixed `in`)
fn is_or_tautology(expr: &Value, schema: Option<&PolicySchema>) -> bool {
    let mut disjuncts = Vec::new();
    flatten_or(expr, &mut disjuncts, 0);
    if disjuncts.len() < 2 {
        return false;
    }

    // 1. `P || !P`
    for d in &disjuncts {
        if let Some(neg_arg) = d
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.get("!"))
            .and_then(Value::as_object)
            .and_then(|b| b.get("arg"))
            && is_total_pure_expr(neg_arg, 0)
            && disjuncts.contains(&neg_arg)
        {
            return true;
        }
    }

    // 2. `A == B || A != B` and complementary integer inequalities (`<` vs `>=`, `<=` vs `>`).
    let mut eq_pairs: Vec<(&Value, &Value)> = Vec::new();
    let mut neq_pairs: Vec<(&Value, &Value)> = Vec::new();
    let mut lt_pairs: Vec<(&Value, &Value)> = Vec::new();
    let mut ge_pairs: Vec<(&Value, &Value)> = Vec::new();
    for d in &disjuncts {
        let Some(obj) = d.as_object().filter(|o| o.len() == 1) else {
            continue;
        };
        let Some((op, body)) = obj.iter().next() else {
            continue;
        };
        let Some(bmap) = body.as_object() else {
            continue;
        };
        let (Some(l), Some(r)) = (bmap.get("left"), bmap.get("right")) else {
            continue;
        };
        if !is_total_pure_expr(l, 0) || !is_total_pure_expr(r, 0) {
            continue;
        }
        match op.as_str() {
            "==" => eq_pairs.push((l, r)),
            "!=" => neq_pairs.push((l, r)),
            "<" => lt_pairs.push((l, r)),
            ">" => lt_pairs.push((r, l)),
            ">=" => ge_pairs.push((l, r)),
            "<=" => ge_pairs.push((r, l)),
            _ => {}
        }
    }
    for (el, er) in &eq_pairs {
        if neq_pairs
            .iter()
            .any(|(nl, nr)| (nl == el && nr == er) || (nl == er && nr == el))
        {
            return true;
        }
    }
    for (ll, lr) in &lt_pairs {
        if ge_pairs.iter().any(|(gl, gr)| gl == ll && gr == lr) {
            return true;
        }
    }

    // 3. Exhaustive schema action coverage across `action == ...` / `action in [...]`.
    if let Some(schema) = schema {
        let call_type = schema.tools_call().type_name().to_string();
        let call_id = schema.tools_call().id().escaped();
        let list_type = schema.tools_list().type_name().to_string();
        let list_id = schema.tools_list().id().escaped();
        let mut has_call = false;
        let mut has_list = false;
        for d in &disjuncts {
            let Some(obj) = d.as_object().filter(|o| o.len() == 1) else {
                continue;
            };
            if let Some(eq_b) = obj.get("==").and_then(Value::as_object) {
                let uid = if scope_var(eq_b.get("left")) == Some("action") {
                    eq_b.get("right").and_then(entity_uid_literal)
                } else if scope_var(eq_b.get("right")) == Some("action") {
                    eq_b.get("left").and_then(entity_uid_literal)
                } else {
                    None
                };
                if let Some((ty, id)) = uid {
                    if ty == call_type && id == call_id {
                        has_call = true;
                    }
                    if ty == list_type && id == list_id {
                        has_list = true;
                    }
                }
            } else if let Some(in_b) = obj.get("in").and_then(Value::as_object)
                && scope_var(in_b.get("left")) == Some("action")
                && let Some(rhs) = in_b.get("right")
            {
                if let Some((ty, id)) = entity_uid_literal(rhs) {
                    if ty == call_type && id == call_id {
                        has_call = true;
                    }
                    if ty == list_type && id == list_id {
                        has_list = true;
                    }
                } else if let Some(ro) = rhs.as_object()
                    && let Some(items) = ro
                        .get("Set")
                        .and_then(Value::as_array)
                        .or_else(|| ro.get("Value").and_then(Value::as_array))
                {
                    for item in items {
                        if let Some((ty, id)) = entity_uid_literal(item) {
                            if ty == call_type && id == call_id {
                                has_call = true;
                            }
                            if ty == list_type && id == list_id {
                                has_list = true;
                            }
                        }
                    }
                }
            }
        }
        if has_call && has_list {
            return true;
        }
    }

    // 4. Distinct-literal inequality (`X != c1 || X != c2`), boolean
    //    exhaustion (`X == true || X == false`), overlapping integer rays
    //    (`X < 10 || X > 5`), and finite bounded-integer domain exhaustion
    //    (`principal.trust_tier == 0 || ... || principal.trust_tier == 3`).
    disjuncts_cover_domain(&disjuncts)
}

fn flatten_and<'a>(expr: &'a Value, out: &mut Vec<&'a Value>, depth: usize) {
    if depth <= 64
        && let Some(obj) = expr.as_object()
        && obj.len() == 1
        && let Some(and_body) = obj.get("&&").and_then(Value::as_object)
        && let (Some(l), Some(r)) = (and_body.get("left"), and_body.get("right"))
    {
        flatten_and(l, out, depth.saturating_add(1));
        flatten_and(r, out, depth.saturating_add(1));
        return;
    }
    out.push(expr);
}

/// Detects structural boolean contradictions across flattened `&&` conjuncts
/// (the De Morgan dual of [`is_or_tautology`]):
/// - `P && !P` for total error-free `P`
/// - `A == B && A != B` for total error-free `A, B`
/// - `A < B && A >= B`, `A <= B && A > B`, and `A < B && B < A` for total error-free `A, B`
/// - Exhaustive exclusion `action != tools/call && action != tools/list`
/// - Distinct-literal equality (`X == c1 && X == c2`), boolean contradictions,
///   disjoint integer intervals (`X < 5 && X > 10`), and finite-domain exclusions
fn is_and_contradiction(expr: &Value, schema: Option<&PolicySchema>) -> bool {
    let mut conjuncts = Vec::new();
    flatten_and(expr, &mut conjuncts, 0);
    if conjuncts.len() < 2 {
        return false;
    }

    // 1. `P && !P`
    for c in &conjuncts {
        if let Some(neg_arg) = c
            .as_object()
            .filter(|o| o.len() == 1)
            .and_then(|o| o.get("!"))
            .and_then(Value::as_object)
            .and_then(|b| b.get("arg"))
            && is_total_pure_expr(neg_arg, 0)
            && conjuncts.contains(&neg_arg)
        {
            return true;
        }
    }

    // 2. `A == B && A != B` and contradictory inequalities (`<` vs `>=`, `<=` vs `>`, `A < B && B < A`).
    let mut eq_pairs: Vec<(&Value, &Value)> = Vec::new();
    let mut neq_pairs: Vec<(&Value, &Value)> = Vec::new();
    let mut lt_pairs: Vec<(&Value, &Value)> = Vec::new();
    let mut ge_pairs: Vec<(&Value, &Value)> = Vec::new();
    for c in &conjuncts {
        let Some(obj) = c.as_object().filter(|o| o.len() == 1) else {
            continue;
        };
        let Some((op, body)) = obj.iter().next() else {
            continue;
        };
        let Some(bmap) = body.as_object() else {
            continue;
        };
        let (Some(l), Some(r)) = (bmap.get("left"), bmap.get("right")) else {
            continue;
        };
        if !is_total_pure_expr(l, 0) || !is_total_pure_expr(r, 0) {
            continue;
        }
        match op.as_str() {
            "==" => eq_pairs.push((l, r)),
            "!=" => neq_pairs.push((l, r)),
            "<" => lt_pairs.push((l, r)),
            ">" => lt_pairs.push((r, l)),
            ">=" => ge_pairs.push((l, r)),
            "<=" => ge_pairs.push((r, l)),
            _ => {}
        }
    }
    for (el, er) in &eq_pairs {
        if neq_pairs
            .iter()
            .any(|(nl, nr)| (nl == el && nr == er) || (nl == er && nr == el))
        {
            return true;
        }
    }
    for (ll, lr) in &lt_pairs {
        if ge_pairs.iter().any(|(gl, gr)| gl == ll && gr == lr)
            || lt_pairs.iter().any(|(ol, or)| ol == lr && or == ll)
        {
            return true;
        }
    }

    // 3. Exhaustive schema action exclusion (`action != tools/call && action != tools/list`).
    if let Some(schema) = schema {
        let call_type = schema.tools_call().type_name().to_string();
        let call_id = schema.tools_call().id().escaped();
        let list_type = schema.tools_list().type_name().to_string();
        let list_id = schema.tools_list().id().escaped();
        let mut excludes_call = false;
        let mut excludes_list = false;
        for c in &conjuncts {
            let Some(obj) = c.as_object().filter(|o| o.len() == 1) else {
                continue;
            };
            if let Some(neq_b) = obj.get("!=").and_then(Value::as_object) {
                let uid = if scope_var(neq_b.get("left")) == Some("action") {
                    neq_b.get("right").and_then(entity_uid_literal)
                } else if scope_var(neq_b.get("right")) == Some("action") {
                    neq_b.get("left").and_then(entity_uid_literal)
                } else {
                    None
                };
                if let Some((ty, id)) = uid {
                    if ty == call_type && id == call_id {
                        excludes_call = true;
                    }
                    if ty == list_type && id == list_id {
                        excludes_list = true;
                    }
                }
            }
        }
        if excludes_call && excludes_list {
            return true;
        }
    }

    // 4. Distinct-literal equality (`X == c1 && X == c2`), boolean
    //    contradictions, disjoint integer intervals (`X < 5 && X > 10`), and
    //    finite bounded-integer exclusions.
    conjuncts_contradict_domain(&conjuncts)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntCmp {
    Eq(i128),
    Neq(i128),
    Le(i128),
    Ge(i128),
}

impl IntCmp {
    const fn holds(self, value: i128) -> bool {
        match self {
            Self::Eq(c) => value == c,
            Self::Neq(c) => value != c,
            Self::Le(c) => value <= c,
            Self::Ge(c) => value >= c,
        }
    }
}

/// Extracts `(subject_expr, normalized_op, literal_value)` for a comparison
/// between a total pure non-literal expression and a scalar/entity literal.
fn extract_subject_literal_cmp(expr: &Value) -> Option<(&Value, &'static str, &Value)> {
    let obj = expr.as_object().filter(|o| o.len() == 1)?;
    let (op, body) = obj.iter().next()?;
    let bmap = body.as_object()?;
    let (left, right) = (bmap.get("left")?, bmap.get("right")?);
    let left_lit = scalar(Some(left)).is_some() || entity_uid_literal(left).is_some();
    let right_lit = scalar(Some(right)).is_some() || entity_uid_literal(right).is_some();
    if left_lit == right_lit {
        return None;
    }
    let (subject, lit, flipped) = if right_lit {
        (left, right, false)
    } else {
        (right, left, true)
    };
    if !is_total_pure_expr(subject, 0) {
        return None;
    }
    let norm_op = match (op.as_str(), flipped) {
        ("==", _) => "==",
        ("!=", _) => "!=",
        ("<", false) | (">", true) => "<",
        ("<=", false) | (">=", true) => "<=",
        (">", false) | ("<", true) => ">",
        (">=", false) | ("<=", true) => ">=",
        _ => return None,
    };
    Some((subject, norm_op, lit))
}

fn to_int_cmp(op: &str, lit: &Value) -> Option<IntCmp> {
    let c = i128::from(scalar(Some(lit))?.as_i64()?);
    match op {
        "==" => Some(IntCmp::Eq(c)),
        "!=" => Some(IntCmp::Neq(c)),
        "<" => Some(IntCmp::Le(c.saturating_sub(1))),
        "<=" => Some(IntCmp::Le(c)),
        ">" => Some(IntCmp::Ge(c.saturating_add(1))),
        ">=" => Some(IntCmp::Ge(c)),
        _ => None,
    }
}

/// Checks whether a set of `||` disjuncts covers every possible value of some
/// total pure subject expression (distinct `!=` literals, boolean exhaustion,
/// overlapping integer rays, or full coverage of a finite bounded domain).
fn disjuncts_cover_domain(disjuncts: &[&Value]) -> bool {
    let mut subjects: Vec<&Value> = Vec::new();
    for d in disjuncts {
        if let Some((subj, _, _)) = extract_subject_literal_cmp(d)
            && !subjects.contains(&subj)
        {
            subjects.push(subj);
        } else if is_total_pure_expr(d, 0) && !subjects.contains(d) {
            subjects.push(d);
        }
    }
    for subj in subjects {
        let mut neq_lits: Vec<&Value> = Vec::new();
        let mut covers_true = false;
        let mut covers_false = false;
        let mut max_le: Option<i128> = None;
        let mut min_ge: Option<i128> = None;
        let mut int_cmps: Vec<IntCmp> = Vec::new();

        for d in disjuncts {
            if *d == subj {
                covers_true = true;
            } else if let Some(neg) = d
                .as_object()
                .filter(|o| o.len() == 1)
                .and_then(|o| o.get("!"))
                .and_then(Value::as_object)
                .and_then(|b| b.get("arg"))
                && neg == subj
            {
                covers_false = true;
            }
            if let Some((s, op, lit)) = extract_subject_literal_cmp(d)
                && s == subj
            {
                if op == "!=" {
                    if neq_lits.iter().any(|prev| *prev != lit) {
                        return true;
                    }
                    neq_lits.push(lit);
                }
                if let Some(b) = scalar(Some(lit)).and_then(Value::as_bool) {
                    match (op, b) {
                        ("==", true) | ("!=", false) => covers_true = true,
                        ("==", false) | ("!=", true) => covers_false = true,
                        _ => {}
                    }
                }
                if let Some(cmp) = to_int_cmp(op, lit) {
                    int_cmps.push(cmp);
                    match cmp {
                        IntCmp::Le(hi) => {
                            max_le = Some(max_le.map_or(hi, |prev| prev.max(hi)));
                        }
                        IntCmp::Ge(lo) => {
                            min_ge = Some(min_ge.map_or(lo, |prev| prev.min(lo)));
                        }
                        IntCmp::Eq(_) | IntCmp::Neq(_) => {}
                    }
                }
            }
        }
        if covers_true && covers_false {
            return true;
        }
        // `(-inf, hi] U [lo, +inf) = Z` iff `lo <= hi + 1`.
        if let (Some(hi), Some(lo)) = (max_le, min_ge)
            && lo <= hi.saturating_add(1)
        {
            return true;
        }
        if !int_cmps.is_empty()
            && let Some(path) = path_of(subj)
            && let Some((dom_lo, dom_hi)) = known_int_bounds(&path)
            && (i128::from(dom_lo)..=i128::from(dom_hi))
                .all(|v| int_cmps.iter().any(|cmp| cmp.holds(v)))
        {
            return true;
        }
    }
    false
}

/// Checks whether a set of `&&` conjuncts is unsatisfiable for some total pure
/// subject expression (distinct `==` literals, boolean contradiction, disjoint
/// integer intervals, or empty intersection over a finite bounded domain).
fn conjuncts_contradict_domain(conjuncts: &[&Value]) -> bool {
    let mut subjects: Vec<&Value> = Vec::new();
    for c in conjuncts {
        if let Some((subj, _, _)) = extract_subject_literal_cmp(c)
            && !subjects.contains(&subj)
        {
            subjects.push(subj);
        } else if is_total_pure_expr(c, 0) && !subjects.contains(c) {
            subjects.push(c);
        }
    }
    for subj in subjects {
        let mut eq_lits: Vec<&Value> = Vec::new();
        let mut requires_true = false;
        let mut requires_false = false;
        let mut min_lo: Option<i128> = None;
        let mut max_hi: Option<i128> = None;
        let mut int_cmps: Vec<IntCmp> = Vec::new();

        for c in conjuncts {
            if *c == subj {
                requires_true = true;
            } else if let Some(neg) = c
                .as_object()
                .filter(|o| o.len() == 1)
                .and_then(|o| o.get("!"))
                .and_then(Value::as_object)
                .and_then(|b| b.get("arg"))
                && neg == subj
            {
                requires_false = true;
            }
            if let Some((s, op, lit)) = extract_subject_literal_cmp(c)
                && s == subj
            {
                if op == "==" {
                    if eq_lits.iter().any(|prev| *prev != lit) {
                        return true;
                    }
                    eq_lits.push(lit);
                }
                if let Some(b) = scalar(Some(lit)).and_then(Value::as_bool) {
                    match (op, b) {
                        ("==", true) | ("!=", false) => requires_true = true,
                        ("==", false) | ("!=", true) => requires_false = true,
                        _ => {}
                    }
                }
                if let Some(cmp) = to_int_cmp(op, lit) {
                    int_cmps.push(cmp);
                    match cmp {
                        IntCmp::Le(hi) => {
                            max_hi = Some(max_hi.map_or(hi, |prev| prev.min(hi)));
                        }
                        IntCmp::Ge(lo) => {
                            min_lo = Some(min_lo.map_or(lo, |prev| prev.max(lo)));
                        }
                        IntCmp::Eq(v) => {
                            min_lo = Some(min_lo.map_or(v, |prev| prev.max(v)));
                            max_hi = Some(max_hi.map_or(v, |prev| prev.min(v)));
                        }
                        IntCmp::Neq(_) => {}
                    }
                }
            }
        }
        if requires_true && requires_false {
            return true;
        }
        if let (Some(lo), Some(hi)) = (min_lo, max_hi)
            && lo > hi
        {
            return true;
        }
        if !int_cmps.is_empty()
            && let Some(path) = path_of(subj)
            && let Some((dom_lo, dom_hi)) = known_int_bounds(&path)
            && (i128::from(dom_lo)..=i128::from(dom_hi))
                .all(|v| !int_cmps.iter().all(|cmp| cmp.holds(v)))
        {
            return true;
        }
    }
    false
}

/// Whether `a` and `b` are exact boolean complements of each other (assuming
/// both evaluate without error).
fn are_complementary_exprs(a: &Value, b: &Value) -> bool {
    fn neg_of(expr: &Value) -> Option<&Value> {
        expr.as_object()
            .filter(|o| o.len() == 1)?
            .get("!")?
            .as_object()?
            .get("arg")
    }
    if neg_of(a) == Some(b) || neg_of(b) == Some(a) {
        return true;
    }
    fn cmp_parts(expr: &Value) -> Option<(&str, &Value, &Value)> {
        let obj = expr.as_object().filter(|o| o.len() == 1)?;
        let (op, body) = obj.iter().next()?;
        let map = body.as_object()?;
        Some((op.as_str(), map.get("left")?, map.get("right")?))
    }
    let (Some((op_a, al, ar)), Some((op_b, bl, br))) = (cmp_parts(a), cmp_parts(b)) else {
        return false;
    };
    match (op_a, op_b) {
        ("==", "!=") | ("!=", "==") => (al == bl && ar == br) || (al == br && ar == bl),
        ("<", ">=") | (">=", "<") | ("<=", ">") | (">", "<=") => al == bl && ar == br,
        ("<", "<=") | ("<=", "<") | (">", ">=") | (">=", ">") => al == br && ar == bl,
        _ => false,
    }
}

/// Whether `expression` is a literal set of entity UIDs that includes every
/// action declared by `schema`.
fn covers_all_schema_actions(expression: &Value, schema: &PolicySchema) -> bool {
    let Some(node) = expression.as_object() else {
        return false;
    };
    if node.len() != 1 {
        return false;
    }
    let items = if let Some(Value::Array(items)) = node.get("Set") {
        items
    } else if let Some(Value::Array(items)) = node.get("Value") {
        items
    } else {
        return false;
    };
    let call_type = schema.tools_call().type_name().to_string();
    let call_id = schema.tools_call().id().escaped();
    let list_type = schema.tools_list().type_name().to_string();
    let list_id = schema.tools_list().id().escaped();
    let mut has_call = false;
    let mut has_list = false;
    for item in items {
        if let Some((ty, id)) = entity_uid_literal(item) {
            if ty == call_type && id == call_id {
                has_call = true;
            }
            if ty == list_type && id == list_id {
                has_list = true;
            }
        }
    }
    has_call && has_list
}

/// Extracts `(entity_type, id)` from a literal Cedar entity UID JSON node
/// (`{"Value": {"__entity": {"type": ..., "id": ...}}}` or `{"__entity": ...}`).
fn entity_uid_literal(value: &Value) -> Option<(&str, &str)> {
    let obj = value.as_object()?;
    let inner = if let Some(val) = obj.get("Value").and_then(Value::as_object) {
        val
    } else {
        obj
    };
    let entity = inner.get("__entity")?.as_object()?;
    let ty = entity.get("type")?.as_str()?;
    let id = entity.get("id")?.as_str()?;
    Some((ty, id))
}

/// What leaving an attribute out of a request can do to a condition.
///
/// The request without the attribute is the same request in every other
/// respect. A condition that raises an error there makes the engine deny, which
/// is the rule applying, so an error counts on the side of the rule applying
/// and is not a case of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Shape {
    /// The condition holds no `has` test.
    free: bool,
    /// A condition that is true is still true when an attribute is left out.
    stays_true: bool,
    /// A condition that is false is still false when an attribute is left out.
    stays_false: bool,
}

impl Shape {
    /// A condition with no `has` test does not depend on which attributes are
    /// there. A read of an optional attribute inside it is behind a `has`
    /// test further out, which is judged where it stands. A read with no such
    /// test is a validation error, and raises an error where it is not
    /// refused, which counts for the rule applying.
    ///
    /// One thing does read which attributes are there without a `has` test: a
    /// comparison of a whole record that has an optional attribute. This
    /// analysis does not look for it. The loader refuses every policy that
    /// uses such a value whole
    /// ([`Conditions::whole_values_with_an_optional_attribute`]), so no
    /// condition that reaches a loaded bundle holds one.
    const FREE: Self = Self {
        free: true,
        stays_true: true,
        stays_false: true,
    };
    /// A condition in a form this analysis has no rule for.
    const OPEN: Self = Self {
        free: false,
        stays_true: false,
        stays_false: false,
    };
    /// A `has` test is false once its attribute is left out, and was true only
    /// if the attribute was there: it can lose its truth and never gain it.
    const HAS: Self = Self {
        free: false,
        stays_true: false,
        stays_false: true,
    };

    /// `a && b` and `a || b`: each part has to behave, because either may be
    /// the one that decides.
    const fn both(self, other: Self) -> Self {
        Self {
            free: self.free && other.free,
            stays_true: self.stays_true && other.stays_true,
            stays_false: self.stays_false && other.stays_false,
        }
    }

    /// `!a` stays true where `a` stays false, and the other way round.
    const fn negated(self) -> Self {
        Self {
            free: self.free,
            stays_true: self.stays_false,
            stays_false: self.stays_true,
        }
    }
}

/// Whether an expression is the boolean literal `wanted`.
fn is_literal(expression: Option<&Value>, wanted: bool) -> bool {
    expression
        .and_then(Value::as_object)
        .is_some_and(|node| node.len() == 1 && node.get("Value") == Some(&Value::Bool(wanted)))
}

/// Whether a `has` test appears anywhere in the value.
fn mentions_has(value: &Value) -> bool {
    // An explicit stack, so that nesting costs heap and not call stack.
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(members) => {
                if members
                    .get("has")
                    .and_then(Value::as_object)
                    .is_some_and(|node| node.contains_key("left") && node.contains_key("attr"))
                {
                    return true;
                }
                pending.extend(members.values());
            }
            Value::Array(items) => pending.extend(items.iter()),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    false
}

/// What an expression does when an attribute is left out of the request.
///
/// A `has` test is the only thing this analysis follows that reads whether an
/// attribute is there. The other one, a comparison of a whole record that has
/// an optional attribute, is refused by the loader before a bundle loads (see
/// [`Shape::FREE`]), so the forms below are all there is to know. Every proof
/// is by cases on the request with the attribute and the same request without
/// it:
///
/// - `x has a` is true only if the attribute is there: it can lose its truth.
/// - `!a` swaps the two ways. `a && b` and `a || b` keep what both parts keep.
/// - `if c then t else e` where `c` holds no `has` test is `t` or `e` as `c`
///   decides, and leaving an attribute out does not change `c`, so it keeps
///   what both branches keep.
/// - `if c then t else true` where `c` can only lose its truth: if `c` stays
///   true, `t` decides, and it must keep its truth. If `c` is lost, the result
///   is `true`, which is as true as it can be. And a false `c` stays false, so
///   an `if` that was `true` by its `else` still is. The `else` has to be the
///   literal: a condition there is true or false as other facts decide, and
///   the rule can then match with the attribute and not without it.
/// - `if c then t else false` is the mirror image, for a condition that stays
///   false.
///
/// Anything else that holds a `has` test is [`Shape::OPEN`]: it may be correct,
/// and this analysis does not show it.
fn shape(expression: &Value, depth: usize) -> Result<Shape, Fault> {
    if depth > MAX_EXPRESSION_DEPTH {
        return Err(Fault::TooDeep);
    }
    let Some(node) = expression.as_object() else {
        return Ok(Shape::FREE);
    };
    let (Some((operator, body)), 1) = (node.iter().next(), node.len()) else {
        return Ok(if mentions_has(expression) {
            Shape::OPEN
        } else {
            Shape::FREE
        });
    };
    let below = depth.saturating_add(1);
    let operand = |name: &str| -> Result<Shape, Fault> {
        match body.get(name) {
            Some(inner) => shape(inner, below),
            None => Ok(Shape::OPEN),
        }
    };
    Ok(match operator.as_str() {
        "&&" | "||" => operand("left")?.both(operand("right")?),
        "!" => operand("arg")?.negated(),
        "has" => match body.get("left").map(path_of) {
            Some(Some(_)) => match body.get("attr") {
                Some(Value::String(_) | Value::Array(_)) => Shape::HAS,
                Some(_) | None => return Err(Fault::Shape),
            },
            Some(None) => return Err(Fault::UntrackedHas),
            None => return Err(Fault::Shape),
        },
        "if-then-else" => {
            let (condition, then) = (operand("if")?, operand("then")?);
            let otherwise = operand("else")?;
            if condition.free {
                Shape {
                    free: then.free && otherwise.free,
                    stays_true: then.stays_true && otherwise.stays_true,
                    stays_false: then.stays_false && otherwise.stays_false,
                }
            } else {
                let guard = condition.stays_false;
                Shape {
                    free: false,
                    stays_true: guard && then.stays_true && is_literal(body.get("else"), true),
                    stays_false: guard && then.stays_false && is_literal(body.get("else"), false),
                }
            }
        }
        _ => {
            if mentions_has(expression) {
                Shape::OPEN
            } else {
                Shape::FREE
            }
        }
    })
}

/// The value of a literal expression that is a boolean, a number or a string.
fn scalar(expression: Option<&Value>) -> Option<&Value> {
    let node = expression?.as_object()?;
    if node.len() != 1 {
        return None;
    }
    match node.get("Value")? {
        value @ (Value::Bool(_) | Value::Number(_) | Value::String(_)) => Some(value),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use cedar_policy::Policy;

    use super::*;

    fn conditions_of(policy: &str) -> Value {
        Policy::parse(None, policy).unwrap().to_json().unwrap()
    }

    fn inert(condition: &str) -> bool {
        let json = conditions_of(&format!(
            "forbid (principal, action, resource) {condition};"
        ));
        Conditions::of(&json)
            .unwrap()
            .inert_when_tested_attributes_are_missing()
            .unwrap()
    }

    fn constant(condition: &str) -> bool {
        let json = conditions_of(&format!(
            "permit (principal, action, resource) {condition};"
        ));
        Conditions::of(&json).unwrap().always_hold(None).unwrap()
    }

    #[test]
    fn a_rule_that_reads_behind_has_and_stops_there_is_inert_when_it_is_missing() {
        for condition in [
            "when { context.input has a && context.input.a == 1 }",
            "when { context.input.a == 1 && context.input has a }",
            "when { if context.input has a then context.input.a == 1 else false }",
            "unless { !(context.input has a) || context.input.a == 1 }",
            "when { (context.input has a && context.input.a == 1) || (context.input has b && context.input.b == 1) }",
            "when { context.input has a.b.c && context.input.a.b.c == 1 }",
            "when { context.input has a } when { true }",
            "when { true } when { (context.input has a) == true }",
        ] {
            assert!(inert(condition), "{condition}");
        }
    }

    #[test]
    fn a_rule_that_matches_when_the_attribute_is_missing_is_not_inert() {
        for condition in [
            // The form the specification prescribes.
            "when { if context.input has a then context.input.a == 1 else true }",
            "when { !(context.input has a) || context.input.a == 1 }",
            "unless { context.input has a && context.input.a == 1 }",
            "unless { context.input has a }",
            "when { (context.input has a && context.input.a == 1) || !(context.input has a) }",
            // No attribute is tested.
            "when { context.hops_left == 0 }",
            "when { true }",
            "",
        ] {
            assert!(!inert(condition), "{condition}");
        }
    }

    #[test]
    fn a_rule_that_is_inert_for_some_of_the_missing_attributes_and_not_for_all_is_inert() {
        // Each of these matches when every tested attribute is missing, and
        // not when only `a` (or `a` and `b`) is: the rule is inert for that
        // request, which leaves `c` or `b` present.
        for condition in [
            "when { (context.input has a && context.input.a == 1) || !(context.input has b) }",
            "when { if context.input has a then context.input.a == 1 else !(context.input has b) }",
            "when { (context.input has a && context.input.a == 1) || (context.input has b && context.input.b == 1) || !(context.input has c) }",
            "unless { (!(context.input has a) || context.input.a == 1) && context.input has b }",
        ] {
            assert!(inert(condition), "{condition}");
        }
    }

    #[test]
    fn a_rule_that_matches_for_every_combination_of_missing_attributes_is_not_inert() {
        for condition in [
            "when { (if context.input has a then context.input.a == 1 else true) && (if context.input has b then context.input.b == 1 else true) }",
            "when { !(context.input has a) || !(context.input has b) || context.input.a == 1 }",
            "when { if context.input has a then (if context.input has b then context.input.b == 1 else true) else true }",
            "when { if context.input has a then context.input.a == 1 else (if context.input has b then context.input.b == 1 else true) }",
        ] {
            assert!(!inert(condition), "{condition}");
        }
    }

    #[test]
    fn a_rule_that_tests_more_paths_than_the_analysis_covers_is_a_fault() {
        let tests: Vec<String> = (0..=MAX_TESTED_PATHS)
            .map(|n| format!("context.input has k{n}"))
            .collect();
        let json = conditions_of(&format!(
            "forbid (principal, action, resource) unless {{ {} }};",
            tests.join(" && ")
        ));
        assert_eq!(
            Conditions::of(&json)
                .unwrap()
                .inert_when_tested_attributes_are_missing(),
            Err(Fault::TooManyTests)
        );
        let json = conditions_of(&format!(
            "forbid (principal, action, resource) unless {{ {} }};",
            tests[..MAX_TESTED_PATHS].join(" && ")
        ));
        assert!(
            Conditions::of(&json)
                .unwrap()
                .inert_when_tested_attributes_are_missing()
                .is_ok()
        );
    }

    #[test]
    fn a_has_test_on_a_prefix_of_a_deeper_path_counts_as_missing_too() {
        assert!(inert(
            "when { context.input has a && context.input.a has b && context.input.a.b == 1 }"
        ));
    }

    #[test]
    fn a_has_test_whose_subject_is_not_a_path_is_a_fault() {
        let json = conditions_of(
            "forbid (principal, action, resource) when { (if context.hops_left == 0 then context.input else context.input) has a };",
        );
        assert_eq!(
            Conditions::of(&json)
                .unwrap()
                .inert_when_tested_attributes_are_missing(),
            Err(Fault::UntrackedHas)
        );
    }

    fn can_match_less(condition: &str) -> bool {
        let json = conditions_of(&format!(
            "forbid (principal, action, resource) {condition};"
        ));
        Conditions::of(&json)
            .unwrap()
            .can_match_less_when_an_attribute_is_missing()
            .unwrap()
    }

    #[test]
    fn a_rule_in_the_closed_forms_cannot_match_less_when_an_attribute_is_left_out() {
        for condition in [
            "",
            "when { true }",
            "when { context.boundary }",
            // The form the specification prescribes, and its nestings.
            "when { if context.input has a then context.input.a == 1 else true }",
            "when { if context.input has a then (if context.input has b then context.input.b == 1 else true) else true }",
            "when { (if context.input has a then context.input.a == 1 else true) && (if context.input has b then context.input.b == 1 else true) }",
            "when { if context.input has a then context.input.a == 1 else true } when { if context.input has b then context.input.b == 1 else true }",
            // Joined to other conditions, which may be anything that holds no
            // `has` test.
            "when { (if context.input has a then context.input.a == 1 else true) && context.boundary }",
            "when { (if context.input has a then context.input.a == 1 else true) || context.boundary }",
            "when { !(context.input has a) || !(context.input has b) }",
            // The read on the right is unguarded, and the validator refuses
            // it. This check judges the `has` tests only, and the rule is
            // true whenever `a` is left out.
            "when { !(context.input has a) || context.input.a == 1 }",
            // The condition of the `if` may be several tests, joined so that
            // it can only lose its truth.
            "when { if context.input has a && context.input has b then context.input.a == context.input.b else true }",
            "when { if context.input has a || context.input has b then context.boundary else true }",
            // An `if` on a fact with no `has` test: each branch is judged.
            "when { if context.boundary then (if context.input has a then context.input.a == 1 else true) else true }",
            "when { if context.boundary then (if context.input has a then context.input.a == 1 else true) else (if context.input has b then context.input.b == 1 else true) }",
            // `unless` is the mirror image: the clause has to stay false.
            "unless { context.input has a && context.input.a == 1 }",
            "unless { context.input has a } unless { context.input has b }",
            "unless { if context.input has a then context.input.a == 1 else false }",
            "unless { (if context.input has a then context.input.a == 1 else false) || context.boundary }",
            "unless { !(if context.input has a then context.input.a == 1 else true) }",
        ] {
            assert!(!can_match_less(condition), "{condition}");
        }
    }

    #[test]
    fn a_rule_outside_the_closed_forms_can_match_less_when_an_attribute_is_left_out() {
        for condition in [
            // The two shapes of the post-merge review of PR 59.
            "when { (context.input has a && context.input.a == 1) || context.boundary }",
            "when { if context.input has a then context.input.a == 1 else context.boundary }",
            // A guard that is not the condition of an `if`.
            "when { context.input has a && context.input.a == 1 }",
            "when { context.input has a }",
            "when { [context.input has a].contains(true) }",
            // An `else` that is not the literal `true`.
            "when { if context.input has a then context.input.a == 1 else false }",
            "when { if context.input has a then context.input.a == 1 else (if context.input has b then context.input.b == 1 else true) }",
            // A `then` that can lose its truth.
            "when { if context.input has a then (context.input has b && context.input.b == 1) else true }",
            // An `if` whose condition can gain its truth when `a` is left out.
            "when { if !(context.input has a) then context.input.b == 1 else true }",
            "when { if context.boundary then context.input has a else true }",
            // A negation that turns a form that keeps its truth into one that
            // does not.
            "when { !(if context.input has a then context.input.a == 1 else true) }",
            // `unless`.
            "unless { if context.input has a then context.input.a == 1 else true }",
            "unless { if context.input has a then context.input.a == 1 else context.boundary }",
            "unless { !(context.input has a) }",
            "unless { !(context.input has a) && context.boundary }",
            "unless { (context.input has a && context.input.a == 1) || !(context.input has b) }",
            // One clause in a form that is not closed is enough.
            "when { if context.input has a then context.input.a == 1 else true } when { context.input has b && context.input.b == 1 }",
            "when { true } unless { !(context.input has b) }",
        ] {
            assert!(can_match_less(condition), "{condition}");
        }
    }

    #[test]
    fn a_has_test_that_holds_no_attribute_path_is_a_fault_for_the_shape_check_too() {
        let json = conditions_of(
            "forbid (principal, action, resource) when { (if context.hops_left == 0 then context.input else context.input) has a };",
        );
        assert_eq!(
            Conditions::of(&json)
                .unwrap()
                .can_match_less_when_an_attribute_is_missing(),
            Err(Fault::UntrackedHas)
        );
    }

    #[test]
    fn a_condition_nested_beyond_the_limit_is_a_fault_for_the_shape_check_too() {
        let nested = |depth: usize| {
            let mut expression = serde_json::json!({ "Value": true });
            for _ in 0..depth {
                expression = serde_json::json!({ "!": { "arg": expression } });
            }
            expression
        };
        // The limit itself is still read.
        assert!(shape(&nested(MAX_EXPRESSION_DEPTH), 0).is_ok());
        assert_eq!(
            shape(&nested(MAX_EXPRESSION_DEPTH + 1), 0),
            Err(Fault::TooDeep)
        );
    }

    #[test]
    fn a_has_test_of_a_shape_cedar_does_not_produce_is_a_fault_and_not_an_answer() {
        for malformed in [
            serde_json::json!({ "has": { "left": { "Var": "context" }, "attr": 5 } }),
            serde_json::json!({ "has": { "left": { "Var": "context" } } }),
            serde_json::json!({ "has": { "attr": "a" } }),
        ] {
            assert_eq!(shape(&malformed, 0), Err(Fault::Shape), "{malformed}");
        }
    }

    #[test]
    fn a_node_the_shape_check_cannot_read_is_open_when_it_holds_a_has_test_and_free_when_not() {
        let has = serde_json::json!({ "has": { "left": { "Var": "context" }, "attr": "a" } });
        let truth = serde_json::json!({ "Value": true });
        // An operator with an operand left out. Cedar writes every operand, so
        // this is not a form it produces. What cannot be read is never counted
        // as keeping its value.
        for incomplete in [
            serde_json::json!({ "&&": { "left": has } }),
            serde_json::json!({ "||": { "right": has } }),
            serde_json::json!({ "!": {} }),
            serde_json::json!({ "if-then-else": { "if": has, "else": truth } }),
        ] {
            assert_eq!(shape(&incomplete, 0), Ok(Shape::OPEN), "{incomplete}");
        }
        // A node with two members has no operator to read. It is open when it
        // holds a `has` test, and it is free when it holds none.
        let two_members = serde_json::json!({ "has": has["has"], "Value": true });
        assert_eq!(shape(&two_members, 0), Ok(Shape::OPEN));
        assert_eq!(
            shape(&serde_json::json!({ "Value": true, "x": 1 }), 0),
            Ok(Shape::FREE)
        );
    }

    /// A small model of the conditions that the shape check reasons about.
    /// It exists to test the check against the meaning of what it accepts.
    #[derive(Clone, Debug)]
    enum Model {
        Literal(bool),
        /// A condition that holds no `has` test. The request decides it.
        Fact(usize),
        /// `context has p<i>`.
        Has(usize),
        Not(Box<Model>),
        And(Box<Model>, Box<Model>),
        Or(Box<Model>, Box<Model>),
        If(Box<Model>, Box<Model>, Box<Model>),
    }

    const ATTRIBUTES: usize = 3;
    const FACTS: usize = 2;

    impl Model {
        fn json(&self) -> Value {
            match self {
                Self::Literal(value) => serde_json::json!({ "Value": value }),
                Self::Fact(i) => serde_json::json!({
                    ".": { "left": { "Var": "context" }, "attr": format!("fact{i}") }
                }),
                Self::Has(i) => serde_json::json!({
                    "has": { "left": { "Var": "context" }, "attr": format!("p{i}") }
                }),
                Self::Not(a) => serde_json::json!({ "!": { "arg": a.json() } }),
                Self::And(a, b) => {
                    serde_json::json!({ "&&": { "left": a.json(), "right": b.json() } })
                }
                Self::Or(a, b) => {
                    serde_json::json!({ "||": { "left": a.json(), "right": b.json() } })
                }
                Self::If(c, t, e) => serde_json::json!({
                    "if-then-else": { "if": c.json(), "then": t.json(), "else": e.json() }
                }),
            }
        }

        fn eval(&self, present: &[bool; ATTRIBUTES], facts: &[bool; FACTS]) -> bool {
            match self {
                Self::Literal(value) => *value,
                Self::Fact(i) => facts.get(*i).copied().unwrap_or(false),
                Self::Has(i) => present.get(*i).copied().unwrap_or(false),
                Self::Not(a) => !a.eval(present, facts),
                Self::And(a, b) => a.eval(present, facts) && b.eval(present, facts),
                Self::Or(a, b) => a.eval(present, facts) || b.eval(present, facts),
                Self::If(c, t, e) => {
                    if c.eval(present, facts) {
                        t.eval(present, facts)
                    } else {
                        e.eval(present, facts)
                    }
                }
            }
        }

        fn tests_attributes(&self) -> bool {
            match self {
                Self::Literal(_) | Self::Fact(_) => false,
                Self::Has(_) => true,
                Self::Not(a) => a.tests_attributes(),
                Self::And(a, b) | Self::Or(a, b) => a.tests_attributes() || b.tests_attributes(),
                Self::If(c, t, e) => {
                    c.tests_attributes() || t.tests_attributes() || e.tests_attributes()
                }
            }
        }
    }

    /// SplitMix64, so that the test reads the same models on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, bound: usize) -> usize {
            let bound = u64::try_from(bound).unwrap();
            usize::try_from(self.next().checked_rem(bound).unwrap()).unwrap()
        }
    }

    fn random_model(rng: &mut Rng, depth: usize) -> Model {
        let pick = if depth == 0 {
            rng.below(4)
        } else {
            rng.below(10)
        };
        let below = depth.saturating_sub(1);
        match pick {
            0 => Model::Literal(rng.below(2) == 0),
            1 => Model::Fact(rng.below(FACTS)),
            2 | 3 => Model::Has(rng.below(ATTRIBUTES)),
            4 => Model::Not(Box::new(random_model(rng, below))),
            5 => Model::And(
                Box::new(random_model(rng, below)),
                Box::new(random_model(rng, below)),
            ),
            6 => Model::Or(
                Box::new(random_model(rng, below)),
                Box::new(random_model(rng, below)),
            ),
            _ => {
                // The `else` is a literal in about two of three cases, so
                // that the closed forms come up as often as the others.
                let otherwise = if rng.below(3) < 2 {
                    Model::Literal(rng.below(2) == 0)
                } else {
                    random_model(rng, below)
                };
                Model::If(
                    Box::new(random_model(rng, below)),
                    Box::new(random_model(rng, below)),
                    Box::new(otherwise),
                )
            }
        }
    }

    #[test]
    fn the_shape_check_accepts_only_forms_that_keep_their_value_when_an_attribute_is_left_out() {
        // For every model the check calls closed, a request that carries an
        // attribute and one that leaves it out, with every other fact the
        // same, must agree in the direction the check claims. The models are
        // not the policies of any rule: they are every form the check has a
        // rule for, in random combinations.
        let mut rng = Rng(0x7A7A_2026);
        let (mut stays_true, mut stays_false, mut tested_and_closed) = (0_usize, 0_usize, 0_usize);
        for _ in 0..20_000 {
            let model = random_model(&mut rng, 4);
            let verdict = shape(&model.json(), 0).unwrap();
            assert_eq!(verdict.free, !model.tests_attributes(), "{model:?}");
            for attributes in 0..(1_u32 << ATTRIBUTES) {
                for facts in 0..(1_u32 << FACTS) {
                    let present: [bool; ATTRIBUTES] =
                        std::array::from_fn(|i| attributes >> i & 1 == 1);
                    let facts: [bool; FACTS] = std::array::from_fn(|i| facts >> i & 1 == 1);
                    let before = model.eval(&present, &facts);
                    for left_out in 0..ATTRIBUTES {
                        let mut without = present;
                        if let Some(slot) = without.get_mut(left_out) {
                            *slot = false;
                        }
                        let after = model.eval(&without, &facts);
                        if verdict.stays_true {
                            assert!(!before || after, "{model:?} {present:?} {facts:?}");
                        }
                        if verdict.stays_false {
                            assert!(before || !after, "{model:?} {present:?} {facts:?}");
                        }
                    }
                }
            }
            stays_true += usize::from(verdict.stays_true);
            stays_false += usize::from(verdict.stays_false);
            tested_and_closed += usize::from(
                model.tests_attributes() && (verdict.stays_true || verdict.stays_false),
            );
        }
        // Not vacuous: the generator reaches closed forms that test attributes.
        assert!(stays_true > 2_000, "{stays_true}");
        assert!(stays_false > 2_000, "{stays_false}");
        assert!(tested_and_closed > 1_000, "{tested_and_closed}");
    }

    #[test]
    fn constants_fold_and_nothing_else_does() {
        for condition in [
            "",
            "when { true }",
            "when { !false }",
            "when { true && true }",
            "when { false || true }",
            "when { 1 == 1 }",
            "when { 1 < 2 }",
            r#"when { "a" != "b" }"#,
            "when { if true then true else false }",
            "when { true == true }",
            "unless { false }",
            "unless { 1 > 2 } when { true }",
        ] {
            assert!(constant(condition), "{condition}");
        }
        for condition in [
            "when { false }",
            "when { context.boundary }",
            "unless { true }",
            "when { 1 == 2 }",
            // Known limit: always true for every request this library builds,
            // and not decided here.
            "when { context.hops_left >= 0 }",
            r#"when { context.mode == "a" || context.mode != "a" }"#,
            "when { context.sub_is_user || !context.sub_is_user }",
            "when { true } unless { context.boundary }",
        ] {
            assert!(!constant(condition), "{condition}");
        }
    }

    #[test]
    fn nesting_beyond_the_limit_is_a_fault_and_not_an_answer() {
        let mut expression = serde_json::json!({ "Value": true });
        for _ in 0..=MAX_EXPRESSION_DEPTH {
            expression = serde_json::json!({ "!": { "arg": expression } });
        }
        assert!(matches!(
            truth(&expression, &Space::nothing(), None, 0),
            Err(Fault::TooDeep)
        ));
    }

    // ---- The evaluator against a direct evaluation ---------------------------

    use proptest::prelude::*;

    /// A boolean expression over two unknown facts, three optional
    /// attributes that it tests with `has`, and constants.
    #[derive(Debug, Clone)]
    enum Expr {
        Const(bool),
        Fact(u8),
        Has(u8),
        Not(Box<Expr>),
        And(Box<Expr>, Box<Expr>),
        Or(Box<Expr>, Box<Expr>),
        Equal(Box<Expr>, Box<Expr>),
        NotEqual(Box<Expr>, Box<Expr>),
        If(Box<Expr>, Box<Expr>, Box<Expr>),
    }

    fn expr() -> impl Strategy<Value = Expr> {
        let leaf = prop_oneof![
            any::<bool>().prop_map(Expr::Const),
            (0_u8..2).prop_map(Expr::Fact),
            (0_u8..3).prop_map(Expr::Has),
        ];
        leaf.prop_recursive(5, 40, 3, |inner| {
            prop_oneof![
                inner.clone().prop_map(|e| Expr::Not(Box::new(e))),
                (inner.clone(), inner.clone()).prop_map(|(a, b)| Expr::And(a.into(), b.into())),
                (inner.clone(), inner.clone()).prop_map(|(a, b)| Expr::Or(a.into(), b.into())),
                (inner.clone(), inner.clone()).prop_map(|(a, b)| Expr::Equal(a.into(), b.into())),
                (inner.clone(), inner.clone())
                    .prop_map(|(a, b)| Expr::NotEqual(a.into(), b.into())),
                (inner.clone(), inner.clone(), inner).prop_map(|(c, t, e)| Expr::If(
                    c.into(),
                    t.into(),
                    e.into()
                )),
            ]
        })
    }

    fn name(prefix: &str, n: u8) -> String {
        format!("{prefix}{n}")
    }

    /// The expression in Cedar's JSON policy form.
    fn json_of(expr: &Expr) -> Value {
        use serde_json::json;
        let read = |left: Value, attr: String| json!({ ".": { "left": left, "attr": attr } });
        match expr {
            Expr::Const(value) => json!({ "Value": value }),
            Expr::Fact(n) => read(json!({ "Var": "context" }), name("fact", *n)),
            Expr::Has(n) => json!({ "has": {
                "left": read(json!({ "Var": "context" }), "input".to_owned()),
                "attr": name("k", *n),
            } }),
            Expr::Not(a) => json!({ "!": { "arg": json_of(a) } }),
            Expr::And(a, b) => json!({ "&&": { "left": json_of(a), "right": json_of(b) } }),
            Expr::Or(a, b) => json!({ "||": { "left": json_of(a), "right": json_of(b) } }),
            Expr::Equal(a, b) => json!({ "==": { "left": json_of(a), "right": json_of(b) } }),
            Expr::NotEqual(a, b) => json!({ "!=": { "left": json_of(a), "right": json_of(b) } }),
            Expr::If(c, t, e) => json!({ "if-then-else": {
                "if": json_of(c), "then": json_of(t), "else": json_of(e),
            } }),
        }
    }

    /// The value of the expression when the attributes in `missing` are
    /// missing and the unknown facts are `facts`.
    fn direct(expr: &Expr, missing: &[u8], facts: [bool; 2]) -> bool {
        match expr {
            Expr::Const(value) => *value,
            Expr::Fact(n) => facts[usize::from(*n)],
            Expr::Has(n) => !missing.contains(n),
            Expr::Not(a) => !direct(a, missing, facts),
            Expr::And(a, b) => direct(a, missing, facts) && direct(b, missing, facts),
            Expr::Or(a, b) => direct(a, missing, facts) || direct(b, missing, facts),
            Expr::Equal(a, b) => direct(a, missing, facts) == direct(b, missing, facts),
            Expr::NotEqual(a, b) => direct(a, missing, facts) != direct(b, missing, facts),
            Expr::If(c, t, e) => {
                if direct(c, missing, facts) {
                    direct(t, missing, facts)
                } else {
                    direct(e, missing, facts)
                }
            }
        }
    }

    proptest! {
        /// What the evaluator guarantees about a combination holds for every
        /// value of the unknown facts. The converse is not required: an
        /// expression may be decided in fact and not by the evaluator.
        #[test]
        fn a_guarantee_holds_for_every_value_of_the_unknown_facts(expr in expr()) {
            let json = json_of(&expr);
            let conditions = Conditions { when: vec![&json], unless: vec![] };
            let tested = conditions.tested_paths().unwrap();
            let space = Space::of_paths(&tested);
            let tri = truth(&json, &space, None, 0).unwrap();
            // The tested paths, in the order that numbers the combinations,
            // as the numbers `k0`, `k1`, `k2` they were built from.
            let numbers: Vec<u8> = tested
                .iter()
                .map(|path| path.last().and_then(|name| name.strip_prefix('k')).unwrap().parse().unwrap())
                .collect();
            for combination in 0..(1_usize << numbers.len()) {
                let missing: Vec<u8> = numbers
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| (combination >> index) & 1 == 1)
                    .map(|(_, number)| *number)
                    .collect();
                for facts in [[false, false], [false, true], [true, false], [true, true]] {
                    let value = direct(&expr, &missing, facts);
                    if tri.t.contains(combination) {
                        prop_assert!(value, "{expr:?} claimed true for {missing:?} {facts:?}");
                    }
                    if tri.f.contains(combination) {
                        prop_assert!(!value, "{expr:?} claimed false for {missing:?} {facts:?}");
                    }
                }
                prop_assert!(!(tri.t.contains(combination) && tri.f.contains(combination)));
            }
        }
    }
}
