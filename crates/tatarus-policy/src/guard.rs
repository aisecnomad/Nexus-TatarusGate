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
//! `boundary` is not stopped by it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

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

    /// Whether the conditions hold for every request, as far as constant
    /// folding and schema invariants can tell: every `when` body is guaranteed
    /// true (including schema-guaranteed `principal is Agent`, `resource is
    /// Tool`, full `action in [...]`, and reflexive variable equality) and
    /// every `unless` body is guaranteed false. A policy without conditions
    /// qualifies.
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
    if depth > MAX_EXPRESSION_DEPTH {
        return Err(Fault::TooDeep);
    }
    let Some(node) = expression.as_object() else {
        return Ok(Tri::unknown());
    };
    let (Some((operator, body)), 1) = (node.iter().next(), node.len()) else {
        return Ok(Tri::unknown());
    };
    let below = depth.saturating_add(1);
    let operand = |name: &str| -> Result<Tri, Fault> {
        match body.get(name) {
            Some(inner) => truth(inner, space, schema, below),
            None => Ok(Tri::unknown()),
        }
    };
    Ok(match operator.as_str() {
        "Value" => match body.as_bool() {
            Some(value) => Tri::constant(value, &space.all),
            None => Tri::unknown(),
        },
        "!" => operand("arg")?.not(),
        "&&" => {
            let (left, right) = (operand("left")?, operand("right")?);
            Tri {
                t: left.t.and(&right.t),
                f: left.f.or(&right.f),
            }
        }
        "||" => {
            if schema.is_some() && is_or_tautology(expression, schema) {
                return Ok(Tri::constant(true, &space.all));
            }
            let (left, right) = (operand("left")?, operand("right")?);
            Tri {
                t: left.t.or(&right.t),
                f: left.f.and(&right.f),
            }
        }
        "if-then-else" => {
            let condition = operand("if")?;
            let (then, otherwise) = (operand("then")?, operand("else")?);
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
                    None if schema.is_some() && is_always_present_path(&tested) => {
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
                if is_total_pure_expr(left, 0) && is_empty_set_literal(right) =>
            {
                Tri::constant(true, &space.all)
            }
            _ => Tri::unknown(),
        },
        "==" | "!=" => {
            let (left, right) = (operand("left")?, operand("right")?);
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
                && matches!(leaf.as_str(), "untrusted_content" | "sensitive_data")
        }
        _ => false,
    }
}

/// Known inclusive `[min, max]` integer bounds enforced by Rust domain types
/// (`u8` for `hops_left`, `TrustTier` `0..=3`, `AutonomyLevel` `1..=4`).
fn known_int_bounds(path: &[String]) -> Option<(i64, i64)> {
    match path {
        [root, attr] if root == "context" && attr == "hops_left" => Some((0, 255)),
        [root, attr] if root == "principal" && attr == "trust_tier" => Some((0, 3)),
        [root, attr] if root == "resource" && attr == "server_trust_tier" => Some((0, 3)),
        [root, attr] if root == "principal" && attr == "autonomy_level" => Some((1, 4)),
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
            _ => None,
        };
    }
    if scalar(left).and_then(Value::as_i64).is_some() && right.and_then(path_of).is_some() {
        let flipped = match op {
            "<" => ">",
            "<=" => ">=",
            ">" => "<",
            ">=" => "<=",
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

    false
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
