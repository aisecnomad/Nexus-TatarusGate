//! Validating an instance against a compiled schema.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use tatarus_canon::{Limits as CanonLimits, Number, Object, Value};

use crate::error::{Keyword, Violation, Violations};
use crate::intern::{Interner, ValueId, weight};
use crate::model::{CompiledSchema, Node, NodeId, Rules};
use crate::text::{MAX_POINTER_BYTES, Seg, fold_key, pointer};

/// Checks `instance` against the schema.
///
/// Every keyword of the schema is applied, with the semantics of the
/// standard, and the result lists the rules that were broken, up to
/// [`Limits::max_errors`](crate::Limits::max_errors). A violation names a
/// place in the instance and a keyword, and never a value from the instance.
///
/// # What it returns when it cannot decide
///
/// A refusal. An instance that is nested deeper than
/// [`tatarus_canon::Limits::MAX_DEPTH`], which no parsed value is, is not
/// evaluated and gives a violation. An identifier that does not name a
/// subschema, which a compiled schema never has, would give a violation too.
/// Nothing in this function turns "could not check" into "checked".
///
/// # Cost
///
/// Let `N` be the number of subschemas, `V` the number of values in the
/// instance and `E` the error limit. A subschema is evaluated against a value
/// at most once for each way it is reached, and the ways are few:
/// a subschema that is not the target of a `$ref` is reached through exactly
/// one parent, and the verdict for a (target of a `$ref`, value) pair is
/// remembered. The only evaluations that are repeated are those of a pair
/// that failed and is reached again while violations are being listed, and
/// each of those lists a violation, which the error limit counts. So
/// validation makes at most `(E + 1) * N * V` evaluations of a subschema
/// against a value, however `anyOf`, `oneOf`, `allOf` and `$ref` are nested,
/// and a schema cannot make it exponential. Each evaluation costs time
/// proportional to the keywords of one subschema and the members of one
/// value.
///
/// `enum`, `const` and `uniqueItems` compare values, and a direct comparison
/// costs time in proportion to their size. So a run names each value it
/// compares once, by its structure, and keeps the name: an array that many
/// subschemas check for `uniqueItems` is checked once, and the members of an
/// `enum` go into a set once. After that a comparison costs the same whatever
/// the size of the values. Let `W` be the weight of the instance and `L` that
/// of the values the schema lists under `enum` and `const`, where the weight
/// of a value is one unit for each value in it and for each member of an
/// object, plus the bytes of its strings and member names. The naming, the
/// `uniqueItems` checks and the sets together cost at most `3 * (W + L)`
/// units, however often the schema asks for a comparison.
///
/// Both bounds are enforced and not only argued. The memory of verdicts holds at
/// most 2^20 entries, which keeps its size independent of the schema and the
/// instance: a schema with a thousand definitions that are each used once, on
/// an array of a hundred thousand elements, would otherwise fill it with a
/// hundred million entries and take gigabytes. When it is full a verdict is not
/// remembered, which can cost time and never changes an answer. If the number
/// of evaluations would pass the bound all the same, or the units of
/// comparison would pass theirs, validation stops and the result is a refusal
/// with the keyword [`Keyword::WorkLimit`].
///
/// The depth of the recursion is at most the longest chain of subschemas
/// that apply to one value, which [`compile`](crate::compile) limits, for
/// each level of the instance, which is limited to
/// [`tatarus_canon::Limits::MAX_DEPTH`].
///
/// # Errors
///
/// [`Violations`], never empty.
pub fn validate(schema: &CompiledSchema, instance: &Value) -> Result<(), Violations> {
    run(schema, instance).0
}

/// What a run did, for the tests that compare it with the bounds: how many
/// times a subschema was evaluated and, in tests, how many verdicts were
/// remembered and how many units of comparison were spent.
struct Effort {
    steps: usize,
    #[cfg(test)]
    remembered: usize,
    #[cfg(test)]
    compared: usize,
}

/// Validates and also returns how many times a subschema was evaluated, which
/// tests compare with the bound.
pub(crate) fn run(schema: &CompiledSchema, instance: &Value) -> (Result<(), Violations>, usize) {
    let (result, effort) = run_with(schema, instance, None, None);
    (result, effort.steps)
}

/// [`run`], with the bound on evaluations replaced by `limit` and the bound on
/// units of comparison replaced by `budget` where they are given, so that the
/// refusal at a bound can be tested without an instance big enough to reach
/// it.
fn run_with(
    schema: &CompiledSchema,
    instance: &Value,
    limit: Option<usize>,
    budget: Option<usize>,
) -> (Result<(), Violations>, Effort) {
    let none = Effort {
        steps: 0,
        #[cfg(test)]
        remembered: 0,
        #[cfg(test)]
        compared: 0,
    };
    let Some(values) = count_values(instance) else {
        let violations = Violations {
            items: vec![Violation {
                pointer: String::new(),
                keyword: Keyword::InstanceTooDeep,
            }],
            truncated: false,
        };
        return (Err(violations), none);
    };
    let mut run = Run {
        schema,
        violations: Vec::new(),
        path: Vec::new(),
        mute: 0,
        stopped: false,
        memo: HashMap::new(),
        steps: 0,
        // The bound of the documentation of `validate`. It is a theorem while
        // the memory of verdicts has room, and a limit once it has not.
        limit: limit.unwrap_or_else(|| {
            schema
                .max_errors
                .saturating_add(1)
                .saturating_mul(schema.nodes.len())
                .saturating_mul(values)
        }),
        // The other bound of that documentation. It is a theorem, and the
        // limit is there so that a mistake in the argument is a refusal and
        // not a request that runs for minutes.
        same: Interner::new(budget.unwrap_or_else(|| {
            weight(instance)
                .saturating_add(schema.literal_weight)
                .saturating_mul(3)
        })),
        distinct: HashMap::new(),
        enums: HashMap::new(),
    };
    let valid = run.check(CompiledSchema::ROOT, instance);
    let effort = Effort {
        steps: run.steps,
        #[cfg(test)]
        remembered: run.memo.len(),
        #[cfg(test)]
        compared: run.same.work(),
    };
    if valid && run.violations.is_empty() {
        return (Ok(()), effort);
    }
    if run.violations.is_empty() {
        // Not reachable while every `false` is recorded where it is made. A
        // refusal that lists nothing would be unusable, so it lists the whole
        // instance.
        run.violations.push(Violation {
            pointer: String::new(),
            keyword: Keyword::FalseSchema,
        });
    }
    let violations = Violations {
        items: run.violations,
        truncated: run.stopped,
    };
    (Err(violations), effort)
}

/// The number of values in the instance, or `None` when it is nested deeper
/// than this crate evaluates. The walk has its own stack, so a value built to
/// be deep cannot make it recurse.
fn count_values(instance: &Value) -> Option<usize> {
    let mut count: usize = 0;
    let mut stack: Vec<(&Value, usize)> = vec![(instance, 0)];
    while let Some((value, depth)) = stack.pop() {
        count = count.saturating_add(1);
        let inner = depth.saturating_add(1);
        match value {
            Value::Object(object) => {
                if inner > CanonLimits::MAX_DEPTH {
                    return None;
                }
                stack.extend(object.iter().map(|(_, member)| (member, inner)));
            }
            Value::Array(items) => {
                if inner > CanonLimits::MAX_DEPTH {
                    return None;
                }
                stack.extend(items.iter().map(|item| (item, inner)));
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Some(count)
}

/// The most verdicts that one validation remembers. A verdict takes about 30
/// bytes, so this is about 30 MiB.
const MEMO_CAPACITY: usize = 1 << 20;

// The schema outlives the instance's borrow so that one interner can name the
// values of both.
struct Run<'s: 'i, 'i> {
    schema: &'s CompiledSchema,
    violations: Vec<Violation>,
    /// Where the value being checked is in the instance.
    path: Vec<Seg<'i>>,
    /// Above zero while a verdict is wanted and violations are not:
    /// inside `anyOf`, `oneOf` and `not`.
    mute: usize,
    /// Set when the error limit is reached: nothing more is evaluated.
    stopped: bool,
    /// The verdicts for (target of a `$ref`, value), keyed by the address of
    /// the value, which lives as long as the run.
    memo: HashMap<(NodeId, usize), bool>,
    steps: usize,
    /// The most evaluations of a subschema against a value that one run makes.
    limit: usize,
    /// Names values up to equality, for `enum`, `const` and `uniqueItems`.
    same: Interner<'i>,
    /// Whether the items of each array checked for `uniqueItems` are
    /// pairwise different, by the address of the items.
    distinct: HashMap<usize, bool>,
    /// The ids of the members of each `enum` list, by the address of the
    /// list.
    enums: HashMap<usize, HashSet<ValueId>>,
}

impl<'s: 'i, 'i> Run<'s, 'i> {
    /// Records a broken rule, unless only a verdict is wanted, and says
    /// whether to stop evaluating this subschema.
    fn fail(&mut self, keyword: Keyword) -> bool {
        if self.mute == 0 {
            self.violations.push(Violation {
                pointer: pointer(&self.path, MAX_POINTER_BYTES),
                keyword,
            });
            if self.violations.len() >= self.schema.max_errors {
                self.stopped = true;
            }
        }
        self.halt()
    }

    /// Stops the run because it has done as much work as the bound allows. The
    /// violation is recorded even where only a verdict is wanted, so that the
    /// result cannot be taken for a success whatever the callers above make
    /// of the `false` that follows.
    fn give_up(&mut self) {
        self.violations.push(Violation {
            pointer: pointer(&self.path, MAX_POINTER_BYTES),
            keyword: Keyword::WorkLimit,
        });
        self.stopped = true;
    }

    /// Whether the rest of the subschema need not be evaluated: a verdict is
    /// all that is wanted and it is known, or the limit is reached.
    const fn halt(&self) -> bool {
        self.mute > 0 || self.stopped
    }

    /// Evaluates a subschema against a value. Violations are recorded in
    /// `self` unless `mute` is on.
    fn check(&mut self, id: NodeId, value: &'i Value) -> bool {
        if self.stopped {
            return false;
        }
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.limit {
            self.give_up();
            return false;
        }
        let schema: &'s CompiledSchema = self.schema;
        match schema.node(id) {
            Some(Node::True) => true,
            Some(Node::Schema(rules)) => self.rules(rules, value),
            Some(Node::False) | None => {
                self.fail(Keyword::FalseSchema);
                false
            }
        }
    }

    #[inline(always)]
    fn rules(&mut self, rules: &'s Rules, value: &'i Value) -> bool {
        // Before anything that can end the evaluation of this subschema, and
        // whatever `mute` says: see `refuse_aliases`.
        let twins = match value {
            Value::Object(object) => {
                let twins = self.refuse_aliases(rules, object);
                if self.stopped {
                    return false;
                }
                twins
            }
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => false,
        };
        let mut ok = self.any_type(rules, value);
        if !ok && self.halt() {
            return false;
        }
        let specific = match value {
            Value::Number(number) => self.number(rules, *number),
            Value::String(text) => self.string(rules, text),
            Value::Array(items) => self.array(rules, items),
            Value::Object(object) => self.object(rules, object, twins),
            Value::Null | Value::Bool(_) => true,
        };
        ok &= specific;
        if !ok && self.halt() {
            return false;
        }
        ok &= self.applicators(rules, value);
        ok
    }

    /// `type`, `enum` and `const`, which apply to every kind of value.
    fn any_type(&mut self, rules: &'s Rules, value: &'i Value) -> bool {
        let mut ok = true;
        if rules.types.is_some_and(|types| !types.matches(value)) {
            ok = false;
            if self.fail(Keyword::Type) {
                return false;
            }
        }
        if let Some(members) = &rules.enumeration {
            let Some(listed) = self.in_enum(members, value) else {
                self.give_up();
                return false;
            };
            if !listed {
                ok = false;
                if self.fail(Keyword::Enum) {
                    return false;
                }
            }
        }
        if let Some(constant) = &rules.constant {
            let Some(equal) = self.equal(constant, value) else {
                self.give_up();
                return false;
            };
            if !equal {
                ok = false;
                if self.fail(Keyword::Const) {
                    return false;
                }
            }
        }
        ok
    }

    // The three comparisons below are kept out of line so that their locals
    // do not enlarge the frame of `check`, which recurses: the stack that
    // validation needs is what `Limits` documents.

    /// Whether `value` equals a member of `members`. `None` when the units of
    /// comparison are spent.
    #[inline(never)]
    fn in_enum(&mut self, members: &'s [Value], value: &'i Value) -> Option<bool> {
        let list = std::ptr::from_ref(members).addr();
        if !self.enums.contains_key(&list) {
            self.same.charge(members.len())?;
            let mut ids = HashSet::with_capacity(members.len());
            for member in members {
                ids.insert(self.same.id(member)?);
            }
            self.enums.insert(list, ids);
        }
        let id = self.same.id(value)?;
        Some(self.enums.get(&list).is_some_and(|ids| ids.contains(&id)))
    }

    /// Whether `value` equals `constant`. `None` when the units of comparison
    /// are spent.
    #[inline(never)]
    fn equal(&mut self, constant: &'s Value, value: &'i Value) -> Option<bool> {
        let constant = self.same.id(constant)?;
        Some(self.same.id(value)? == constant)
    }

    /// Whether the items are pairwise different. `None` when the units of
    /// comparison are spent. The answer is kept for the array, so an array
    /// that many subschemas check is checked once.
    #[inline(never)]
    fn pairwise_different(&mut self, items: &'i [Value]) -> Option<bool> {
        // Fewer than two items have no pair. This also keeps the empty array,
        // whose address is not its own, out of the memory.
        if items.len() < 2 {
            return Some(true);
        }
        let array = items.as_ptr().addr();
        if let Some(known) = self.distinct.get(&array) {
            return Some(*known);
        }
        self.same.charge(items.len())?;
        let mut seen = HashSet::with_capacity(items.len());
        let mut different = true;
        for item in items {
            if !seen.insert(self.same.id(item)?) {
                different = false;
                break;
            }
        }
        self.distinct.insert(array, different);
        Some(different)
    }

    fn number(&mut self, rules: &Rules, number: Number) -> bool {
        let mut ok = true;
        let bounds = [
            (
                rules.minimum,
                Keyword::Minimum,
                &[Ordering::Greater, Ordering::Equal][..],
            ),
            (
                rules.maximum,
                Keyword::Maximum,
                &[Ordering::Less, Ordering::Equal][..],
            ),
            (
                rules.exclusive_minimum,
                Keyword::ExclusiveMinimum,
                &[Ordering::Greater][..],
            ),
            (
                rules.exclusive_maximum,
                Keyword::ExclusiveMaximum,
                &[Ordering::Less][..],
            ),
        ];
        for (bound, keyword, allowed) in bounds {
            let Some(bound) = bound else { continue };
            // An order that cannot be told is not an order that satisfies.
            let satisfied = compare(number, bound).is_some_and(|order| allowed.contains(&order));
            if !satisfied {
                ok = false;
                if self.fail(keyword) {
                    return false;
                }
            }
        }
        if let Some(divisor) = rules.multiple_of
            && !is_multiple(number, divisor)
        {
            ok = false;
            if self.fail(Keyword::MultipleOf) {
                return false;
            }
        }
        ok
    }

    fn string(&mut self, rules: &Rules, text: &str) -> bool {
        if rules.min_length.is_none() && rules.max_length.is_none() {
            return true;
        }
        // Length is counted in code points, as the standard says.
        let length = u64::try_from(text.chars().count()).unwrap_or(u64::MAX);
        let mut ok = true;
        if rules.min_length.is_some_and(|min| length < min) {
            ok = false;
            if self.fail(Keyword::MinLength) {
                return false;
            }
        }
        if rules.max_length.is_some_and(|max| length > max) {
            ok = false;
            if self.fail(Keyword::MaxLength) {
                return false;
            }
        }
        ok
    }

    fn array(&mut self, rules: &'s Rules, items: &'i [Value]) -> bool {
        let mut ok = true;
        let length = u64::try_from(items.len()).unwrap_or(u64::MAX);
        if rules.min_items.is_some_and(|min| length < min) {
            ok = false;
            if self.fail(Keyword::MinItems) {
                return false;
            }
        }
        if rules.max_items.is_some_and(|max| length > max) {
            ok = false;
            if self.fail(Keyword::MaxItems) {
                return false;
            }
        }
        if rules.unique_items {
            let Some(different) = self.pairwise_different(items) else {
                self.give_up();
                return false;
            };
            if !different {
                ok = false;
                if self.fail(Keyword::UniqueItems) {
                    return false;
                }
            }
        }
        let prefix = &rules.prefix_items;
        for (index, item) in items.iter().enumerate() {
            let subschema = match prefix.get(index) {
                Some(positional) => Some(*positional),
                None => rules.items,
            };
            let Some(subschema) = subschema else { continue };
            self.path.push(Seg::Index(index));
            let verdict = self.check(subschema, item);
            self.path.pop();
            if !verdict {
                ok = false;
                if self.halt() {
                    return false;
                }
            }
        }
        ok
    }

    /// `twins` says that [`Run::refuse_aliases`] found members whose names a
    /// reader that ignores case would take for declared ones. They are
    /// refused already, and are not looked at again here.
    fn object(&mut self, rules: &'s Rules, object: &'i Object, twins: bool) -> bool {
        let mut ok = true;
        let length = u64::try_from(object.len()).unwrap_or(u64::MAX);
        if rules.min_properties.is_some_and(|min| length < min) {
            ok = false;
            if self.fail(Keyword::MinProperties) {
                return false;
            }
        }
        if rules.max_properties.is_some_and(|max| length > max) {
            ok = false;
            if self.fail(Keyword::MaxProperties) {
                return false;
            }
        }
        if rules.required.iter().any(|name| !object.contains_key(name)) {
            ok = false;
            if self.fail(Keyword::Required) {
                return false;
            }
        }
        // Nothing below looks at a member unless a property or
        // `additionalProperties` gives it a subschema. A name that only
        // `required` declares has none, and its twins were refused already.
        if rules.properties.is_empty() && rules.additional_properties.is_none() {
            return ok;
        }
        for (name, member) in object {
            let verdict = if let Some(subschema) = rules.properties.get(name) {
                self.member(*subschema, name, member)
            } else if twins && aliases_a_declared_name(rules, name) {
                continue;
            } else if let Some(subschema) = rules.additional_properties {
                self.additional(subschema, name, member)
            } else {
                continue;
            };
            if !verdict {
                ok = false;
                if self.halt() {
                    return false;
                }
            }
        }
        ok
    }

    fn member(&mut self, subschema: NodeId, name: &'i str, member: &'i Value) -> bool {
        self.path.push(Seg::Key(name));
        let verdict = self.check(subschema, member);
        self.path.pop();
        verdict
    }

    /// Refuses each member whose name only a reader that ignores case would
    /// take for a name that `rules` declares, and says whether there was one.
    /// It is refused whether or not the schema is open: policy reads the
    /// declared name and never this member, and the tool server may bind this
    /// member as the declared one.
    ///
    /// The refusal is recorded wherever `mute` is on, and it leaves the verdict
    /// of the subschema alone, as [`Run::give_up`] does. A verdict would not
    /// do. Under `not`, a subschema that fails makes the instance pass, and
    /// `{"not": {"required": ["force"]}}` fails for `{"Force": true}` because
    /// `Force` is not `force`: the instance would be accepted, and a reader
    /// that ignores case binds the member as `force`, which the schema
    /// forbids. For the same reason it runs before `type`, `enum`, `const` and
    /// the bounds on the members, which can end the evaluation of a muted
    /// subschema. The price is that a twin is also refused where the branch
    /// that declares the name is not taken, and once for each subschema that
    /// declares it, up to the error limit.
    fn refuse_aliases(&mut self, rules: &Rules, object: &'i Object) -> bool {
        if rules.declared_by_fold.is_empty() {
            return false;
        }
        let mut found = false;
        for (name, _) in object {
            if !aliases_a_declared_name(rules, name) {
                continue;
            }
            found = true;
            self.path.push(Seg::Key(name));
            self.violations.push(Violation {
                pointer: pointer(&self.path, MAX_POINTER_BYTES),
                keyword: Keyword::AliasedName,
            });
            self.path.pop();
            if self.violations.len() >= self.schema.max_errors {
                self.stopped = true;
                break;
            }
        }
        found
    }

    /// A member that no `properties` entry names. Where the subschema is
    /// `false`, which is how a schema closes an object, the violation is
    /// `additionalProperties` and not the generic false schema.
    fn additional(&mut self, subschema: NodeId, name: &'i str, member: &'i Value) -> bool {
        if matches!(self.schema.node(subschema), Some(Node::False)) {
            self.path.push(Seg::Key(name));
            self.fail(Keyword::AdditionalProperties);
            self.path.pop();
            return false;
        }
        self.member(subschema, name, member)
    }

    /// `allOf`, `anyOf`, `oneOf`, `not` and `$ref`.
    fn applicators(&mut self, rules: &'s Rules, value: &'i Value) -> bool {
        let mut ok = true;
        for branch in &rules.all_of {
            if !self.check(*branch, value) {
                ok = false;
                if self.halt() {
                    return false;
                }
            }
        }
        if !rules.any_of.is_empty() {
            self.mute = self.mute.saturating_add(1);
            let mut matched = false;
            for branch in &rules.any_of {
                if self.check(*branch, value) {
                    matched = true;
                    break;
                }
            }
            self.mute = self.mute.saturating_sub(1);
            if !matched {
                ok = false;
                if self.fail(Keyword::AnyOf) {
                    return false;
                }
            }
        }
        if !rules.one_of.is_empty() {
            self.mute = self.mute.saturating_add(1);
            let mut matched = 0_usize;
            for branch in &rules.one_of {
                if self.check(*branch, value) {
                    matched = matched.saturating_add(1);
                    if matched > 1 {
                        break;
                    }
                }
            }
            self.mute = self.mute.saturating_sub(1);
            if matched != 1 {
                ok = false;
                if self.fail(Keyword::OneOf) {
                    return false;
                }
            }
        }
        if let Some(negated) = rules.not {
            self.mute = self.mute.saturating_add(1);
            let matched = self.check(negated, value);
            self.mute = self.mute.saturating_sub(1);
            if matched {
                ok = false;
                if self.fail(Keyword::Not) {
                    return false;
                }
            }
        }
        if let Some(target) = rules.reference
            && !self.reference(target, value)
        {
            ok = false;
        }
        ok
    }

    /// Follows a `$ref`, remembering the verdict.
    ///
    /// A subschema that is not the target of a `$ref` is reached from one
    /// parent only, so it is evaluated once for a value. A target can be
    /// reached from many places, and without a memory a schema in which every
    /// definition lists the next one twice would be evaluated an exponential
    /// number of times. A verdict of "valid" is final. A verdict of "invalid"
    /// is final for a caller that only wants a verdict, and a caller that
    /// lists violations evaluates again, which lists a violation and so
    /// counts against the error limit.
    fn reference(&mut self, target: NodeId, value: &'i Value) -> bool {
        let key = (target, std::ptr::from_ref(value).addr());
        match self.memo.get(&key) {
            Some(true) => return true,
            Some(false) if self.mute > 0 => return false,
            Some(false) | None => {}
        }
        let verdict = self.check(target, value);
        // After the limit is reached the verdicts are cut short and mean
        // nothing.
        if !self.stopped && self.memo.len() < MEMO_CAPACITY {
            self.memo.insert(key, verdict);
        }
        verdict
    }
}

/// Whether `name` is not a name that `rules` declares, and a reader that
/// ignores case would take it for one. See [`fold_key`].
fn aliases_a_declared_name(rules: &Rules, name: &str) -> bool {
    !rules.declared_by_fold.is_empty()
        && rules
            .declared_by_fold
            .get(&fold_key(name))
            .is_some_and(|declared| declared != name)
}

/// Orders two numbers exactly: two integers as integers, anything else as the
/// doubles they are, which is exact because a `Number` is one finite double.
fn compare(left: Number, right: Number) -> Option<Ordering> {
    match (left.as_i64(), right.as_i64()) {
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        _ => left.as_f64().partial_cmp(&right.as_f64()),
    }
}

/// Whether `number` is a multiple of `divisor`, which is a positive integer.
///
/// A number with a fractional part is never a multiple of an integer. An
/// integral double beyond 2^53 is divided as a double, and the remainder of
/// two doubles is exact.
fn is_multiple(number: Number, divisor: Number) -> bool {
    match (number.as_i64(), divisor.as_i64()) {
        (Some(n), Some(d)) => n.checked_rem(d) == Some(0),
        _ => {
            let x = number.as_f64();
            x.fract() == 0.0 && x % divisor.as_f64() == 0.0
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value as Json, json};
    use tatarus_canon::from_serde_json;

    use super::*;
    use crate::{Limits, compile};

    /// Definitions `d0` to `d{levels}`: each lists the next one `fan` times
    /// under `keyword`, and the last accepts strings only. Without a memory of
    /// verdicts, a failing instance costs `fan` to the power of `levels`.
    fn hostile(keyword: &str, levels: usize, fan: usize) -> Json {
        let mut defs = Map::new();
        for level in 0..levels {
            let next = json!({ "$ref": format!("#/$defs/d{}", level.saturating_add(1)) });
            defs.insert(format!("d{level}"), json!({ keyword: vec![next; fan] }));
        }
        defs.insert(format!("d{levels}"), json!({"type": "string"}));
        json!({ "$defs": defs, "$ref": "#/$defs/d0" })
    }

    fn compiled(schema: &Json) -> CompiledSchema {
        compile(&from_serde_json(schema).unwrap(), &Limits::DEFAULT).unwrap()
    }

    fn instance(json: Json) -> Value {
        from_serde_json(&json).unwrap()
    }

    /// The bound in the documentation of [`validate`].
    fn bound(schema: &CompiledSchema, values: usize) -> usize {
        schema
            .max_errors
            .saturating_add(1)
            .saturating_mul(schema.subschema_count())
            .saturating_mul(values)
    }

    #[test]
    fn a_hostile_any_of_nest_costs_one_evaluation_per_subschema() {
        // 15 levels, 100 branches each, 16 `$ref` hops in a row, which is the
        // most the limits allow.
        let schema = compiled(&hostile("anyOf", 15, 100));
        assert_eq!(schema.subschema_count(), 1 + 16 + 15 * 100);
        for value in [json!(1), json!("fine"), json!(null)] {
            let (verdict, steps) = run(&schema, &instance(value.clone()));
            assert!(steps <= bound(&schema, 1), "{value}: {steps}");
            // Each subschema is evaluated once: far inside the bound.
            assert!(steps <= 2 * schema.subschema_count(), "{value}: {steps}");
            assert_eq!(verdict.is_ok(), value == json!("fine"), "{value}");
        }
        let (failed, _) = run(&schema, &instance(json!(1)));
        let failed = failed.unwrap_err();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed.as_slice()[0].keyword, Keyword::AnyOf);
    }

    #[test]
    fn a_hostile_one_of_nest_costs_one_evaluation_per_subschema() {
        let schema = compiled(&hostile("oneOf", 15, 100));
        for value in [json!(1), json!("x")] {
            let (verdict, steps) = run(&schema, &instance(value.clone()));
            assert!(steps <= bound(&schema, 1), "{value}: {steps}");
            assert!(steps <= 2 * schema.subschema_count(), "{value}: {steps}");
            // A hundred branches that all match are not exactly one, and none
            // that matches is not one either.
            assert!(verdict.is_err());
        }
        // With a single branch the nest is satisfiable.
        let single = compiled(&hostile("oneOf", 15, 1));
        let (verdict, steps) = run(&single, &instance(json!("x")));
        assert!(verdict.is_ok());
        assert!(steps <= bound(&single, 1));
        assert!(run(&single, &instance(json!(1))).0.is_err());
    }

    #[test]
    fn the_bound_holds_for_a_wide_instance_and_grows_with_it() {
        let mut schema = hostile("anyOf", 15, 20);
        schema["items"] = json!({"$ref": "#/$defs/d0"});
        let schema = compiled(&schema);
        let few: Vec<Json> = (0..10).map(|n| json!(n)).collect();
        let many: Vec<Json> = (0..300).map(|n| json!(n)).collect();
        let (_, few_steps) = run(&schema, &instance(json!(few)));
        let (_, many_steps) = run(&schema, &instance(json!(many)));
        assert!(few_steps <= bound(&schema, 11));
        assert!(many_steps <= bound(&schema, 301));
        // Linear in the number of values: 30 times as many values cost about
        // 30 times as many evaluations, not more.
        assert!(many_steps <= few_steps * 35, "{few_steps} {many_steps}");
    }

    #[test]
    fn a_failing_definition_listed_many_times_costs_the_error_limit() {
        // Each of the 100 references fails, is listed, and counts against the
        // limit, so the work stops at the limit.
        let schema = compiled(&json!({
            "$defs": {"bad": {"type": "string"}},
            "allOf": vec![json!({"$ref": "#/$defs/bad"}); 100]
        }));
        let (verdict, steps) = run(&schema, &instance(json!(1)));
        let violations = verdict.unwrap_err();
        assert_eq!(violations.len(), 16);
        assert!(violations.truncated());
        assert!(steps <= bound(&schema, 1), "{steps}");
        assert!(steps < 100, "{steps}");
    }

    #[test]
    fn the_memory_of_verdicts_is_bounded_whatever_the_schema_and_the_instance() {
        // 150 definitions that are each used once, applied to each of 8,000
        // elements, make 1.2 million pairs of a definition and a value, which
        // is more than the memory holds. A thousand definitions and a hundred
        // thousand elements would have taken gigabytes.
        let mut defs = Map::new();
        let mut refs = Vec::new();
        for index in 0..150 {
            defs.insert(format!("a{index}"), json!(true));
            refs.push(json!({ "$ref": format!("#/$defs/a{index}") }));
        }
        let schema = compiled(&json!({ "$defs": defs, "items": { "allOf": refs } }));
        let elements: Vec<Json> = (0..8_000).map(|n| json!(n % 7)).collect();
        let (verdict, effort) = run_with(&schema, &instance(json!(elements)), None, None);
        assert!(verdict.is_ok());
        assert_eq!(effort.remembered, MEMO_CAPACITY);
        assert!(effort.steps <= bound(&schema, 8_001), "{}", effort.steps);
    }

    #[test]
    fn a_run_that_reaches_its_bound_is_refused_and_never_accepted() {
        // The bound is replaced by a small one. In each schema the evaluation
        // that crosses it is in a place where only a verdict is wanted
        // (`anyOf`, `not`) or where a violation is listed (`allOf`).
        let elements: Vec<Json> = (0..50).map(|n| json!(n)).collect();
        for schema in [
            json!({ "items": { "anyOf": [{ "type": "string" }, { "type": "integer" }] } }),
            json!({ "items": { "not": { "type": "string" } } }),
            json!({ "items": { "allOf": [{ "type": "integer" }, { "minimum": 0 }] } }),
            json!({ "items": { "oneOf": [{ "type": "integer" }, { "type": "string" }] } }),
        ] {
            let schema = compiled(&schema);
            let all = instance(json!(elements));
            // Without the small bound the instance is valid.
            assert!(run_with(&schema, &all, None, None).0.is_ok());
            for limit in [1, 2, 10, 60] {
                let (verdict, effort) = run_with(&schema, &all, Some(limit), None);
                let violations = verdict.unwrap_err();
                assert!(violations.truncated(), "limit {limit}");
                assert!(
                    violations
                        .iter()
                        .any(|violation| violation.keyword == Keyword::WorkLimit),
                    "limit {limit}: {violations}"
                );
                // The evaluation that crossed the bound was the last.
                assert_eq!(effort.steps, limit.saturating_add(1));
            }
        }
    }

    /// The bound on units of comparison in the documentation of [`validate`].
    fn comparison_bound(schema: &CompiledSchema, instance: &Value) -> usize {
        crate::intern::weight(instance)
            .saturating_add(schema.literal_weight)
            .saturating_mul(3)
    }

    /// Runs with the default bounds and checks that the run was not cut short
    /// and spent no more on comparing than its bound.
    fn compared(schema: &CompiledSchema, instance: &Value) -> (bool, usize) {
        let (verdict, effort) = run_with(schema, instance, None, None);
        if let Err(violations) = &verdict {
            assert!(
                violations.iter().all(|v| v.keyword != Keyword::WorkLimit),
                "{violations}"
            );
        }
        assert!(effort.compared <= comparison_bound(schema, instance));
        (verdict.is_ok(), effort.compared)
    }

    #[test]
    fn an_array_that_many_subschemas_check_for_unique_items_is_checked_once() {
        // 3,000 copies, which is about as many as the 64 KiB default allows.
        let copies: Vec<Json> = std::iter::repeat_n(json!({"uniqueItems": true}), 3_000).collect();
        let schema = compiled(&json!({ "allOf": copies }));
        let items: Vec<Json> = (0..30_000).map(|n| json!(n)).collect();
        let distinct = instance(json!(items));
        let (valid, spent) = compared(&schema, &distinct);
        assert!(valid);
        // One check for all 3,000 copies: each item takes one place in it and
        // is named once, one unit each, and the array itself is not named.
        // Comparing once per copy was 3,000 times this.
        assert_eq!(spent, 2 * 30_000);
        // A duplicate is found once, and listed for every copy up to the
        // error limit. It is the last item, so every item is named.
        let mut items = items;
        items.push(json!(29_999.0));
        let (verdict, effort) = run_with(&schema, &instance(json!(items)), None, None);
        let violations = verdict.unwrap_err();
        assert!(violations.iter().all(|v| v.keyword == Keyword::UniqueItems));
        assert_eq!(effort.compared, 2 * 30_001);
    }

    #[test]
    fn unique_items_at_every_level_of_a_deep_array_names_each_value_once() {
        // The 41-byte recursive schema of the review of PR 20.
        let schema = compiled(&json!({"items": {"$ref": "#"}, "uniqueItems": true}));
        // 62 levels; the innermost holds 2,000 numbers, and each level adds
        // a string beside the level below it.
        let mut value = json!((0..2_000).collect::<Vec<i64>>());
        for level in 0..62 {
            value = json!([value, format!("level {level}")]);
        }
        let deep = instance(value);
        let (valid, spent) = compared(&schema, &deep);
        assert!(valid);
        // Checking each level against the whole of the level below, as
        // comparing by canonical form did, costs 62 times the innermost
        // array. Here a value costs at most three units for each unit of its
        // weight: it is named inside its array, named again on its own, and
        // takes one place in a check.
        let weight = crate::intern::weight(&deep);
        assert!(spent <= weight.saturating_mul(3), "{spent} {weight}");
        assert!(spent >= weight, "{spent} {weight}");
    }

    #[test]
    fn an_enum_of_ten_thousand_members_is_a_set() {
        let members: Vec<Json> = (0..10_000).map(|n| json!(n)).collect();
        let schema = compiled(&json!({"items": {"enum": members}}));
        // Every element is listed, most of them near the end of the list.
        let elements: Vec<Json> = (0..190_000).map(|n| json!(9_999 - n % 1_000)).collect();
        let listed = instance(json!(elements));
        let (valid, spent) = compared(&schema, &listed);
        assert!(valid);
        // Each member takes one place in the set and is named once, and each
        // element is named once, one unit each. A scan of the list cost up to
        // 10,000 comparisons for each element.
        assert_eq!(spent, 2 * 10_000 + 190_000);
        // An element that is not listed is refused.
        let (verdict, _) = run_with(&schema, &instance(json!([1, 10_000])), None, None);
        let violations = verdict.unwrap_err();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations.as_slice()[0].keyword, Keyword::Enum);
        assert_eq!(violations.as_slice()[0].pointer, "/1");
    }

    #[test]
    fn a_const_is_compared_by_name_at_every_level_of_a_deep_value() {
        // Every level of the instance is compared with a constant that it
        // matches except in its last number.
        let mut constant = json!((0..500).collect::<Vec<i64>>());
        let mut value = json!((0..499).chain([-1]).collect::<Vec<i64>>());
        for _ in 0..40 {
            constant = json!([constant]);
            value = json!([value]);
        }
        let schema = compiled(&json!({
            "$defs": {"r": {"anyOf": [
                {"const": constant},
                {"type": "array", "items": {"$ref": "#/$defs/r"}}
            ]}},
            "$ref": "#/$defs/r"
        }));
        let near_miss = instance(value);
        let (valid, spent) = compared(&schema, &near_miss);
        // No level is the constant, and the numbers at the bottom are not
        // arrays.
        assert!(!valid);
        let bound = comparison_bound(&schema, &near_miss);
        assert!(spent <= bound, "{spent} {bound}");
        // An equal value is accepted, however its numbers are spelled.
        let mut exact = json!((0..500).map(f64::from).collect::<Vec<f64>>());
        for _ in 0..40 {
            exact = json!([exact]);
        }
        assert!(compared(&schema, &instance(exact)).0);
    }

    #[test]
    fn a_run_whose_comparisons_reach_their_bound_is_refused_and_never_accepted() {
        // The bound is replaced by a small one. Each schema compares in a
        // place where only a verdict is wanted (`not`, `anyOf`) or where a
        // violation is listed, and would accept the instance with the real
        // bound.
        let elements: Vec<Json> = (0..50).map(|n| json!(n)).collect();
        for schema in [
            json!({ "uniqueItems": true }),
            json!({ "items": { "enum": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49] } }),
            json!({ "items": { "not": { "const": "x" } } }),
            json!({ "items": { "anyOf": [{ "const": "x" }, { "type": "integer" }] } }),
            // `uniqueItems` holds and `items` does not, so `not` holds.
            json!({ "not": { "uniqueItems": true, "items": { "type": "string" } } }),
        ] {
            let compiled = compiled(&schema);
            let all = instance(json!(elements));
            let (verdict, effort) = run_with(&compiled, &all, None, None);
            assert!(verdict.is_ok(), "{schema}");
            // Each of these spends more than the largest budget below.
            assert!(effort.compared > 40, "{schema}: {}", effort.compared);
            for budget in [0, 1, 10, 40] {
                let (verdict, effort) = run_with(&compiled, &all, None, Some(budget));
                let violations = verdict.unwrap_err();
                assert!(violations.truncated(), "{schema} {budget}");
                assert!(
                    violations
                        .iter()
                        .any(|violation| violation.keyword == Keyword::WorkLimit),
                    "{schema} {budget}: {violations}"
                );
                assert!(effort.compared > budget, "{schema} {budget}");
            }
        }
    }

    #[test]
    fn values_are_compared_as_the_standard_says() {
        let schema = compiled(&json!({
            "properties": {
                "set": {"uniqueItems": true},
                "one": {"const": {"a": [1, {"b": null}], "c": "d"}},
                "any": {"enum": [[1, 2], {"x": 1.5}, "s", null]}
            }
        }));
        let accepts = |value: Json| validate(&schema, &instance(value)).is_ok();
        // `1` and `1.0` are one value, and the order of members does not
        // matter; the order of items does.
        assert!(!accepts(json!({"set": [1, 1.0]})));
        assert!(!accepts(
            json!({"set": [{"a": 1, "b": 2}, {"b": 2.0, "a": 1}]})
        ));
        assert!(accepts(
            json!({"set": [[1, 2], [2, 1], [1], 1, "1", true, null, {}]})
        ));
        assert!(accepts(json!({"one": {"c": "d", "a": [1.0, {"b": null}]}})));
        assert!(!accepts(json!({"one": {"c": "d", "a": [{"b": null}, 1]}})));
        assert!(!accepts(json!({"one": {"c": "D", "a": [1, {"b": null}]}})));
        assert!(accepts(json!({"any": [1.0, 2]})));
        assert!(accepts(json!({"any": {"x": 1.5}})));
        assert!(!accepts(json!({"any": [2, 1]})));
        assert!(!accepts(json!({"any": "S"})));
        assert!(!accepts(json!({"any": false})));
        // The same array is checked for several schemas, and the same members
        // are compared from several places, with the same answers.
        let shared = compiled(&json!({
            "allOf": [{"uniqueItems": true}, {"items": {"enum": ["a", "b"]}}],
            "anyOf": [{"uniqueItems": true}, {"const": ["a", "a"]}]
        }));
        assert!(validate(&shared, &instance(json!(["a", "b"]))).is_ok());
        assert!(validate(&shared, &instance(json!(["a", "a"]))).is_err());
        assert!(validate(&shared, &instance(json!(["b", "c"]))).is_err());
    }

    #[test]
    fn a_verdict_reached_while_listing_is_not_taken_from_a_cut_short_evaluation() {
        // The first reference fails and is remembered. The same definition is
        // then needed for a verdict only, inside `not`, and must give the
        // verdict that a full evaluation gives.
        let schema = compiled(&json!({
            "$defs": {"short": {"maxLength": 2}},
            "allOf": [{"$ref": "#/$defs/short"}, {"not": {"$ref": "#/$defs/short"}}]
        }));
        // Too long: `short` fails, so `not` of it holds, and the first branch
        // is the only violation.
        let violations = validate(&schema, &instance(json!("abcd"))).unwrap_err();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations.as_slice()[0].keyword, Keyword::MaxLength);
        // Short: `short` holds, so `not` of it fails.
        let violations = validate(&schema, &instance(json!("ab"))).unwrap_err();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations.as_slice()[0].keyword, Keyword::Not);
    }
}
