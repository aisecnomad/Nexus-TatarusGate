//! Validating an instance against a compiled schema.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;

use tatarus_canon::{Limits as CanonLimits, Number, Object, Value};

use crate::error::{Keyword, Violation, Violations};
use crate::model::{CompiledSchema, Node, NodeId, Rules, hash_value_counted};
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
/// value, plus the size of the value for `enum`, `const` and `uniqueItems`
/// (and for `enum`, the number of members it lists).
///
/// The bound is enforced and not only argued. The memory of verdicts holds at
/// most 2^20 entries, which keeps its size independent of the schema and the
/// instance: a schema with a thousand definitions that are each used once, on
/// an array of a hundred thousand elements, would otherwise fill it with a
/// hundred million entries and take gigabytes. When it is full a verdict is not
/// remembered, which can cost time and never changes an answer. If the number
/// of evaluations would pass the bound all the same, validation stops and the
/// result is a refusal with the keyword [`Keyword::WorkLimit`].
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
/// remembered.
struct Effort {
    steps: usize,
    #[cfg(test)]
    remembered: usize,
}

/// Validates and also returns how many times a subschema was evaluated, which
/// tests compare with the bound.
pub(crate) fn run(schema: &CompiledSchema, instance: &Value) -> (Result<(), Violations>, usize) {
    let (result, effort) = run_with(schema, instance, None);
    (result, effort.steps)
}

/// [`run`], with the bound on evaluations replaced by `limit` where one is
/// given, so that the refusal at the bound can be tested without an instance
/// big enough to reach it.
fn run_with(
    schema: &CompiledSchema,
    instance: &Value,
    limit: Option<usize>,
) -> (Result<(), Violations>, Effort) {
    let none = Effort {
        steps: 0,
        #[cfg(test)]
        remembered: 0,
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
    let step_limit = limit.unwrap_or_else(|| {
        schema
            .max_errors
            .saturating_add(1)
            .saturating_mul(schema.nodes.len())
            .saturating_mul(values)
            .min(MAX_EVALUATION_STEPS)
    });
    let mut run = Run {
        schema,
        violations: Vec::new(),
        path: Vec::new(),
        mute: 0,
        stopped: false,
        memo: HashMap::new(),
        aliases_checked: HashMap::new(),
        folded_keys: HashMap::new(),
        steps: 0,
        // The bound of the documentation of `validate`, capped at
        // `MAX_EVALUATION_STEPS` so memo saturation can never reach 10^10 steps.
        limit: step_limit,
        value_work: 0,
        value_work_limit: limit
            .map_or(MAX_VALUE_WORK, |l| l.saturating_mul(64).min(MAX_VALUE_WORK)),
        unique_hasher: RandomState::new(),
    };
    let valid = run.check(CompiledSchema::ROOT, instance);
    let effort = Effort {
        steps: run.steps,
        #[cfg(test)]
        remembered: run.memo.len(),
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

/// Hard upper bound on subschema-value evaluations per [`validate`] run (`AG-AUD-022`).
const MAX_EVALUATION_STEPS: usize = 5_000_000;

/// Maximum cached case-folded object keys per [`validate`] run (`AG-AUD-009`).
const FOLD_CACHE_CAPACITY: usize = 65_536;

/// Maximum cumulative JSON nodes and byte-weighted work units inspected across
/// `uniqueItems`, `enum`, `const`, `minLength`/`maxLength`, and Unicode key
/// folding in one validation run (`AG-AUD-009`).
const MAX_VALUE_WORK: usize = 2_000_000;

struct Run<'s, 'i> {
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
    /// Tracks whether `refuse_aliases` has already scanned `(node, value)` and
    /// whether `node` itself declared a twin (`CC-SWARM-001`).
    aliases_checked: HashMap<(NodeId, usize), bool>,
    /// Cached `fold_key(name)` outputs keyed by `(name.as_ptr().addr(), name.len())`
    /// so repeated `allOf`/`anyOf`/`$ref` branches do not re-fold object keys.
    folded_keys: HashMap<(usize, usize), String>,
    steps: usize,
    /// The most evaluations of a subschema against a value that one run makes.
    limit: usize,
    /// Cumulative value nodes and byte-weighted units charged across deep/string operations.
    value_work: usize,
    /// Ceiling for `value_work`.
    value_work_limit: usize,
    /// Per-run randomized hasher for `uniqueItems` deduplication.
    unique_hasher: RandomState,
}

impl<'s, 'i> Run<'s, 'i> {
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

    /// Charges deep-value hashing/comparison work against `value_work_limit`.
    /// Returns `false` after calling `give_up()` when the budget is exceeded.
    fn charge_value_work(&mut self, nodes: usize) -> bool {
        self.value_work = self.value_work.saturating_add(nodes);
        if self.value_work > self.value_work_limit {
            self.give_up();
            return false;
        }
        true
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
            Some(Node::Schema(rules)) => self.rules(id, rules, value),
            Some(Node::False) | None => {
                self.fail(Keyword::FalseSchema);
                false
            }
        }
    }

    /// Walks the finite `same_value_edges()` DAG (`allOf`, `anyOf`, `oneOf`,
    /// `not`, `$ref`) reachable from `root` for `value` without short-circuiting,
    /// ensuring no sibling branch order or muted early return can hide a case
    /// twin (`CC-SWARM-001`).
    fn refuse_aliases_dag(&mut self, root: NodeId, value: &'i Value) -> bool {
        let value_addr = std::ptr::from_ref(value).addr();
        if let Some(&twins) = self.aliases_checked.get(&(root, value_addr)) {
            return twins;
        }
        let schema: &'s CompiledSchema = self.schema;
        let mut stack = vec![root];
        while let Some(node_id) = stack.pop() {
            if self.stopped {
                break;
            }
            if self.aliases_checked.contains_key(&(node_id, value_addr)) {
                continue;
            }
            if self.aliases_checked.len() >= MEMO_CAPACITY {
                self.give_up();
                break;
            }
            let Some(Node::Schema(node_rules)) = schema.node(node_id) else {
                self.aliases_checked.insert((node_id, value_addr), false);
                continue;
            };
            let found = self.refuse_aliases(node_rules, value);
            self.aliases_checked.insert((node_id, value_addr), found);
            if self.stopped {
                break;
            }
            let edges: Vec<NodeId> = node_rules
                .same_value_edges()
                .map(|(child, _)| child)
                .collect();
            for child in edges.into_iter().rev() {
                if !self.aliases_checked.contains_key(&(child, value_addr)) {
                    stack.push(child);
                }
            }
        }
        self.aliases_checked
            .get(&(root, value_addr))
            .copied()
            .unwrap_or(false)
    }

    #[inline(always)]
    fn rules(&mut self, id: NodeId, rules: &'s Rules, value: &'i Value) -> bool {
        // Before anything that can end the evaluation of this subschema or any
        // same-value applicator reachable from it, and whatever `mute` says:
        // see `refuse_aliases` and `refuse_aliases_dag`.
        let twins = match value {
            Value::Object(_) | Value::Array(_) => {
                let twins = self.refuse_aliases_dag(id, value);
                if self.stopped {
                    return false;
                }
                twins
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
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
    fn any_type(&mut self, rules: &Rules, value: &Value) -> bool {
        let mut ok = true;
        if rules.types.is_some_and(|types| !types.matches(value)) {
            ok = false;
            if self.fail(Keyword::Type) {
                return false;
            }
        }
        if let Some(members) = &rules.enumeration {
            let matched = self.check_enum(rules.enum_index.as_ref(), members, value);
            if self.stopped {
                return false;
            }
            if !matched {
                ok = false;
                if self.fail(Keyword::Enum) {
                    return false;
                }
            }
        }
        if let Some(constant) = &rules.constant {
            let matched = self.check_const(constant, value);
            if self.stopped {
                return false;
            }
            if !matched {
                ok = false;
                if self.fail(Keyword::Const) {
                    return false;
                }
            }
        }
        ok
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
        if !self.charge_value_work(1_usize.saturating_add(text.len() / 32)) {
            return false;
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
            let duplicate = self.has_duplicates(items);
            if self.stopped {
                return false;
            }
            if duplicate {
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
            } else {
                // A twin was refused by `refuse_aliases` already. The fold is
                // cached, so asking again costs a lookup, unless the cache
                // dropped it, and then it is charged again.
                let is_alias = twins && self.aliases_a_declared_name(rules, name);
                if self.stopped {
                    return false;
                }
                if is_alias {
                    continue;
                } else if let Some(subschema) = rules.additional_properties {
                    self.additional(subschema, name, member)
                } else {
                    continue;
                }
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

    /// Whether `name` is not a name that `rules` declares, and a reader that
    /// ignores case would take it for one. Caches `fold_key(name)` per instance
    /// key slice and charges byte-proportional Unicode folding work (`AG-AUD-009`).
    fn aliases_a_declared_name(&mut self, rules: &Rules, name: &'i str) -> bool {
        if rules.declared_by_fold.is_empty() {
            return false;
        }
        let cache_key = (name.as_ptr().addr(), name.len());
        if let Some(folded) = self.folded_keys.get(&cache_key) {
            return rules
                .declared_by_fold
                .get(folded)
                .is_some_and(|declared| declared != name);
        }
        let fold_cost = 1_usize.saturating_add(name.len() / 16);
        if !self.charge_value_work(fold_cost) {
            return false;
        }
        let folded = fold_key(name);
        let hit = rules
            .declared_by_fold
            .get(&folded)
            .is_some_and(|declared| declared != name);
        if self.folded_keys.len() >= FOLD_CACHE_CAPACITY
            && let Some(evict) = self.folded_keys.keys().next().copied()
        {
            self.folded_keys.remove(&evict);
        }
        self.folded_keys.insert(cache_key, folded);
        hit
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
    fn refuse_aliases(&mut self, rules: &Rules, value: &'i Value) -> bool {
        let mut found = false;
        if let Value::Object(object) = value
            && !rules.declared_by_fold.is_empty()
        {
            for (name, _) in object {
                let is_alias = self.aliases_a_declared_name(rules, name);
                if self.stopped {
                    // The work bound was reached while folding: `give_up` recorded it.
                    return found;
                }
                if !is_alias {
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
                    return found;
                }
            }
        }
        // An array pattern can contain object members at any depth. Root
        // object names have already been checked against declared_by_fold.
        for pattern in rules
            .constant
            .iter()
            .chain(rules.enumeration.iter().flatten())
        {
            if let (Value::Object(pattern), Value::Object(object)) = (pattern, value) {
                found |= self.refuse_nested_pattern_object_aliases(pattern, object, 0);
            } else if matches!(pattern, Value::Array(_)) {
                found |= self.refuse_nested_pattern_value_aliases(pattern, value, 0);
            }
            if self.stopped {
                return found;
            }
        }
        found
    }

    /// Recursively checks nested members of `object` against `pattern` (from a
    /// `const` or `enum` value) for case-folded key aliases (`S7`). Top-level
    /// keys are already covered by `declared_by_fold`; this walks into nested
    /// objects and arrays along matching keys/indices under the work budget.
    fn refuse_nested_pattern_object_aliases(
        &mut self,
        pattern: &Object,
        object: &'i Object,
        depth: usize,
    ) -> bool {
        if depth > CanonLimits::MAX_DEPTH {
            self.give_up();
            return false;
        }
        let mut found = false;
        for (name, member) in object {
            if let Some(pattern_member) = pattern.get(name) {
                self.path.push(Seg::Key(name));
                found |= self.refuse_nested_pattern_value_aliases(
                    pattern_member,
                    member,
                    depth.saturating_add(1),
                );
                self.path.pop();
                if self.stopped {
                    return found;
                }
            }
        }
        found
    }

    fn refuse_nested_pattern_value_aliases(
        &mut self,
        pattern: &Value,
        value: &'i Value,
        depth: usize,
    ) -> bool {
        if depth > CanonLimits::MAX_DEPTH {
            self.give_up();
            return false;
        }
        match (pattern, value) {
            (Value::Object(pobj), Value::Object(iobj)) => {
                if !self.charge_value_work(1_usize.saturating_add(pobj.len())) {
                    return false;
                }
                let mut found = false;
                for (iname, ival) in iobj {
                    if let Some(pval) = pobj.get(iname) {
                        self.path.push(Seg::Key(iname));
                        found |= self.refuse_nested_pattern_value_aliases(
                            pval,
                            ival,
                            depth.saturating_add(1),
                        );
                        self.path.pop();
                        if self.stopped {
                            return found;
                        }
                        continue;
                    }
                    let fold_cost = 1_usize.saturating_add(iname.len() / 16);
                    if !self.charge_value_work(fold_cost) {
                        return found;
                    }
                    let folded_instance = fold_key(iname);
                    let mut is_alias = false;
                    for (pname, _) in pobj {
                        let pcost = 1_usize.saturating_add(pname.len() / 16);
                        if !self.charge_value_work(pcost) {
                            return found;
                        }
                        if fold_key(pname) == folded_instance {
                            is_alias = true;
                            break;
                        }
                    }
                    if is_alias {
                        found = true;
                        self.path.push(Seg::Key(iname));
                        self.violations.push(Violation {
                            pointer: pointer(&self.path, MAX_POINTER_BYTES),
                            keyword: Keyword::AliasedName,
                        });
                        self.path.pop();
                        if self.violations.len() >= self.schema.max_errors {
                            self.stopped = true;
                            return found;
                        }
                    }
                }
                found
            }
            (Value::Array(parr), Value::Array(iarr)) => {
                if !self.charge_value_work(1_usize.saturating_add(parr.len().min(iarr.len()))) {
                    return false;
                }
                let mut found = false;
                for (index, (pitem, iitem)) in parr.iter().zip(iarr.iter()).enumerate() {
                    self.path.push(Seg::Index(index));
                    found |= self.refuse_nested_pattern_value_aliases(
                        pitem,
                        iitem,
                        depth.saturating_add(1),
                    );
                    self.path.pop();
                    if self.stopped {
                        return found;
                    }
                }
                found
            }
            _ => false,
        }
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
        // nothing. At `MEMO_CAPACITY`, evict an older entry so active `$ref`
        // DAG nodes on the current value remain memoized without exceeding
        // bounded memory (`AG-AUD-022`).
        if !self.stopped {
            if self.memo.len() >= MEMO_CAPACITY
                && !self.memo.contains_key(&key)
                && let Some(evict) = self.memo.keys().next().copied()
            {
                self.memo.remove(&evict);
            }
            self.memo.insert(key, verdict);
        }
        verdict
    }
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

/// Out-of-line deep-value checks (`enum`, `const`, `uniqueItems`) so their
/// local hash tables and scratch state never inflate the recursive `check`
/// stack frame on small debug-build stacks.
impl Run<'_, '_> {
    #[inline(never)]
    fn check_enum(
        &mut self,
        index: Option<&crate::model::EnumIndex>,
        members: &[Value],
        value: &Value,
    ) -> bool {
        if let Some(index) = index {
            let (h, nodes) = hash_value_counted(index.hasher(), value);
            if !self.charge_value_work(nodes) {
                return false;
            }
            if let Some(bucket) = index.bucket(h) {
                for &member_idx in bucket {
                    if !self.charge_value_work(nodes) {
                        return false;
                    }
                    if members
                        .get(member_idx)
                        .is_some_and(|member| member == value)
                    {
                        return true;
                    }
                }
            }
            false
        } else {
            let (_, nodes) = hash_value_counted(&self.unique_hasher, value);
            for member in members {
                if !self.charge_value_work(nodes) {
                    return false;
                }
                if member == value {
                    return true;
                }
            }
            false
        }
    }

    #[inline(never)]
    fn check_const(&mut self, constant: &Value, value: &Value) -> bool {
        let (_, nodes) = hash_value_counted(&self.unique_hasher, value);
        if !self.charge_value_work(nodes) {
            return false;
        }
        constant == value
    }

    #[inline(never)]
    fn has_duplicates(&mut self, items: &[Value]) -> bool {
        let mut buckets: HashMap<u64, Vec<usize>> = HashMap::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let (h, nodes) = hash_value_counted(&self.unique_hasher, item);
            if !self.charge_value_work(nodes) {
                return false;
            }
            let bucket = buckets.entry(h).or_default();
            for &prev_idx in bucket.iter() {
                if !self.charge_value_work(nodes) {
                    return false;
                }
                if items.get(prev_idx).is_some_and(|prev| prev == item) {
                    return true;
                }
            }
            bucket.push(idx);
        }
        false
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
        let (verdict, effort) = run_with(&schema, &instance(json!(elements)), None);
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
            assert!(run_with(&schema, &all, None).0.is_ok());
            for limit in [1, 2, 10, 60] {
                let (verdict, effort) = run_with(&schema, &all, Some(limit));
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

    #[test]
    fn large_enum_and_unique_items_enforce_json_equality_and_bounded_work() {
        // Large enum of structured objects + numbers: O(1) indexed lookup must
        // preserve JSON Schema equality (1 == 1.0, key order invariant) and
        // refuse non-members without linear O(|enum| * N) scans.
        let members: Vec<Json> = (0..500)
            .map(|i| json!({"id": i, "meta": {"tag": format!("t{i}"), "n": 1}}))
            .collect();
        let schema = compiled(&json!({
            "type": "array",
            "uniqueItems": true,
            "items": { "enum": members }
        }));
        let valid_items: Vec<Json> = (0..250)
            .map(|i| json!({"meta": {"n": 1.0, "tag": format!("t{i}")}, "id": i}))
            .collect();
        assert!(validate(&schema, &instance(json!(valid_items))).is_ok());

        // Equivalent object with reordered keys and 1.0 vs 1 must trigger UniqueItems.
        let dup_items = json!([
            {"id": 7, "meta": {"tag": "t7", "n": 1}},
            {"meta": {"n": 1.0, "tag": "t7"}, "id": 7}
        ]);
        let err = validate(&schema, &instance(dup_items)).unwrap_err();
        assert_eq!(err.as_slice()[0].keyword, Keyword::UniqueItems);

        // Exceeding the deep-value work budget on uniqueItems fails closed with WorkLimit.
        let nested_schema = compiled(&json!({
            "type": "array",
            "uniqueItems": true,
            "items": { "type": "array", "uniqueItems": true }
        }));
        let big: Vec<Json> = (0..30)
            .map(|i| json!((0..30).map(|j| i * 30 + j).collect::<Vec<_>>()))
            .collect();
        let (res, _) = run_with(&nested_schema, &instance(json!(big)), Some(4));
        let err = res.unwrap_err();
        assert!(
            err.as_slice()
                .iter()
                .any(|v| v.keyword == Keyword::WorkLimit),
            "expected WorkLimit, got {err:?}"
        );
    }

    #[test]
    fn deep_combined_schema_and_instance_nesting_fits_in_small_debug_stack() {
        // Build a 10-step `$ref`/`allOf` chain that recurses into `items` on a
        // 40-deep nested array (~400 combined recursive calls) with `uniqueItems`
        // enabled, running on a 2 MiB worker stack in an unoptimized debug build.
        let mut defs = Map::new();
        for level in 0..10 {
            let next = if level == 9 {
                json!({ "type": "array", "uniqueItems": true, "items": { "$ref": "#/$defs/c0" } })
            } else {
                json!({ "allOf": [{ "$ref": format!("#/$defs/c{}", level + 1) }] })
            };
            defs.insert(format!("c{level}"), next);
        }
        let schema = compiled(&json!({ "$defs": defs, "$ref": "#/$defs/c0" }));

        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let mut deep = json!([]);
                for _ in 0..40 {
                    deep = json!([deep]);
                }
                validate(&schema, &instance(deep)).is_ok()
            })
            .unwrap();
        assert!(handle.join().unwrap());
    }

    #[test]
    fn large_strings_and_folded_keys_charge_byte_proportional_work_budget() {
        // AG-AUD-009: 64 KiB string validated across repeated `allOf` branches
        // with `minLength` / `const` or folded undeclared keys must charge
        // byte-proportional work and hit `WorkLimit` under a tight budget, while
        // folded object keys are cached across branches.
        let branches: Vec<Json> = (0..32)
            .map(|_| {
                json!({
                    "type": "object",
                    "properties": { "declaredName": { "type": "string", "minLength": 1 } }
                })
            })
            .collect();
        let schema = compiled(&json!({ "allOf": branches }));
        let big_str = "a".repeat(65_536);
        let inst = instance(json!({
            "declaredName": big_str,
            "undeclared_extra_key": "ok"
        }));
        // Succeeds under default budget (with `undeclared_extra_key` folded once and cached).
        assert!(validate(&schema, &inst).is_ok());

        // Fails closed with `WorkLimit` when the byte-weighted work budget is tight.
        let (res, _) = run_with(&schema, &inst, Some(20));
        let err = res.unwrap_err();
        assert!(
            err.as_slice()
                .iter()
                .any(|v| v.keyword == Keyword::WorkLimit),
            "expected WorkLimit on large string byte work, got {err:?}"
        );
    }

    #[test]
    fn enum_index_structural_equality_rejects_mismatched_counts() {
        // L-145-1: `EnumIndex::PartialEq` checks indexed item counts rather than
        // unconditionally returning `true`.
        let idx_two = crate::model::EnumIndex::build(&[instance(json!(1)), instance(json!(2))]);
        let idx_two_b = crate::model::EnumIndex::build(&[instance(json!(1)), instance(json!(2))]);
        let idx_one = crate::model::EnumIndex::build(&[instance(json!(1))]);
        assert_eq!(idx_two, idx_two_b);
        assert_ne!(idx_two, idx_one);
    }
}
