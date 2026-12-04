//! Equality of JSON values for `enum`, `const` and `uniqueItems`, at a cost
//! that does not grow with the number of times a value is compared.
//!
//! Comparing two values directly costs time in proportion to their size, and a
//! schema can ask for the same comparison many times: `allOf` with a thousand
//! copies of `{"uniqueItems": true}`, a recursive schema that checks
//! `uniqueItems` at every level of a nested array, or an `enum` of ten thousand
//! members applied to every element of a long array. So a run names each value
//! it compares once, by its structure, and compares names from then on.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use tatarus_canon::Value;

/// A value, named up to JSON equality within one run of validation: two
/// values that the run has named have the same id exactly when they are
/// equal. `1` and `1.0` are equal, and so are two objects whose members
/// arrived in different orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ValueId(u32);

/// What a value is, with each value inside it replaced by its id.
///
/// Two values are equal exactly when their shapes are equal, because the ids
/// of their parts are equal exactly when the parts are. This is the equality
/// that [`Value`]'s `==` gives, and the equality that the canonical form gives
/// (`tatarus_canon` keeps the two the same), which is the one the standard asks
/// for.
#[derive(Debug, PartialEq, Eq, Hash)]
enum Shape<'v> {
    Null,
    Bool(bool),
    /// An integer within the safe range. A `Number` holds every integral value
    /// in that range this way, `1.0` and negative zero included.
    Integer(i64),
    /// The bits of any other number. Such a number is a finite double that is
    /// neither zero nor an integer in the safe range, so its bits name it
    /// exactly and `==` on doubles agrees with `==` on the bits.
    Double(u64),
    String(&'v str),
    Array(Box<[ValueId]>),
    /// Members in the order an `Object` iterates them, which depends on the
    /// names alone, so equal objects list their members in the same order.
    Object(Box<[(&'v str, ValueId)]>),
}

/// Names values up to equality, for one run.
///
/// # Cost
///
/// The work is counted in units, and the count is checked against a budget
/// that the caller sets. Each unit is a constant amount of hashing or
/// comparing. Naming a value charges one unit, a string also its length in
/// bytes, and an object also one unit and the length of the name for each
/// member. An array or object is named once, because its id is kept by its
/// address. A string, number, boolean or null is named as part of the array
/// or object that holds it, and once more if it is asked for on its own, when
/// its id is kept as well. So naming every value of a tree costs at most twice
/// its [`weight`]. Callers charge their own work to the same count (see
/// [`Interner::charge`]).
pub(crate) struct Interner<'v> {
    /// The id of each shape named so far.
    ids: HashMap<Shape<'v>, ValueId>,
    /// The ids kept by the address of the value: every array and object named,
    /// and every value asked for on its own. A value outlives the run, so its
    /// address names it for that long.
    by_address: HashMap<usize, ValueId>,
    /// Units of work charged so far.
    work: usize,
    /// The most units of work allowed.
    budget: usize,
}

impl<'v> Interner<'v> {
    /// An interner that allows `budget` units of work.
    pub(crate) fn new(budget: usize) -> Self {
        Self {
            ids: HashMap::new(),
            by_address: HashMap::new(),
            work: 0,
            budget,
        }
    }

    /// The units of work charged so far.
    #[cfg(test)]
    pub(crate) const fn work(&self) -> usize {
        self.work
    }

    /// Charges `units` of work. `None` when the budget does not allow them,
    /// and then the run must stop: the count is never reset.
    pub(crate) fn charge(&mut self, units: usize) -> Option<()> {
        self.work = self.work.saturating_add(units);
        (self.work <= self.budget).then_some(())
    }

    /// The id of `value`. `None` when the budget does not allow the work, or
    /// when the run has named more than 2^32 different values; either way the
    /// caller must refuse.
    pub(crate) fn id(&mut self, value: &'v Value) -> Option<ValueId> {
        let address = address_of(value);
        if let Some(id) = self.by_address.get(&address) {
            return Some(*id);
        }
        let id = match value {
            Value::Array(_) | Value::Object(_) => self.tree(value)?,
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                self.scalar(value)?
            }
        };
        self.by_address.insert(address, id);
        Some(id)
    }

    /// Names the arrays and objects of a tree that have no id yet, children
    /// first, with a stack of its own: a value built to be deep cannot make
    /// this recurse.
    fn tree(&mut self, root: &'v Value) -> Option<ValueId> {
        let mut stack: Vec<(&'v Value, bool)> = Vec::from([(root, false)]);
        while let Some((value, parts_named)) = stack.pop() {
            if parts_named {
                let id = self.container(value)?;
                self.by_address.insert(address_of(value), id);
                continue;
            }
            stack.push((value, true));
            match value {
                Value::Array(items) => {
                    for item in items {
                        if self.needs_naming(item) {
                            stack.push((item, false));
                        }
                    }
                }
                Value::Object(object) => {
                    for (_, member) in object {
                        if self.needs_naming(member) {
                            stack.push((member, false));
                        }
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }
        self.by_address.get(&address_of(root)).copied()
    }

    /// Whether `value` is an array or object without an id yet.
    fn needs_naming(&self, value: &Value) -> bool {
        matches!(value, Value::Array(_) | Value::Object(_))
            && !self.by_address.contains_key(&address_of(value))
    }

    /// Names an array or object whose arrays and objects are named.
    fn container(&mut self, value: &'v Value) -> Option<ValueId> {
        let shape = match value {
            Value::Array(items) => {
                let mut ids = Vec::with_capacity(items.len());
                for item in items {
                    ids.push(self.part(item)?);
                }
                Shape::Array(ids.into_boxed_slice())
            }
            Value::Object(object) => {
                let mut members = Vec::with_capacity(object.len());
                for (name, member) in object {
                    self.charge(name.len().saturating_add(1))?;
                    members.push((name, self.part(member)?));
                }
                Shape::Object(members.into_boxed_slice())
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                return self.scalar(value);
            }
        };
        self.charge(1)?;
        self.intern(shape)
    }

    /// The id of a value inside an array or object that is being named.
    ///
    /// An array or object there was named before its parent, so its id is
    /// kept. If it were not, the walk would be wrong, and the answer is `None`,
    /// which the caller turns into a refusal.
    fn part(&mut self, value: &'v Value) -> Option<ValueId> {
        match value {
            Value::Array(_) | Value::Object(_) => self.by_address.get(&address_of(value)).copied(),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                self.scalar(value)
            }
        }
    }

    /// Names a string, number, boolean or null.
    fn scalar(&mut self, value: &'v Value) -> Option<ValueId> {
        let shape = match value {
            Value::Null => Shape::Null,
            Value::Bool(flag) => Shape::Bool(*flag),
            Value::Number(number) => match number.as_i64() {
                Some(integer) => Shape::Integer(integer),
                None => Shape::Double(number.as_f64().to_bits()),
            },
            Value::String(text) => {
                self.charge(text.len())?;
                Shape::String(text.as_str())
            }
            // Not a scalar: never asked for here.
            Value::Array(_) | Value::Object(_) => return None,
        };
        self.charge(1)?;
        self.intern(shape)
    }

    fn intern(&mut self, shape: Shape<'v>) -> Option<ValueId> {
        let next = self.ids.len();
        match self.ids.entry(shape) {
            Entry::Occupied(entry) => Some(*entry.get()),
            Entry::Vacant(entry) => {
                let id = ValueId(u32::try_from(next).ok()?);
                entry.insert(id);
                Some(id)
            }
        }
    }
}

/// The address of a value, which names it for as long as it is borrowed.
fn address_of(value: &Value) -> usize {
    std::ptr::from_ref(value).addr()
}

/// The weight of a value: one unit for each value in it and one for each
/// member of an object, plus the length in bytes of each string and each
/// member name. Naming every value of a tree costs at most twice its weight.
///
/// The walk has its own stack, so a deep value cannot make it recurse.
pub(crate) fn weight(value: &Value) -> usize {
    let mut total: usize = 0;
    let mut stack: Vec<&Value> = Vec::from([value]);
    while let Some(value) = stack.pop() {
        total = total.saturating_add(own_weight(value));
        match value {
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(object) => stack.extend(object.iter().map(|(_, member)| member)),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    total
}

/// The part of [`weight`] that belongs to the value itself and not to the
/// values inside it: the value, and its length if it is a string, or its
/// members and their names if it is an object.
fn own_weight(value: &Value) -> usize {
    match value {
        Value::String(text) => text.len().saturating_add(1),
        Value::Object(object) => object.iter().fold(1_usize, |sum, (name, _)| {
            sum.saturating_add(name.len()).saturating_add(1)
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, RngSeed, TestRunner};
    use serde_json::{Value as Json, json};
    use tatarus_canon::{from_serde_json, to_canonical_string};

    use super::*;

    fn value(json: Json) -> Value {
        from_serde_json(&json).unwrap()
    }

    #[test]
    fn equal_values_get_one_id_and_different_values_get_different_ids() {
        let values = [
            value(json!(null)),
            value(json!(true)),
            value(json!(false)),
            value(json!(0)),
            value(json!(-0.0)),
            value(json!(1)),
            value(json!(1.0)),
            value(json!(1.5)),
            // Numbers that differ only in the fraction or in the last place:
            // a name that dropped any of it would give two of these one id.
            value(json!(1.25)),
            value(json!(0.1)),
            value(json!(0.100_000_000_000_000_02)),
            value(json!(1.000_000_000_000_000_2)),
            value(json!(9_007_199_254_740_992.0)),
            value(json!(9_007_199_254_740_994.0)),
            value(json!(1e300)),
            value(json!("")),
            value(json!("1")),
            value(json!([])),
            value(json!([1])),
            value(json!([1.0])),
            value(json!([[1], 2])),
            value(json!([2, [1]])),
            value(json!({})),
            value(json!({"a": 1, "b": [true]})),
            value(json!({"b": [true], "a": 1.0})),
            value(json!({"a": 1})),
            value(json!({"a": [1, {"c": null}]})),
            value(json!({"A": [1, {"c": null}]})),
        ];
        let mut interner = Interner::new(usize::MAX);
        let ids: Vec<ValueId> = values.iter().map(|v| interner.id(v).unwrap()).collect();
        for (i, left) in values.iter().enumerate() {
            for (j, right) in values.iter().enumerate() {
                let same_canonical = to_canonical_string(left) == to_canonical_string(right);
                assert_eq!(left == right, same_canonical, "{i} {j}");
                assert_eq!(ids[i] == ids[j], left == right, "{i} {j}");
            }
        }
    }

    /// Small JSON values in which equal values are often spelled differently:
    /// `1` and `1.0`, members in another order.
    fn small_json() -> impl Strategy<Value = Json> {
        let leaf = prop_oneof!(
            Just(Json::Null),
            any::<bool>().prop_map(Json::Bool),
            (-3_i64..3).prop_map(|n| json!(n)),
            (-12_i32..12).prop_map(|n| json!(f64::from(n) / 4.0)),
            prop::sample::select(["", "a", "A", "ab"].as_slice()).prop_map(|s| json!(s)),
        );
        leaf.prop_recursive(4, 24, 4, |inner| {
            prop_oneof!(
                prop::collection::vec(inner.clone(), 0..4).prop_map(Json::Array),
                prop::collection::vec(
                    (prop::sample::select(["a", "b", "A"].as_slice()), inner),
                    0..3
                )
                .prop_map(|members| {
                    let mut object = serde_json::Map::new();
                    // Insert in reverse as well, so that the order of
                    // arrival differs between equal objects.
                    for (name, member) in members.into_iter().rev() {
                        object.insert(name.to_owned(), member);
                    }
                    Json::Object(object)
                }),
            )
        })
    }

    #[test]
    fn ids_agree_with_equality_and_with_the_canonical_form() {
        let mut runner = TestRunner::new(Config {
            cases: 1_024,
            rng_seed: RngSeed::Fixed(0x7461_7461_7275_7307),
            failure_persistence: None,
            ..Config::default()
        });
        let pairs = prop::collection::vec(small_json(), 2..10);
        runner
            .run(&pairs, |values| {
                let values: Vec<Value> =
                    values.iter().map(|v| from_serde_json(v).unwrap()).collect();
                let mut interner = Interner::new(usize::MAX);
                let ids: Vec<ValueId> = values.iter().map(|v| interner.id(v).unwrap()).collect();
                for (i, left) in values.iter().enumerate() {
                    for (j, right) in values.iter().enumerate() {
                        let canonical = to_canonical_string(left) == to_canonical_string(right);
                        prop_assert_eq!(left == right, canonical);
                        prop_assert_eq!(ids[i] == ids[j], left == right);
                    }
                }
                let weight: usize = values.iter().map(weight).sum();
                prop_assert!(interner.work() <= weight.saturating_mul(2));
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_value_is_named_once_and_its_id_is_kept() {
        let tree = value(json!([[1, 2, "ab"], {"k": [3]}]));
        let mut interner = Interner::new(usize::MAX);
        let first = interner.id(&tree).unwrap();
        let after_first = interner.work();
        assert_eq!(interner.id(&tree).unwrap(), first);
        assert_eq!(interner.work(), after_first);
        // Every value once: at most twice the weight, and here exactly the
        // weight, because nothing was asked for on its own.
        assert_eq!(after_first, weight(&tree));
    }

    #[test]
    fn naming_a_deep_value_does_not_recurse() {
        let mut deep = Value::Null;
        for _ in 0..100_000 {
            deep = Value::Array(Vec::from([deep]));
        }
        let mut interner = Interner::new(usize::MAX);
        assert!(interner.id(&deep).is_some());
        assert_eq!(weight(&deep), 100_001);
        // Dropping a value this deep recurses in `Value`'s own destructor,
        // which is not this crate's to fix: take it apart from the top.
        let mut next = Some(deep);
        while let Some(Value::Array(mut items)) = next {
            next = items.pop();
        }
    }

    #[test]
    fn the_budget_stops_the_work_and_stays_spent() {
        let tree = value(json!(["abcdef", "ghijkl"]));
        let needed = weight(&tree);
        assert!(Interner::new(needed).id(&tree).is_some());
        let null = value(json!(null));
        let mut short = Interner::new(needed.saturating_sub(1));
        assert!(short.id(&tree).is_none());
        // Spent work is never given back: the next request fails too.
        assert!(short.id(&null).is_none());
    }
}
