//! The compiled form of a schema.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};

use tatarus_canon::{Number, Value};

use crate::policy::{OpaqueProperty, PolicyType};

/// Hashes a canonical [`Value`] iteratively without allocating intermediate
/// strings, returning `(hash, work_units)` where `work_units` charges both
/// visited JSON nodes and string/key byte volume (`AG-AUD-009`).
///
/// Equal `tatarus_canon::Value`s always produce the same hash: `Number`
/// canonicalizes every safe integer (`1`, `1.0`, `-0.0`) via `as_i64()`, and
/// `Object` iterates keys in canonical sorted order.
pub(crate) fn hash_value_counted(state_builder: &RandomState, root: &Value) -> (u64, usize) {
    let mut hasher = state_builder.build_hasher();
    let mut work: usize = 0;
    let mut stack: Vec<&Value> = vec![root];
    while let Some(value) = stack.pop() {
        work = work.saturating_add(1);
        match value {
            Value::Null => 0_u8.hash(&mut hasher),
            Value::Bool(b) => {
                1_u8.hash(&mut hasher);
                b.hash(&mut hasher);
            }
            Value::Number(n) => {
                2_u8.hash(&mut hasher);
                if let Some(i) = n.as_i64() {
                    0_u8.hash(&mut hasher);
                    i.hash(&mut hasher);
                } else {
                    1_u8.hash(&mut hasher);
                    n.as_f64().to_bits().hash(&mut hasher);
                }
            }
            Value::String(s) => {
                work = work.saturating_add(s.len() / 32);
                3_u8.hash(&mut hasher);
                s.hash(&mut hasher);
            }
            Value::Array(items) => {
                4_u8.hash(&mut hasher);
                items.len().hash(&mut hasher);
                for item in items.iter().rev() {
                    stack.push(item);
                }
            }
            Value::Object(obj) => {
                5_u8.hash(&mut hasher);
                obj.len().hash(&mut hasher);
                // `Object::iter()` yields keys in canonical order, so equal
                // objects hash keys and push values in identical order.
                for (key, val) in obj.iter() {
                    work = work.saturating_add(key.len() / 32);
                    key.hash(&mut hasher);
                    stack.push(val);
                }
            }
        }
    }
    (hasher.finish(), work)
}

/// DoS-resistant hash index over a compiled `enum` list, avoiding O(|enum|)
/// linear scans per instance value.
#[derive(Debug)]
pub(crate) struct EnumIndex {
    item_count: usize,
    hasher: RandomState,
    buckets: HashMap<u64, Vec<usize>>,
}

impl PartialEq for EnumIndex {
    fn eq(&self, other: &Self) -> bool {
        // Each `EnumIndex` owns a per-instance randomized `RandomState`, so
        // bucket keys differ across instances; semantic member equality is
        // checked on `Rules::enumeration` while structural index integrity is
        // verified by matching indexed item counts (`L-145-1`).
        self.item_count == other.item_count
            && self.buckets.values().map(Vec::len).sum::<usize>() == self.item_count
            && other.buckets.values().map(Vec::len).sum::<usize>() == other.item_count
    }
}

impl EnumIndex {
    pub(crate) fn build(items: &[Value]) -> Self {
        let hasher = RandomState::new();
        let mut buckets: HashMap<u64, Vec<usize>> = HashMap::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let (h, _) = hash_value_counted(&hasher, item);
            buckets.entry(h).or_default().push(idx);
        }
        Self {
            item_count: items.len(),
            hasher,
            buckets,
        }
    }

    pub(crate) fn hasher(&self) -> &RandomState {
        &self.hasher
    }

    pub(crate) fn bucket(&self, hash: u64) -> Option<&[usize]> {
        self.buckets.get(&hash).map(Vec::as_slice)
    }
}

/// The place of a subschema in [`CompiledSchema`]'s arena.
///
/// A schema refers to its subschemas by index, not by pointer, because
/// `$ref` makes the graph cyclic. An id is only made by the compiler, and an
/// arena is never changed after it is built, so an id always names a node of
/// the schema it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct NodeId(pub(crate) usize);

/// A subschema.
#[derive(Debug, PartialEq)]
pub(crate) enum Node {
    /// The schema `true`.
    True,
    /// The schema `false`.
    False,
    /// An object schema. Boxed so that the two boolean schemas stay small.
    Schema(Box<Rules>),
}

/// The keywords of an object schema, each in the form validation uses.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Rules {
    pub(crate) types: Option<TypeSet>,
    pub(crate) enumeration: Option<Vec<Value>>,
    pub(crate) enum_index: Option<EnumIndex>,
    pub(crate) constant: Option<Value>,
    pub(crate) required: BTreeSet<String>,
    pub(crate) properties: BTreeMap<String, NodeId>,
    /// The names that `properties` and `required` declare, by their
    /// [`fold_key`](crate::text::fold_key). The compiler refuses a schema in
    /// which two different names share a key, so each key has one name.
    pub(crate) declared_by_fold: BTreeMap<String, String>,
    pub(crate) additional_properties: Option<NodeId>,
    pub(crate) min_properties: Option<u64>,
    pub(crate) max_properties: Option<u64>,
    pub(crate) prefix_items: Vec<NodeId>,
    pub(crate) items: Option<NodeId>,
    pub(crate) min_items: Option<u64>,
    pub(crate) max_items: Option<u64>,
    pub(crate) unique_items: bool,
    pub(crate) min_length: Option<u64>,
    pub(crate) max_length: Option<u64>,
    pub(crate) minimum: Option<Number>,
    pub(crate) maximum: Option<Number>,
    pub(crate) exclusive_minimum: Option<Number>,
    pub(crate) exclusive_maximum: Option<Number>,
    /// A positive integer, kept as a number so that it converts to a double
    /// without a cast.
    pub(crate) multiple_of: Option<Number>,
    pub(crate) all_of: Vec<NodeId>,
    pub(crate) any_of: Vec<NodeId>,
    pub(crate) one_of: Vec<NodeId>,
    pub(crate) not: Option<NodeId>,
    pub(crate) reference: Option<NodeId>,
}

impl Rules {
    /// The subschemas that apply to the same instance value as this one, and
    /// whether each is reached through a `$ref`.
    ///
    /// These are the edges along which validation can recurse without reading
    /// any deeper into the instance. The compiler checks that they form no
    /// cycle and that chains of them are short. Subschemas under `properties`,
    /// `items` and the like apply to a part of the value instead, and each
    /// step along those edges is a step into the instance.
    pub(crate) fn same_value_edges(&self) -> impl Iterator<Item = (NodeId, bool)> + '_ {
        let applicators = self
            .all_of
            .iter()
            .chain(&self.any_of)
            .chain(&self.one_of)
            .chain(self.not.iter())
            .map(|id| (*id, false));
        let reference = self.reference.iter().map(|id| (*id, true));
        applicators.chain(reference)
    }
}

/// A set of the JSON Schema type names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct TypeSet(u8);

impl TypeSet {
    pub(crate) const NULL: u8 = 1;
    pub(crate) const BOOLEAN: u8 = 2;
    pub(crate) const OBJECT: u8 = 4;
    pub(crate) const ARRAY: u8 = 8;
    pub(crate) const NUMBER: u8 = 16;
    pub(crate) const INTEGER: u8 = 32;
    pub(crate) const STRING: u8 = 64;

    /// The bit of a type name, if it is one.
    pub(crate) fn bit_of(name: &str) -> Option<u8> {
        Some(match name {
            "null" => Self::NULL,
            "boolean" => Self::BOOLEAN,
            "object" => Self::OBJECT,
            "array" => Self::ARRAY,
            "number" => Self::NUMBER,
            "integer" => Self::INTEGER,
            "string" => Self::STRING,
            _ => return None,
        })
    }

    /// The set of one bit.
    pub(crate) const fn of(bit: u8) -> Self {
        Self(bit)
    }

    /// Adds a bit.
    pub(crate) const fn with(self, bit: u8) -> Self {
        Self(self.0 | bit)
    }

    /// Whether the bit is in the set.
    pub(crate) const fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    /// The set without the bit.
    pub(crate) const fn without(self, bit: u8) -> Self {
        Self(self.0 & !bit)
    }

    /// Whether the value has one of the types: `integer` accepts any number
    /// with a zero fractional part, as the standard says, so `1.0` is one.
    pub(crate) fn matches(self, value: &Value) -> bool {
        match value {
            Value::Null => self.has(Self::NULL),
            Value::Bool(_) => self.has(Self::BOOLEAN),
            Value::Object(_) => self.has(Self::OBJECT),
            Value::Array(_) => self.has(Self::ARRAY),
            Value::String(_) => self.has(Self::STRING),
            Value::Number(number) => {
                self.has(Self::NUMBER) || (self.has(Self::INTEGER) && is_integral(*number))
            }
        }
    }
}

/// Whether a number has a zero fractional part. A `Number` is always finite.
pub(crate) fn is_integral(number: Number) -> bool {
    number.is_integer() || number.as_f64().fract() == 0.0
}

/// The JSON Schema dialect a schema was compiled under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// JSON Schema Draft 2020-12, which is the default when `$schema` is
    /// absent.
    Draft202012,
    /// JSON Schema Draft-07.
    Draft07,
}

/// A `format` that the schema declares and this validator does not check.
///
/// Draft 2020-12 makes `format` an annotation by default, so not enforcing it
/// is the standard's behaviour. A reviewer who relies on a format (an e-mail
/// address, a URI) has to know it is not checked, and Registry lint shows
/// them this list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredFormat {
    /// The JSON Pointer of the subschema that declares it, in the schema.
    pub pointer: String,
    /// The format name, escaped and cut to a fixed length.
    pub format: String,
}

/// A schema that has been checked and compiled.
///
/// The type has no public constructor except [`compile`](crate::compile), so
/// code that holds one knows that every keyword in the schema was understood
/// and that the limits held. It is immutable, and it is `Send` and `Sync`: a
/// registry compiles a tool's schema once, at registration, and every call
/// shares it.
pub struct CompiledSchema {
    pub(crate) nodes: Vec<Node>,
    pub(crate) dialect: Dialect,
    pub(crate) max_errors: usize,
    pub(crate) formats: Vec<DeclaredFormat>,
    pub(crate) policy: PolicyType,
    pub(crate) opaque: Vec<OpaqueProperty>,
}

impl CompiledSchema {
    /// The root of the schema.
    pub(crate) const ROOT: NodeId = NodeId(0);

    pub(crate) fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id.0)
    }

    /// The dialect the schema was compiled under.
    #[must_use]
    pub const fn dialect(&self) -> Dialect {
        self.dialect
    }

    /// The number of subschemas.
    #[must_use]
    pub fn subschema_count(&self) -> usize {
        self.nodes.len()
    }

    /// The `format` keywords the schema declares. This validator does not
    /// check any format. See [`DeclaredFormat`].
    #[must_use]
    pub fn formats_declared(&self) -> &[DeclaredFormat] {
        &self.formats
    }

    /// The properties that policy cannot read, with the reason for each.
    ///
    /// A reviewer who writes a policy over an argument has to know which
    /// arguments the policy language never sees, and Registry lint shows them
    /// this list. See [`policy_type`](crate::policy_type).
    #[must_use]
    pub fn opaque_properties(&self) -> &[OpaqueProperty] {
        &self.opaque
    }
}

impl fmt::Debug for CompiledSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledSchema")
            .field("dialect", &self.dialect)
            .field("subschemas", &self.nodes.len())
            .field("formats_declared", &self.formats.len())
            .field("opaque_properties", &self.opaque.len())
            .finish()
    }
}
