//! The type that policy reads, derived from the schema, and its Cedar
//! spelling.
//!
//! Policy never sees raw arguments. It sees a typed record that is built from
//! arguments that passed the schema (see [`project`](crate::project)), and a
//! Cedar schema that declares the record's type makes the policy validator
//! reject, when a bundle is published, a rule that reads an argument that
//! does not exist or reads it at the wrong type.
//!
//! The derivation is deliberately conservative. A property becomes readable
//! only when the keywords of its own subschema prove its type for every value
//! that can pass validation. Whatever cannot be proved is opaque, and policy
//! cannot read it. A policy that cannot see an argument cannot be wrong about
//! it, and a reviewer sees the opaque list.

use tatarus_canon::Value;

use crate::error::SchemaError;
use crate::model::{CompiledSchema, Node, NodeId, Rules, TypeSet};
use crate::text::{Seg, pointer_for_message};

/// How many records may be nested below the input record. `input.a.b.c` may
/// be a record, and a record below that is opaque.
const MAX_RECORD_NESTING: usize = 3;

/// Words that Cedar reserves, which cannot be written as an attribute after a
/// dot in a policy.
const CEDAR_RESERVED_WORDS: [&str; 17] = [
    "true",
    "false",
    "if",
    "then",
    "else",
    "in",
    "is",
    "like",
    "has",
    "permit",
    "forbid",
    "when",
    "unless",
    "principal",
    "action",
    "resource",
    "context",
];

/// The type of a value that policy reads.
///
/// A `Set` is a Cedar set: when arguments are projected, an array loses its
/// order and its duplicates. A policy can ask whether an element is in the
/// set and cannot ask what is at position 0, nor how often something occurs.
///
/// A `Record` lists its attributes as (name, type, required). An attribute
/// that is not required may be absent, and policy has to test with `has`
/// before it reads one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyType {
    /// A Cedar `String`.
    String,
    /// A Cedar `Bool`.
    Bool,
    /// A Cedar `Long`: a 64-bit signed integer.
    Long,
    /// A Cedar `decimal`: a signed decimal with four fractional digits, held
    /// exactly.
    Decimal,
    /// A Cedar `Set` of one type.
    Set(Box<PolicyType>),
    /// A Cedar record: (name, type, required), in name order.
    Record(Vec<(String, PolicyType, bool)>),
}

/// Why policy cannot read a property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpaqueReason {
    /// The subschema does not prove one of the types policy can read: it is a
    /// union (`"type": ["string", "integer"]`), an array of anything other
    /// than one scalar type, a `oneOf`, a `$ref` beside `properties`, `required`,
    /// `allOf`, `anyOf` or `oneOf` that could declare members the target does
    /// not list, or has no type at all.
    UnreadableType,
    /// The name is not a Cedar identifier (`[A-Za-z_][A-Za-z0-9_]*`).
    NotAnIdentifier,
    /// The name is a Cedar reserved word, or starts with two underscores,
    /// which Cedar's JSON form reserves for its own escapes (`__extn`).
    ReservedName,
    /// The object is nested deeper than policy reads.
    TooDeep,
    /// The object has no property that policy can read.
    NothingReadable,
}

/// A property that policy cannot read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueProperty {
    /// The JSON Pointer of the property in the arguments (`/amount`,
    /// `/customer/ssn`), escaped and cut to a fixed length.
    pub pointer: String,
    /// Why.
    pub reason: OpaqueReason,
}

/// What a property's subschema proves.
enum Class {
    Readable { ty: PolicyType, nullable: bool },
    Opaque(OpaqueReason),
}

struct Derive<'n> {
    nodes: &'n [Node],
    max_hops: usize,
    opaque: Vec<OpaqueProperty>,
    opaque_paths: Vec<Vec<String>>,
    opaque_seen: std::collections::HashSet<Vec<String>>,
    /// How many more properties may be looked at. A definition that several
    /// properties refer to is looked at once for each of them, so the work and
    /// the size of the result are not bounded by the size of the schema: a
    /// definition with `q` properties that all refer to itself costs `q` to
    /// the fourth power at the nesting depth that policy reads.
    budget: usize,
    /// Set when `budget` ran out. The derivation stops looking at properties
    /// and the caller refuses the schema.
    exhausted: bool,
}

/// Derives the type of the input record and the list of properties that
/// policy cannot read.
///
/// Looks at no more than `max_properties` properties in all, counting a
/// definition once for every property that refers to it.
///
/// # Errors
///
/// [`SchemaError::PolicyTypeTooLarge`] when the schema makes policy's record
/// larger than that. The schema is refused whole: a record that was cut off
/// would hide arguments from policy without saying which.
pub(crate) fn derive(
    nodes: &[Node],
    root: NodeId,
    max_hops: usize,
    max_properties: usize,
) -> Result<(PolicyType, Vec<OpaqueProperty>), SchemaError> {
    let mut derive = Derive {
        nodes,
        max_hops,
        opaque: Vec::new(),
        opaque_paths: Vec::new(),
        opaque_seen: std::collections::HashSet::new(),
        budget: max_properties,
        exhausted: false,
    };
    let mut path: Vec<&str> = Vec::new();
    let fields = match derive.root_rules(root) {
        Some(rules) => derive.record(rules, 0, &mut path),
        None => Vec::new(),
    };
    if derive.exhausted {
        return Err(SchemaError::PolicyTypeTooLarge {
            max: max_properties,
        });
    }
    Ok((PolicyType::Record(fields), derive.opaque))
}

impl<'n> Derive<'n> {
    fn rules(&self, id: NodeId) -> Option<&'n Rules> {
        match self.nodes.get(id.0) {
            Some(Node::Schema(rules)) => Some(rules),
            Some(Node::True | Node::False) | None => None,
        }
    }

    /// The object schema whose `properties` the arguments are read from: the
    /// root, or what a root that is only a `$ref` points to.
    fn root_rules(&self, root: NodeId) -> Option<&'n Rules> {
        let mut id = root;
        for _ in 0..=self.max_hops {
            let rules = self.rules(id)?;
            match rules.reference {
                Some(target) if !declares_beside_reference(rules) => {
                    id = target;
                }
                Some(_) | None => return Some(rules),
            }
        }
        None
    }

    /// Collects property names (and their subschema nodes) declared anywhere
    /// inside unprojected composition branches (`allOf`, `anyOf`, `oneOf`, or
    /// sibling `$ref`), including `required`-only branches, so reviewers and PAP
    /// never see an empty `opaque_properties()` list when a composed schema hides
    /// arguments from policy (`CCA-031`). Work is strictly bounded by
    /// `visited.len() <= self.nodes.len()`.
    fn collect_composed_properties(
        &self,
        rules: &'n Rules,
    ) -> std::collections::BTreeMap<&'n str, Vec<NodeId>> {
        let mut props: std::collections::BTreeMap<&'n str, Vec<NodeId>> =
            std::collections::BTreeMap::new();
        let mut visited = std::collections::HashSet::new();
        let mut stack: Vec<NodeId> = Vec::new();
        if let Some(target) = rules.reference {
            // A sibling `required` can name fields missing from both sets of
            // `properties`. The map deduplicates them against the target, and
            // `record` skips names already handled as local properties.
            for name in &rules.required {
                props.entry(name.as_str()).or_default();
            }
            stack.push(target);
        }
        for &branch in rules
            .all_of
            .iter()
            .chain(&rules.any_of)
            .chain(&rules.one_of)
        {
            stack.push(branch);
        }
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(sub) = self.rules(id) else {
                continue;
            };
            for (name, &sub_id) in &sub.properties {
                props.entry(name.as_str()).or_default().push(sub_id);
            }
            for req in &sub.required {
                props.entry(req.as_str()).or_default();
            }
            if let Some(target) = sub.reference {
                stack.push(target);
            }
            for &b in sub.all_of.iter().chain(&sub.any_of).chain(&sub.one_of) {
                stack.push(b);
            }
        }
        props
    }

    /// Collects all direct or composed property names declared on `root_id`
    /// itself (used to surface nested properties added to an existing readable
    /// object property inside an `allOf`/`anyOf`/`oneOf` branch).
    fn collect_subschema_property_names(
        &self,
        root_id: NodeId,
    ) -> std::collections::BTreeSet<&'n str> {
        let mut names = std::collections::BTreeSet::new();
        let mut visited = std::collections::HashSet::new();
        let mut stack = vec![root_id];
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(sub) = self.rules(id) else {
                continue;
            };
            for name in sub.properties.keys() {
                names.insert(name.as_str());
            }
            for req in &sub.required {
                names.insert(req.as_str());
            }
            if let Some(target) = sub.reference {
                stack.push(target);
            }
            for &b in sub.all_of.iter().chain(&sub.any_of).chain(&sub.one_of) {
                stack.push(b);
            }
        }
        names
    }

    fn record_opaque(&mut self, path: &[&str], reason: OpaqueReason) {
        let key: Vec<String> = path.iter().map(|part| (*part).to_owned()).collect();
        if self.opaque_seen.insert(key.clone()) {
            let segments: Vec<Seg<'_>> = path.iter().map(|part| Seg::Key(part)).collect();
            let ptr = pointer_for_message(&segments);
            self.opaque.push(OpaqueProperty {
                pointer: ptr,
                reason,
            });
            self.opaque_paths.push(key);
        }
    }

    fn truncate_opaque(&mut self, mark: usize) {
        self.opaque.truncate(mark);
        for removed in self.opaque_paths.drain(mark..) {
            let _ = self.opaque_seen.remove(&removed);
        }
    }

    /// The readable attributes of an object schema. Any property that cannot
    /// be read — including properties declared inside `allOf`, `anyOf`, `oneOf`,
    /// or sibling `$ref` branches — is listed as opaque (`CCA-031`). `nesting`
    /// is the number of records between this one and the input record.
    fn record(
        &mut self,
        rules: &'n Rules,
        nesting: usize,
        path: &mut Vec<&'n str>,
    ) -> Vec<(String, PolicyType, bool)> {
        let composed = self.collect_composed_properties(rules);
        let mut fields = Vec::new();
        for (name, id) in &rules.properties {
            if self.budget == 0 {
                self.exhausted = true;
            }
            if self.exhausted {
                break;
            }
            self.budget = self.budget.saturating_sub(1);
            path.push(name);
            let refusal = match name_problem(name) {
                Some(reason) => Some(reason),
                None => match self.classify(*id, nesting, 0, path) {
                    Class::Readable { ty, nullable } => {
                        // Surface nested properties added to this readable object
                        // property via a sibling composition branch (`CCA-031`).
                        if let PolicyType::Record(ref child_fields) = ty
                            && let Some(extra_nodes) = composed.get(name.as_str())
                        {
                            for &extra_id in extra_nodes {
                                for child_name in self.collect_subschema_property_names(extra_id) {
                                    if child_fields.iter().any(|(n, _, _)| n == child_name) {
                                        continue;
                                    }
                                    if self.budget == 0 {
                                        self.exhausted = true;
                                        break;
                                    }
                                    self.budget = self.budget.saturating_sub(1);
                                    path.push(child_name);
                                    let reason = name_problem(child_name)
                                        .unwrap_or(OpaqueReason::UnreadableType);
                                    self.record_opaque(path, reason);
                                    path.pop();
                                }
                                if self.exhausted {
                                    break;
                                }
                            }
                        }
                        // A null is read as absent, so a nullable property can
                        // be absent even when the schema requires it.
                        let required = !nullable && rules.required.contains(name);
                        fields.push((name.clone(), ty, required));
                        None
                    }
                    Class::Opaque(reason) => Some(reason),
                },
            };
            if let Some(reason) = refusal {
                self.record_opaque(path, reason);
            }
            path.pop();
        }

        if !self.exhausted {
            for name in composed.keys() {
                if rules.properties.contains_key(*name) {
                    continue;
                }
                if self.budget == 0 {
                    self.exhausted = true;
                    break;
                }
                self.budget = self.budget.saturating_sub(1);
                path.push(name);
                let reason = name_problem(name).unwrap_or(OpaqueReason::UnreadableType);
                self.record_opaque(path, reason);
                path.pop();
            }
        }

        fields
    }

    /// What the subschema `id` proves about the property's values.
    fn classify(
        &mut self,
        id: NodeId,
        nesting: usize,
        hops: usize,
        path: &mut Vec<&'n str>,
    ) -> Class {
        let Some(rules) = self.rules(id) else {
            return Class::Opaque(OpaqueReason::UnreadableType);
        };
        // `type` is enforced on every value, so what it names is a fact about
        // every value that passes. Every other keyword only narrows it.
        if let Some(types) = rules.types {
            let nullable = types.has(TypeSet::NULL);
            let rest = types.without(TypeSet::NULL);
            if rest == TypeSet::of(TypeSet::OBJECT) {
                return self.object(rules, nesting, nullable, path);
            }
            let ty = if rest == TypeSet::of(TypeSet::ARRAY) {
                self.set_of(rules)
            } else {
                scalar_of(rest)
            };
            return match ty {
                Some(ty) => Class::Readable { ty, nullable },
                None => Class::Opaque(OpaqueReason::UnreadableType),
            };
        }
        if all_strings(rules.enumeration.as_deref()) {
            return Class::Readable {
                ty: PolicyType::String,
                nullable: false,
            };
        }
        if let Some(inner) = self.nullable_branch(rules) {
            return match self.classify(inner, nesting, hops, path) {
                Class::Readable { ty, .. } => Class::Readable { ty, nullable: true },
                opaque @ Class::Opaque(_) => opaque,
            };
        }
        match rules.reference {
            // In Draft 2020-12 a `$ref` applies beside its siblings, and a
            // sibling `properties`, `required`, `allOf`, `anyOf` or `oneOf` can declare
            // members that pass validation but that the target's record does
            // not list. Following the target would drop them from the
            // projection without listing them as opaque (`CCA-031`), so the
            // property as a whole is opaque, as `root_rules` treats the root.
            Some(_) if declares_beside_reference(rules) => {
                Class::Opaque(OpaqueReason::UnreadableType)
            }
            // Whatever else this subschema says only narrows what the
            // target accepts.
            Some(target) if hops < self.max_hops => {
                self.classify(target, nesting, hops.saturating_add(1), path)
            }
            Some(_) | None => Class::Opaque(OpaqueReason::UnreadableType),
        }
    }

    /// An object property: a record of its readable properties.
    fn object(
        &mut self,
        rules: &'n Rules,
        nesting: usize,
        nullable: bool,
        path: &mut Vec<&'n str>,
    ) -> Class {
        if nesting >= MAX_RECORD_NESTING {
            return Class::Opaque(OpaqueReason::TooDeep);
        }
        let mark = self.opaque.len();
        let fields = self.record(rules, nesting.saturating_add(1), path);
        if fields.is_empty() {
            // The object as a whole is listed instead of each of its
            // properties.
            self.truncate_opaque(mark);
            return Class::Opaque(OpaqueReason::NothingReadable);
        }
        Class::Readable {
            ty: PolicyType::Record(fields),
            nullable,
        }
    }

    /// An array property: a set of one scalar type.
    ///
    /// `prefixItems` makes the first elements follow other subschemas than
    /// `items`, so an array that has it is not a set of one type.
    fn set_of(&self, rules: &Rules) -> Option<PolicyType> {
        if !rules.prefix_items.is_empty() {
            return None;
        }
        let element = self.scalar(rules.items?, 0)?;
        Some(PolicyType::Set(Box::new(element)))
    }

    /// The scalar type that every value of the subschema has, if it proves
    /// one and the value cannot be null.
    fn scalar(&self, id: NodeId, hops: usize) -> Option<PolicyType> {
        let rules = self.rules(id)?;
        if let Some(types) = rules.types {
            return scalar_of(types);
        }
        if all_strings(rules.enumeration.as_deref()) {
            return Some(PolicyType::String);
        }
        match rules.reference {
            Some(target) if hops < self.max_hops => self.scalar(target, hops.saturating_add(1)),
            Some(_) | None => None,
        }
    }

    /// The other branch of `anyOf: [T, {"type": "null"}]`, in either order,
    /// only when no sibling composition or property keywords could hide
    /// additional fields outside `T`.
    fn nullable_branch(&self, rules: &Rules) -> Option<NodeId> {
        if !rules.properties.is_empty()
            || !rules.required.is_empty()
            || !rules.all_of.is_empty()
            || !rules.one_of.is_empty()
            || rules.reference.is_some()
        {
            return None;
        }
        let [first, second] = rules.any_of.as_slice() else {
            return None;
        };
        if self.is_null_only(*first) {
            Some(*second)
        } else if self.is_null_only(*second) {
            Some(*first)
        } else {
            None
        }
    }

    fn is_null_only(&self, id: NodeId) -> bool {
        self.rules(id).is_some_and(|rules| {
            *rules
                == Rules {
                    types: Some(TypeSet::of(TypeSet::NULL)),
                    ..Rules::default()
                }
        })
    }
}

/// Whether a subschema declares property names next to its `$ref`, through
/// `properties`, `required`, or a composition branch. Such a subschema accepts
/// members that the target alone does not list, so it is not read as the target.
fn declares_beside_reference(rules: &Rules) -> bool {
    !rules.properties.is_empty()
        || !rules.required.is_empty()
        || !rules.all_of.is_empty()
        || !rules.any_of.is_empty()
        || !rules.one_of.is_empty()
}

/// The scalar type of a set of exactly one type name.
fn scalar_of(types: TypeSet) -> Option<PolicyType> {
    if types == TypeSet::of(TypeSet::STRING) {
        Some(PolicyType::String)
    } else if types == TypeSet::of(TypeSet::BOOLEAN) {
        Some(PolicyType::Bool)
    } else if types == TypeSet::of(TypeSet::INTEGER) {
        Some(PolicyType::Long)
    } else if types == TypeSet::of(TypeSet::NUMBER) {
        Some(PolicyType::Decimal)
    } else {
        None
    }
}

/// Whether `enum` is present, not empty, and holds strings only.
fn all_strings(values: Option<&[Value]>) -> bool {
    values.is_some_and(|values| {
        !values.is_empty() && values.iter().all(|value| matches!(value, Value::String(_)))
    })
}

/// Why a property name cannot be an attribute that policy reads, if it
/// cannot.
fn name_problem(name: &str) -> Option<OpaqueReason> {
    // Cedar reads a JSON object with the single member `__extn`, `__entity`
    // or `__expr` as an escape, not as a record, and reserves `__cedar` for
    // itself. A name with two leading underscores could turn a caller's
    // argument into an extension value or an entity reference.
    if name.starts_with("__") || CEDAR_RESERVED_WORDS.contains(&name) {
        return Some(OpaqueReason::ReservedName);
    }
    if is_identifier(name) {
        None
    } else {
        Some(OpaqueReason::NotAnIdentifier)
    }
}

/// `[A-Za-z_][A-Za-z0-9_]*`.
fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The type of the record that policy reads as `context.input`, derived from
/// the top-level `properties` of the schema.
///
/// The derivation runs once, in [`compile`](crate::compile). A property is
/// readable when, after following a local `$ref` that has no sibling
/// `properties`, `allOf`, `anyOf` or `oneOf` and taking the nullable
/// form (`anyOf: [T, {"type": "null"}]` or `"type": [T, "null"]`) apart, its
/// subschema is one of:
///
/// - `"type": "string"`, or an `enum` of strings: [`PolicyType::String`];
/// - `"type": "boolean"`: [`PolicyType::Bool`];
/// - `"type": "integer"`: [`PolicyType::Long`];
/// - `"type": "number"`: [`PolicyType::Decimal`], an exact decimal with four
///   fractional digits;
/// - `"type": "array"` whose `items` is one of the scalars above and that has
///   no `prefixItems`: a [`PolicyType::Set`] of it;
/// - `"type": "object"` with readable properties, nested at most three
///   records deep: a [`PolicyType::Record`].
///
/// Every other property is opaque. A property is optional in the record
/// unless the schema requires it and it cannot be null, because an absent
/// property and a null are both absent in the projection, and a Cedar policy
/// has to test with `has` before it reads either.
///
/// The list of properties that are left out, with the reason for each, is
/// [`CompiledSchema::opaque_properties`].
#[must_use]
pub fn policy_type(schema: &CompiledSchema) -> PolicyType {
    schema.policy.clone()
}

/// The type in Cedar schema syntax, as it is written inside the `input`
/// attribute of the context.
///
/// ```
/// use tatarus_schema::{PolicyType, to_cedar_type};
///
/// let input = PolicyType::Record(vec![
///     ("account_id".to_owned(), PolicyType::String, true),
///     ("amount_usd".to_owned(), PolicyType::Decimal, false),
///     ("tags".to_owned(), PolicyType::Set(Box::new(PolicyType::String)), false),
/// ]);
/// assert_eq!(
///     to_cedar_type(&input),
///     r#"{ "account_id": String, "amount_usd"?: decimal, "tags"?: Set<String> }"#
/// );
/// ```
///
/// Attribute names are written as string literals and escaped, so a name that
/// holds a quote or a control character cannot end the literal and add text to
/// the schema. A type derived by [`policy_type`] only ever has identifiers as
/// names, but this function accepts any [`PolicyType`].
#[must_use]
pub fn to_cedar_type(ty: &PolicyType) -> String {
    let mut out = String::new();
    write_type(ty, &mut out);
    out
}

fn write_type(ty: &PolicyType, out: &mut String) {
    match ty {
        PolicyType::String => out.push_str("String"),
        PolicyType::Bool => out.push_str("Bool"),
        PolicyType::Long => out.push_str("Long"),
        PolicyType::Decimal => out.push_str("decimal"),
        PolicyType::Set(element) => {
            out.push_str("Set<");
            write_type(element, out);
            out.push('>');
        }
        PolicyType::Record(fields) => {
            if fields.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{ ");
            for (position, (name, field, required)) in fields.iter().enumerate() {
                if position > 0 {
                    out.push_str(", ");
                }
                write_name(name, out);
                if !required {
                    out.push('?');
                }
                out.push_str(": ");
                write_type(field, out);
            }
            out.push_str(" }");
        }
    }
}

/// Writes an attribute name as a Cedar string literal.
fn write_name(name: &str, out: &mut String) {
    out.push('"');
    for c in name.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_record_is_written_as_braces() {
        assert_eq!(to_cedar_type(&PolicyType::Record(Vec::new())), "{}");
    }

    #[test]
    fn nested_types_are_written_in_cedar_syntax() {
        let ty = PolicyType::Record(vec![
            (
                "customer".to_owned(),
                PolicyType::Record(vec![("id".to_owned(), PolicyType::Long, true)]),
                false,
            ),
            (
                "flags".to_owned(),
                PolicyType::Set(Box::new(PolicyType::Bool)),
                true,
            ),
        ]);
        assert_eq!(
            to_cedar_type(&ty),
            r#"{ "customer"?: { "id": Long }, "flags": Set<Bool> }"#
        );
    }

    #[test]
    fn an_attribute_name_cannot_end_the_literal_and_add_schema_text() {
        let ty = PolicyType::Record(vec![(
            "a\": String, \"b\u{0}\\".to_owned(),
            PolicyType::String,
            true,
        )]);
        assert_eq!(
            to_cedar_type(&ty),
            r#"{ "a\": String, \"b\u{0}\\": String }"#
        );
    }

    #[test]
    fn identifiers_follow_cedar() {
        assert!(is_identifier("amount_usd"));
        assert!(is_identifier("_x1"));
        assert!(!is_identifier(""));
        assert!(!is_identifier("1a"));
        assert!(!is_identifier("a-b"));
        assert!(!is_identifier("a b"));
        assert!(!is_identifier("é"));
        assert_eq!(name_problem("if"), Some(OpaqueReason::ReservedName));
        assert_eq!(name_problem("__extn"), Some(OpaqueReason::ReservedName));
        assert_eq!(name_problem("a-b"), Some(OpaqueReason::NotAnIdentifier));
        assert_eq!(name_problem("amount"), None);
    }
}
