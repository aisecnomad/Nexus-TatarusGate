//! Compiling a schema: the subset check, the arena, and the termination
//! guarantees.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use tatarus_canon::{Limits as CanonLimits, Number, Object, Value, to_canonical_bytes};

use crate::error::SchemaError;
use crate::limits::Limits;
use crate::model::{
    CompiledSchema, DeclaredFormat, Dialect, Node, NodeId, Rules, TypeSet, is_integral,
};
use crate::policy;
use crate::text::{Seg, excerpt, fold_key, pointer_for_message};

/// Keywords of JSON Schema that this validator knows by name and refuses.
///
/// Each one either needs an ECMAScript regular expression, which cannot be
/// evaluated here both faithfully and in bounded time, or changes how
/// references and annotations resolve, or applies a subschema conditionally.
/// Refusing a keyword by name gives a clearer message than the generic
/// "unknown member", and the list has no other effect: a member that is on
/// no list is refused too.
const REFUSED_KEYWORDS: [&str; 29] = [
    "pattern",
    "patternProperties",
    "propertyNames",
    "if",
    "then",
    "else",
    "contains",
    "minContains",
    "maxContains",
    "dependentRequired",
    "dependentSchemas",
    "dependencies",
    "unevaluatedProperties",
    "unevaluatedItems",
    "additionalItems",
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "$recursiveRef",
    "$recursiveAnchor",
    "$id",
    "$vocabulary",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "id",
    "extends",
    "disallow",
    "divisibleBy",
];

const DIALECT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
const DIALECT_07: &str = "http://json-schema.org/draft-07/schema";

/// Compiles a schema into a validator.
///
/// The schema is walked completely, and the compilation fails on the first
/// keyword it does not implement, naming the keyword and its JSON Pointer.
/// The supported subset, the refused keywords and the reasons for both are
/// in the [crate documentation](crate).
///
/// Everything is checked while the schema is read: its size, its nesting, the
/// number of subschemas, and the one property that makes validation end,
/// which is that no chain of subschemas leads back to itself without reading
/// deeper into the instance.
///
/// # Errors
///
/// [`SchemaError`], and every error is a refusal: a schema that does not
/// compile is never used in part.
pub fn compile(schema: &Value, limits: &Limits) -> Result<CompiledSchema, SchemaError> {
    check_size_and_shape(schema, limits)?;
    let dialect = dialect_of(schema)?;
    let mut compiler = Compiler {
        dialect,
        max_depth: limits.schema_depth(),
        max_nodes: limits.schema_nodes(),
        max_ref_hops: limits.ref_depth(),
        nodes: Vec::new(),
        origins: Vec::new(),
        defs: BTreeMap::new(),
        definitions: BTreeMap::new(),
        formats: Vec::new(),
    };
    compiler.run(schema)?;
    compiler.check_termination()?;
    let (policy, opaque) = policy::derive(
        &compiler.nodes,
        CompiledSchema::ROOT,
        limits.ref_depth(),
        limits.schema_nodes(),
    )?;
    Ok(CompiledSchema {
        nodes: compiler.nodes,
        dialect,
        max_errors: limits.errors(),
        formats: compiler.formats,
        policy,
        opaque,
    })
}

/// Checks the size and the nesting of the schema as a JSON value, before any
/// work is proportional to them.
///
/// Every JSON value takes at least one byte in canonical form, so a count of
/// values above the byte limit already proves the schema too large. The
/// count is made before the children of a container are pushed, so a
/// container that is far too large is refused without being copied.
fn check_size_and_shape(schema: &Value, limits: &Limits) -> Result<(), SchemaError> {
    let max_bytes = limits.schema_bytes();
    let mut count: usize = 1;
    let mut stack: Vec<(&Value, usize)> = vec![(schema, 0)];
    while let Some((value, depth)) = stack.pop() {
        let inner = depth.saturating_add(1);
        let (children, container) = match value {
            Value::Object(object) => (object.len(), true),
            Value::Array(items) => (items.len(), true),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => (0, false),
        };
        if container && inner > CanonLimits::MAX_DEPTH {
            return Err(SchemaError::TooDeep {
                max: CanonLimits::MAX_DEPTH,
            });
        }
        count = count.saturating_add(children);
        if count > max_bytes {
            return Err(SchemaError::TooLarge { max: max_bytes });
        }
        match value {
            Value::Object(object) => stack.extend(object.iter().map(|(_, member)| (member, inner))),
            Value::Array(items) => stack.extend(items.iter().map(|item| (item, inner))),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    // The shape is bounded now, so writing the canonical form is cheap and
    // cannot recurse deeply.
    if to_canonical_bytes(schema).len() > max_bytes {
        return Err(SchemaError::TooLarge { max: max_bytes });
    }
    Ok(())
}

/// Reads `$schema` at the root.
fn dialect_of(schema: &Value) -> Result<Dialect, SchemaError> {
    let Some(declared) = schema.get("$schema") else {
        return Ok(Dialect::Draft202012);
    };
    let unsupported = || SchemaError::UnsupportedDialect {
        pointer: String::new(),
    };
    let text = declared.as_str().ok_or_else(unsupported)?;
    // An empty fragment names the same resource as none.
    let text = text.strip_suffix('#').unwrap_or(text);
    if text == DIALECT_2020_12 {
        Ok(Dialect::Draft202012)
    } else if text == DIALECT_07 {
        Ok(Dialect::Draft07)
    } else {
        Err(unsupported())
    }
}

struct Compiler {
    dialect: Dialect,
    max_depth: usize,
    max_nodes: usize,
    max_ref_hops: usize,
    nodes: Vec<Node>,
    /// The JSON Pointer of each node, for messages. Dropped after compiling.
    origins: Vec<String>,
    /// `#/$defs/<name>`, which `$ref` resolves.
    defs: BTreeMap<String, NodeId>,
    /// `#/definitions/<name>`, which `$ref` resolves.
    definitions: BTreeMap<String, NodeId>,
    formats: Vec<DeclaredFormat>,
}

impl Compiler {
    fn run(&mut self, root: &Value) -> Result<(), SchemaError> {
        let root_id = self.alloc(&[])?;
        // The entries of the root's `$defs` and `definitions` get their ids
        // first, so that a `$ref` finds its target whichever comes first in
        // the schema, and so that a reference cycle has something to point to.
        if let Value::Object(object) = root {
            for keyword in ["$defs", "definitions"] {
                if let Some(Value::Object(entries)) = object.get(keyword) {
                    for (name, _) in entries {
                        let id = self.alloc(&[Seg::Key(keyword), Seg::Key(name)])?;
                        let table = if keyword == "$defs" {
                            &mut self.defs
                        } else {
                            &mut self.definitions
                        };
                        table.insert(name.to_owned(), id);
                    }
                }
            }
        }
        let mut path = Vec::new();
        self.schema(root_id, root, &mut path, 0)
    }

    /// Makes room for a subschema.
    fn alloc(&mut self, path: &[Seg<'_>]) -> Result<NodeId, SchemaError> {
        if self.nodes.len() >= self.max_nodes {
            return Err(SchemaError::TooManySubschemas {
                max: self.max_nodes,
            });
        }
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node::True);
        self.origins.push(pointer_for_message(path));
        Ok(id)
    }

    fn set(&mut self, id: NodeId, node: Node) {
        // An id is only made by `alloc`, so the slot exists.
        if let Some(slot) = self.nodes.get_mut(id.0) {
            *slot = node;
        }
    }

    /// Compiles the subschema `value` into the slot `id`.
    fn schema<'a>(
        &mut self,
        id: NodeId,
        value: &'a Value,
        path: &mut Vec<Seg<'a>>,
        depth: usize,
    ) -> Result<(), SchemaError> {
        if depth > self.max_depth {
            return Err(SchemaError::TooDeep {
                max: self.max_depth,
            });
        }
        match value {
            Value::Bool(true) => {
                self.set(id, Node::True);
                Ok(())
            }
            Value::Bool(false) => {
                self.set(id, Node::False);
                Ok(())
            }
            Value::Object(object) => {
                let rules = self.keywords(object, path, depth)?;
                self.set(id, Node::Schema(Box::new(rules)));
                Ok(())
            }
            Value::Null | Value::Number(_) | Value::String(_) | Value::Array(_) => {
                Err(SchemaError::NotASchema {
                    pointer: pointer_for_message(path),
                })
            }
        }
    }

    /// Compiles the subschema at `path`/`keyword`/`more` into a new node.
    fn child<'a>(
        &mut self,
        value: &'a Value,
        path: &mut Vec<Seg<'a>>,
        depth: usize,
        steps: &[Seg<'a>],
    ) -> Result<NodeId, SchemaError> {
        let base = path.len();
        path.extend_from_slice(steps);
        let result = self.alloc(path).and_then(|id| {
            self.schema(id, value, path, depth.saturating_add(1))
                .map(|()| id)
        });
        path.truncate(base);
        result
    }

    fn keywords<'a>(
        &mut self,
        object: &'a Object,
        path: &mut Vec<Seg<'a>>,
        depth: usize,
    ) -> Result<Rules, SchemaError> {
        let is_root = path.is_empty();
        let mut rules = Rules::default();
        let mut constrained = false;
        for (name, value) in object {
            match name {
                // The dialect was read before compiling. Anywhere but at the
                // root, `$schema` would name a different dialect for part of
                // the schema, which this validator does not do.
                "$schema" if is_root => {}
                "$schema" => {
                    return Err(SchemaError::UnsupportedDialect {
                        pointer: pointer_for_message(path),
                    });
                }
                "$comment" | "title" | "description" | "default" | "examples" | "deprecated"
                | "readOnly" | "writeOnly" => {}
                "format" => {
                    let format = value.as_str().ok_or_else(|| invalid(path, "format"))?;
                    self.formats.push(DeclaredFormat {
                        pointer: pointer_for_message(path),
                        format: excerpt(format),
                    });
                }
                "$defs" => self.definitions("$defs", value, path, depth, is_root)?,
                "definitions" => self.definitions("definitions", value, path, depth, is_root)?,
                "$ref" => {
                    let text = value.as_str().ok_or_else(|| invalid(path, "$ref"))?;
                    rules.reference = Some(self.resolve(text, path)?);
                }
                "type" => {
                    constrained = true;
                    rules.types = Some(parse_types(value).ok_or_else(|| invalid(path, "type"))?);
                }
                "enum" => {
                    constrained = true;
                    let Value::Array(items) = value else {
                        return Err(invalid(path, "enum"));
                    };
                    rules.enum_index = Some(crate::model::EnumIndex::build(items));
                    rules.enumeration = Some(items.clone());
                }
                "const" => {
                    constrained = true;
                    rules.constant = Some(value.clone());
                }
                "required" => {
                    constrained = true;
                    rules.required =
                        parse_required(value).ok_or_else(|| invalid(path, "required"))?;
                }
                "properties" => {
                    constrained = true;
                    let Value::Object(members) = value else {
                        return Err(invalid(path, "properties"));
                    };
                    for (member, sub) in members {
                        let id = self.child(
                            sub,
                            path,
                            depth,
                            &[Seg::Key("properties"), Seg::Key(member)],
                        )?;
                        rules.properties.insert(member.to_owned(), id);
                    }
                }
                "additionalProperties" => {
                    constrained = true;
                    let id = self.child(value, path, depth, &[Seg::Key("additionalProperties")])?;
                    rules.additional_properties = Some(id);
                }
                "minProperties" => {
                    constrained = true;
                    rules.min_properties =
                        Some(count(value).ok_or_else(|| invalid(path, "minProperties"))?);
                }
                "maxProperties" => {
                    constrained = true;
                    rules.max_properties =
                        Some(count(value).ok_or_else(|| invalid(path, "maxProperties"))?);
                }
                "items" => {
                    constrained = true;
                    if let Value::Array(_) = value {
                        return Err(match self.dialect {
                            Dialect::Draft07 => SchemaError::Draft07ArrayItems {
                                pointer: pointer_for_message(path),
                            },
                            Dialect::Draft202012 => invalid(path, "items"),
                        });
                    }
                    let id = self.child(value, path, depth, &[Seg::Key("items")])?;
                    rules.items = Some(id);
                }
                "prefixItems" => {
                    constrained = true;
                    let Value::Array(items) = value else {
                        return Err(invalid(path, "prefixItems"));
                    };
                    if items.is_empty() {
                        return Err(invalid(path, "prefixItems"));
                    }
                    for (index, sub) in items.iter().enumerate() {
                        let id = self.child(
                            sub,
                            path,
                            depth,
                            &[Seg::Key("prefixItems"), Seg::Index(index)],
                        )?;
                        rules.prefix_items.push(id);
                    }
                }
                "minItems" => {
                    constrained = true;
                    rules.min_items = Some(count(value).ok_or_else(|| invalid(path, "minItems"))?);
                }
                "maxItems" => {
                    constrained = true;
                    rules.max_items = Some(count(value).ok_or_else(|| invalid(path, "maxItems"))?);
                }
                "uniqueItems" => {
                    constrained = true;
                    rules.unique_items = value
                        .as_bool()
                        .ok_or_else(|| invalid(path, "uniqueItems"))?;
                }
                "minLength" => {
                    constrained = true;
                    rules.min_length =
                        Some(count(value).ok_or_else(|| invalid(path, "minLength"))?);
                }
                "maxLength" => {
                    constrained = true;
                    rules.max_length =
                        Some(count(value).ok_or_else(|| invalid(path, "maxLength"))?);
                }
                "minimum" => {
                    constrained = true;
                    rules.minimum =
                        Some(value.as_number().ok_or_else(|| invalid(path, "minimum"))?);
                }
                "maximum" => {
                    constrained = true;
                    rules.maximum =
                        Some(value.as_number().ok_or_else(|| invalid(path, "maximum"))?);
                }
                "exclusiveMinimum" => {
                    constrained = true;
                    rules.exclusive_minimum = Some(
                        value
                            .as_number()
                            .ok_or_else(|| invalid(path, "exclusiveMinimum"))?,
                    );
                }
                "exclusiveMaximum" => {
                    constrained = true;
                    rules.exclusive_maximum = Some(
                        value
                            .as_number()
                            .ok_or_else(|| invalid(path, "exclusiveMaximum"))?,
                    );
                }
                "multipleOf" => {
                    constrained = true;
                    let divisor = value
                        .as_number()
                        .ok_or_else(|| invalid(path, "multipleOf"))?;
                    if divisor.as_f64() <= 0.0 {
                        return Err(invalid(path, "multipleOf"));
                    }
                    // Only a divisor that is exact in an `i64` is supported:
                    // 0.1 is not a double, so "a multiple of 0.1" cannot be
                    // decided on doubles without guessing.
                    if divisor.as_i64().is_none() {
                        return Err(SchemaError::UnsupportedMultipleOf {
                            pointer: pointer_for_message(path),
                        });
                    }
                    rules.multiple_of = Some(divisor);
                }
                "allOf" => {
                    constrained = true;
                    rules.all_of = self.branches("allOf", value, path, depth)?;
                }
                "anyOf" => {
                    constrained = true;
                    rules.any_of = self.branches("anyOf", value, path, depth)?;
                }
                "oneOf" => {
                    constrained = true;
                    rules.one_of = self.branches("oneOf", value, path, depth)?;
                }
                "not" => {
                    constrained = true;
                    let id = self.child(value, path, depth, &[Seg::Key("not")])?;
                    rules.not = Some(id);
                }
                other if other.starts_with("x-") => {}
                other if REFUSED_KEYWORDS.contains(&other) => {
                    return Err(SchemaError::UnsupportedKeyword {
                        keyword: excerpt(other),
                        pointer: pointer_for_message(path),
                    });
                }
                other => {
                    return Err(SchemaError::UnknownKeyword {
                        keyword: excerpt(other),
                        pointer: pointer_for_message(path),
                    });
                }
            }
        }
        if self.dialect == Dialect::Draft07 && rules.reference.is_some() && constrained {
            return Err(SchemaError::Draft07RefSiblings {
                pointer: pointer_for_message(path),
            });
        }
        rules.declared_by_fold = declared_by_fold(&rules, path)?;
        Ok(rules)
    }

    /// `allOf`, `anyOf` and `oneOf`: a non-empty array of schemas.
    fn branches<'a>(
        &mut self,
        keyword: &'static str,
        value: &'a Value,
        path: &mut Vec<Seg<'a>>,
        depth: usize,
    ) -> Result<Vec<NodeId>, SchemaError> {
        let Value::Array(items) = value else {
            return Err(SchemaError::InvalidKeyword {
                keyword,
                pointer: pointer_for_message(path),
            });
        };
        if items.is_empty() {
            return Err(SchemaError::InvalidKeyword {
                keyword,
                pointer: pointer_for_message(path),
            });
        }
        let mut ids = Vec::with_capacity(items.len());
        for (index, sub) in items.iter().enumerate() {
            ids.push(self.child(sub, path, depth, &[Seg::Key(keyword), Seg::Index(index)])?);
        }
        Ok(ids)
    }

    /// `$defs` and `definitions`.
    ///
    /// At the root, the entries already have their ids and `$ref` can reach
    /// them. Anywhere else the entries are compiled so that they are checked
    /// like the rest of the schema, and nothing can refer to them: a `$ref`
    /// resolves only against the root.
    fn definitions<'a>(
        &mut self,
        keyword: &'static str,
        value: &'a Value,
        path: &mut Vec<Seg<'a>>,
        depth: usize,
        is_root: bool,
    ) -> Result<(), SchemaError> {
        let Value::Object(entries) = value else {
            return Err(SchemaError::InvalidKeyword {
                keyword,
                pointer: pointer_for_message(path),
            });
        };
        for (name, sub) in entries {
            if is_root {
                let table = if keyword == "$defs" {
                    &self.defs
                } else {
                    &self.definitions
                };
                let Some(id) = table.get(name).copied() else {
                    return Err(SchemaError::InvalidKeyword {
                        keyword,
                        pointer: pointer_for_message(path),
                    });
                };
                let base = path.len();
                path.extend_from_slice(&[Seg::Key(keyword), Seg::Key(name)]);
                let result = self.schema(id, sub, path, depth.saturating_add(1));
                path.truncate(base);
                result?;
            } else {
                self.child(sub, path, depth, &[Seg::Key(keyword), Seg::Key(name)])?;
            }
        }
        Ok(())
    }

    /// Resolves a `$ref` to a node. Only three forms are supported, and all
    /// of them name a place in the same document: `#`, `#/$defs/<name>` and
    /// `#/definitions/<name>`.
    fn resolve(&self, text: &str, path: &[Seg<'_>]) -> Result<NodeId, SchemaError> {
        let unsupported = || SchemaError::UnsupportedRef {
            pointer: pointer_for_message(path),
        };
        let fragment = text.strip_prefix('#').ok_or_else(unsupported)?;
        if fragment.is_empty() {
            return Ok(CompiledSchema::ROOT);
        }
        // RFC 6901 section 6: a pointer in a URI fragment is percent-decoded
        // first and then read as a pointer.
        let decoded = percent_decode(fragment).ok_or_else(unsupported)?;
        let pointer = decoded.strip_prefix('/').ok_or_else(unsupported)?;
        let mut tokens = pointer.split('/');
        let (Some(table), Some(name), None) = (tokens.next(), tokens.next(), tokens.next()) else {
            return Err(unsupported());
        };
        let table = match table {
            "$defs" => &self.defs,
            "definitions" => &self.definitions,
            _ => return Err(unsupported()),
        };
        let name = unescape_token(name).ok_or_else(unsupported)?;
        table
            .get(&name)
            .copied()
            .ok_or_else(|| SchemaError::UnresolvedRef {
                pointer: pointer_for_message(path),
            })
    }

    /// Checks that validation of any instance ends, and in bounded depth.
    ///
    /// Validation recurses along two kinds of edge. A subschema under
    /// `properties`, `items` and the like applies to a part of the instance,
    /// so each such step goes deeper into the instance, which is finite. The
    /// other kind (`allOf`, `anyOf`, `oneOf`, `not`, `$ref`) applies to the
    /// same value, so a cycle of them would never end. The compiler refuses
    /// every such cycle, and every chain of them that is longer than the
    /// limits, so the call depth of validation is at most the chain limit for
    /// every level of the instance.
    fn check_termination(&self) -> Result<(), SchemaError> {
        let mut done: HashMap<NodeId, (usize, usize)> = HashMap::new();
        let mut open: HashSet<NodeId> = HashSet::new();
        for index in 0..self.nodes.len() {
            self.chain(NodeId(index), &mut done, &mut open, 0)?;
        }
        Ok(())
    }

    /// The length of the longest chain of same-value subschemas that starts at
    /// `id`, and the largest number of `$ref` hops on one of them.
    fn chain(
        &self,
        id: NodeId,
        done: &mut HashMap<NodeId, (usize, usize)>,
        open: &mut HashSet<NodeId>,
        depth: usize,
    ) -> Result<(usize, usize), SchemaError> {
        if let Some(known) = done.get(&id) {
            return Ok(*known);
        }
        let origin = || self.origins.get(id.0).cloned().unwrap_or_default();
        if open.contains(&id) {
            return Err(SchemaError::ReferenceCycle { pointer: origin() });
        }
        // The recursion cannot go deeper than this, whatever the schema is.
        if depth > self.max_depth {
            return Err(SchemaError::ChainTooDeep {
                pointer: origin(),
                max: self.max_depth,
            });
        }
        open.insert(id);
        let mut length = 1_usize;
        let mut hops = 0_usize;
        if let Some(Node::Schema(rules)) = self.nodes.get(id.0) {
            for (child, through_ref) in rules.same_value_edges() {
                let (child_length, child_hops) =
                    self.chain(child, done, open, depth.saturating_add(1))?;
                length = length.max(child_length.saturating_add(1));
                hops = hops.max(child_hops.saturating_add(usize::from(through_ref)));
            }
        }
        open.remove(&id);
        if length > self.max_depth {
            return Err(SchemaError::ChainTooDeep {
                pointer: origin(),
                max: self.max_depth,
            });
        }
        if hops > self.max_ref_hops {
            return Err(SchemaError::ReferenceChainTooLong {
                pointer: origin(),
                max: self.max_ref_hops,
            });
        }
        done.insert(id, (length, hops));
        Ok((length, hops))
    }
}

/// `type`: a type name, or a non-empty array of distinct type names.
fn parse_types(value: &Value) -> Option<TypeSet> {
    match value {
        Value::String(name) => TypeSet::bit_of(name).map(TypeSet::of),
        Value::Array(names) if !names.is_empty() => {
            let mut set = TypeSet::default();
            for name in names {
                let bit = TypeSet::bit_of(name.as_str()?)?;
                if set.has(bit) {
                    return None;
                }
                set = set.with(bit);
            }
            Some(set)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            None
        }
    }
}

/// The names that an object schema declares, by their fold key.
///
/// A reader that ignores case binds `Path` and `path` to one field, and policy
/// reads them as two arguments. A schema that declares both has no one
/// meaning, so it is refused here, when the tool is registered, and not when a
/// call arrives. A name that `properties`, `required`, `const` or `enum` all
/// give is one name; including top-level object keys from `const` and `enum`
/// prevents a case-folded member name such as `{"Force": true}` from slipping
/// past a guard such as `{"not": {"const": {"force": true}}}` (`S7`).
fn declared_by_fold(
    rules: &Rules,
    path: &[Seg<'_>],
) -> Result<BTreeMap<String, String>, SchemaError> {
    let mut declared: BTreeMap<String, String> = BTreeMap::new();
    let const_keys = rules
        .constant
        .as_ref()
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|obj| obj.iter().map(|(k, _)| k));
    let enum_keys = rules
        .enumeration
        .iter()
        .flatten()
        .filter_map(Value::as_object)
        .flat_map(|obj| obj.iter().map(|(k, _)| k));
    for name in rules
        .properties
        .keys()
        .map(String::as_str)
        .chain(rules.required.iter().map(String::as_str))
        .chain(const_keys)
        .chain(enum_keys)
    {
        match declared.entry(fold_key(name)) {
            Entry::Vacant(slot) => {
                slot.insert(name.to_owned());
            }
            Entry::Occupied(slot) if slot.get() == name => {}
            Entry::Occupied(slot) => {
                return Err(SchemaError::AmbiguousPropertyNames {
                    pointer: pointer_for_message(path),
                    first: excerpt(slot.get()),
                    second: excerpt(name),
                });
            }
        }
    }
    Ok(declared)
}

/// `required`: an array of distinct strings. A set, so that checking for a
/// repeated name does not cost a pass over the names read so far: an array of
/// tens of thousands of names must not take quadratic time to compile.
fn parse_required(value: &Value) -> Option<BTreeSet<String>> {
    let Value::Array(items) = value else {
        return None;
    };
    let mut names = BTreeSet::new();
    for item in items {
        if !names.insert(item.as_str()?.to_owned()) {
            return None;
        }
    }
    Some(names)
}

/// A non-negative integer, as `minLength` and its kin take. `2.0` is one, as
/// the standard says. An integer too large for a double to count exactly
/// reads as the largest count, which no instance can reach: a `maxItems` that
/// large never refuses, and a `minItems` that large always does.
fn count(value: &Value) -> Option<u64> {
    let number: Number = value.as_number()?;
    if let Some(exact) = number.as_i64() {
        return u64::try_from(exact).ok();
    }
    (is_integral(number) && number.as_f64() > 0.0).then_some(u64::MAX)
}

/// Decodes `%XX` escapes. `None` when an escape is malformed or the result is
/// not UTF-8.
fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            out.push(u8::try_from(high.checked_mul(16)?.checked_add(low)?).ok()?);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).ok()
}

/// Turns one reference token of a JSON Pointer into the name it stands for:
/// `~1` is `/` and `~0` is `~`, and no other escape exists.
fn unescape_token(token: &str) -> Option<String> {
    let mut name = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next()? {
                '0' => name.push('~'),
                '1' => name.push('/'),
                _ => return None,
            }
        } else {
            name.push(c);
        }
    }
    Some(name)
}

fn invalid(path: &[Seg<'_>], keyword: &'static str) -> SchemaError {
    SchemaError::InvalidKeyword {
        keyword,
        pointer: pointer_for_message(path),
    }
}
