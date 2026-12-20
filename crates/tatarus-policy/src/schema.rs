//! The Cedar schema that every policy and every request is checked against.
//!
//! The schema is what turns two classes of mistake into load-time refusals
//! instead of run-time surprises. A policy that reads an attribute the schema
//! does not declare, or reads an optional one without a `has` guard, fails
//! strict validation and its bundle is refused. A request whose context does
//! not have exactly the declared shape is refused before any policy runs.
//!
//! Architecture specification, "Rules that hold everywhere": "Policies are
//! validated against a strict schema".

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use cedar_policy::{
    EntityId, EntityTypeName, EntityUid, PolicySet, Schema, SchemaFragment, ValidationMode,
    Validator,
};
use serde_json::{Map, Value};
use tatarus_core::limits::MIB;
use tatarus_core::limits::implementation::JSON_MAX_DEPTH;

use crate::text::sanitize;

/// The Cedar namespace of every entity type and action this library uses.
pub const CEDAR_NAMESPACE: &str = "Tatarus";

/// The name of the action that calls a tool, without its entity type.
pub const ACTION_TOOLS_CALL: &str = "tools/call";

/// The name of the action that lists a tool, without its entity type.
pub const ACTION_TOOLS_LIST: &str = "tools/list";

/// The largest schema text accepted, in bytes. The architecture specification
/// gives no figure. A schema generated from every approved tool definition of
/// a large deployment stays far below this.
pub const MAX_SCHEMA_BYTES: usize = 4 * MIB;

const AGENT_TYPE: &str = "Tatarus::Agent";
const TOOL_TYPE: &str = "Tatarus::Tool";
const ACTION_TYPE: &str = "Tatarus::Action";

/// The deepest nesting of `{` and `<` that schema text may have.
///
/// Cedar reads a schema recursively, and text nested a few hundred levels deep
/// aborts the process on a stack overflow instead of returning an error. A
/// schema that passes the check of argument types nests [`JSON_MAX_DEPTH`] + 1
/// levels at the most: the namespace and the context record around an argument
/// record that is `JSON_MAX_DEPTH - 1` deep. The margin keeps the check of
/// argument types, which says what is wrong, ahead of this one for any schema
/// near that depth.
pub const MAX_SCHEMA_NESTING: usize = JSON_MAX_DEPTH + 8;

/// The type of the context of both actions, as [`BASE_SCHEMA`] names it.
const CONTEXT_TYPE: &str = "CallContext";

/// The common type that a schema may bind to `tools/list` instead of
/// [`CONTEXT_TYPE`]: the same record with every tool argument optional, at
/// every level, because a `tools/list` request carries no arguments
/// (AG-AUD-026). `PolicySchema::parse` accepts it in that form only.
const LIST_CONTEXT_TYPE: &str = "ListContext";

/// The two attributes of the context in which a schema may differ from
/// [`BASE_SCHEMA`], and the only two places that hold tool arguments.
const ARGUMENT_RECORDS: [&str; 2] = ["input", "arg_zones"];

/// The scalar types an argument may have: what a JSON string, integer and
/// boolean become, and the decimal that a caller writes in Cedar's extension
/// form. The names are the ones the base schema uses, which no declaration of
/// a schema that is otherwise the base can shadow.
const ARGUMENT_SCALARS: [&str; 4] = ["String", "Long", "Bool", "decimal"];

/// The base schema: the entities, actions and context attributes this library
/// fills on every request, with an empty `input` record and an empty
/// `arg_zones` record.
///
/// Under this schema no policy can read a tool argument, and a request that
/// carries any argument does not validate. A deployment whose policies read
/// arguments supplies a richer schema through [`PolicySchema::parse`], in
/// which `input` and `arg_zones` declare the arguments of the approved tools.
pub const BASE_SCHEMA: &str = r#"namespace Tatarus {
  entity Agent = {
    namespace: String,
    trust_domain: String,
    entry: String,
    trust_tier: Long,
    autonomy_level: Long,
  };

  entity Tool = {
    namespace: String,
    backend: String,
    audience: String,
    name: String,
    classes: Set<String>,
    effect: String,
    high_impact: Bool,
    server_trust_tier: Long,
    agentic: Bool,
  };

  type Tree = {
    untrusted_content: Bool,
    sensitive_data: Bool,
    assumed: Bool,
  };

  type CallContext = {
    sub: String,
    sub_is_user: Bool,
    scope: Set<String>,
    tree: Tree,
    input: {},
    arg_zones: {},
    record_in_task_scope: Bool,
    task_grant_digest: String,
    task_grant_clauses: Set<String>,
    task_grant_covered: Bool,
    mode: String,
    boundary: Bool,
    high_assurance: Bool,
    hops_left: Long,
    key_custody: String,
    approved_rules: Set<String>,
  };

  action "tools/call", "tools/list" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: CallContext,
  };
}
"#;

/// A policy that reads every fixed attribute at the type this library writes
/// it. It is never evaluated. It is validated in strict mode against a
/// supplied schema: if it passes, the schema declares each of these attributes
/// as required and with the expected type, for both actions.
///
/// The last two terms check that `input` and `arg_zones` are required and are
/// records: `has` on anything else is a type error.
const CONFORMANCE_PROBE: &str = r#"
permit (
  principal is Tatarus::Agent,
  action in [Tatarus::Action::"tools/call", Tatarus::Action::"tools/list"],
  resource is Tatarus::Tool
)
when {
  principal.namespace == "" &&
  principal.trust_domain == "" &&
  principal.entry == "" &&
  principal.trust_tier == 0 &&
  principal.autonomy_level == 0 &&
  resource.namespace == "" &&
  resource.backend == "" &&
  resource.audience == "" &&
  resource.name == "" &&
  resource.classes.contains("") &&
  resource.effect == "" &&
  resource.high_impact &&
  resource.server_trust_tier == 0 &&
  resource.agentic &&
  context.sub == "" &&
  context.sub_is_user &&
  context.scope.contains("") &&
  context.tree.untrusted_content &&
  context.tree.sensitive_data &&
  context.tree.assumed &&
  context.record_in_task_scope &&
  context.task_grant_digest == "" &&
  context.task_grant_clauses.contains("") &&
  context.task_grant_covered &&
  context.mode == "" &&
  context.boundary &&
  context.high_assurance &&
  context.hops_left == 0 &&
  context.key_custody == "" &&
  context.approved_rules.contains("") &&
  (context.input has tatarus_probe || true) &&
  (context.arg_zones has tatarus_probe || true)
};
"#;

/// Why a schema was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    /// The schema text is larger than [`MAX_SCHEMA_BYTES`].
    #[error("schema text is {bytes} bytes; the limit is {max}")]
    TooLarge {
        /// The size that was found.
        bytes: usize,
        /// The largest size accepted.
        max: usize,
    },
    /// The text nests `{` or `<` deeper than [`MAX_SCHEMA_NESTING`]. Cedar
    /// would follow it recursively and could abort the process.
    #[error("schema text nests deeper than {max} levels")]
    TooDeep {
        /// The deepest nesting accepted.
        max: usize,
    },
    /// The text is not a Cedar schema.
    #[error("schema does not parse: {0}")]
    Parse(String),
    /// The schema parses with a warning, such as a declaration that shadows a
    /// built-in type. A schema in which `String` might not mean a string is
    /// refused.
    #[error("schema raises a warning and is refused: {0}")]
    Warning(String),
    /// The schema lacks `tools/call` or `tools/list`. An action beyond these
    /// two is refused earlier, as [`SchemaError::ExceedsBase`].
    #[error("schema must declare exactly the actions tools/call and tools/list in Tatarus")]
    Actions,
    /// The schema lacks a fixed entity type or attribute, declares one as
    /// optional, or gives one another type.
    #[error("schema does not cover the fixed entities and context attributes: {0}")]
    DoesNotCoverBase(String),
    /// The schema declares something that this library never fills in a
    /// request, or gives a tool argument a type that a request cannot carry.
    /// The text names where, as a JSON pointer into the schema's JSON form.
    #[error("schema goes beyond the base schema: {0}")]
    ExceedsBase(String),
    /// A name or policy text built into this library did not parse. This
    /// cannot happen for a correct build and is reported instead of panicking.
    #[error("internal error while preparing the schema: {0}")]
    Internal(&'static str),
}

struct Inner {
    text: String,
    validator: Validator,
    declared: Declared,
    /// `ListContext`, when the schema declares one. Kept apart from
    /// `declared` so a `tools/call` policy is still checked against the
    /// call shape, where those arguments are required.
    list_context: Option<Declared>,
    agent_type: EntityTypeName,
    tool_type: EntityTypeName,
    tools_call: EntityUid,
    tools_list: EntityUid,
}

/// A Cedar schema that has been checked to cover the fixed entities, actions
/// and context attributes.
///
/// A value of this type can only be built by [`PolicySchema::parse`] or
/// [`base_schema`], so code that holds one may rely on those checks. Cloning
/// is cheap: clones share one parsed schema.
#[derive(Clone)]
pub struct PolicySchema {
    inner: Arc<Inner>,
}

impl PolicySchema {
    /// Parses a schema in the Cedar schema syntax and checks that it is the
    /// base schema, except for the types of tool arguments.
    ///
    /// A richer schema keeps every declaration of [`BASE_SCHEMA`] and replaces
    /// the empty `input` and `arg_zones` records with records that declare
    /// tool arguments. Declare an argument that a call may omit as optional
    /// (`amount_usd?: decimal`): strict validation then forces every policy
    /// that reads it to guard the read.
    ///
    /// `tools/list` may have a context type of its own, `ListContext`, which is
    /// `CallContext` with every attribute of `input` optional, at every level
    /// of a record: a `tools/list` request carries no arguments. It must
    /// otherwise be `CallContext` exactly, `arg_zones` included, and only
    /// `tools/list` may use it.
    ///
    /// Nothing else may be added. The comparison is on what the declarations
    /// mean, so comments, white space and the order of declarations may
    /// differ, but a schema that adds an entity relation (`entity Agent in
    /// [Group]`), tags, an annotation, an attribute, an entity type, a common
    /// type or a namespace is refused. Requests never fill any of these, so a
    /// `forbid` over one of them would pass strict validation and never match.
    ///
    /// An argument is a `String`, `Long`, `Bool` or `decimal`, a set of such
    /// a type, or a record of them, written with these plain names and nested
    /// no deeper than a request may be ([`JSON_MAX_DEPTH`] levels, counting
    /// the record itself). An entity or another named type is refused: the
    /// value would be built from an argument that the model chose.
    ///
    /// # Errors
    /// Returns [`SchemaError`] when the text is too large, does not parse,
    /// raises a warning, declares other actions, does not declare every fixed
    /// attribute as required and at its expected type, or goes beyond the base
    /// schema as described above.
    pub fn parse(text: &str) -> Result<Self, SchemaError> {
        if text.len() > MAX_SCHEMA_BYTES {
            return Err(SchemaError::TooLarge {
                bytes: text.len(),
                max: MAX_SCHEMA_BYTES,
            });
        }
        if nests_deeper_than(text, MAX_SCHEMA_NESTING) {
            return Err(SchemaError::TooDeep {
                max: MAX_SCHEMA_NESTING,
            });
        }
        // One parse feeds both the validator and the comparison with the base
        // schema, so what is compared is what is used.
        let (fragment, warnings) = SchemaFragment::from_cedarschema_str(text)
            .map_err(|e| SchemaError::Parse(sanitize(&e.to_string())))?;
        if let Some(warning) = warnings.into_iter().next() {
            return Err(SchemaError::Warning(sanitize(&warning.to_string())));
        }
        let mut document = fragment
            .clone()
            .to_json_value()
            .map_err(|e| SchemaError::Parse(sanitize(&e.to_string())))?;
        let base = base_document()?;
        // `fold_list_context` removes `ListContext` so the rest can be
        // compared with the base schema. Keep the list shape: on
        // `tools/list` every argument is optional, and a whole-value
        // comparison that is safe on `tools/call` can be dodged there.
        let list_shape = document
            .get(CEDAR_NAMESPACE)
            .and_then(|namespace| namespace.get("commonTypes"))
            .and_then(|common| common.get(LIST_CONTEXT_TYPE))
            .cloned();
        // The one declaration that the base schema lacks and a schema may
        // have: it is checked here and taken out, so that what remains is
        // compared with the base schema as a whole.
        fold_list_context(&mut document)?;
        // Before Cedar resolves anything: it follows chains of declarations
        // recursively too, and a few thousand of them abort the process.
        check_declared_names(&document, &base, "", 3)?;
        let schema = Schema::from_schema_fragments([fragment])
            .map_err(|e| SchemaError::Parse(sanitize(&e.to_string())))?;

        let action_type = EntityTypeName::from_str(ACTION_TYPE)
            .map_err(|_| SchemaError::Internal("action type name"))?;
        let tools_call =
            EntityUid::from_type_name_and_id(action_type.clone(), EntityId::new(ACTION_TOOLS_CALL));
        let tools_list =
            EntityUid::from_type_name_and_id(action_type, EntityId::new(ACTION_TOOLS_LIST));

        // This version of the library knows two actions. A schema that
        // declares a third describes requests this library cannot build, and
        // every policy with an unconstrained action would be validated
        // against a context shape that is not checked here.
        let declared: BTreeSet<&EntityUid> = schema.actions().collect();
        let expected: BTreeSet<&EntityUid> = [&tools_call, &tools_list].into_iter().collect();
        if declared != expected {
            return Err(SchemaError::Actions);
        }

        let probe = PolicySet::from_str(CONFORMANCE_PROBE)
            .map_err(|_| SchemaError::Internal("conformance probe"))?;
        let validator = Validator::new(schema);
        let result = validator.validate(&probe, ValidationMode::Strict);
        if let Some(error) = result.validation_errors().next() {
            return Err(SchemaError::DoesNotCoverBase(sanitize(&error.to_string())));
        }
        // Read before the shape check takes the document, and used only after
        // that check has passed, so that a schema of the wrong shape is still
        // refused for the reason that says so.
        let declared = Declared::of(&document);
        let list_declared = list_shape.as_ref().map(|shape| {
            let common = document
                .get(CEDAR_NAMESPACE)
                .and_then(|namespace| namespace.get("commonTypes"))
                .and_then(Value::as_object)?;
            Declared::of_type(shape, common, 0)
        });
        check_shape(document, base)?;
        let declared = declared.ok_or(SchemaError::Internal("declared names"))?;
        let list_declared = match list_declared {
            Some(Some(found)) => Some(found),
            Some(None) => return Err(SchemaError::Internal("list context")),
            None => None,
        };

        Ok(Self {
            inner: Arc::new(Inner {
                text: text.to_owned(),
                validator,
                declared,
                list_context: list_declared,
                agent_type: EntityTypeName::from_str(AGENT_TYPE)
                    .map_err(|_| SchemaError::Internal("agent type name"))?,
                tool_type: EntityTypeName::from_str(TOOL_TYPE)
                    .map_err(|_| SchemaError::Internal("tool type name"))?,
                tools_call,
                tools_list,
            }),
        })
    }

    /// The schema text this value was parsed from.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.inner.text
    }

    /// Whether two values hold the same schema. Two schemas are the same when
    /// their text is identical: no attempt is made to compare meanings.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner) || self.inner.text == other.inner.text
    }

    pub(crate) fn cedar(&self) -> &Schema {
        self.inner.validator.schema()
    }

    pub(crate) fn validator(&self) -> &Validator {
        &self.inner.validator
    }

    /// Whether the schema declares the attribute that a path from a variable
    /// names: `["context", "input", "amount_usd"]`, or `["principal",
    /// "namespace"]`. A `has` test of a name that is not declared is false for
    /// every request this library builds.
    pub(crate) fn declares(&self, path: &[String]) -> bool {
        self.inner.declared.declares(path)
    }

    /// Whether the value that a path from a variable names holds an attribute
    /// that a request may leave out: the value is a record with an optional
    /// attribute, or holds such a record at any depth, as an attribute or as
    /// an element of a set. `["context", "input", "from"]` for an argument
    /// declared as `from: { account: String, currency?: String }`.
    ///
    /// Two such values that differ only in an attribute that one of them
    /// leaves out are different values, so a comparison of the whole value
    /// reads which attributes are there without a `has` test. A path that the
    /// schema does not declare holds nothing.
    ///
    /// The types are those of a `tools/call` request. A policy that can
    /// also run on `tools/list` is checked with
    /// [`Self::holds_an_optional_attribute_on_list`].
    pub(crate) fn holds_an_optional_attribute(&self, path: &[String]) -> bool {
        self.inner.declared.holds_an_optional_attribute(path)
    }

    /// Whether a path can be left out on a `tools/list` request. `ListContext`
    /// makes every argument optional. Without that type, `tools/list` uses
    /// `CallContext` and this matches [`Self::holds_an_optional_attribute`].
    pub(crate) fn holds_an_optional_attribute_on_list(&self, path: &[String]) -> bool {
        if let (Some(list), Some((head, rest))) =
            (self.inner.list_context.as_ref(), path.split_first())
            && head == "context"
        {
            return list.at(rest).is_some_and(|node| node.optional_inside);
        }
        self.holds_an_optional_attribute(path)
    }

    /// Whether a path from a variable is required to be present on every
    /// valid request (`tools/call` and `tools/list`) under this schema.
    pub(crate) fn is_always_present(&self, path: &[String]) -> bool {
        if !self.inner.declared.always_present(path) {
            return false;
        }
        if let (Some(list), Some((head, rest))) =
            (self.inner.list_context.as_ref(), path.split_first())
            && head == "context"
        {
            return list.always_present(rest);
        }
        true
    }

    pub(crate) fn agent_type(&self) -> &EntityTypeName {
        &self.inner.agent_type
    }

    pub(crate) fn tool_type(&self) -> &EntityTypeName {
        &self.inner.tool_type
    }

    pub(crate) fn tools_call(&self) -> &EntityUid {
        &self.inner.tools_call
    }

    pub(crate) fn tools_list(&self) -> &EntityUid {
        &self.inner.tools_list
    }
}

/// Every name that a policy may test with `has`, as a tree that follows the
/// schema: the variables `principal`, `action`, `resource` and `context`, then
/// the attributes of what each one holds, then theirs in turn. A value that is
/// not a record has no names under it.
///
/// It is built from the schema's JSON form, which [`check_shape`] has shown to
/// be the base schema except for the argument records, so what it follows is
/// the base schema's own structure and the argument records.
#[derive(Debug, Default)]
struct Declared {
    /// The attributes of a record, and nothing for any other value.
    names: BTreeMap<String, Declared>,
    /// Whether the value is a record with an optional attribute, or holds one
    /// at any depth, as an attribute or as an element of a set.
    optional_inside: bool,
    /// Whether this attribute is required by its parent record (always true for
    /// top-level variables).
    required: bool,
}

impl Declared {
    fn of(document: &Value) -> Option<Self> {
        let namespace = document.get(CEDAR_NAMESPACE)?;
        let common = namespace.get("commonTypes")?.as_object()?;
        let entities = namespace.get("entityTypes")?;
        let entity = |name: &str| Self::of_type(entities.get(name)?.get("shape")?, common, 0);
        Some(Self {
            names: BTreeMap::from([
                ("principal".to_owned(), entity("Agent")?),
                (
                    "action".to_owned(),
                    Self {
                        required: true,
                        ..Self::default()
                    },
                ),
                ("resource".to_owned(), entity("Tool")?),
                (
                    "context".to_owned(),
                    Self::of_type(common.get(CONTEXT_TYPE)?, common, 0)?,
                ),
            ]),
            // The root holds the variables and is not itself a value.
            optional_inside: false,
            required: true,
        })
    }

    /// The names under one type in Cedar's JSON form. A record has a child for
    /// each attribute. A name that the schema defines as a type, such as `Tree`,
    /// is followed to its definition. Everything else ends the path: a scalar,
    /// a set, an extension type, and a kind of type that a later Cedar adds, so
    /// that a name under one of those is not declared. A set has no names and
    /// holds an optional attribute when its elements do.
    ///
    /// `None` when the types nest deeper than a schema that passed
    /// [`check_shape`] can.
    fn of_type(declared: &Value, common: &Map<String, Value>, depth: usize) -> Option<Self> {
        if depth > MAX_SCHEMA_NESTING {
            return None;
        }
        let below = depth.saturating_add(1);
        let members = declared.as_object()?;
        match members.get("type")?.as_str()? {
            "Record" => {
                let mut names = BTreeMap::new();
                let mut optional_inside = false;
                for (name, attribute) in members.get("attributes")?.as_object()? {
                    let mut inner = Self::of_type(attribute, common, below)?;
                    // The JSON form marks an optional attribute with
                    // `"required": false` and leaves the member out otherwise.
                    let is_optional = attribute.get("required") == Some(&Value::Bool(false));
                    inner.required = !is_optional;
                    optional_inside |= inner.optional_inside || is_optional;
                    names.insert(name.clone(), inner);
                }
                Some(Self {
                    names,
                    optional_inside,
                    required: true,
                })
            }
            "Set" => Some(Self {
                names: BTreeMap::new(),
                optional_inside: match members.get("element") {
                    Some(element) => Self::of_type(element, common, below)?.optional_inside,
                    None => false,
                },
                required: true,
            }),
            "EntityOrCommon" => {
                match members
                    .get("name")?
                    .as_str()
                    .and_then(|name| common.get(name))
                {
                    Some(definition) => Self::of_type(definition, common, below),
                    None => Some(Self {
                        required: true,
                        ..Self::default()
                    }),
                }
            }
            _ => Some(Self {
                required: true,
                ..Self::default()
            }),
        }
    }

    /// The node that a path from a variable names, if every name on it is
    /// declared.
    fn at(&self, path: &[String]) -> Option<&Self> {
        let mut node = self;
        for name in path {
            node = node.names.get(name)?;
        }
        Some(node)
    }

    fn declares(&self, path: &[String]) -> bool {
        self.at(path).is_some()
    }

    fn always_present(&self, path: &[String]) -> bool {
        let mut node = self;
        for name in path {
            let Some(next) = node.names.get(name) else {
                return false;
            };
            if !next.required {
                return false;
            }
            node = next;
        }
        true
    }

    fn holds_an_optional_attribute(&self, path: &[String]) -> bool {
        self.at(path).is_some_and(|node| node.optional_inside)
    }
}

impl fmt::Debug for PolicySchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySchema")
            .field("bytes", &self.inner.text.len())
            .finish_non_exhaustive()
    }
}

/// Checks that a schema, in the JSON form that Cedar gives it, is the base
/// schema except for the two argument records, and that those records declare
/// only types that a request can carry.
///
/// The probe has already shown that the fixed attributes exist with their
/// types. What it cannot show is that nothing else exists: a relation, a tag
/// or an attribute that requests never fill makes a `forbid` over it inert.
/// Equality of the whole document, without the two records, closes that for
/// every kind of declaration at once, including kinds that a later Cedar adds.
fn check_shape(mut document: Value, mut base: Value) -> Result<(), SchemaError> {
    if take_argument_records(&mut base).is_none() {
        return Err(SchemaError::Internal("argument records of the base schema"));
    }
    let Some(records) = take_argument_records(&mut document) else {
        return Err(SchemaError::ExceedsBase(sanitize(&format!(
            "/{CEDAR_NAMESPACE}/commonTypes/{CONTEXT_TYPE} does not hold the records {} and {}",
            ARGUMENT_RECORDS[0], ARGUMENT_RECORDS[1]
        ))));
    };
    if document != base {
        return Err(SchemaError::ExceedsBase(sanitize(&format!(
            "{} differs from the base schema",
            first_difference(&base, &document)
        ))));
    }
    // The probe has shown that both are records, so each is checked from its
    // first level.
    for (name, record) in ARGUMENT_RECORDS.into_iter().zip(&records) {
        check_argument_type(record, 1)
            .map_err(|why| SchemaError::ExceedsBase(sanitize(&format!("{name}: {why}"))))?;
    }
    Ok(())
}

/// Checks a `ListContext` declaration, if the schema has one, and rewrites the
/// document as if `tools/list` used `CallContext`, which the base schema
/// declares for both actions.
///
/// `ListContext` must be the record that `CallContext` is, member for member,
/// except that every attribute of `input`, and of every record inside it, is
/// optional; `arg_zones` must be the same. A type that differed in anything
/// else could declare what requests never carry, which is what the comparison
/// with the base schema refuses. `tools/list`, and only it, must use it, as
/// `{"type": "ListContext"}`.
fn fold_list_context(document: &mut Value) -> Result<(), SchemaError> {
    let exceeds = |why: &str| {
        SchemaError::ExceedsBase(sanitize(&format!(
            "/{CEDAR_NAMESPACE}/commonTypes/{LIST_CONTEXT_TYPE} {why}"
        )))
    };
    let Some(namespace) = document
        .get_mut(CEDAR_NAMESPACE)
        .and_then(Value::as_object_mut)
    else {
        return Ok(());
    };
    let Some(common) = namespace
        .get_mut("commonTypes")
        .and_then(Value::as_object_mut)
    else {
        return Ok(());
    };
    let Some(list) = common.remove(LIST_CONTEXT_TYPE) else {
        return Ok(());
    };
    let Some(call) = common.get(CONTEXT_TYPE) else {
        return Err(exceeds("is declared without CallContext"));
    };
    let [input, _] = ARGUMENT_RECORDS;
    let (mut call_rest, mut list_rest) = (call.clone(), list);
    let (Some(call_input), Some(list_input)) = (
        take_attribute(&mut call_rest, input),
        take_attribute(&mut list_rest, input),
    ) else {
        return Err(exceeds("or CallContext has no `input` record"));
    };
    if list_rest != call_rest {
        return Err(exceeds("differs from CallContext in more than `input`"));
    }
    if list_input != optional_everywhere(&call_input) {
        return Err(exceeds(
            "`input` is not that of CallContext with every attribute optional",
        ));
    }
    let actions = namespace
        .get_mut("actions")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| exceeds("is declared and no action uses it"))?;
    let list_context = serde_json::json!({ "type": LIST_CONTEXT_TYPE });
    for (name, action) in actions.iter_mut() {
        let Some(context) = action
            .get_mut("appliesTo")
            .and_then(|applies| applies.get_mut("context"))
        else {
            continue;
        };
        let uses_list_context = *context == list_context;
        if uses_list_context != (name == ACTION_TOOLS_LIST) {
            return Err(exceeds("is not the context of `tools/list` alone"));
        }
        if uses_list_context {
            *context = serde_json::json!({ "type": CONTEXT_TYPE });
        }
    }
    Ok(())
}

/// Removes one attribute from a record type in Cedar's JSON form.
fn take_attribute(record: &mut Value, name: &str) -> Option<Value> {
    record.get_mut("attributes")?.as_object_mut()?.remove(name)
}

/// A record type in Cedar's JSON form with every attribute optional, at every
/// level of a record, as `tatarus-pap` writes the `input` of `ListContext`.
/// Any other type is returned as it is, a set included: its elements are
/// values, not attributes that a request may leave out.
fn optional_everywhere(declared: &Value) -> Value {
    let mut out = declared.clone();
    if out.get("type").and_then(Value::as_str) == Some("Record")
        && let Some(attributes) = out.get_mut("attributes").and_then(Value::as_object_mut)
    {
        for attribute in attributes.values_mut() {
            let mut optional = optional_everywhere(attribute);
            if let Some(members) = optional.as_object_mut() {
                members.insert("required".to_owned(), Value::Bool(false));
            }
            *attribute = optional;
        }
    }
    out
}

/// A member name as a segment of a JSON pointer.
fn pointer_segment(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// Refuses a namespace, a kind of declaration or a declared name that the base
/// schema does not have, looking `levels` deep: namespaces, then `entityTypes`,
/// `commonTypes` and `actions`, then the names under each.
///
/// This is the part of the comparison with the base schema that does not need
/// a built schema, so it can run before Cedar builds one.
fn check_declared_names(
    supplied: &Value,
    base: &Value,
    pointer: &str,
    levels: usize,
) -> Result<(), SchemaError> {
    let (Some(supplied), Some(base)) = (supplied.as_object(), base.as_object()) else {
        return Ok(());
    };
    for (name, declared) in supplied {
        let here = format!("{pointer}/{}", pointer_segment(name));
        let Some(expected) = base.get(name) else {
            return Err(SchemaError::ExceedsBase(sanitize(&format!(
                "{here} is not declared by the base schema"
            ))));
        };
        if levels > 1 {
            check_declared_names(declared, expected, &here, levels.saturating_sub(1))?;
        }
    }
    Ok(())
}

/// Whether schema text nests `{` and `<` deeper than `max` levels. A string
/// and a `//` comment are skipped, as Cedar's lexer skips them, so a bracket
/// in either does not count. The count can only be too high for text that
/// Cedar would reject, never too low for text that Cedar reads.
fn nests_deeper_than(text: &str, max: usize) -> bool {
    let mut depth = 0_usize;
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'"' => loop {
                // A string ends at the next quote that no backslash escapes.
                match bytes.next() {
                    Some(b'\\') => {
                        bytes.next();
                    }
                    Some(b'"') | None => break,
                    Some(_) => {}
                }
            },
            b'/' if bytes.peek() == Some(&b'/') => {
                // A comment ends at `\n` or at `\r`, as in Cedar's lexer.
                for inside in bytes.by_ref() {
                    if inside == b'\n' || inside == b'\r' {
                        break;
                    }
                }
            }
            b'{' | b'<' => {
                depth = depth.saturating_add(1);
                if depth > max {
                    return true;
                }
            }
            b'}' | b'>' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The base schema in the JSON form that Cedar gives it.
fn base_document() -> Result<Value, SchemaError> {
    let (fragment, _warnings) = SchemaFragment::from_cedarschema_str(BASE_SCHEMA)
        .map_err(|_| SchemaError::Internal("base schema"))?;
    fragment
        .to_json_value()
        .map_err(|_| SchemaError::Internal("base schema document"))
}

/// Removes the two argument records from the context type of a schema and
/// returns them, in the order of [`ARGUMENT_RECORDS`]. `None` when the schema
/// does not have the context type where the base schema has it.
fn take_argument_records(document: &mut Value) -> Option<[Value; 2]> {
    let attributes = document
        .get_mut(CEDAR_NAMESPACE)?
        .get_mut("commonTypes")?
        .get_mut(CONTEXT_TYPE)?
        .get_mut("attributes")?
        .as_object_mut()?;
    let [first, second] = ARGUMENT_RECORDS;
    Some([attributes.remove(first)?, attributes.remove(second)?])
}

/// The first place where two documents differ, as a JSON pointer. The path
/// follows members that both documents have, so its length is bounded by the
/// depth of the base schema and not by the schema that was supplied.
fn first_difference(base: &Value, supplied: &Value) -> String {
    let mut pointer = String::new();
    let (mut base, mut supplied) = (base, supplied);
    while let (Value::Object(in_base), Value::Object(in_supplied)) = (base, supplied) {
        let differing = in_supplied
            .iter()
            .find(|(key, value)| in_base.get(*key) != Some(*value))
            .map(|(key, _)| key)
            .or_else(|| in_base.keys().find(|key| !in_supplied.contains_key(*key)));
        let Some(key) = differing else { break };
        pointer.push('/');
        pointer.push_str(&pointer_segment(key));
        match (in_base.get(key), in_supplied.get(key)) {
            (Some(next_base), Some(next_supplied)) => {
                base = next_base;
                supplied = next_supplied;
            }
            _ => break,
        }
    }
    pointer
}

/// Checks the type of an argument, or of a part of one, in Cedar's JSON form.
///
/// Every member of the form is checked against a short list, so a member that
/// a later Cedar adds (an annotation, an open record) refuses the schema
/// instead of passing unread. `depth` counts the record itself as 1, as
/// `check_bounds` in the request code counts the JSON object.
fn check_argument_type(declared: &Value, depth: usize) -> Result<(), String> {
    if depth > JSON_MAX_DEPTH {
        return Err(format!(
            "a type is nested deeper than the {JSON_MAX_DEPTH} levels a request may have"
        ));
    }
    let Some(members) = declared.as_object() else {
        return Err("a type is not an object".to_owned());
    };
    // `required` is the one member that the JSON form adds to the type of an
    // attribute.
    if members
        .get("required")
        .is_some_and(|flag| !flag.is_boolean())
    {
        return Err("`required` is not a boolean".to_owned());
    }
    let (allowed, kind): (&[&str], _) = match members.get("type").and_then(Value::as_str) {
        Some("EntityOrCommon") => (&["type", "name", "required"], "name"),
        Some("Set") => (&["type", "element", "required"], "element"),
        Some("Record") => (&["type", "attributes", "required"], "attributes"),
        _ => return Err("a type is not a scalar, a set or a record".to_owned()),
    };
    if let Some(extra) = members.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("`{extra}` is not part of an argument type"));
    }
    match (kind, members.get(kind)) {
        ("name", Some(Value::String(name))) if ARGUMENT_SCALARS.contains(&name.as_str()) => Ok(()),
        ("name", Some(Value::String(name))) => Err(format!(
            "`{name}` is not one of {}: an argument is never an entity or another named type",
            ARGUMENT_SCALARS.join(", ")
        )),
        ("element", Some(element)) => check_argument_type(element, depth.saturating_add(1)),
        ("attributes", Some(Value::Object(attributes))) => attributes
            .values()
            .try_for_each(|attribute| check_argument_type(attribute, depth.saturating_add(1))),
        _ => Err("a type is incomplete".to_owned()),
    }
}

/// The base schema, parsed and checked. See [`BASE_SCHEMA`].
///
/// # Errors
/// The built-in text always parses, and a unit test of this crate proves it.
/// The `Result` exists because this library never panics: a caller treats an
/// error here as a broken build and refuses to start.
pub fn base_schema() -> Result<PolicySchema, SchemaError> {
    PolicySchema::parse(BASE_SCHEMA)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_base_schema_parses_and_covers_itself() {
        let schema = base_schema().unwrap();
        assert_eq!(schema.text(), BASE_SCHEMA);
        assert!(schema.same_as(&base_schema().unwrap()));
    }

    #[test]
    fn a_richer_schema_with_typed_arguments_is_accepted() {
        let rich = BASE_SCHEMA
            .replace("input: {},", "input: { amount_usd?: decimal },")
            .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
        let schema = PolicySchema::parse(&rich).unwrap();
        assert!(!schema.same_as(&base_schema().unwrap()));
    }

    #[test]
    fn a_value_holds_an_optional_attribute_when_one_can_be_left_out_at_any_depth() {
        let rich = BASE_SCHEMA
            .replace(
                "input: {},",
                "input: { plain: { a: Long, b: String }, \
                  loose: { a: Long, b?: String }, \
                  deep: { a: { b: { c: Long, d?: Long } } }, \
                  rows: Set<{ a: Long, b?: String }>, \
                  sets: Set<Set<{ a: Long, b?: String }>>, \
                  tags: Set<String>, \
                  solid: Set<{ a: Long }>, \
                  amount?: decimal },",
            )
            .replace("arg_zones: {},", "arg_zones: { plain: Long },");
        let schema = PolicySchema::parse(&rich).unwrap();
        let holds = |path: &str| {
            let path: Vec<String> = path.split('.').map(str::to_owned).collect();
            schema.holds_an_optional_attribute(&path)
        };
        for path in [
            "context.input",
            "context.input.loose",
            "context.input.deep",
            "context.input.deep.a",
            "context.input.deep.a.b",
            "context.input.rows",
            "context.input.sets",
        ] {
            assert!(holds(path), "{path}");
        }
        for path in [
            // Nothing in these can be left out.
            "context.input.plain",
            "context.input.plain.a",
            "context.input.tags",
            "context.input.solid",
            "context.arg_zones",
            "context.tree",
            // An optional attribute is not a value that holds one.
            "context.input.amount",
            "context.input.loose.b",
            "context.input.deep.a.b.d",
            // A name that is not declared holds nothing.
            "context.input.missing",
            "context.input.rows.b",
            // The fixed entities have no optional attribute.
            "principal",
            "resource",
            "action",
        ] {
            assert!(!holds(path), "{path}");
        }
    }

    #[test]
    fn text_that_is_not_a_schema_is_refused() {
        assert!(matches!(
            PolicySchema::parse("entity {"),
            Err(SchemaError::Parse(_))
        ));
    }

    #[test]
    fn an_oversized_schema_is_refused_before_parsing() {
        let big = " ".repeat(MAX_SCHEMA_BYTES + 1);
        assert_eq!(
            PolicySchema::parse(&big).unwrap_err(),
            SchemaError::TooLarge {
                bytes: MAX_SCHEMA_BYTES + 1,
                max: MAX_SCHEMA_BYTES
            }
        );
    }

    #[test]
    fn a_schema_without_a_fixed_attribute_is_refused() {
        for removed in [
            "    approved_rules: Set<String>,\n",
            "    sub_is_user: Bool,\n",
            "    high_impact: Bool,\n",
            "    trust_tier: Long,\n",
            "    input: {},\n",
        ] {
            assert!(BASE_SCHEMA.contains(removed), "{removed:?}");
            let text = BASE_SCHEMA.replace(removed, "");
            assert!(
                matches!(
                    PolicySchema::parse(&text),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema without {removed:?} must be refused"
            );
        }
    }

    #[test]
    fn a_schema_that_retypes_or_weakens_a_fixed_attribute_is_refused() {
        for (from, to) in [
            // Another type.
            ("hops_left: Long,", "hops_left: String,"),
            ("approved_rules: Set<String>,", "approved_rules: Set<Long>,"),
            ("boundary: Bool,", "boundary: String,"),
            ("input: {},", "input: String,"),
            ("arg_zones: {},", "arg_zones: Long,"),
            // Optional where this library always writes it. A policy could
            // then be forced to guard it, and a guard has an else branch.
            (
                "approved_rules: Set<String>,",
                "approved_rules?: Set<String>,",
            ),
            ("untrusted_content: Bool,", "untrusted_content?: Bool,"),
        ] {
            assert!(BASE_SCHEMA.contains(from), "{from:?}");
            let text = BASE_SCHEMA.replace(from, to);
            assert!(
                matches!(
                    PolicySchema::parse(&text),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema with {to:?} must be refused"
            );
        }
    }

    /// The attribute lines of the entities, the context and the types it uses,
    /// as they stand in [`BASE_SCHEMA`], before the action declaration.
    fn attribute_lines() -> Vec<&'static str> {
        let declarations = BASE_SCHEMA.split("  action ").next().unwrap_or_default();
        declarations
            .lines()
            .filter(|line| line.starts_with("    ") && line.trim_end().ends_with(','))
            .collect()
    }

    #[test]
    fn every_fixed_attribute_is_required_and_cannot_be_dropped_or_made_optional() {
        // The conformance probe is the only thing that stops a richer schema
        // from omitting an attribute that requests always carry, or from
        // declaring it optional, which would let a policy read it behind a
        // `has` guard whose else branch the request never exercises. Each
        // attribute is removed and relaxed on its own, so that a term deleted
        // from the probe fails here.
        let lines = attribute_lines();
        // Two entities, the tree type and the context type declare 9 + 5 + 3 +
        // 16 attributes.
        assert_eq!(lines.len(), 33, "{lines:?}");
        for line in lines {
            let dropped = BASE_SCHEMA.replacen(&format!("{line}\n"), "", 1);
            assert_ne!(dropped, BASE_SCHEMA, "{line:?}");
            assert!(
                matches!(
                    PolicySchema::parse(&dropped),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema without {line:?} must be refused"
            );

            let (name, rest) = line.split_once(':').unwrap();
            let relaxed = BASE_SCHEMA.replacen(line, &format!("{name}?:{rest}"), 1);
            assert_ne!(relaxed, BASE_SCHEMA, "{line:?}");
            assert!(
                matches!(
                    PolicySchema::parse(&relaxed),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema with {line:?} made optional must be refused"
            );
        }
    }

    #[test]
    fn a_schema_that_raises_only_a_warning_is_refused() {
        // `decimal` is not used by the base schema, so the shadowing
        // declaration changes no fixed attribute. Cedar accepts the text and
        // warns that the name now hides a built-in type.
        let shadow = BASE_SCHEMA.replace(
            "  type Tree = {",
            "  type decimal = String;\n  type Tree = {",
        );
        assert!(
            matches!(PolicySchema::parse(&shadow), Err(SchemaError::Warning(_))),
            "{:?}",
            PolicySchema::parse(&shadow).map(|_| ())
        );
    }

    #[test]
    fn a_schema_with_another_action_or_a_missing_action_is_refused() {
        let extra = BASE_SCHEMA.replace(
            r#"action "tools/call", "tools/list""#,
            r#"action "tools/call", "tools/list", "resources/read""#,
        );
        assert_eq!(
            goes_beyond_at(&extra),
            Ok("/Tatarus/actions/resources~1read is not declared by the base schema".to_owned())
        );
        let missing = BASE_SCHEMA.replace(
            r#"action "tools/call", "tools/list""#,
            r#"action "tools/call""#,
        );
        assert_eq!(
            PolicySchema::parse(&missing).unwrap_err(),
            SchemaError::Actions
        );
    }

    #[test]
    fn a_schema_that_shadows_a_builtin_type_is_refused() {
        let shadow =
            BASE_SCHEMA.replace("  type Tree = {", "  type String = Long;\n  type Tree = {");
        let err = PolicySchema::parse(&shadow).unwrap_err();
        assert!(
            matches!(
                err,
                SchemaError::Warning(_) | SchemaError::Parse(_) | SchemaError::DoesNotCoverBase(_)
            ),
            "{err:?}"
        );
    }

    /// `BASE_SCHEMA` with the one place that holds `old` changed to `new`.
    fn base_with(old: &str, new: &str) -> String {
        assert_eq!(BASE_SCHEMA.matches(old).count(), 1, "{old:?}");
        BASE_SCHEMA.replacen(old, new, 1)
    }

    /// Where `parse` says that a schema goes beyond the base schema. A schema
    /// that is refused for another reason, or accepted, gives `Err` with what
    /// happened, so that a test cannot pass because of the wrong refusal.
    fn goes_beyond_at(text: &str) -> Result<String, String> {
        match PolicySchema::parse(text) {
            Err(SchemaError::ExceedsBase(place)) => Ok(place),
            other => Err(format!("{:?}", other.map(|_| ()))),
        }
    }

    #[test]
    fn a_schema_that_declares_what_requests_never_carry_is_refused() {
        // Requests build `Agent` and `Tool` with no parents and no tags and
        // fill nothing but the fixed attributes. A schema that declares more
        // lets a forbid over it pass strict validation and never match, which
        // fails open on a rule that looks like it stops something. Each case
        // says where the first difference from the base schema is.
        let agent_end = "    autonomy_level: Long,\n  };";
        let tool_end = "    agentic: Bool,\n  };";
        let context_end = "    approved_rules: Set<String>,\n  };";
        for (what, text, place) in [
            (
                "a parent of Agent that is a declared type",
                base_with("  entity Agent = {", "  entity Agent in [Tool] = {"),
                "/Tatarus/entityTypes/Agent/memberOfTypes",
            ),
            (
                "a parent of Agent that is a new type",
                base_with(
                    "  entity Agent = {",
                    "  entity Quarantine;\n  entity Agent in [Quarantine] = {",
                ),
                "/Tatarus/entityTypes/Quarantine",
            ),
            (
                "tags on Agent",
                base_with(agent_end, "    autonomy_level: Long,\n  } tags String;"),
                "/Tatarus/entityTypes/Agent/tags",
            ),
            (
                "tags on Tool",
                base_with(tool_end, "    agentic: Bool,\n  } tags String;"),
                "/Tatarus/entityTypes/Tool/tags",
            ),
            (
                "an entity type that nothing uses",
                base_with("  type Tree = {", "  entity Group;\n  type Tree = {"),
                "/Tatarus/entityTypes/Group",
            ),
            (
                "an enumerated entity type",
                base_with(
                    "  type Tree = {",
                    "  entity Level enum [\"low\", \"high\"];\n  type Tree = {",
                ),
                "/Tatarus/entityTypes/Level",
            ),
            (
                "an extra attribute of Agent",
                base_with(
                    agent_end,
                    "    autonomy_level: Long,\n    quarantined?: Bool,\n  };",
                ),
                "/Tatarus/entityTypes/Agent/shape/attributes/quarantined",
            ),
            (
                "an extra attribute of Tool",
                base_with(tool_end, "    agentic: Bool,\n    owner?: String,\n  };"),
                "/Tatarus/entityTypes/Tool/shape/attributes/owner",
            ),
            (
                "an extra attribute of the tree",
                base_with(
                    "    assumed: Bool,\n  };",
                    "    assumed: Bool,\n    secret?: Bool,\n  };",
                ),
                "/Tatarus/commonTypes/Tree/attributes/secret",
            ),
            (
                "an extra attribute of the context",
                base_with(
                    context_end,
                    "    approved_rules: Set<String>,\n    extra?: String,\n  };",
                ),
                "/Tatarus/commonTypes/CallContext/attributes/extra",
            ),
            (
                "a common type",
                base_with(
                    "  type Tree = {",
                    "  type Money = decimal;\n  type Tree = {",
                ),
                "/Tatarus/commonTypes/Money",
            ),
            (
                "another namespace",
                format!("{BASE_SCHEMA}\nnamespace Other {{ entity Thing; }}\n"),
                "/Other",
            ),
            (
                "an entity type outside any namespace",
                format!("entity Outside;\n{BASE_SCHEMA}"),
                "/",
            ),
            (
                "an annotation",
                base_with("  entity Tool = {", "  @doc(\"tools\")\n  entity Tool = {"),
                "/Tatarus/entityTypes/Tool/annotations",
            ),
            (
                "an action that applies to another principal",
                base_with("principal: [Agent],", "principal: [Agent, Tool],"),
                "/Tatarus/actions/tools~1call/appliesTo/principalTypes",
            ),
        ] {
            let found = goes_beyond_at(&text).unwrap_or_else(|got| panic!("{what}: {got}"));
            assert!(found.starts_with(place), "{what}: {found}");
        }
    }

    /// `BASE_SCHEMA` with typed arguments and `tools/list` bound to a
    /// `ListContext` built from `list_context`, which receives the text of
    /// `CallContext`'s attributes and may change it.
    fn split_schema(call_input: &str, list_input: &str, edit: impl Fn(String) -> String) -> String {
        let call_context = BASE_SCHEMA
            .split("  type CallContext = {")
            .nth(1)
            .and_then(|rest| rest.split("  };").next())
            .unwrap()
            .to_owned();
        let list_context = edit(
            call_context
                .replace("input: {},", &format!("input: {list_input},"))
                .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },"),
        );
        base_with(
            "  action \"tools/call\", \"tools/list\" appliesTo {\n    principal: [Agent],\n    resource: [Tool],\n    context: CallContext,\n  };",
            &format!(
                "  type ListContext = {{{list_context}  }};\n\n  action \"tools/call\" appliesTo {{\n    principal: [Agent],\n    resource: [Tool],\n    context: CallContext,\n  }};\n\n  action \"tools/list\" appliesTo {{\n    principal: [Agent],\n    resource: [Tool],\n    context: ListContext,\n  }};"
            ),
        )
        .replace("input: {},", &format!("input: {call_input},"))
        .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },")
    }

    const CALL_INPUT: &str =
        "{ amount_usd: decimal, opts: { a: Long, b?: String }, tags: Set<String> }";
    const LIST_INPUT: &str =
        "{ amount_usd?: decimal, opts?: { a?: Long, b?: String }, tags?: Set<String> }";

    #[test]
    fn tools_list_may_have_the_call_context_with_every_argument_optional() {
        // AG-AUD-026: `tatarus-pap` binds `tools/list`, which carries no
        // arguments, to this type. It declares nothing that requests never
        // carry, so it loads.
        let text = split_schema(CALL_INPUT, LIST_INPUT, |c| c);
        assert!(PolicySchema::parse(&text).is_ok(), "{text}");
    }

    #[test]
    fn a_list_context_that_is_more_than_the_call_context_made_optional_is_refused() {
        let place = "/Tatarus/commonTypes/ListContext";
        for (what, text) in [
            (
                "an argument that stays required",
                split_schema(
                    CALL_INPUT,
                    "{ amount_usd: decimal, opts?: { a?: Long, b?: String }, tags?: Set<String> }",
                    |c| c,
                ),
            ),
            (
                "a nested argument that stays required",
                split_schema(
                    CALL_INPUT,
                    "{ amount_usd?: decimal, opts?: { a: Long, b?: String }, tags?: Set<String> }",
                    |c| c,
                ),
            ),
            (
                "an argument that the call context does not declare",
                split_schema(
                    CALL_INPUT,
                    "{ amount_usd?: decimal, opts?: { a?: Long, b?: String }, tags?: Set<String>, x?: Long }",
                    |c| c,
                ),
            ),
            (
                "an argument of another type",
                split_schema(
                    CALL_INPUT,
                    "{ amount_usd?: Long, opts?: { a?: Long, b?: String }, tags?: Set<String> }",
                    |c| c,
                ),
            ),
            (
                "an extra fixed attribute",
                split_schema(CALL_INPUT, LIST_INPUT, |c| {
                    format!("{c}    quarantined: Bool,\n")
                }),
            ),
            (
                "a fixed attribute retyped",
                split_schema(CALL_INPUT, LIST_INPUT, |c| {
                    c.replace("mode: String,", "mode: Long,")
                }),
            ),
            (
                "other zones",
                split_schema(CALL_INPUT, LIST_INPUT, |c| {
                    c.replace(
                        "arg_zones: { amount_usd?: Long },",
                        "arg_zones: { amount_usd?: Long, x?: Long },",
                    )
                }),
            ),
        ] {
            let found = goes_beyond_at(&text).unwrap_or_else(|other| panic!("{what}: {other}"));
            assert!(found.starts_with(place), "{what}: {found}");
        }
    }

    #[test]
    fn a_list_context_must_be_the_context_of_tools_list_alone() {
        let both = split_schema(CALL_INPUT, LIST_INPUT, |c| c).replace(
            "  action \"tools/call\" appliesTo {\n    principal: [Agent],\n    resource: [Tool],\n    context: CallContext,",
            "  action \"tools/call\" appliesTo {\n    principal: [Agent],\n    resource: [Tool],\n    context: ListContext,",
        );
        let unused = split_schema(CALL_INPUT, LIST_INPUT, |c| c).replace(
            "    resource: [Tool],\n    context: ListContext,",
            "    resource: [Tool],\n    context: CallContext,",
        );
        for (what, text) in [("used by tools/call", both), ("used by no action", unused)] {
            let found = goes_beyond_at(&text).unwrap_or_else(|other| panic!("{what}: {other}"));
            assert!(
                found.starts_with("/Tatarus/commonTypes/ListContext"),
                "{what}: {found}"
            );
        }
    }

    #[test]
    fn the_meaning_of_the_schema_counts_and_not_its_text() {
        // Declarations in another order, comments and white space change
        // nothing that a request can tell.
        let blocks: Vec<&str> = BASE_SCHEMA.split("\n\n").collect();
        assert_eq!(blocks.len(), 5, "{blocks:?}");
        let reordered = format!(
            "// The same schema, written in another order.\n{}\n\n{}\n\n{}\n\n{}\n\n{}",
            blocks[0], blocks[3], blocks[2], blocks[1], blocks[4]
        );
        for (what, text) in [
            ("another order", reordered),
            (
                "comments",
                BASE_SCHEMA.replace("  entity Tool = {", "  // The tools.\n  entity Tool = {"),
            ),
            ("white space", BASE_SCHEMA.replace('\n', "\n\n\n")),
        ] {
            assert!(PolicySchema::parse(&text).is_ok(), "{what}");
        }
    }

    #[test]
    fn an_argument_is_never_an_entity_or_a_named_type() {
        // The value of an argument is what the model chose. A type other than
        // the scalars would have Cedar read an escape in that value as an
        // entity or an extension value.
        for (what, from, to) in [
            ("an entity", "input: {},", "input: { who: Agent },"),
            (
                "a set of entities",
                "input: {},",
                "input: { tools: Set<Tool> },",
            ),
            (
                "an entity written with its namespace",
                "input: {},",
                "input: { who: Tatarus::Agent },",
            ),
            ("a common type", "input: {},", "input: { t: Tree },"),
            (
                "an entity inside a record",
                "input: {},",
                "input: { a: { b: Tool } },",
            ),
            (
                "an entity inside a set of records",
                "input: {},",
                "input: { a: Set<{ b: Tool }> },",
            ),
            (
                "an extension other than decimal",
                "input: {},",
                "input: { address: ipaddr },",
            ),
            (
                "a scalar written with its built-in namespace",
                "input: {},",
                "input: { note: __cedar::String },",
            ),
            (
                "an entity in the zones",
                "arg_zones: {},",
                "arg_zones: { who: Agent },",
            ),
            (
                "a common type in the zones",
                "arg_zones: {},",
                "arg_zones: { t: Tree },",
            ),
            (
                "an annotation on an argument",
                "input: {},",
                "input: { @doc(\"note\") note: String },",
            ),
        ] {
            let text = base_with(from, to);
            let place = goes_beyond_at(&text).unwrap_or_else(|got| panic!("{what}: {got}"));
            let record = from.split(':').next().unwrap_or_default();
            assert!(place.starts_with(&format!("{record}: ")), "{what}: {place}");
        }
    }

    #[test]
    fn an_argument_is_a_scalar_a_set_or_a_record_of_them() {
        let rich = BASE_SCHEMA
            .replace(
                "input: {},",
                "input: { amount_usd?: decimal, n: Long, ok?: Bool, note: String, \
                  tags: Set<String>, nested: { a: Long, b?: Set<{ c: Bool, d?: decimal }> } },",
            )
            .replace(
                "arg_zones: {},",
                "arg_zones: { amount_usd?: Long, n: Long, nested?: { a: Long, b?: Set<Long> } },",
            );
        assert!(PolicySchema::parse(&rich).is_ok());
    }

    /// A schema whose `input` has one argument, `sets` sets deep.
    fn nested_sets(sets: usize) -> String {
        let declared = (0..sets).fold("String".to_owned(), |inner, _| format!("Set<{inner}>"));
        base_with("input: {},", &format!("input: {{ deep: {declared} }},"))
    }

    /// A schema whose `input` has one argument, `records` records deep.
    fn nested_records(records: usize) -> String {
        let declared = (0..records).fold("Long".to_owned(), |inner, _| format!("{{ a: {inner} }}"));
        base_with("input: {},", &format!("input: {{ deep: {declared} }},"))
    }

    #[test]
    fn an_argument_may_be_nested_as_deep_as_a_request_may_be_and_no_deeper() {
        // A request is refused when its JSON is deeper than JSON_MAX_DEPTH, the
        // object that holds the arguments being the first level. A type that
        // is deeper could never be satisfied. The scalar at the bottom is a
        // level of its own, so the record, 62 sets and the scalar fill 64.
        let most = JSON_MAX_DEPTH - 2;
        assert!(PolicySchema::parse(&nested_sets(most)).is_ok());
        assert!(PolicySchema::parse(&nested_records(most)).is_ok());
        for text in [nested_sets(most + 1), nested_records(most + 1)] {
            let place = goes_beyond_at(&text).unwrap_or_else(|got| panic!("{got}"));
            assert!(place.starts_with("input: "), "{place}");
            assert!(place.contains("nested deeper"), "{place}");
        }
    }

    #[test]
    fn text_nested_deeper_than_cedar_can_follow_is_refused_unread() {
        // Cedar reads a schema recursively. Text nested a few hundred levels
        // deep aborts the whole process on a stack overflow (a debug build on
        // a 2 MiB stack stops at about 300 levels), and an abort cannot be
        // caught. The text is refused before Cedar sees it.
        // The limit is far below the depth at which Cedar aborts, and far
        // above what a schema of arguments needs.
        assert!((JSON_MAX_DEPTH + 1..=100).contains(&MAX_SCHEMA_NESTING));
        let refused = Err(SchemaError::TooDeep {
            max: MAX_SCHEMA_NESTING,
        });
        for (what, text) in [
            ("sets", nested_sets(1_000)),
            ("records", nested_records(1_000)),
            // The namespace, the context and `input` are three levels.
            ("sets, one over", nested_sets(MAX_SCHEMA_NESTING - 2)),
            ("records, one over", nested_records(MAX_SCHEMA_NESTING - 2)),
        ] {
            // Checked first: if the scan misses the nesting, this fails here
            // and not by Cedar aborting the whole test binary.
            assert!(nests_deeper_than(&text, MAX_SCHEMA_NESTING), "{what}");
            assert_eq!(PolicySchema::parse(&text).map(|_| ()), refused, "{what}");
        }
        // At the limit the text is read, and the check of argument types
        // refuses it for being deeper than a request may be.
        for text in [
            nested_sets(MAX_SCHEMA_NESTING - 3),
            nested_records(MAX_SCHEMA_NESTING - 3),
        ] {
            let place = goes_beyond_at(&text).unwrap_or_else(|got| panic!("{got}"));
            assert!(place.contains("nested deeper"), "{place}");
        }
    }

    #[test]
    fn the_nesting_count_skips_strings_and_comments_and_nothing_else() {
        let deep = "{".repeat(MAX_SCHEMA_NESTING + 1);
        let at_limit = "{".repeat(MAX_SCHEMA_NESTING);
        assert!(nests_deeper_than(&deep, MAX_SCHEMA_NESTING));
        assert!(!nests_deeper_than(&at_limit, MAX_SCHEMA_NESTING));
        assert!(nests_deeper_than(
            &"<".repeat(MAX_SCHEMA_NESTING + 1),
            MAX_SCHEMA_NESTING
        ));
        // Closing brackets bring the count back, and never below zero.
        assert!(!nests_deeper_than(
            &format!("{at_limit}{}{at_limit}", "}".repeat(MAX_SCHEMA_NESTING)),
            MAX_SCHEMA_NESTING
        ));
        assert!(nests_deeper_than(
            &format!("{}{deep}", "}".repeat(10)),
            MAX_SCHEMA_NESTING
        ));
        assert!(!nests_deeper_than(&"<>".repeat(1_000), MAX_SCHEMA_NESTING));
        // A string or a comment hides what it holds.
        for hidden in [
            format!("\"{deep}\""),
            format!("// {deep}\n"),
            format!("// {deep}\r"),
            format!("\"\\\"{deep}\""),
        ] {
            assert!(
                !nests_deeper_than(&hidden, MAX_SCHEMA_NESTING),
                "{hidden:.40}"
            );
        }
        // What follows a string or a comment counts again. Each of these
        // would hide the deep part from a count that stayed in the string or
        // in the comment.
        for text in [
            format!("\"a\"{deep}"),
            format!("\"\\\"\"{deep}"),
            format!("// \"\n{deep}"),
            format!("// x\r{deep}"),
            format!("// x\n{deep}"),
            format!("/ {deep}"),
        ] {
            assert!(nests_deeper_than(&text, MAX_SCHEMA_NESTING), "{text:.40}");
        }
        // A bracket in a quoted name does not make a schema refused.
        let quoted = base_with("input: {},", &format!("input: {{ \"{deep}\": String }},"));
        assert!(PolicySchema::parse(&quoted).is_ok());
    }

    #[test]
    fn a_chain_of_declarations_is_refused_before_cedar_resolves_it() {
        // Cedar resolves parents and named types recursively too. A chain of
        // some thousands of declarations aborts the process in a debug build
        // on a 2 MiB stack, although the text is a fraction of the size limit.
        let parents = (1..20_000).fold(String::from("  entity E0;\n"), |chain, i| {
            format!("{chain}  entity E{i} in [E{}];\n", i - 1)
        });
        let records = (1..20_000).fold(String::from("  type R0 = { x: Long };\n"), |chain, i| {
            format!("{chain}  type R{i} = {{ a: R{} }};\n", i - 1)
        });
        for (what, declarations, place) in [
            ("parents", parents, "/Tatarus/entityTypes/E"),
            ("record types", records, "/Tatarus/commonTypes/R"),
        ] {
            let text = base_with(
                "  type Tree = {",
                &format!("{declarations}  type Tree = {{"),
            );
            let found = goes_beyond_at(&text).unwrap_or_else(|got| panic!("{what}: {got}"));
            assert!(found.starts_with(place), "{what}: {found}");
        }
    }

    #[test]
    fn a_type_in_a_form_that_cedar_does_not_write_today_is_refused() {
        // Cedar's schema syntax gives only the forms of the test above. A
        // member or a kind that a later release adds is refused until someone
        // has judged it, so these are built by hand.
        let scalar = json!({ "type": "EntityOrCommon", "name": "Long", "required": false });
        assert_eq!(check_argument_type(&scalar, 1), Ok(()));
        let set = json!({ "type": "Set", "element": scalar });
        assert_eq!(check_argument_type(&set, 1), Ok(()));
        let record = json!({ "type": "Record", "attributes": { "a": set } });
        assert_eq!(check_argument_type(&record, 1), Ok(()));
        for (what, declared) in [
            (
                "a flag that is not a boolean",
                json!({ "type": "EntityOrCommon", "name": "Long", "required": "no" }),
            ),
            (
                "an annotation on a scalar",
                json!({ "type": "EntityOrCommon", "name": "Long", "annotations": {} }),
            ),
            (
                "an open record",
                json!({ "type": "Record", "attributes": {}, "additionalAttributes": true }),
            ),
            (
                "an attribute that is not a type",
                json!({ "type": "Record", "attributes": { "a": 7 } }),
            ),
            ("the older spelling of a scalar", json!({ "type": "Long" })),
            (
                "an entity",
                json!({ "type": "Entity", "name": "Tatarus::Agent" }),
            ),
            (
                "an extension",
                json!({ "type": "Extension", "name": "ipaddr" }),
            ),
            ("a set without an element", json!({ "type": "Set" })),
            ("a record without attributes", json!({ "type": "Record" })),
            (
                "a name that is not text",
                json!({ "type": "EntityOrCommon", "name": 7 }),
            ),
            ("a type that is not an object", json!("Long")),
            ("a type with no kind", json!({ "name": "Long" })),
        ] {
            assert!(check_argument_type(&declared, 1).is_err(), "{what}");
        }
    }

    #[test]
    fn debug_does_not_print_the_schema_text() {
        let text = format!("{:?}", base_schema().unwrap());
        assert!(text.starts_with("PolicySchema"));
        assert!(!text.contains("approved_rules"));
    }
}
