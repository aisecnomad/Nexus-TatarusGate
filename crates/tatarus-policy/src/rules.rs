//! JSON rules, version 1: a small rule format for non-specialists and for
//! tools, compiled to Cedar text.
//!
//! The compiler adds no meaning of its own. Its output is ordinary Cedar that
//! goes through the same loader as hand-written policy, so every check of
//! the loader applies to it. Three properties are the compiler's own
//! (Architecture specification, "Policy languages"):
//!
//! - every rule identifier is qualified with the owner of the bundle;
//! - every read of a tool argument is guarded, and a missing argument makes a
//!   restricting rule apply (`else true`) and a permitting rule not apply
//!   (`else false`);
//! - a number is a decimal, written with four places.
//!
//! A rule looks like this:
//!
//! ```json
//! {
//!   "id": "refunds-over-500-need-approval",
//!   "action_class": "financial_transaction",
//!   "match": { "tool": "issue_refund" },
//!   "when": { "arguments.amount_usd": { "gt": 500 } },
//!   "effect": "require_approval",
//!   "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
//! }
//! ```

use std::fmt;

use cedar_policy::Policy;
use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
use tatarus_core::limits::MIB;
use tatarus_core::{ActionClass, BackendName, GroupName, RuleId, ToolName};

use crate::bundle::{BundleOwner, MAX_POLICIES};
use crate::text::sanitize;

/// The largest JSON rule text accepted, in bytes.
pub const MAX_RULES_BYTES: usize = MIB;

/// The most entries accepted in the `when` object of one rule.
pub const MAX_RULE_CONDITIONS: usize = 32;

/// The longest string a rule may compare an argument with, in bytes.
pub const MAX_RULE_STRING_BYTES: usize = 1_024;

/// The longest argument name accepted, in bytes.
pub const MAX_ARGUMENT_NAME_BYTES: usize = 128;

/// The most fraction digits a number in a rule may have: the precision of a
/// Cedar decimal.
const DECIMAL_PLACES: usize = 4;

/// A number in a rule must lie strictly between minus and plus this value.
///
/// The bound is what makes the conversion exact. A number below it with at
/// most four fraction digits is at most 7.7e-6 away from the nearest 64-bit
/// float, which is less than half of the last decimal place, so writing the
/// float back with four places gives the digits the author wrote.
const NUMBER_LIMIT: i128 = 100_000_000_000;
const NUMBER_LIMIT_NEGATIVE: i128 = -100_000_000_000;
const NUMBER_LIMIT_FLOAT: f64 = 1.0e11;

/// Words that Cedar's grammar reserves, which cannot be attribute names.
const RESERVED_WORDS: [&str; 9] = [
    "true", "false", "if", "then", "else", "in", "is", "like", "has",
];

/// Names that a JavaScript program treats specially when it keys an object by
/// a name it was given: assigning to `__proto__` changes the object's
/// prototype, and `constructor` and `prototype` lead to the prototype of every
/// object. This library keys nothing on them, but the same rule files and the
/// same argument names reach implementations in other languages, and no tool
/// needs one of these as an argument that a rule reads. Refusing them here
/// keeps the languages from disagreeing about which rules are valid.
const UNSAFE_MEMBER_NAMES: [&str; 3] = ["__proto__", "constructor", "prototype"];

/// Why a JSON rule does not compile.
///
/// No variant repeats a value from the rule, except [`RuleError::Json`],
/// whose text is bounded and reduced to printable ASCII.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// The owner is a team in the namespace reserved for the platform floor.
    #[error("a team cannot own rules in the reserved namespace `platform`")]
    ReservedNamespace,
    /// The text is larger than [`MAX_RULES_BYTES`].
    #[error("rule text is {bytes} bytes; the limit is {max}")]
    TooLarge {
        /// The size that was found.
        bytes: usize,
        /// The largest size accepted.
        max: usize,
    },
    /// A number is written with an exponent. Write it out in full.
    #[error("a number is written with an exponent")]
    NumberWithExponent,
    /// A number has more than four fraction digits, which a Cedar decimal
    /// cannot hold.
    #[error("a number has more than four fraction digits")]
    NumberTooPrecise,
    /// A number is 100,000,000,000 or more in magnitude.
    #[error("a number is outside the range -100000000000 to 100000000000, both exclusive")]
    NumberOutOfRange,
    /// The text is not JSON, or does not have the shape of a rule: a field
    /// is missing, unknown, repeated or of the wrong type, or a comparison
    /// does not name exactly one known operator, or there are more rules or
    /// conditions than the limits allow.
    #[error("not a rule: {0}")]
    Json(String),
    /// `id` is not a rule name of the form `[a-z0-9][a-z0-9._-]*`.
    #[error("id is not a valid rule name")]
    InvalidId,
    /// `match.tool` is not a valid tool name.
    #[error("match.tool is not a valid tool name")]
    InvalidTool,
    /// `match.backend` is not a valid backend name.
    #[error("match.backend is not a valid backend name")]
    InvalidBackend,
    /// A key of `when` is neither `arguments.<name>`,
    /// `tree.untrusted_content`, `tree.sensitive_data` nor `tree.assumed`.
    #[error(
        "a key of `when` is not arguments.<name>, tree.untrusted_content, tree.sensitive_data or tree.assumed"
    )]
    UnknownConditionKey,
    /// An argument name is not an identifier (`[A-Za-z_][A-Za-z0-9_]*`), is
    /// a word Cedar reserves, is `__proto__`, `constructor` or `prototype`, or
    /// is too long.
    #[error("an argument name is not an identifier")]
    InvalidArgumentName,
    /// An ordering comparison on a string or a boolean, or a comparison of a
    /// tree flag with anything other than `eq` and a boolean.
    #[error("a comparison uses an operator that its value does not support")]
    OperatorNotSupported,
    /// A string operand is longer than [`MAX_RULE_STRING_BYTES`].
    #[error("a string operand is longer than the limit")]
    StringTooLong,
    /// A permit names neither an action class, a tool nor a backend.
    #[error("a permit must name an action_class, a match.tool or a match.backend")]
    UnscopedPermit,
    /// The effect is `require_approval` and `approvers` is missing.
    #[error("a rule with effect require_approval needs approvers")]
    MissingApprovers,
    /// `approvers` or `approver_count` on a rule whose effect is not
    /// `require_approval`.
    #[error("approvers and approver_count belong only on a rule with effect require_approval")]
    ApprovalFieldsNotAllowed,
    /// `approver_count` is neither 1 nor 2.
    #[error("approver_count must be 1 or 2")]
    InvalidApproverCount,
    /// `approvers.group` is not a valid group name.
    #[error("approvers.group is not a valid group name")]
    InvalidGroup,
    /// `approvers.rota` is not a valid rota name.
    #[error("approvers.rota is not a valid rota name")]
    InvalidRota,
    /// `approvers` names a group and no rota. Architecture specification,
    /// "Throughput, fatigue and abuse": "A rule that names a group names its
    /// rota."
    #[error("approvers names a group and no rota")]
    GroupWithoutRota,
    /// Two approvers are asked for and the approver is the user in `sub`,
    /// who is one person.
    #[error("approver_count 2 needs a group; the user in sub is one person")]
    TwoApproversNeedAGroup,
    /// The compiler produced text that Cedar does not parse. This is a
    /// defect of the compiler, reported instead of handing out the text.
    #[error("internal error: the compiled rule does not parse as Cedar")]
    Internal,
}

/// A rule of a rule set that does not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetError {
    /// The position of the rule in the array, counted from 1, or `None`
    /// when the text as a whole was refused.
    pub position: Option<usize>,
    /// What is wrong.
    pub error: RuleError,
}

impl fmt::Display for RuleSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.position {
            Some(position) => write!(f, "rule #{position}: {}", self.error),
            None => write!(f, "{}", self.error),
        }
    }
}

impl std::error::Error for RuleSetError {}

/// One JSON rule compiled to Cedar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRule {
    id: RuleId,
    cedar: String,
}

impl CompiledRule {
    /// The qualified identifier of the rule.
    #[must_use]
    pub fn id(&self) -> &RuleId {
        &self.id
    }

    /// The rule as Cedar text: one policy, to be loaded as part of a bundle.
    #[must_use]
    pub fn cedar(&self) -> &str {
        &self.cedar
    }
}

/// Compiles one JSON rule, given as the text of a JSON object.
///
/// # Errors
/// Returns [`RuleError`] when the text is not a version 1 rule. Unknown
/// fields, unknown comparison operators and argument names that are not
/// identifiers are errors.
pub fn compile_rule(owner: &BundleOwner, json: &str) -> Result<CompiledRule, RuleError> {
    check_text(owner, json)?;
    let raw: RawRule =
        serde_json::from_str(json).map_err(|e| RuleError::Json(sanitize(&e.to_string())))?;
    compile(owner, raw)
}

/// Compiles a JSON array of rules to the Cedar text of one bundle.
///
/// Rules that share an identifier are not detected here. The loader refuses
/// the bundle.
///
/// # Errors
/// Returns [`RuleSetError`] for the first rule that does not compile.
pub fn compile_rules(owner: &BundleOwner, json: &str) -> Result<String, RuleSetError> {
    let whole = |error| RuleSetError {
        position: None,
        error,
    };
    check_text(owner, json).map_err(whole)?;
    let raw: RawRules =
        serde_json::from_str(json).map_err(|e| whole(RuleError::Json(sanitize(&e.to_string()))))?;
    let mut text = String::new();
    for (index, rule) in raw.0.into_iter().enumerate() {
        let compiled = compile(owner, rule).map_err(|error| RuleSetError {
            position: Some(index.saturating_add(1)),
            error,
        })?;
        text.push_str(&compiled.cedar);
        text.push('\n');
    }
    Ok(text)
}

/// The checks made on the text before it is parsed as JSON.
fn check_text(owner: &BundleOwner, json: &str) -> Result<(), RuleError> {
    if let BundleOwner::Team(namespace) = owner
        && namespace.is_reserved()
    {
        return Err(RuleError::ReservedNamespace);
    }
    if json.len() > MAX_RULES_BYTES {
        return Err(RuleError::TooLarge {
            bytes: json.len(),
            max: MAX_RULES_BYTES,
        });
    }
    check_number_forms(json)
}

/// Refuses number tokens that the JSON parser would read without loss of
/// meaning but the compiler could not write as a decimal: an exponent, or
/// more than four fraction digits.
///
/// This runs on the text because the parser turns a number into a float and
/// the digits the author wrote are gone afterwards: `500.00001` would become
/// `500.0000` without a trace. The scan does not validate JSON. It only
/// finds number tokens outside strings, and the parser that runs next
/// refuses everything else.
fn check_number_forms(json: &str) -> Result<(), RuleError> {
    let mut in_string = false;
    let mut escaped = false;
    let mut bytes = json.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        if byte == b'"' {
            in_string = true;
            continue;
        }
        if byte != b'-' && !byte.is_ascii_digit() {
            continue;
        }
        let mut fraction_digits: Option<usize> = None;
        while let Some(&next) = bytes.peek() {
            if next.is_ascii_digit() {
                if let Some(digits) = fraction_digits.as_mut() {
                    *digits = digits.saturating_add(1);
                }
            } else if next == b'.' {
                fraction_digits = Some(0);
            } else if next == b'e' || next == b'E' {
                return Err(RuleError::NumberWithExponent);
            } else {
                break;
            }
            bytes.next();
        }
        if fraction_digits.is_some_and(|digits| digits > DECIMAL_PLACES) {
            return Err(RuleError::NumberTooPrecise);
        }
    }
    Ok(())
}

// ---- The JSON shape --------------------------------------------------------

/// Reads a field that may be absent but may not be `null`. With serde's
/// default for `Option`, `"when": null` would read as "no conditions", and a
/// rule that looks conditional to a reviewer would apply to every call.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    #[serde(default, deserialize_with = "present")]
    action_class: Option<ActionClass>,
    #[serde(default, rename = "match", deserialize_with = "present")]
    matching: Option<RawMatch>,
    #[serde(default, deserialize_with = "present")]
    when: Option<Conditions>,
    effect: RawEffect,
    #[serde(default, deserialize_with = "present")]
    approvers: Option<RawApprovers>,
    #[serde(default, deserialize_with = "present")]
    approver_count: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    #[serde(default, deserialize_with = "present")]
    tool: Option<String>,
    #[serde(default, deserialize_with = "present")]
    backend: Option<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RawEffect {
    RequireApproval,
    Forbid,
    Permit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
    group: String,
    #[serde(default, deserialize_with = "present")]
    rota: Option<String>,
}

enum RawApprovers {
    SelfUser,
    Group(RawGroup),
}

impl<'de> Deserialize<'de> for RawApprovers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ApproversVisitor;

        impl<'de> Visitor<'de> for ApproversVisitor {
            type Value = RawApprovers;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("\"self\" or an object with group and rota")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value == "self" {
                    Ok(RawApprovers::SelfUser)
                } else {
                    Err(E::custom(
                        "approvers must be \"self\" or an object with group and rota",
                    ))
                }
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                RawGroup::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(RawApprovers::Group)
            }
        }

        deserializer.deserialize_any(ApproversVisitor)
    }
}

/// The array form of a rule set, bounded while it is read.
struct RawRules(Vec<RawRule>);

impl<'de> Deserialize<'de> for RawRules {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RulesVisitor;

        impl<'de> Visitor<'de> for RulesVisitor {
            type Value = RawRules;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array of rules")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut rules = Vec::new();
                while let Some(rule) = seq.next_element()? {
                    if rules.len() >= MAX_POLICIES {
                        return Err(de::Error::custom("too many rules"));
                    }
                    rules.push(rule);
                }
                Ok(RawRules(rules))
            }
        }

        deserializer.deserialize_seq(RulesVisitor)
    }
}

/// The `when` object: condition keys in the order written, none repeated.
///
/// A generic JSON map keeps the last of two equal keys without a word. A
/// reviewer reads the first one, so a repeated key is refused.
struct Conditions(Vec<(String, Comparison)>);

impl<'de> Deserialize<'de> for Conditions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ConditionsVisitor;

        impl<'de> Visitor<'de> for ConditionsVisitor {
            type Value = Conditions;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of conditions")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut conditions: Vec<(String, Comparison)> = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if conditions.len() >= MAX_RULE_CONDITIONS {
                        return Err(de::Error::custom("too many conditions in `when`"));
                    }
                    if conditions.iter().any(|(seen, _)| *seen == key) {
                        return Err(de::Error::custom("a key of `when` is repeated"));
                    }
                    conditions.push((key, map.next_value()?));
                }
                Ok(Conditions(conditions))
            }
        }

        deserializer.deserialize_map(ConditionsVisitor)
    }
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Operator {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
}

enum Operand {
    Integer(i128),
    Fraction(f64),
    Text(String),
    Flag(bool),
}

impl<'de> Deserialize<'de> for Operand {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OperandVisitor;

        impl Visitor<'_> for OperandVisitor {
            type Value = Operand;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a number, a string or a boolean")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(Operand::Flag(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(Operand::Integer(i128::from(value)))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(Operand::Integer(i128::from(value)))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(Operand::Fraction(value))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(Operand::Text(value.to_owned()))
            }
        }

        deserializer.deserialize_any(OperandVisitor)
    }
}

/// One comparison: an object with exactly one operator.
struct Comparison {
    operator: Operator,
    operand: Operand,
}

impl<'de> Deserialize<'de> for Comparison {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ComparisonVisitor;

        impl<'de> Visitor<'de> for ComparisonVisitor {
            type Value = Comparison;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with exactly one of gt, gte, lt, lte, eq")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let Some(operator) = map.next_key::<Operator>()? else {
                    return Err(de::Error::custom("a comparison names no operator"));
                };
                let operand = map.next_value()?;
                // `{"gt": 100, "lt": 500}` reads like a range. It is refused
                // instead of honouring one half of it.
                if map.next_key::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(
                        "a comparison names more than one operator",
                    ));
                }
                Ok(Comparison { operator, operand })
            }
        }

        deserializer.deserialize_map(ComparisonVisitor)
    }
}

// ---- Compilation -----------------------------------------------------------

/// What a rule asks of approvers, after its fields were checked.
struct Approval {
    /// The value of `@approvers`.
    approvers: String,
    rota: Option<GroupName>,
    count: Option<u8>,
}

fn compile(owner: &BundleOwner, raw: RawRule) -> Result<CompiledRule, RuleError> {
    let id = RuleId::parse(&format!("{}::{}", owner.segment(), raw.id))
        .map_err(|_| RuleError::InvalidId)?;

    let approval = approval(&raw)?;
    let restricting = match raw.effect {
        RawEffect::RequireApproval | RawEffect::Forbid => true,
        RawEffect::Permit => false,
    };

    let mut clauses: Vec<String> = Vec::new();
    if let Some(class) = raw.action_class {
        clauses.push(format!("resource.classes.contains(\"{}\")", class.as_str()));
    }
    if let Some(matching) = &raw.matching {
        if let Some(tool) = &matching.tool {
            let tool = ToolName::parse(tool).map_err(|_| RuleError::InvalidTool)?;
            clauses.push(format!(
                "resource.name == {}",
                string_literal(tool.as_str())
            ));
        }
        if let Some(backend) = &matching.backend {
            let backend = BackendName::parse(backend).map_err(|_| RuleError::InvalidBackend)?;
            clauses.push(format!(
                "resource.backend == {}",
                string_literal(backend.as_str())
            ));
        }
    }
    // A permit that names no class, tool or backend would permit every tool
    // call, whatever its `when` says about arguments.
    if !restricting && clauses.is_empty() {
        return Err(RuleError::UnscopedPermit);
    }
    for (key, comparison) in raw.when.iter().flat_map(|conditions| &conditions.0) {
        clauses.push(condition(key, comparison, restricting)?);
    }

    let mut cedar = format!("@id({})\n", string_literal(id.as_str()));
    if let Some(approval) = &approval {
        cedar.push_str("@effect(\"require_approval\")\n");
        cedar.push_str(&format!(
            "@approvers({})\n",
            string_literal(&approval.approvers)
        ));
        if let Some(rota) = &approval.rota {
            cedar.push_str(&format!("@rota({})\n", string_literal(rota.as_str())));
        }
        if let Some(count) = approval.count {
            cedar.push_str(&format!("@approver_count(\"{count}\")\n"));
        }
    }
    cedar.push_str(if restricting { "forbid" } else { "permit" });
    cedar.push_str(" (principal, action == Tatarus::Action::\"tools/call\", resource)\n");
    for clause in &clauses {
        cedar.push_str(&format!("when {{ {clause} }}\n"));
    }
    if approval.is_some() {
        cedar.push_str(&format!(
            "unless {{ context.approved_rules.contains({}) }}\n",
            string_literal(id.as_str())
        ));
    }
    cedar.push_str(";\n");

    // The loader parses the text again and checks far more. This check only
    // makes sure that a defect in the lines above surfaces here, as a
    // compiler error, and not later as a confusing load error.
    if Policy::parse(None, cedar.as_str()).is_err() {
        return Err(RuleError::Internal);
    }
    Ok(CompiledRule { id, cedar })
}

fn approval(raw: &RawRule) -> Result<Option<Approval>, RuleError> {
    match raw.effect {
        RawEffect::Forbid | RawEffect::Permit => {
            // On a plain rule these fields would be ignored, and the author
            // who wrote them believes the rule asks someone.
            if raw.approvers.is_some() || raw.approver_count.is_some() {
                return Err(RuleError::ApprovalFieldsNotAllowed);
            }
            Ok(None)
        }
        RawEffect::RequireApproval => {
            let count = match raw.approver_count {
                None => None,
                Some(count @ (1 | 2)) => Some(count),
                Some(_) => return Err(RuleError::InvalidApproverCount),
            };
            match &raw.approvers {
                None => Err(RuleError::MissingApprovers),
                Some(RawApprovers::SelfUser) => {
                    if count == Some(2) {
                        return Err(RuleError::TwoApproversNeedAGroup);
                    }
                    Ok(Some(Approval {
                        approvers: "self".to_owned(),
                        rota: None,
                        count,
                    }))
                }
                Some(RawApprovers::Group(group)) => {
                    let name =
                        GroupName::parse(&group.group).map_err(|_| RuleError::InvalidGroup)?;
                    let Some(rota) = &group.rota else {
                        return Err(RuleError::GroupWithoutRota);
                    };
                    let rota = GroupName::parse(rota).map_err(|_| RuleError::InvalidRota)?;
                    Ok(Some(Approval {
                        approvers: format!("group:{name}"),
                        rota: Some(rota),
                        count,
                    }))
                }
            }
        }
    }
}

/// Compiles one entry of `when` to a Cedar expression.
fn condition(key: &str, comparison: &Comparison, restricting: bool) -> Result<String, RuleError> {
    if let Some(flag) = key.strip_prefix("tree.") {
        if flag != "untrusted_content" && flag != "sensitive_data" && flag != "assumed" {
            return Err(RuleError::UnknownConditionKey);
        }
        return match (comparison.operator, &comparison.operand) {
            (Operator::Eq, Operand::Flag(value)) => Ok(format!("context.tree.{flag} == {value}")),
            (
                Operator::Gt | Operator::Gte | Operator::Lt | Operator::Lte | Operator::Eq,
                Operand::Integer(_) | Operand::Fraction(_) | Operand::Text(_) | Operand::Flag(_),
            ) => Err(RuleError::OperatorNotSupported),
        };
    }

    let Some(name) = key.strip_prefix("arguments.") else {
        return Err(RuleError::UnknownConditionKey);
    };
    if !is_argument_name(name) {
        return Err(RuleError::InvalidArgumentName);
    }
    let attribute = format!("context.input.{name}");
    let test = match (&comparison.operand, comparison.operator) {
        (Operand::Text(text), Operator::Eq) => {
            if text.len() > MAX_RULE_STRING_BYTES {
                return Err(RuleError::StringTooLong);
            }
            format!("{attribute} == {}", string_literal(text))
        }
        (Operand::Flag(value), Operator::Eq) => format!("{attribute} == {value}"),
        (
            Operand::Text(_) | Operand::Flag(_),
            Operator::Gt | Operator::Gte | Operator::Lt | Operator::Lte,
        ) => return Err(RuleError::OperatorNotSupported),
        (number @ (Operand::Integer(_) | Operand::Fraction(_)), operator) => {
            let literal = format!("decimal(\"{}\")", decimal_text(number)?);
            match operator {
                Operator::Eq => format!("{attribute} == {literal}"),
                Operator::Gt => format!("{attribute}.greaterThan({literal})"),
                Operator::Gte => format!("{attribute}.greaterThanOrEqual({literal})"),
                Operator::Lt => format!("{attribute}.lessThan({literal})"),
                Operator::Lte => format!("{attribute}.lessThanOrEqual({literal})"),
            }
        }
    };
    // Architecture specification, "Policy languages": for every optional
    // attribute that a restricting rule reads, the compiler emits the guarded
    // form "so a missing value triggers the hold instead of slipping past
    // it". For a permit the safe reading of a missing value is the opposite:
    // the permit does not apply.
    let when_missing = if restricting { "true" } else { "false" };
    Ok(format!(
        "if context.input has {name} then {test} else {when_missing}"
    ))
}

fn is_argument_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let starts_well = bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_');
    starts_well
        && name.len() <= MAX_ARGUMENT_NAME_BYTES
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !RESERVED_WORDS.contains(&name)
        && !UNSAFE_MEMBER_NAMES.contains(&name)
}

/// Writes a number with exactly four fraction digits. See [`NUMBER_LIMIT`]
/// for why the result has the digits the author wrote.
fn decimal_text(operand: &Operand) -> Result<String, RuleError> {
    match operand {
        Operand::Integer(value) => {
            if *value <= NUMBER_LIMIT_NEGATIVE || *value >= NUMBER_LIMIT {
                return Err(RuleError::NumberOutOfRange);
            }
            Ok(format!("{value}.0000"))
        }
        Operand::Fraction(value) => {
            if !value.is_finite() || value.abs() >= NUMBER_LIMIT_FLOAT {
                return Err(RuleError::NumberOutOfRange);
            }
            Ok(format!("{value:.4}"))
        }
        Operand::Text(_) | Operand::Flag(_) => Err(RuleError::OperatorNotSupported),
    }
}

/// Writes a Cedar string literal. Everything outside printable ASCII, and
/// the two characters that have a meaning inside a literal, are escaped, so
/// no value can end the literal or hide a character from a reviewer.
fn string_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
            out.push(c);
        } else if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::Namespace;

    fn finance() -> BundleOwner {
        BundleOwner::Team(Namespace::parse("finance").unwrap())
    }

    fn compile_text(json: &str) -> Result<String, RuleError> {
        compile_rule(&finance(), json).map(|rule| rule.cedar().to_owned())
    }

    const REFUND_RULE: &str = r#"{
        "id": "refunds-over-500-need-approval",
        "action_class": "financial_transaction",
        "match": { "tool": "issue_refund" },
        "when": { "arguments.amount_usd": { "gt": 500 } },
        "effect": "require_approval",
        "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
    }"#;

    #[test]
    fn the_refund_rule_compiles_to_the_expected_cedar() {
        let rule = compile_rule(&finance(), REFUND_RULE).unwrap();
        assert_eq!(
            rule.id().as_str(),
            "finance::refunds-over-500-need-approval"
        );
        assert_eq!(
            rule.cedar(),
            r#"@id("finance::refunds-over-500-need-approval")
@effect("require_approval")
@approvers("group:finance-leads")
@rota("finance-oncall")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when { resource.classes.contains("financial_transaction") }
when { resource.name == "issue_refund" }
when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true }
unless { context.approved_rules.contains("finance::refunds-over-500-need-approval") }
;
"#
        );
    }

    #[test]
    fn the_rule_id_is_qualified_with_the_owner() {
        let json = r#"{"id": "freeze", "effect": "forbid"}"#;
        let team = compile_rule(&finance(), json).unwrap();
        assert_eq!(team.id().as_str(), "finance::freeze");
        let floor = compile_rule(&BundleOwner::Platform, json).unwrap();
        assert_eq!(floor.id().as_str(), "platform::freeze");
        assert!(
            floor
                .cedar()
                .starts_with("@id(\"platform::freeze\")\nforbid ")
        );
    }

    #[test]
    fn a_team_in_the_reserved_namespace_cannot_compile_rules() {
        let owner = BundleOwner::Team(Namespace::parse("platform").unwrap());
        assert_eq!(
            compile_rule(&owner, r#"{"id": "x", "effect": "forbid"}"#).unwrap_err(),
            RuleError::ReservedNamespace
        );
    }

    #[test]
    fn an_id_that_is_not_a_rule_name_is_refused() {
        for id in ["", "Refunds", "a b", "x::y", "platform::x", "-x", "a\\\"b"] {
            let json = format!(r#"{{"id": "{id}", "effect": "forbid"}}"#);
            assert_eq!(
                compile_text(&json).unwrap_err(),
                RuleError::InvalidId,
                "{id:?}"
            );
        }
    }

    #[test]
    fn a_permit_guards_arguments_with_else_false() {
        let cedar = compile_text(
            r#"{
                "id": "small-refunds",
                "match": { "tool": "issue_refund", "backend": "erp" },
                "when": { "arguments.amount_usd": { "lte": 50.5 } },
                "effect": "permit"
            }"#,
        )
        .unwrap();
        assert_eq!(
            cedar,
            r#"@id("finance::small-refunds")
permit (principal, action == Tatarus::Action::"tools/call", resource)
when { resource.name == "issue_refund" }
when { resource.backend == "erp" }
when { if context.input has amount_usd then context.input.amount_usd.lessThanOrEqual(decimal("50.5000")) else false }
;
"#
        );
    }

    #[test]
    fn every_operator_compiles_to_its_decimal_function() {
        for (operator, expected) in [
            ("gt", r#"context.input.n.greaterThan(decimal("1.2500"))"#),
            (
                "gte",
                r#"context.input.n.greaterThanOrEqual(decimal("1.2500"))"#,
            ),
            ("lt", r#"context.input.n.lessThan(decimal("1.2500"))"#),
            (
                "lte",
                r#"context.input.n.lessThanOrEqual(decimal("1.2500"))"#,
            ),
            ("eq", r#"context.input.n == decimal("1.2500")"#),
        ] {
            let json = format!(
                r#"{{"id": "x", "when": {{"arguments.n": {{"{operator}": 1.25}}}}, "effect": "forbid"}}"#
            );
            let cedar = compile_text(&json).unwrap();
            assert!(
                cedar.contains(&format!("if context.input has n then {expected} else true")),
                "{cedar}"
            );
        }
    }

    #[test]
    fn numbers_are_written_with_four_places_and_the_digits_the_author_wrote() {
        for (written, expected) in [
            ("500", "500.0000"),
            ("0", "0.0000"),
            ("-3", "-3.0000"),
            ("0.1", "0.1000"),
            ("0.0001", "0.0001"),
            ("499.99", "499.9900"),
            ("1.005", "1.0050"),
            ("2.675", "2.6750"),
            ("-0.0005", "-0.0005"),
            ("99999999999", "99999999999.0000"),
            ("99999999999.9999", "99999999999.9999"),
            ("-99999999999.9999", "-99999999999.9999"),
            ("12345678901.2345", "12345678901.2345"),
            ("500.0", "500.0000"),
        ] {
            let json = format!(
                r#"{{"id": "x", "when": {{"arguments.n": {{"eq": {written}}}}}, "effect": "forbid"}}"#
            );
            let cedar = compile_text(&json).unwrap();
            assert!(
                cedar.contains(&format!("decimal(\"{expected}\")")),
                "{written}: {cedar}"
            );
        }
    }

    #[test]
    fn numbers_that_a_decimal_cannot_hold_exactly_are_refused() {
        for (written, expected) in [
            ("5e2", RuleError::NumberWithExponent),
            ("5E2", RuleError::NumberWithExponent),
            ("1.5e-3", RuleError::NumberWithExponent),
            ("500.00001", RuleError::NumberTooPrecise),
            ("0.12345", RuleError::NumberTooPrecise),
            ("100000000000", RuleError::NumberOutOfRange),
            ("-100000000000", RuleError::NumberOutOfRange),
            ("100000000000.5", RuleError::NumberOutOfRange),
            ("18446744073709551616", RuleError::NumberOutOfRange),
            (
                "123456789012345678901234567890",
                RuleError::NumberOutOfRange,
            ),
        ] {
            let json = format!(
                r#"{{"id": "x", "when": {{"arguments.n": {{"gt": {written}}}}}, "effect": "forbid"}}"#
            );
            assert_eq!(compile_text(&json).unwrap_err(), expected, "{written}");
        }
    }

    #[test]
    fn digits_inside_strings_are_not_read_as_numbers() {
        let cedar = compile_text(
            r#"{"id": "x", "when": {"arguments.note": {"eq": "1e5 and 0.123456 \" 9e9"}}, "effect": "forbid"}"#,
        )
        .unwrap();
        assert!(
            cedar.contains(r#"context.input.note == "1e5 and 0.123456 \" 9e9""#),
            "{cedar}"
        );
    }

    #[test]
    fn strings_and_booleans_compare_with_eq_only() {
        let ok = compile_text(
            r#"{"id": "x", "when": {"arguments.currency": {"eq": "USD"}, "arguments.dry_run": {"eq": false}}, "effect": "forbid"}"#,
        )
        .unwrap();
        assert!(ok.contains(
            r#"if context.input has currency then context.input.currency == "USD" else true"#
        ));
        assert!(ok.contains(
            "if context.input has dry_run then context.input.dry_run == false else true"
        ));

        for operator in ["gt", "gte", "lt", "lte"] {
            for operand in ["\"USD\"", "true"] {
                let json = format!(
                    r#"{{"id": "x", "when": {{"arguments.a": {{"{operator}": {operand}}}}}, "effect": "forbid"}}"#
                );
                assert_eq!(
                    compile_text(&json).unwrap_err(),
                    RuleError::OperatorNotSupported,
                    "{operator} {operand}"
                );
            }
        }
    }

    #[test]
    fn tree_flags_compare_with_eq_and_a_boolean_only() {
        let cedar = compile_text(
            r#"{"id": "x", "action_class": "external_sink",
                "when": {"tree.untrusted_content": {"eq": true}, "tree.sensitive_data": {"eq": false}},
                "effect": "forbid"}"#,
        )
        .unwrap();
        assert!(cedar.contains("when { context.tree.untrusted_content == true }"));
        assert!(cedar.contains("when { context.tree.sensitive_data == false }"));

        for comparison in [r#"{"gt": true}"#, r#"{"eq": 1}"#, r#"{"eq": "true"}"#] {
            let json = format!(
                r#"{{"id": "x", "when": {{"tree.sensitive_data": {comparison}}}, "effect": "forbid"}}"#
            );
            assert_eq!(
                compile_text(&json).unwrap_err(),
                RuleError::OperatorNotSupported
            );
        }
    }

    #[test]
    fn unknown_condition_keys_are_refused() {
        for key in [
            "amount_usd",
            "tree.other",
            "tree.",
            "argument.x",
            "context.boundary",
            "",
        ] {
            let json = format!(
                r#"{{"id": "x", "when": {{"{key}": {{"eq": true}}}}, "effect": "forbid"}}"#
            );
            assert_eq!(
                compile_text(&json).unwrap_err(),
                RuleError::UnknownConditionKey,
                "{key:?}"
            );
        }
    }

    #[test]
    fn argument_names_that_are_not_identifiers_are_refused() {
        let long = "a".repeat(MAX_ARGUMENT_NAME_BYTES + 1);
        for name in [
            "",
            "amount-usd",
            "amount usd",
            "a.b",
            "1st",
            "has",
            "if",
            "true",
            "like",
            "__proto__",
            "constructor",
            "prototype",
            "x then true else true } when { true",
            "caf\\u00e9",
            long.as_str(),
        ] {
            let json = format!(
                r#"{{"id": "x", "when": {{"arguments.{name}": {{"eq": true}}}}, "effect": "forbid"}}"#
            );
            assert_eq!(
                compile_text(&json).unwrap_err(),
                RuleError::InvalidArgumentName,
                "{name:?}"
            );
        }
        let at_limit = "a".repeat(MAX_ARGUMENT_NAME_BYTES);
        for name in [
            "_x",
            "amount_usd",
            "A1",
            "principal",
            "context",
            "__proto",
            "constructors",
            "prototype_id",
            at_limit.as_str(),
        ] {
            let json = format!(
                r#"{{"id": "x", "when": {{"arguments.{name}": {{"eq": true}}}}, "effect": "forbid"}}"#
            );
            assert!(compile_text(&json).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn unknown_and_repeated_fields_are_refused() {
        for json in [
            r#"{"id": "x", "effect": "forbid", "priority": 1}"#,
            r#"{"id": "x", "effect": "forbid", "match": {"tool": "t", "route": "r"}}"#,
            r#"{"id": "x", "effect": "require_approval", "approvers": {"group": "g", "rota": "r", "quorum": 2}}"#,
            // A repeated field: a reviewer reads one, a parser keeps another.
            r#"{"id": "x", "effect": "require_approval", "effect": "permit", "match": {"tool": "t"}}"#,
            r#"{"id": "x", "id": "y", "effect": "forbid"}"#,
            r#"{"id": "x", "effect": "forbid", "when": {"arguments.a": {"eq": 1}, "arguments.a": {"eq": 2}}}"#,
            // A missing required field.
            r#"{"effect": "forbid"}"#,
            r#"{"id": "x"}"#,
            // An explicit null is not "absent".
            r#"{"id": "x", "effect": "forbid", "when": null}"#,
            r#"{"id": "x", "effect": "forbid", "match": null}"#,
            r#"{"id": "x", "effect": "forbid", "action_class": null}"#,
            r#"{"id": "x", "effect": "forbid", "approvers": null}"#,
            // Wrong types and unknown names.
            r#"{"id": 7, "effect": "forbid"}"#,
            r#"{"id": "x", "effect": "deny"}"#,
            r#"{"id": "x", "effect": "forbid", "action_class": "payments"}"#,
            r#"{"id": "x", "effect": "forbid", "when": []}"#,
            r#"[{"id": "x", "effect": "forbid"}]"#,
            "not json",
            "",
        ] {
            assert!(
                matches!(compile_text(json), Err(RuleError::Json(_))),
                "{json}: {:?}",
                compile_text(json)
            );
        }
    }

    #[test]
    fn a_comparison_names_exactly_one_known_operator() {
        for comparison in [
            r#"{}"#,
            r#"{"gt": 1, "lt": 5}"#,
            r#"{"gt": 1, "gt": 2}"#,
            r#"{"ne": 1}"#,
            r#"{"GT": 1}"#,
            r#"{"between": [1, 2]}"#,
            r#"{"eq": null}"#,
            r#"{"eq": [1]}"#,
            r#"{"eq": {"x": 1}}"#,
            r#"5"#,
        ] {
            let json = format!(
                r#"{{"id": "x", "when": {{"arguments.a": {comparison}}}, "effect": "forbid"}}"#
            );
            assert!(
                matches!(compile_text(&json), Err(RuleError::Json(_))),
                "{comparison}: {:?}",
                compile_text(&json)
            );
        }
    }

    #[test]
    fn approval_fields_are_checked() {
        let rule = |rest: &str| format!(r#"{{"id": "x", "effect": "require_approval"{rest}}}"#);
        let cases = [
            ("", RuleError::MissingApprovers),
            (
                r#", "approvers": {"group": "finance-leads"}"#,
                RuleError::GroupWithoutRota,
            ),
            (
                r#", "approvers": {"group": "Finance Leads", "rota": "r"}"#,
                RuleError::InvalidGroup,
            ),
            (
                r#", "approvers": {"group": "g", "rota": "on call"}"#,
                RuleError::InvalidRota,
            ),
            (
                r#", "approvers": "self", "approver_count": 2"#,
                RuleError::TwoApproversNeedAGroup,
            ),
            (
                r#", "approvers": "self", "approver_count": 3"#,
                RuleError::InvalidApproverCount,
            ),
            (
                r#", "approvers": "self", "approver_count": 0"#,
                RuleError::InvalidApproverCount,
            ),
        ];
        for (rest, expected) in cases {
            assert_eq!(compile_text(&rule(rest)).unwrap_err(), expected, "{rest}");
        }
        for rest in [
            r#", "approvers": "anyone""#,
            r#", "approvers": 1"#,
            r#", "approvers": "self", "approver_count": "2""#,
            r#", "approvers": "self", "approver_count": 1.5"#,
            r#", "approvers": "self", "approver_count": -1"#,
        ] {
            assert!(
                matches!(compile_text(&rule(rest)), Err(RuleError::Json(_))),
                "{rest}"
            );
        }

        for effect in ["forbid", "permit"] {
            for field in [r#""approvers": "self""#, r#""approver_count": 1"#] {
                let json = format!(
                    r#"{{"id": "x", "match": {{"tool": "t"}}, "effect": "{effect}", {field}}}"#
                );
                assert_eq!(
                    compile_text(&json).unwrap_err(),
                    RuleError::ApprovalFieldsNotAllowed
                );
            }
        }
    }

    #[test]
    fn approval_annotations_are_emitted() {
        let own = compile_text(r#"{"id": "x", "effect": "require_approval", "approvers": "self"}"#)
            .unwrap();
        assert!(own.contains("@approvers(\"self\")\n"));
        assert!(!own.contains("@rota"));
        assert!(!own.contains("@approver_count"));
        assert!(own.contains("unless { context.approved_rules.contains(\"finance::x\") }"));

        let two = compile_text(
            r#"{"id": "x", "effect": "require_approval",
                "approvers": {"group": "finance-leads", "rota": "finance-oncall"}, "approver_count": 2}"#,
        )
        .unwrap();
        assert!(two.contains("@approvers(\"group:finance-leads\")\n@rota(\"finance-oncall\")\n@approver_count(\"2\")\n"));
    }

    #[test]
    fn a_permit_that_names_no_class_tool_or_backend_is_refused() {
        for json in [
            r#"{"id": "x", "effect": "permit"}"#,
            r#"{"id": "x", "effect": "permit", "match": {}}"#,
            r#"{"id": "x", "effect": "permit", "when": {"arguments.a": {"eq": true}}}"#,
        ] {
            assert_eq!(
                compile_text(json).unwrap_err(),
                RuleError::UnscopedPermit,
                "{json}"
            );
        }
        for json in [
            r#"{"id": "x", "effect": "permit", "action_class": "internal_record"}"#,
            r#"{"id": "x", "effect": "permit", "match": {"tool": "search"}}"#,
            r#"{"id": "x", "effect": "permit", "match": {"backend": "wiki"}}"#,
        ] {
            assert!(compile_text(json).is_ok(), "{json}");
        }
    }

    #[test]
    fn invalid_tool_and_backend_names_are_refused() {
        assert_eq!(
            compile_text(r#"{"id": "x", "effect": "forbid", "match": {"tool": "a b"}}"#)
                .unwrap_err(),
            RuleError::InvalidTool
        );
        assert_eq!(
            compile_text(
                r#"{"id": "x", "effect": "forbid", "match": {"tool": "a\" || true || \""}}"#
            )
            .unwrap_err(),
            RuleError::InvalidTool
        );
        assert_eq!(
            compile_text(r#"{"id": "x", "effect": "forbid", "match": {"backend": "ERP"}}"#)
                .unwrap_err(),
            RuleError::InvalidBackend
        );
    }

    #[test]
    fn limits_on_size_and_counts_are_enforced() {
        let big = " ".repeat(MAX_RULES_BYTES + 1);
        assert_eq!(
            compile_text(&big).unwrap_err(),
            RuleError::TooLarge {
                bytes: MAX_RULES_BYTES + 1,
                max: MAX_RULES_BYTES
            }
        );

        let conditions = |n: usize| {
            let entries: Vec<String> = (0..n)
                .map(|i| format!(r#""arguments.a{i}": {{"eq": true}}"#))
                .collect();
            format!(
                r#"{{"id": "x", "when": {{{}}}, "effect": "forbid"}}"#,
                entries.join(",")
            )
        };
        assert!(compile_text(&conditions(MAX_RULE_CONDITIONS)).is_ok());
        assert!(matches!(
            compile_text(&conditions(MAX_RULE_CONDITIONS + 1)),
            Err(RuleError::Json(_))
        ));

        let long = "x".repeat(MAX_RULE_STRING_BYTES + 1);
        let json = format!(
            r#"{{"id": "x", "when": {{"arguments.a": {{"eq": "{long}"}}}}, "effect": "forbid"}}"#
        );
        assert_eq!(compile_text(&json).unwrap_err(), RuleError::StringTooLong);
    }

    #[test]
    fn string_operands_cannot_break_out_of_the_literal() {
        let cedar = compile_text(
            r#"{"id": "x", "when": {"arguments.note": {"eq": "\" } when { true } unless { \"\\"}}, "effect": "forbid"}"#,
        )
        .unwrap();
        let policy = Policy::parse(None, cedar.as_str()).unwrap();
        let json = policy.to_json().unwrap();
        // One condition, as written: the injected text stayed inside the
        // literal.
        assert_eq!(json.get("conditions").unwrap().as_array().unwrap().len(), 1);

        assert_eq!(string_literal("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(
            string_literal("line\nbreak\u{202e}"),
            r#""line\u{a}break\u{202e}""#
        );
    }

    #[test]
    fn a_rule_set_compiles_in_order_and_reports_the_failing_rule() {
        let text = compile_rules(
            &finance(),
            r#"[{"id": "a", "effect": "forbid"}, {"id": "b", "effect": "permit", "match": {"tool": "t"}}]"#,
        )
        .unwrap();
        let a = text.find("@id(\"finance::a\")").unwrap();
        let b = text.find("@id(\"finance::b\")").unwrap();
        assert!(a < b);

        let err = compile_rules(
            &finance(),
            r#"[{"id": "a", "effect": "forbid"}, {"id": "B", "effect": "forbid"}]"#,
        )
        .unwrap_err();
        assert_eq!(
            err,
            RuleSetError {
                position: Some(2),
                error: RuleError::InvalidId
            }
        );
        assert_eq!(err.to_string(), "rule #2: id is not a valid rule name");

        let err = compile_rules(&finance(), r#"{"id": "a", "effect": "forbid"}"#).unwrap_err();
        assert!(matches!(
            err,
            RuleSetError {
                position: None,
                error: RuleError::Json(_)
            }
        ));
        assert_eq!(compile_rules(&finance(), "[]").unwrap(), "");
    }

    #[test]
    fn json_errors_do_not_carry_control_characters() {
        let err = compile_text("{\"id\": \"x\", \"effect\": \"forbid\", \"\u{1b}[31mred\": 1}")
            .unwrap_err();
        let RuleError::Json(message) = err else {
            panic!("{err:?}");
        };
        assert!(
            message.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
            "{message:?}"
        );
    }
}
