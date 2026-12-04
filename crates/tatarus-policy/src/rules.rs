//! The JSON rule format and its compiler to Cedar (spec: *Authorization and
//! policy*, "Languages": JSON/YAML rules compiled to Cedar at bundle build).
//!
//! ```json
//! {"id": "large-transfer", "action_class": "financial_transaction",
//!  "match": {"tool": "payments.transfer"},
//!  "when": {"arguments.amount_usd": {"gt": 500}},
//!  "effect": "require_approval", "approvers": {"group": "treasury"}}
//! ```
//!
//! Compiler guarantees:
//!
//! * Rule ids are qualified with the team namespace (`payments::large-transfer`).
//! * Optional attributes are read in **guarded form**:
//!   `if context.input has amount_usd then <cond> else <missing>`, where
//!   `<missing>` is `true` for `forbid` and approval rules (a missing
//!   attribute triggers the hold, never skips it) and `false` for `permit`
//!   (a missing attribute never grants). Guards use `&&` only, never `||`.
//! * Money and fractional values compile to Cedar `decimal` with exactly four
//!   places via [`Decimal4`]; an unconvertible value is a compile error. An
//!   amount is never compared without its currency: the attribute name must
//!   fix it (`amount_usd`) or the rule must test a sibling `currency` field
//!   against an ISO 4217 code.
//! * Unknown members, operators, effects or path shapes are compile errors;
//!   nothing is ignored. Every identifier and string is validated or escaped,
//!   so rule content can never inject Cedar syntax.
//! * `action_class` names one of [`ACTION_CLASSES`] and compiles to
//!   `context.action_classes.contains(..)`, the set the Engine sends (a tool
//!   can be in more than one class). Any other name is a compile error: a
//!   misspelt class would otherwise compile to a rule that never matches.

use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The action classes a rule may name, as the Engine spells them in
/// `context.action_classes`.
///
/// `internal_record` is not here: the Engine sends it as an empty set,
/// which a rule cannot name without also matching a tool that has no class
/// at all, and the specification treats that tool as the most dangerous.
pub const ACTION_CLASSES: [&str; 5] = [
    "code_execution",
    "financial_transaction",
    "production_filesystem",
    "production_database",
    "external_sink",
];

use tatarus_canon::{Decimal4, Limits, Number, Object, Value, parse};

use crate::decision::{ApproverSpec, RuleId};
use crate::lint::LintWarning;

/// Currency codes accepted as attribute-name suffixes (`amount_usd`) and in
/// `currency` tests. A fixed list, so `amount_due` is not mistaken for a
/// currency-fixed attribute. Extend by reviewed change.
pub const ISO_4217_CODES: [&str; 24] = [
    "AUD", "BRL", "CAD", "CHF", "CNY", "CZK", "DKK", "EUR", "GBP", "HKD", "INR", "JPY", "KRW",
    "MXN", "NOK", "NZD", "PLN", "SEK", "SGD", "TRY", "TWD", "USD", "ZAR", "AED",
];

/// Attribute-name stems that denote money.
const MONEY_STEMS: [&str; 6] = ["amount", "price", "cost", "total", "fee", "balance"];

/// Why a rule does not compile.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompileError {
    /// The rules document is not strict JSON.
    #[error("rules are not valid JSON")]
    Json,
    /// A rule is not an object, or has an unknown or wrong-typed member.
    #[error("rule {rule}: invalid member {member}")]
    Member {
        /// Rule id (or index).
        rule: String,
        /// Member.
        member: String,
    },
    /// Operator outside gt/gte/lt/lte/eq/ne/in.
    #[error("rule {rule}: unknown operator {op}")]
    UnknownOperator {
        /// Rule id.
        rule: String,
        /// Operator.
        op: String,
    },
    /// Operator does not apply to the operand type.
    #[error("rule {rule}: operator {op} does not apply to this operand on {path}")]
    OperandType {
        /// Rule id.
        rule: String,
        /// Operator.
        op: String,
        /// Path.
        path: String,
    },
    /// A number not representable as a four-place decimal.
    #[error("rule {rule}: value on {path} is not a four-place decimal")]
    Decimal {
        /// Rule id.
        rule: String,
        /// Path.
        path: String,
    },
    /// An amount compared without a currency.
    #[error("rule {rule}: amount {path} compared without currency")]
    MoneyWithoutCurrency {
        /// Rule id.
        rule: String,
        /// Path.
        path: String,
    },
    /// A path that is not `arguments.<ident>…` or `context.<ident>…`.
    #[error("rule {rule}: invalid path {path}")]
    Path {
        /// Rule id.
        rule: String,
        /// Path.
        path: String,
    },
    /// Duplicate rule id.
    #[error("duplicate rule id {0}")]
    Duplicate(String),
    /// Invalid namespace, or a floor permit.
    #[error("invalid namespace or effect for namespace: {0}")]
    Namespace(String),
}

/// One compiled rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRule {
    /// Qualified id.
    pub id: RuleId,
    /// Cedar text, including `@id`/`@effect`/`@approvers` annotations.
    pub cedar: String,
    /// Lint warnings (never-matching conditions).
    pub warnings: Vec<LintWarning>,
}

/// The compiler's output for one rules document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledRules {
    /// Rules, in document order.
    pub rules: Vec<CompiledRule>,
    /// Context paths that must be passed to Cedar as decimals
    /// ([`crate::BundleSource::decimal_paths`]).
    pub decimal_paths: BTreeSet<String>,
}

impl CompiledRules {
    /// All rules as one Cedar policy text.
    #[must_use]
    pub fn cedar_text(&self) -> String {
        self.rules
            .iter()
            .map(|r| r.cedar.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Whether `s` is a Cedar/attribute identifier (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub fn is_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && s.len() <= 64
}

/// Compiles a JSON array of rules (or one rule object) for `namespace`.
/// Use namespace `floor` for platform floor rules, which may not permit.
///
/// # Errors
/// [`CompileError`] for the first problem found.
pub fn compile_rules(namespace: &str, document: &[u8]) -> Result<CompiledRules, CompileError> {
    if RuleId::new(format!("{namespace}::x")).is_err() {
        return Err(CompileError::Namespace(namespace.to_owned()));
    }
    let doc = parse(document, &Limits::CONTROL).map_err(|_| CompileError::Json)?;
    let items: Vec<&Value> = match &doc {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&doc],
        _ => return Err(CompileError::Json),
    };
    let mut out = CompiledRules::default();
    let mut seen = BTreeSet::new();
    for (index, item) in items.into_iter().enumerate() {
        let object = item.as_object().ok_or_else(|| CompileError::Member {
            rule: index.to_string(),
            member: "<rule>".into(),
        })?;
        let rule = compile_one(namespace, object, index, &mut out.decimal_paths)?;
        if !seen.insert(rule.id.clone()) {
            return Err(CompileError::Duplicate(rule.id.to_string()));
        }
        out.rules.push(rule);
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    Deny,
    RequireApproval,
    Permit,
}

fn member_err(rule: &str, member: &str) -> CompileError {
    CompileError::Member {
        rule: rule.to_owned(),
        member: member.to_owned(),
    }
}

fn compile_one(
    namespace: &str,
    rule: &Object,
    index: usize,
    decimal_paths: &mut BTreeSet<String>,
) -> Result<CompiledRule, CompileError> {
    let label = rule
        .get("id")
        .and_then(Value::as_str)
        .map_or_else(|| index.to_string(), str::to_owned);
    for key in rule.keys() {
        if !matches!(
            key,
            "id" | "action_class"
                | "match"
                | "when"
                | "effect"
                | "approvers"
                | "min_approvers"
                | "description"
        ) {
            return Err(member_err(&label, key));
        }
    }
    let local = rule
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| member_err(&label, "id"))?;
    if local.contains(':') {
        return Err(member_err(&label, "id"));
    }
    let id = RuleId::new(format!("{namespace}::{local}")).map_err(|_| member_err(&label, "id"))?;

    let effect = match rule.get("effect").and_then(Value::as_str) {
        Some("deny") => Effect::Deny,
        Some("require_approval") => Effect::RequireApproval,
        Some("permit") if namespace != crate::bundle::FLOOR_NAMESPACE => Effect::Permit,
        Some("permit") => return Err(CompileError::Namespace(id.to_string())),
        _ => return Err(member_err(&label, "effect")),
    };

    let approvers = match (effect, rule.get("approvers")) {
        (Effect::RequireApproval, Some(v)) => {
            Some(parse_approvers(v).ok_or_else(|| member_err(&label, "approvers"))?)
        }
        (Effect::RequireApproval, None) => return Err(member_err(&label, "approvers")),
        (_, Some(_)) => return Err(member_err(&label, "approvers")),
        (_, None) => None,
    };
    let min_approvers = match (effect, rule.get("min_approvers")) {
        (_, None) => None,
        (Effect::RequireApproval, Some(v)) => Some(
            v.as_number()
                .and_then(Number::as_i64)
                .filter(|n| (1..=3).contains(n))
                .ok_or_else(|| member_err(&label, "min_approvers"))?,
        ),
        (_, Some(_)) => return Err(member_err(&label, "min_approvers")),
    };
    if rule
        .get("description")
        .is_some_and(|d| d.as_str().is_none())
    {
        return Err(member_err(&label, "description"));
    }

    // Scope: the matched tool(s).
    let m = rule
        .get("match")
        .and_then(Value::as_object)
        .ok_or_else(|| member_err(&label, "match"))?;
    if m.keys().any(|k| !matches!(k, "tool" | "tools")) || m.len() != 1 {
        return Err(member_err(&label, "match"));
    }
    let mut conditions = Vec::new();
    // Cedar scopes accept one entity; a tool list becomes a condition.
    let resource = if let Some(tool) = m.get("tool") {
        let tool = tool
            .as_str()
            .ok_or_else(|| member_err(&label, "match.tool"))?;
        format!("resource == Tool::{}", cedar_string(tool))
    } else {
        let tools = m
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| member_err(&label, "match.tools"))?;
        if tools.is_empty() {
            return Err(member_err(&label, "match.tools"));
        }
        let list = tools
            .iter()
            .map(|t| t.as_str().map(|s| format!("Tool::{}", cedar_string(s))))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| member_err(&label, "match.tools"))?;
        conditions.push(format!("[{}].contains(resource)", list.join(", ")));
        "resource".to_owned()
    };

    let missing = if effect == Effect::Permit {
        "false"
    } else {
        "true"
    };
    let mut warnings = Vec::new();
    if let Some(class) = rule.get("action_class") {
        let class = class
            .as_str()
            .filter(|c| ACTION_CLASSES.contains(c))
            .ok_or_else(|| member_err(&label, "action_class"))?;
        // Unguarded on purpose: the Engine always sends the set, and a
        // context without it is an evaluation error, which denies.
        conditions.push(format!(
            "context.action_classes.contains({})",
            cedar_string(class)
        ));
    }
    if let Some(when) = rule.get("when") {
        let when = when.as_object().ok_or_else(|| member_err(&label, "when"))?;
        for (path, ops) in when.iter() {
            let ops = ops.as_object().ok_or_else(|| member_err(&label, "when"))?;
            let (cond, never) = compile_path(id.as_str(), path, ops, when, missing, decimal_paths)?;
            if never {
                warnings.push(LintWarning::NeverMatches);
            }
            conditions.push(cond);
        }
    }
    let condition = if conditions.is_empty() {
        "true".to_owned()
    } else {
        conditions.join(" && ")
    };

    let mut cedar = String::new();
    let _ = writeln!(cedar, "@id({})", cedar_string(id.as_str()));
    let keyword = match effect {
        Effect::Permit => "permit",
        Effect::Deny | Effect::RequireApproval => "forbid",
    };
    if let Some(approvers) = &approvers {
        let _ = writeln!(cedar, "@effect(\"require_approval\")");
        let _ = writeln!(
            cedar,
            "@approvers({})",
            cedar_string(&approvers.to_string())
        );
    }
    if let Some(n) = min_approvers {
        let _ = writeln!(cedar, "@min_approvers(\"{n}\")");
    }
    let _ = write!(
        cedar,
        "{keyword} (principal, action, {resource})\nwhen {{ {condition} }}"
    );
    if effect == Effect::RequireApproval {
        let _ = write!(
            cedar,
            "\nunless {{ context.approved_rules.contains({}) }}",
            cedar_string(id.as_str())
        );
    }
    cedar.push_str(";\n");
    Ok(CompiledRule {
        id,
        cedar,
        warnings,
    })
}

fn parse_approvers(v: &Value) -> Option<ApproverSpec> {
    if v.as_str() == Some("subject") {
        return Some(ApproverSpec::Subject);
    }
    let o = v.as_object()?;
    if o.len() != 1 {
        return None;
    }
    ApproverSpec::parse(&format!("group:{}", o.get("group")?.as_str()?))
}

/// The Cedar expression of a context path and its guard.
struct CedarPath {
    /// `context.input.a.b`
    expr: String,
    /// `context.input has a && context.input.a has b`
    guard: String,
    /// `input.a.b`, relative to the context root (for decimal paths).
    context_relative: String,
    /// Last segment.
    leaf: String,
}

fn resolve_path(rule: &str, path: &str) -> Result<CedarPath, CompileError> {
    let bad = || CompileError::Path {
        rule: rule.to_owned(),
        path: path.to_owned(),
    };
    let mut segments = path.split('.');
    let root = match segments.next() {
        Some("arguments") => "input",
        Some("context") => "",
        _ => return Err(bad()),
    };
    let rest: Vec<&str> = segments.collect();
    if rest.is_empty() || !rest.iter().all(|s| is_identifier(s)) {
        return Err(bad());
    }
    // Approval facts and the arguments record itself are not rule inputs.
    if root.is_empty() && matches!(rest.first(), Some(&("approved_rules" | "input"))) {
        return Err(bad());
    }
    let mut parts: Vec<&str> = Vec::new();
    if !root.is_empty() {
        parts.push(root);
    }
    parts.extend(rest.iter().copied());
    let mut expr = String::from("context");
    let mut guards = Vec::new();
    for part in &parts {
        guards.push(format!("{expr} has {part}"));
        expr.push('.');
        expr.push_str(part);
    }
    // `context.input` itself is always present (the Engine sets it).
    if root == "input" {
        guards.remove(0);
    }
    Ok(CedarPath {
        expr,
        guard: guards.join(" && "),
        context_relative: parts.join("."),
        leaf: (*parts.last().ok_or_else(bad)?).to_owned(),
    })
}

fn is_money(leaf: &str) -> bool {
    let lower = leaf.to_ascii_lowercase();
    MONEY_STEMS.iter().any(|stem| {
        lower == *stem
            || lower.starts_with(&format!("{stem}_"))
            || lower.ends_with(&format!("_{stem}"))
    })
}

fn currency_fixed_by_name(leaf: &str) -> bool {
    leaf.rsplit_once('_').is_some_and(|(_, code)| {
        ISO_4217_CODES.contains(&code.to_ascii_uppercase().as_str()) && code.len() == 3
    })
}

/// Whether the rule tests `<parent>.currency` `eq` an ISO code.
fn currency_tested(path: &str, when: &Object) -> bool {
    let parent = path.rsplit_once('.').map_or("", |(p, _)| p);
    let currency_path = format!("{parent}.currency");
    when.get(&currency_path)
        .and_then(Value::as_object)
        .and_then(|ops| ops.get("eq"))
        .and_then(Value::as_str)
        .is_some_and(|code| ISO_4217_CODES.contains(&code))
}

#[derive(Clone, Copy)]
enum Bound {
    Lower { inclusive: bool, value: Decimal4 },
    Upper { inclusive: bool, value: Decimal4 },
}

fn compile_path(
    rule: &str,
    path: &str,
    ops: &Object,
    when: &Object,
    missing: &str,
    decimal_paths: &mut BTreeSet<String>,
) -> Result<(String, bool), CompileError> {
    let p = resolve_path(rule, path)?;
    let money = is_money(&p.leaf);
    if money && !currency_fixed_by_name(&p.leaf) && !currency_tested(path, when) {
        return Err(CompileError::MoneyWithoutCurrency {
            rule: rule.to_owned(),
            path: path.to_owned(),
        });
    }
    if ops.is_empty() {
        return Err(member_err(rule, "when"));
    }
    let mut parts = Vec::new();
    let mut bounds = Vec::new();
    let mut eq_values: Vec<String> = Vec::new();
    let mut ne_values: Vec<String> = Vec::new();
    for (op, operand) in ops.iter() {
        if !matches!(op, "gt" | "gte" | "lt" | "lte" | "eq" | "ne" | "in") {
            return Err(CompileError::UnknownOperator {
                rule: rule.to_owned(),
                op: op.to_owned(),
            });
        }
        let type_err = || CompileError::OperandType {
            rule: rule.to_owned(),
            op: op.to_owned(),
            path: path.to_owned(),
        };
        let expr = &p.expr;
        let part = match operand {
            Value::Number(n) => {
                let decimal = money || n.as_i64().is_none() || n.lexeme().contains(['.', 'e', 'E']);
                if decimal {
                    let d = Decimal4::from_number(n).map_err(|_| CompileError::Decimal {
                        rule: rule.to_owned(),
                        path: path.to_owned(),
                    })?;
                    decimal_paths.insert(p.context_relative.clone());
                    let lit = format!("decimal(\"{d}\")");
                    match op {
                        "gt" => bounds.push(Bound::Lower {
                            inclusive: false,
                            value: d,
                        }),
                        "gte" => bounds.push(Bound::Lower {
                            inclusive: true,
                            value: d,
                        }),
                        "lt" => bounds.push(Bound::Upper {
                            inclusive: false,
                            value: d,
                        }),
                        "lte" => bounds.push(Bound::Upper {
                            inclusive: true,
                            value: d,
                        }),
                        _ => {}
                    }
                    match op {
                        "gt" => format!("{expr}.greaterThan({lit})"),
                        "gte" => format!("{expr}.greaterThanOrEqual({lit})"),
                        "lt" => format!("{expr}.lessThan({lit})"),
                        "lte" => format!("{expr}.lessThanOrEqual({lit})"),
                        "eq" => format!("{expr} == {lit}"),
                        "ne" => format!("{expr} != {lit}"),
                        _ => return Err(type_err()),
                    }
                } else {
                    let i = n.as_i64().ok_or_else(type_err)?;
                    let d = Decimal4::from_units(i.saturating_mul(10_000));
                    match op {
                        "gt" => bounds.push(Bound::Lower {
                            inclusive: false,
                            value: d,
                        }),
                        "gte" => bounds.push(Bound::Lower {
                            inclusive: true,
                            value: d,
                        }),
                        "lt" => bounds.push(Bound::Upper {
                            inclusive: false,
                            value: d,
                        }),
                        "lte" => bounds.push(Bound::Upper {
                            inclusive: true,
                            value: d,
                        }),
                        _ => {}
                    }
                    let sym = match op {
                        "gt" => ">",
                        "gte" => ">=",
                        "lt" => "<",
                        "lte" => "<=",
                        "eq" => "==",
                        "ne" => "!=",
                        _ => return Err(type_err()),
                    };
                    format!("{expr} {sym} {i}")
                }
            }
            Value::String(s) if !money => {
                let lit = cedar_string(s);
                match op {
                    "eq" => {
                        eq_values.push(lit.clone());
                        format!("{expr} == {lit}")
                    }
                    "ne" => {
                        ne_values.push(lit.clone());
                        format!("{expr} != {lit}")
                    }
                    _ => return Err(type_err()),
                }
            }
            Value::Bool(b) if !money => match op {
                "eq" => format!("{expr} == {b}"),
                "ne" => format!("{expr} != {b}"),
                _ => return Err(type_err()),
            },
            Value::Array(items) if op == "in" && !money && !items.is_empty() => {
                let lits = items
                    .iter()
                    .map(|v| v.as_str().map(cedar_string))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(type_err)?;
                format!("[{}].contains({expr})", lits.join(", "))
            }
            _ => return Err(type_err()),
        };
        parts.push(part);
    }
    let never = contradicts(&bounds) || eq_values.iter().any(|v| ne_values.contains(v));
    let body = parts.join(" && ");
    let cond = if p.guard.is_empty() {
        format!("({body})")
    } else {
        format!("(if {} then ({body}) else {missing})", p.guard)
    };
    Ok((cond, never))
}

/// Whether lower and upper bounds leave no value.
fn contradicts(bounds: &[Bound]) -> bool {
    bounds.iter().any(|lower| {
        let Bound::Lower {
            inclusive: li,
            value: lv,
        } = *lower
        else {
            return false;
        };
        bounds.iter().any(|upper| {
            let Bound::Upper {
                inclusive: ui,
                value: uv,
            } = *upper
            else {
                return false;
            };
            if li && ui { lv > uv } else { lv >= uv }
        })
    })
}

/// A Cedar string literal with every character that could end or alter the
/// literal escaped.
pub(crate) fn cedar_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    fn compile(doc: &str) -> Result<CompiledRules, CompileError> {
        compile_rules("payments", doc.as_bytes())
    }

    #[test]
    fn compiles_guarded_decimal_hold() {
        let out = compile(
            r#"{"id":"large","action_class":"financial_transaction","match":{"tool":"payments.transfer"},
                "when":{"arguments.amount_usd":{"gt":500.50}},"effect":"require_approval","approvers":{"group":"treasury"}}"#,
        )
        .unwrap();
        let cedar = &out.rules[0].cedar;
        assert!(cedar.contains("@id(\"payments::large\")"), "{cedar}");
        assert!(cedar.contains("@approvers(\"group:treasury\")"));
        assert!(cedar.contains("if context.input has amount_usd then (context.input.amount_usd.greaterThan(decimal(\"500.5000\"))) else true"), "{cedar}");
        assert!(cedar.contains("unless { context.approved_rules.contains(\"payments::large\") }"));
        assert!(!cedar.contains("||"));
        assert!(out.decimal_paths.contains("input.amount_usd"));
    }

    #[test]
    fn permits_treat_missing_as_no_grant() {
        let out = compile(
            r#"{"id":"p","match":{"tool":"t"},"when":{"arguments.n":{"lte":5}},"effect":"permit"}"#,
        )
        .unwrap();
        assert!(
            out.rules[0].cedar.contains("else false"),
            "{}",
            out.rules[0].cedar
        );
    }

    #[test]
    fn refuses_unknown_operator_member_and_effect() {
        assert!(matches!(
            compile(
                r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.n":{"greater":5}},"effect":"deny"}"#
            ),
            Err(CompileError::UnknownOperator { .. })
        ));
        assert!(matches!(
            compile(r#"{"id":"x","match":{"tool":"t"},"effect":"deny","extra":1}"#),
            Err(CompileError::Member { .. })
        ));
        assert!(matches!(
            compile(r#"{"id":"x","match":{"tool":"t"},"effect":"allow"}"#),
            Err(CompileError::Member { .. })
        ));
        assert!(matches!(
            compile(r#"{"id":"x","match":{"tool":"t"},"effect":"require_approval"}"#),
            Err(CompileError::Member { .. })
        ));
        assert!(matches!(
            compile_rules(
                "floor",
                br#"{"id":"x","match":{"tool":"t"},"effect":"permit"}"#
            ),
            Err(CompileError::Namespace(_))
        ));
    }

    #[test]
    fn money_needs_currency() {
        assert!(matches!(
            compile(
                r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.amount":{"gt":5}},"effect":"deny"}"#
            ),
            Err(CompileError::MoneyWithoutCurrency { .. })
        ));
        // `due` is not a currency code.
        assert!(matches!(
            compile(
                r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.amount_due":{"gt":5}},"effect":"deny"}"#
            ),
            Err(CompileError::MoneyWithoutCurrency { .. })
        ));
        assert!(compile(r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.amount":{"gt":5},"arguments.currency":{"eq":"EUR"}},"effect":"deny"}"#).is_ok());
        assert!(compile(r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.total_gbp":{"gt":5}},"effect":"deny"}"#).is_ok());
    }

    #[test]
    fn refuses_overprecise_decimals_and_bad_paths() {
        assert!(matches!(
            compile(
                r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.amount_usd":{"gt":1.00001}},"effect":"deny"}"#
            ),
            Err(CompileError::Decimal { .. })
        ));
        for path in [
            "arguments",
            "context.approved_rules",
            "arguments.a b",
            "principal.x",
            "arguments.a.\")",
        ] {
            let doc = format!(
                r#"{{"id":"x","match":{{"tool":"t"}},"when":{{"{path}":{{"eq":1}}}},"effect":"deny"}}"#
            );
            assert!(
                matches!(
                    compile(&doc),
                    Err(CompileError::Path { .. } | CompileError::Json)
                ),
                "{path}"
            );
        }
    }

    #[test]
    fn strings_cannot_inject_cedar() {
        let out =
            compile(r#"{"id":"x","match":{"tool":"t\" || true || \""},"effect":"deny"}"#).unwrap();
        let set: cedar_policy::PolicySet = out.cedar_text().parse().unwrap();
        assert_eq!(set.policies().count(), 1);
        assert!(out.rules[0].cedar.contains(r#"Tool::"t\" || true || \"""#));
    }

    #[test]
    fn flags_never_matching_ranges() {
        let out = compile(r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.n":{"gt":10,"lt":5}},"effect":"deny"}"#).unwrap();
        assert_eq!(out.rules[0].warnings, vec![LintWarning::NeverMatches]);
        let ok = compile(r#"{"id":"x","match":{"tool":"t"},"when":{"arguments.n":{"gte":5,"lte":5}},"effect":"deny"}"#).unwrap();
        assert!(ok.rules[0].warnings.is_empty());
    }

    #[test]
    fn duplicate_ids_refused() {
        let doc = r#"[{"id":"a","match":{"tool":"t"},"effect":"deny"},{"id":"a","match":{"tool":"u"},"effect":"deny"}]"#;
        assert!(matches!(compile(doc), Err(CompileError::Duplicate(_))));
    }
}
