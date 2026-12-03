//! Structural checks on Cedar policies, run on every bundle before it loads
//! (spec: *Authorization and policy*, "Scenarios required check + 3
//! known-bad patterns" and staged-rollout lint).
//!
//! The checks walk Cedar's JSON policy form (EST). They are syntactic and
//! deliberately conservative: a guard anywhere in the policy counts for an
//! access anywhere in it. The publish-time SMT proof ("no forbid skippable:
//! guards every optional attribute it reads") is the complete check and is
//! not implemented in this crate.

use std::collections::BTreeSet;

use serde_json::Value as Json;

/// The context attribute holding tool arguments. Everything below it is
/// optional: a tool server decides which arguments a call carries.
pub const INPUT_ATTR: &str = "input";
/// The context attribute holding Engine-verified approvals.
pub const APPROVED_RULES_ATTR: &str = "approved_rules";
/// Context attributes that carry data-zone labels. Zone restricts, never
/// grants: a permit resting on these alone is refused.
pub const ZONE_ATTRS: [&str; 3] = ["arg_zones", "data_zones", "zones"];

/// A pattern that refuses the whole bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LintError {
    /// A `forbid` reads an optional attribute (under `context.input`) without
    /// a `has` guard, so a missing attribute would error rather than hold.
    UnguardedOptional {
        /// Dotted context path, e.g. `input.amount_usd`.
        path: String,
    },
    /// A `has` guard appears under `||`. The validator refuses this form
    /// outright: `a has x || …` lets the other branch decide when `x` is absent.
    GuardWithOr,
    /// A `permit` whose scope is unconstrained and whose conditions read only
    /// data-zone attributes. Zone restricts, never grants.
    PermitOnZoneAlone,
    /// An approval rule whose `unless` clause does not test
    /// `context.approved_rules.contains("<own id>")`, so approval could never
    /// lift it.
    HoldWithoutRelease,
    /// A policy reads `context.approved_rules` outside an approval rule's
    /// release clause. Approval facts are the Engine's, not policy inputs.
    ApprovalFactRead,
    /// Cedar could not render the policy as JSON.
    Unreadable,
}

/// A pattern reported but not refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LintWarning {
    /// A condition is the constant `false` (`when`) or `true` (`unless`).
    NeverMatches,
}

/// What a policy's EST reads.
#[derive(Debug, Default)]
struct Facts {
    /// Context paths read with `.`, e.g. `["input", "amount_usd"]`.
    accesses: Vec<Vec<String>>,
    /// Context paths proven present by a `has`.
    guarded: BTreeSet<Vec<String>>,
    /// Whether any `has` sits under `||`.
    guard_under_or: bool,
    /// Whether `principal`, `action` or `resource` is read in a condition.
    reads_scope_vars: bool,
}

/// Lints one policy given as EST JSON. `own_id` is the rule id; `is_hold`
/// whether it carries `@effect("require_approval")`.
pub(crate) fn lint_policy(
    est: &Json,
    own_id: &str,
    is_hold: bool,
) -> (Vec<LintError>, Vec<LintWarning>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let effect = est.get("effect").and_then(Json::as_str).unwrap_or("");
    let conditions = est
        .get("conditions")
        .and_then(Json::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let mut facts = Facts::default();
    let mut release_found = false;
    for condition in conditions {
        let kind = condition.get("kind").and_then(Json::as_str).unwrap_or("");
        let Some(body) = condition.get("body") else {
            errors.push(LintError::Unreadable);
            continue;
        };
        let constant = body.get("Value").and_then(Json::as_bool);
        if (kind == "when" && constant == Some(false))
            || (kind == "unless" && constant == Some(true))
        {
            warnings.push(LintWarning::NeverMatches);
        }
        if kind == "unless" && is_hold && contains_release(body, own_id) {
            release_found = true;
            // The release clause may read approved_rules; nothing else may.
            let mut scratch = Facts::default();
            walk(body, false, &mut scratch);
            facts.guarded.extend(scratch.guarded);
            facts.guard_under_or |= scratch.guard_under_or;
            facts.reads_scope_vars |= scratch.reads_scope_vars;
            facts.accesses.extend(
                scratch
                    .accesses
                    .into_iter()
                    .filter(|p| p.first().map(String::as_str) != Some(APPROVED_RULES_ATTR)),
            );
            continue;
        }
        walk(body, false, &mut facts);
    }

    if is_hold && !release_found {
        errors.push(LintError::HoldWithoutRelease);
    }
    if facts.guard_under_or {
        errors.push(LintError::GuardWithOr);
    }
    if facts
        .accesses
        .iter()
        .any(|p| p.first().map(String::as_str) == Some(APPROVED_RULES_ATTR))
    {
        errors.push(LintError::ApprovalFactRead);
    }
    if effect == "forbid" {
        let mut reported = BTreeSet::new();
        for path in &facts.accesses {
            if path.first().map(String::as_str) != Some(INPUT_ATTR) || path.len() < 2 {
                continue;
            }
            let guarded = (2..=path.len()).all(|k| {
                path.get(..k)
                    .is_some_and(|prefix| facts.guarded.contains(prefix))
            });
            if !guarded && reported.insert(path.clone()) {
                errors.push(LintError::UnguardedOptional {
                    path: path.join("."),
                });
            }
        }
    }
    if effect == "permit" && scope_unconstrained(est) && !facts.reads_scope_vars {
        let roots: BTreeSet<&str> = facts
            .accesses
            .iter()
            .filter_map(|p| p.first().map(String::as_str))
            .collect();
        if !roots.is_empty() && roots.iter().all(|r| ZONE_ATTRS.contains(r)) {
            errors.push(LintError::PermitOnZoneAlone);
        }
    }
    (errors, warnings)
}

fn scope_unconstrained(est: &Json) -> bool {
    ["principal", "action", "resource"]
        .iter()
        .all(|k| est.get(k).and_then(|s| s.get("op")).and_then(Json::as_str) == Some("All"))
}

/// The context path a `.` chain denotes, if it is rooted at `context`.
fn context_path(expr: &Json) -> Option<Vec<String>> {
    if expr.get("Var").and_then(Json::as_str) == Some("context") {
        return Some(Vec::new());
    }
    let dot = expr.get(".")?;
    let mut path = context_path(dot.get("left")?)?;
    path.push(dot.get("attr")?.as_str()?.to_owned());
    Some(path)
}

/// Whether `body` contains `context.approved_rules.contains("<own_id>")`.
fn contains_release(body: &Json, own_id: &str) -> bool {
    if let Some(c) = body.get("contains") {
        let left_ok = c
            .get("left")
            .and_then(context_path)
            .is_some_and(|p| p == [APPROVED_RULES_ATTR.to_owned()]);
        let right_ok = c
            .get("right")
            .and_then(|r| r.get("Value"))
            .and_then(Json::as_str)
            == Some(own_id);
        if left_ok && right_ok {
            return true;
        }
    }
    children(body).any(|child| contains_release(child, own_id))
}

fn children(expr: &Json) -> Box<dyn Iterator<Item = &Json> + '_> {
    match expr {
        Json::Object(map) => Box::new(map.values().flat_map(
            |v| -> Box<dyn Iterator<Item = &Json>> {
                match v {
                    Json::Object(_) => Box::new(std::iter::once(v)),
                    Json::Array(items) => Box::new(items.iter()),
                    _ => Box::new(std::iter::empty()),
                }
            },
        )),
        _ => Box::new(std::iter::empty()),
    }
}

fn walk(expr: &Json, under_or: bool, facts: &mut Facts) {
    if let Some(var) = expr.get("Var").and_then(Json::as_str) {
        if var != "context" {
            facts.reads_scope_vars = true;
        }
        return;
    }
    if let Some(has) = expr.get("has") {
        if under_or {
            facts.guard_under_or = true;
        }
        if let Some(mut base) = has.get("left").and_then(context_path) {
            let attrs: Vec<String> = match has.get("attr") {
                Some(Json::String(a)) => vec![a.clone()],
                Some(Json::Array(items)) => items
                    .iter()
                    .filter_map(Json::as_str)
                    .map(str::to_owned)
                    .collect(),
                _ => Vec::new(),
            };
            for attr in attrs {
                base.push(attr);
                facts.guarded.insert(base.clone());
            }
        }
        if let Some(left) = has.get("left") {
            walk(left, under_or, facts);
        }
        return;
    }
    if let Some(path) = context_path(expr) {
        if !path.is_empty() {
            facts.accesses.push(path);
        }
        return;
    }
    let or_here = expr.get("||").is_some();
    for child in children(expr) {
        walk(child, under_or || or_here, facts);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::str::FromStr;

    use super::*;

    fn lint(src: &str, hold: bool) -> (Vec<LintError>, Vec<LintWarning>) {
        let set = cedar_policy::PolicySet::from_str(src).unwrap();
        let policy = set.policies().next().unwrap();
        lint_policy(&policy.to_json().unwrap(), "t::r", hold)
    }

    #[test]
    fn guarded_forbid_passes() {
        let (e, w) = lint(
            r#"forbid(principal, action, resource) when { context.input has a && context.input.a > 1 };"#,
            false,
        );
        assert!(e.is_empty() && w.is_empty(), "{e:?}");
        let (e, _) = lint(
            r#"forbid(principal, action, resource) when { if context.input has a.b then context.input.a.b > 1 else true };"#,
            false,
        );
        assert!(e.is_empty(), "{e:?}");
    }

    #[test]
    fn known_bad_unguarded_optional() {
        let (e, _) = lint(
            r#"forbid(principal, action, resource) when { context.input.amount > 1 };"#,
            false,
        );
        assert_eq!(
            e,
            vec![LintError::UnguardedOptional {
                path: "input.amount".into()
            }]
        );
        // Guarding the parent only is not enough for a nested read.
        let (e, _) = lint(
            r#"forbid(principal, action, resource) when { context.input has a && context.input.a.b > 1 };"#,
            false,
        );
        assert_eq!(
            e,
            vec![LintError::UnguardedOptional {
                path: "input.a.b".into()
            }]
        );
    }

    #[test]
    fn known_bad_guard_with_or() {
        let (e, _) = lint(
            r#"forbid(principal, action, resource) when { !(context.input has a) || context.input.a > 1 };"#,
            false,
        );
        assert!(e.contains(&LintError::GuardWithOr), "{e:?}");
    }

    #[test]
    fn permit_on_zone_alone_refused_but_scoped_permit_allowed() {
        let (e, _) = lint(
            r#"permit(principal, action, resource) when { context.arg_zones.to == "Z1" };"#,
            false,
        );
        assert_eq!(e, vec![LintError::PermitOnZoneAlone]);
        let (e, _) = lint(
            r#"permit(principal, action, resource == Tool::"x") when { context.arg_zones.to == "Z1" };"#,
            false,
        );
        assert!(e.is_empty());
    }

    #[test]
    fn hold_rules_need_their_own_release() {
        let ok = r#"forbid(principal, action, resource) when { true } unless { context.approved_rules.contains("t::r") };"#;
        assert!(lint(ok, true).0.is_empty());
        let other = r#"forbid(principal, action, resource) when { true } unless { context.approved_rules.contains("t::other") };"#;
        assert!(lint(other, true).0.contains(&LintError::HoldWithoutRelease));
        let read = r#"permit(principal, action, resource == Tool::"x") when { context.approved_rules.contains("t::r") };"#;
        assert!(lint(read, false).0.contains(&LintError::ApprovalFactRead));
    }

    #[test]
    fn never_matching_conditions_warn() {
        let (_, w) = lint(
            r#"forbid(principal, action, resource) when { false };"#,
            false,
        );
        assert_eq!(w, vec![LintWarning::NeverMatches]);
    }
}
