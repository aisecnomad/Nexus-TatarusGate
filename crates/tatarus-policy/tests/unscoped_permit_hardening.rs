//! Regression tests for `TG-AUD-005` (`UnscopedPermit`) guard hardening (CA-H8).
//!
//! Ensures team `permit (principal, action, resource)` policies cannot smuggle
//! unconditional permit-all rules past the loader via:
//! 1. De Morgan polarity inversion across `!` and `&&` contradictions,
//! 2. Bounded-integer `==`/`!=` comparisons against out-of-range literals, or
//! 3. Correlated `if-then-else` tautologies and contradictions.

#![cfg(test)]

mod common;

use common::{namespace, schema, source};
use tatarus_policy::{FindingKind, TeamPolicy};

fn refused_as_unscoped(policy: &str) -> bool {
    let schema = schema();
    match TeamPolicy::load(namespace("finance"), &source(&schema, policy, 2)) {
        Ok(_) => false,
        Err(error) => error
            .findings()
            .iter()
            .any(|finding| finding.kind == FindingKind::UnscopedPermit),
    }
}

fn loads(policy: &str) -> bool {
    let schema = schema();
    TeamPolicy::load(namespace("finance"), &source(&schema, policy, 2)).is_ok()
}

#[test]
fn de_morgan_negated_contradictions_and_unclassified_conjunctions_are_refused() {
    for clause in [
        r#"when { !(context.boundary && !context.boundary) }"#,
        r#"when { !((1 + 1 == 3) && context.boundary) }"#,
        r#"when { !(principal.namespace == "a" && principal.namespace != "a") }"#,
        r#"when { !(context.hops_left < 5 && context.hops_left >= 5) }"#,
        r#"when { !(action != Tatarus::Action::"tools/call" && action != Tatarus::Action::"tools/list") }"#,
        r#"unless { context.boundary && !context.boundary }"#,
        r#"unless { !!(context.boundary && !context.boundary) }"#,
    ] {
        let policy = format!(r#"@id("t") permit (principal, action, resource) {clause};"#);
        assert!(
            refused_as_unscoped(&policy),
            "expected UnscopedPermit for {clause}"
        );
    }
}

#[test]
fn bounded_integer_equality_and_inequality_outside_domain_are_refused() {
    for clause in [
        r#"when { context.hops_left != -1 }"#,
        r#"when { -1 != context.hops_left }"#,
        r#"when { context.hops_left != 256 }"#,
        r#"when { principal.trust_tier != 99 }"#,
        r#"when { 99 != principal.trust_tier }"#,
        r#"when { principal.autonomy_level != 0 }"#,
        r#"when { principal.autonomy_level != 6 }"#,
        r#"when { resource.server_trust_tier != -5 }"#,
        r#"unless { context.hops_left == -1 }"#,
        r#"unless { principal.trust_tier == 99 }"#,
        r#"when { !(context.hops_left == -1) }"#,
    ] {
        let policy = format!(r#"@id("t") permit (principal, action, resource) {clause};"#);
        assert!(
            refused_as_unscoped(&policy),
            "expected UnscopedPermit for {clause}"
        );
    }
}

#[test]
fn correlated_if_then_else_tautologies_and_vacuous_unless_are_refused() {
    for clause in [
        r#"when { if context.boundary then context.boundary else !context.boundary }"#,
        r#"when { if !context.boundary then !context.boundary else context.boundary }"#,
        r#"when { if principal.namespace == "ops" then principal.namespace == "ops" else principal.namespace != "ops" }"#,
        r#"when { if context.boundary then (context.boundary || context.high_assurance) else (!context.boundary || context.high_assurance) }"#,
        r#"when { if context.boundary then (context.boundary && (1 + 1 == 2)) else (!context.boundary && (1 + 1 == 2)) }"#,
        r#"unless { if context.boundary then !context.boundary else context.boundary }"#,
        r#"unless { if principal.namespace == "ops" then principal.namespace != "ops" else principal.namespace == "ops" }"#,
    ] {
        let policy = format!(r#"@id("t") permit (principal, action, resource) {clause};"#);
        assert!(
            refused_as_unscoped(&policy),
            "expected UnscopedPermit for {clause}"
        );
    }
}

#[test]
fn legitimately_scoped_negations_bounded_ints_and_conditionals_still_load() {
    for clause in [
        r#"when { !context.boundary }"#,
        r#"when { !(principal.namespace == "blocked" || context.boundary) }"#,
        r#"when { context.hops_left != 0 }"#,
        r#"when { principal.trust_tier == 3 }"#,
        r#"when { principal.autonomy_level != 4 }"#,
        r#"when { principal.autonomy_level != 5 }"#,
        r#"when { if context.boundary then principal.namespace == "ops" else principal.namespace == "eng" }"#,
        r#"when { !context.high_assurance }"#,
        r#"when { principal.namespace == "ops" } unless { context.boundary }"#,
    ] {
        let policy = format!(r#"@id("t") permit (principal, action, resource) {clause};"#);
        assert!(
            loads(&policy),
            "expected legitimate policy to load: {clause}"
        );
    }
}

#[test]
fn autonomy_level_exhaustion_includes_l5() {
    let first_four = "principal.autonomy_level == 1 || principal.autonomy_level == 2 || \
                      principal.autonomy_level == 3 || principal.autonomy_level == 4";
    let all_five = format!("{first_four} || principal.autonomy_level == 5");
    let permit = |condition: &str| {
        format!(r#"@id("t") permit (principal, action, resource) when {{ {condition} }};"#)
    };
    assert!(loads(&permit(first_four)));
    assert!(refused_as_unscoped(&permit(&all_five)));
}

#[test]
fn reflexive_contains_all_domain_exhaustion_overlapping_rays_and_compound_comparisons_are_refused()
{
    for clause in [
        r#"when { context.scope.containsAll(context.scope) }"#,
        r#"when { resource.classes.containsAll(resource.classes) }"#,
        r#"when { principal.namespace != "a" || principal.namespace != "b" }"#,
        r#"when { !(principal.namespace == "a" && principal.namespace == "b") }"#,
        r#"when { context.boundary == true || context.boundary == false }"#,
        r#"when { context.hops_left < 10 || context.hops_left > 5 }"#,
        r#"when { !(context.hops_left < 5 && context.hops_left > 10) }"#,
        r#"when { principal.trust_tier == 0 || principal.trust_tier == 1 || principal.trust_tier == 2 || principal.trust_tier == 3 }"#,
        r#"when { !(principal.trust_tier != 0 && principal.trust_tier != 1 && principal.trust_tier != 2 && principal.trust_tier != 3) }"#,
        r#"when { context.hops_left + 0 == context.hops_left }"#,
        r#"when { context.hops_left < context.hops_left + 1 }"#,
        r#"when { (if context.boundary then context.hops_left else context.hops_left) == context.hops_left }"#,
    ] {
        let policy = format!(r#"@id("t") permit (principal, action, resource) {clause};"#);
        assert!(
            refused_as_unscoped(&policy),
            "expected UnscopedPermit for {clause}"
        );
    }
}

#[test]
fn schema_required_arg_zones_has_check_is_refused_as_unscoped() {
    let custom_schema = tatarus_policy::PolicySchema::parse(&tatarus_policy::BASE_SCHEMA.replace(
        "arg_zones: {},",
        "arg_zones: { required_zone: Long, optional_zone?: Long },",
    ))
    .expect("schema parses");
    let required_policy = r#"@id("t") permit (principal, action, resource) when { context.arg_zones has required_zone };"#;
    let err = TeamPolicy::load(
        namespace("finance"),
        &source(&custom_schema, required_policy, 2),
    )
    .expect_err("required arg_zones `has` check must fail as UnscopedPermit");
    assert!(
        err.findings()
            .iter()
            .any(|f| f.kind == FindingKind::UnscopedPermit),
        "unexpected findings: {:?}",
        err.findings()
    );
    let optional_policy = r#"@id("t") permit (principal, action, resource) when { context.arg_zones has optional_zone };"#;
    TeamPolicy::load(
        namespace("finance"),
        &source(&custom_schema, optional_policy, 2),
    )
    .expect("optional arg_zones `has` check restricts the permit and must load");
}
