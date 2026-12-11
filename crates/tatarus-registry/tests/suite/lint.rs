//! Legacy and assurance warnings of `lint`: each fires on the combination it is about, stays quiet
//! on the nearest combination that is fine, and the result is a function of the file.

use std::time::Duration;

use proptest::prelude::*;
use tatarus_canon::{from_value, to_value};
use tatarus_core::{
    ActionClass, AutonomyLevel, Effect, PostKillExecution, RevocationCheck, TrustTier, UnixMillis,
};
use tatarus_registry::{
    AgentEntry, BackendEntry, Finding, FindingCode, Grant, GroupEntry, ROTA_LOOKAHEAD,
    RegistryFile, RemoteSaasMcpEntry, RotaEntry, RotaSchedule, Shift, SourceLabels, lint,
};

use crate::common::{
    HOUR, T0, agent_mut, backend_mut, backend_name, bare_tool, group, namespace, person, read_tool,
    resource, scope, tool_mut, valid_file,
};

const MILLISECOND: Duration = Duration::from_millis(1);

fn hours(n: u32) -> Duration {
    HOUR.saturating_mul(n)
}

fn findings(file: &RegistryFile) -> Vec<(FindingCode, String)> {
    lint(file, T0)
        .into_iter()
        .map(|finding| (finding.code, finding.subject))
        .collect()
}

fn only(file: &RegistryFile, code: FindingCode) -> Vec<String> {
    findings(file)
        .into_iter()
        .filter(|(found, _)| *found == code)
        .map(|(_, subject)| subject)
        .collect()
}

fn assert_none(file: &RegistryFile, code: FindingCode) {
    assert_none_with(file, code, "");
}

fn assert_none_with(file: &RegistryFile, code: FindingCode, context: &str) {
    let found = only(file, code);
    assert!(found.is_empty(), "{context}: {found:?}");
}

/// `m` minutes after `T0`, or before it when `m` is negative.
fn minute(m: i64) -> UnixMillis {
    let span = Duration::from_secs(m.unsigned_abs().saturating_mul(60));
    if m >= 0 {
        T0.plus(span)
    } else {
        T0.minus(span)
    }
}

fn shift(who: &str, from: UnixMillis, until: UnixMillis) -> Shift {
    Shift {
        person: person(who),
        from,
        until,
    }
}

fn with_finance_shifts(shifts: Vec<Shift>) -> RegistryFile {
    let mut file = valid_file();
    file.rotas[0] = RotaEntry {
        name: group("finance-approvers"),
        schedule: RotaSchedule::Shifts(shifts),
    };
    file
}

#[test]
fn the_valid_file_has_no_warnings() {
    assert!(findings(&valid_file()).is_empty());
}

// An agent of level 1 or 2 with a scope that writes.

#[test]
fn a_level_two_agent_granted_a_scope_with_a_write_tool_is_warned_about() {
    let mut file = valid_file();
    agent_mut(&mut file, "summariser").grants[0]
        .scopes
        .push(scope("ledger:write"));
    assert_eq!(
        only(&file, FindingCode::LowAutonomyWriteScope),
        ["summariser/ledger/ledger:write"]
    );
}

#[test]
fn a_scope_that_holds_a_destructive_tool_counts_as_a_write_scope() {
    let mut file = valid_file();
    agent_mut(&mut file, "summariser").grants[0]
        .scopes
        .push(scope("ledger:transfer"));
    assert_eq!(
        only(&file, FindingCode::LowAutonomyWriteScope),
        ["summariser/ledger/ledger:transfer"]
    );
}

#[test]
fn an_agent_that_records_no_autonomy_level_is_level_one_and_is_warned_about() {
    let mut file = valid_file();
    let mut value = to_value(&file.agents[0]).unwrap();
    assert!(
        value
            .as_object_mut()
            .unwrap()
            .remove("autonomy_level")
            .is_some()
    );
    file.agents[0] = from_value::<AgentEntry>(&value).unwrap();
    assert_eq!(file.agents[0].autonomy_level(), AutonomyLevel::L1);
    assert_eq!(
        only(&file, FindingCode::LowAutonomyWriteScope),
        [
            "reconciler/ledger/ledger:transfer",
            "reconciler/ledger/ledger:write"
        ]
    );
}

#[test]
fn a_tool_that_records_no_effect_is_destructive_and_so_is_a_write() {
    let mut file = valid_file();
    backend_mut(&mut file, "ledger")
        .tools
        .push(bare_tool("unrecorded", "ledger:unrecorded"));
    agent_mut(&mut file, "summariser").grants[0]
        .scopes
        .push(scope("ledger:unrecorded"));
    assert_eq!(
        only(&file, FindingCode::LowAutonomyWriteScope),
        ["summariser/ledger/ledger:unrecorded"]
    );
}

#[test]
fn an_agent_of_level_three_or_more_may_hold_a_write_scope_without_a_warning() {
    for level in [AutonomyLevel::L3, AutonomyLevel::L4, AutonomyLevel::L5] {
        let mut file = valid_file();
        let summariser = agent_mut(&mut file, "summariser");
        *summariser = summariser.clone().with_autonomy_level(level);
        summariser.grants[0].scopes.push(scope("ledger:write"));
        assert_none_with(
            &file,
            FindingCode::LowAutonomyWriteScope,
            &format!("{level:?}"),
        );
    }
    let mut file = valid_file();
    let summariser = agent_mut(&mut file, "summariser");
    *summariser = summariser.clone().with_autonomy_level(AutonomyLevel::L1);
    summariser.grants[0].scopes.push(scope("ledger:write"));
    assert_eq!(only(&file, FindingCode::LowAutonomyWriteScope).len(), 1);
}

#[test]
fn a_grant_of_scopes_that_only_read_is_not_warned_about() {
    // The summariser of the valid file is level two and holds read scopes only.
    let file = valid_file();
    assert_eq!(file.agents[1].autonomy_level(), AutonomyLevel::L2);
    assert_none(&file, FindingCode::LowAutonomyWriteScope);
}

#[test]
fn a_grant_of_a_backend_that_is_not_registered_is_not_warned_about() {
    let mut file = valid_file();
    agent_mut(&mut file, "summariser").grants.push(Grant {
        backend: backend_name("ghost"),
        scopes: vec![scope("ghost:write")],
    });
    assert_none(&file, FindingCode::LowAutonomyWriteScope);
}

// A tool that is read-only and an external sink.

#[test]
fn a_read_only_tool_in_the_external_sink_class_is_warned_about() {
    let mut file = valid_file();
    *tool_mut(&mut file, "ledger", "get_balance") = read_tool("get_balance", "ledger:read")
        .with_action_classes(vec![ActionClass::ExternalSink]);
    assert_eq!(
        only(&file, FindingCode::ReadOnlyExternalSink),
        ["ledger/get_balance"]
    );
}

#[test]
fn a_read_only_tool_with_a_sink_among_other_classes_is_warned_about() {
    let mut file = valid_file();
    *tool_mut(&mut file, "ledger", "get_balance") = read_tool("get_balance", "ledger:read")
        .with_action_classes(vec![ActionClass::InternalRecord, ActionClass::ExternalSink]);
    assert_eq!(
        only(&file, FindingCode::ReadOnlyExternalSink),
        ["ledger/get_balance"]
    );
}

#[test]
fn a_sink_that_writes_and_a_read_only_tool_that_is_no_sink_are_not_warned_about() {
    let mut file = valid_file();
    // A sink that is additive is what a sink is.
    *tool_mut(&mut file, "ledger", "add_note") = bare_tool("add_note", "ledger:write")
        .with_effect(Effect::Additive)
        .with_action_classes(vec![ActionClass::ExternalSink])
        .with_source_labels(SourceLabels::new(false, false));
    // A read-only tool in a class that is not the sink.
    *tool_mut(&mut file, "ledger", "get_balance") = read_tool("get_balance", "ledger:read")
        .with_action_classes(vec![ActionClass::ProductionDatabase]);
    assert_none(&file, FindingCode::ReadOnlyExternalSink);
}

#[test]
fn a_tool_that_records_no_effect_is_not_read_only_so_a_sink_is_not_warned_about() {
    let mut file = valid_file();
    *tool_mut(&mut file, "ledger", "get_balance") = bare_tool("get_balance", "ledger:read")
        .with_action_classes(vec![ActionClass::ExternalSink]);
    assert_none(&file, FindingCode::ReadOnlyExternalSink);
}

// An approver group of one.

#[test]
fn a_group_with_one_member_is_warned_about() {
    let mut file = valid_file();
    file.groups[0].members = vec![person("person:alice")];
    assert_eq!(
        only(&file, FindingCode::SmallApproverGroup),
        ["finance-approvers"]
    );
}

#[test]
fn a_group_with_no_member_or_one_member_listed_twice_is_warned_about_too() {
    let mut file = valid_file();
    file.groups[0].members = Vec::new();
    assert_eq!(only(&file, FindingCode::SmallApproverGroup).len(), 1);
    file.groups[0].members = vec![person("person:alice"), person("person:alice")];
    assert_eq!(only(&file, FindingCode::SmallApproverGroup).len(), 1);
}

#[test]
fn a_group_with_two_different_members_is_not_warned_about() {
    let mut file = valid_file();
    assert_eq!(file.groups[0].members.len(), 2);
    assert_none(&file, FindingCode::SmallApproverGroup);
    file.groups[0].members.push(person("person:carol"));
    assert_none(&file, FindingCode::SmallApproverGroup);
}

#[test]
fn each_small_group_is_named_once() {
    let mut file = valid_file();
    file.groups.push(GroupEntry {
        name: group("security-approvers"),
        members: vec![person("person:carol")],
    });
    file.groups[0].members = vec![person("person:alice")];
    assert_eq!(
        only(&file, FindingCode::SmallApproverGroup),
        ["finance-approvers", "security-approvers"]
    );
}

// A rota with a gap in the next day.

#[test]
fn shifts_that_meet_and_reach_the_end_of_the_day_leave_no_gap() {
    let file = with_finance_shifts(vec![
        shift("person:alice", T0.minus(HOUR), T0.plus(hours(12))),
        shift("person:bob", T0.plus(hours(12)), T0.plus(ROTA_LOOKAHEAD)),
    ]);
    assert_none(&file, FindingCode::RotaGap);
}

#[test]
fn a_gap_between_two_shifts_is_warned_about() {
    let file = with_finance_shifts(vec![
        shift("person:alice", T0.minus(HOUR), T0.plus(hours(6))),
        shift(
            "person:bob",
            T0.plus(hours(6)).plus(MILLISECOND),
            T0.plus(hours(36)),
        ),
    ]);
    assert_eq!(only(&file, FindingCode::RotaGap), ["finance-approvers"]);
}

#[test]
fn nobody_on_duty_now_is_a_gap() {
    let file = with_finance_shifts(vec![shift(
        "person:alice",
        T0.plus(MILLISECOND),
        T0.plus(hours(36)),
    )]);
    assert_eq!(only(&file, FindingCode::RotaGap), ["finance-approvers"]);
    // The same shift that starts at now is no gap.
    let file = with_finance_shifts(vec![shift("person:alice", T0, T0.plus(hours(36)))]);
    assert_none(&file, FindingCode::RotaGap);
}

#[test]
fn a_rota_that_ends_a_moment_before_the_day_is_out_has_a_gap_at_the_end() {
    let file = with_finance_shifts(vec![shift(
        "person:alice",
        T0.minus(HOUR),
        T0.plus(ROTA_LOOKAHEAD).minus(MILLISECOND),
    )]);
    assert_eq!(only(&file, FindingCode::RotaGap), ["finance-approvers"]);
}

#[test]
fn a_gap_after_the_next_day_is_not_warned_about() {
    let file = with_finance_shifts(vec![
        shift("person:alice", T0.minus(HOUR), T0.plus(hours(30))),
        shift("person:bob", T0.plus(hours(31)), T0.plus(hours(60))),
    ]);
    assert_none(&file, FindingCode::RotaGap);
}

#[test]
fn a_rota_with_no_shifts_and_an_always_on_rota_with_nobody_have_a_gap() {
    let file = with_finance_shifts(Vec::new());
    assert_eq!(only(&file, FindingCode::RotaGap), ["finance-approvers"]);
    let mut file = valid_file();
    file.rotas[1] = RotaEntry {
        name: group("security-oncall"),
        schedule: RotaSchedule::AlwaysOn(Vec::new()),
    };
    assert_eq!(only(&file, FindingCode::RotaGap), ["security-oncall"]);
}

#[test]
fn a_shift_of_a_revoked_approver_does_not_cover_the_gap() {
    // Dave is revoked in the valid file.
    let file = with_finance_shifts(vec![
        shift("person:alice", T0.minus(HOUR), T0.plus(hours(6))),
        shift("person:dave", T0.plus(hours(6)), T0.plus(hours(36))),
    ]);
    assert_eq!(only(&file, FindingCode::RotaGap), ["finance-approvers"]);

    let mut file = valid_file();
    file.rotas[1] = RotaEntry {
        name: group("security-oncall"),
        schedule: RotaSchedule::AlwaysOn(vec![person("person:dave")]),
    };
    assert_eq!(only(&file, FindingCode::RotaGap), ["security-oncall"]);
    file.rotas[1] = RotaEntry {
        name: group("security-oncall"),
        schedule: RotaSchedule::AlwaysOn(vec![person("person:dave"), person("person:carol")]),
    };
    assert_none(&file, FindingCode::RotaGap);
}

#[test]
fn the_look_ahead_starts_at_the_time_that_is_given() {
    let file = valid_file();
    // The shifts of the valid file end at T0 + 36h.
    assert!(
        lint(&file, T0.plus(hours(13)))
            .iter()
            .any(|f| f.code == FindingCode::RotaGap)
    );
    assert!(
        !lint(&file, T0.plus(hours(12)))
            .iter()
            .any(|f| f.code == FindingCode::RotaGap)
    );
    assert!(
        lint(&file, T0.minus(hours(2)))
            .iter()
            .any(|f| f.code == FindingCode::RotaGap)
    );
}

// A backend of tier 2 or 3 with a tool that is not labelled.

#[test]
fn a_tool_of_a_tier_three_backend_that_is_not_labelled_untrusted_is_warned_about() {
    let mut file = valid_file();
    *tool_mut(&mut file, "web-search", "search") =
        read_tool("search", "search:read").with_source_labels(SourceLabels::new(false, false));
    assert_eq!(
        only(&file, FindingCode::UntrustedSourceUnlabelled),
        ["web-search/search"]
    );
}

#[test]
fn tier_two_is_warned_about_too_and_tier_one_is_not() {
    let mut file = valid_file();
    let search = backend_mut(&mut file, "web-search");
    search.tools[0] =
        read_tool("search", "search:read").with_source_labels(SourceLabels::new(false, true));
    *search = search.clone().with_trust_tier(TrustTier::new(2).unwrap());
    assert_eq!(
        only(&file, FindingCode::UntrustedSourceUnlabelled),
        ["web-search/search"]
    );
    let search = backend_mut(&mut file, "web-search");
    *search = search.clone().with_trust_tier(TrustTier::new(1).unwrap());
    assert_none(&file, FindingCode::UntrustedSourceUnlabelled);
}

#[test]
fn a_tool_labelled_untrusted_is_not_warned_about_at_any_tier() {
    let mut file = valid_file();
    for tier in [1, 2, 3] {
        let search = backend_mut(&mut file, "web-search");
        *search = search
            .clone()
            .with_trust_tier(TrustTier::new(tier).unwrap());
        assert_none_with(
            &file,
            FindingCode::UntrustedSourceUnlabelled,
            &format!("tier {tier}"),
        );
    }
}

#[test]
fn a_tool_that_records_no_labels_counts_as_labelled_untrusted() {
    // No labels means both flags, so the warning has nothing to say.
    let mut file = valid_file();
    backend_mut(&mut file, "web-search").tools[0] =
        bare_tool("search", "search:read").with_effect(Effect::ReadOnly);
    assert_none(&file, FindingCode::UntrustedSourceUnlabelled);
}

#[test]
fn a_backend_that_records_no_tier_is_tier_three_for_this_warning() {
    let mut file = valid_file();
    let value = {
        let mut value = to_value(&file.backends[1]).unwrap();
        assert!(
            value
                .as_object_mut()
                .unwrap()
                .remove("trust_tier")
                .is_some()
        );
        value
    };
    file.backends[1] = from_value(&value).unwrap();
    file.backends[1].tools[0] =
        read_tool("search", "search:read").with_source_labels(SourceLabels::new(false, false));
    assert_eq!(
        only(&file, FindingCode::UntrustedSourceUnlabelled),
        ["web-search/search"]
    );
}

// A tool that writes may not take effect after a kill, and nothing stops it.

/// The ledger backend as a file whose author left the revocation check out.
fn without_a_recorded_check(backend: &BackendEntry) -> BackendEntry {
    let mut value = to_value(backend).unwrap();
    assert!(
        value
            .as_object_mut()
            .unwrap()
            .remove("revocation_check")
            .is_some()
    );
    from_value(&value).unwrap()
}

#[test]
fn a_writing_tool_that_may_not_run_after_a_kill_warns_when_its_backend_orders_no_check() {
    let mut file = valid_file();
    assert_none(&file, FindingCode::EffectOutlivesKill);
    *backend_mut(&mut file, "ledger") = without_a_recorded_check(&file.backends[0]);
    // The two tools that write warn; the three that read have no effect to outlive a kill.
    assert_eq!(
        only(&file, FindingCode::EffectOutlivesKill),
        ["ledger/add_note", "ledger/transfer_funds"]
    );
    // Declaring the backend's check not ordered says the same as leaving it out.
    *backend_mut(&mut file, "ledger") = file.backends[0]
        .clone()
        .with_revocation_check(RevocationCheck::NotOrdered);
    assert_eq!(
        only(&file, FindingCode::EffectOutlivesKill),
        ["ledger/add_note", "ledger/transfer_funds"]
    );
}

#[test]
fn the_warning_is_quiet_when_the_reviewers_accept_the_effect_or_the_backend_orders_the_check() {
    let mut file = valid_file();
    *backend_mut(&mut file, "ledger") = without_a_recorded_check(&file.backends[0]);
    // The reviewers accept that a note added after a kill stays added.
    *tool_mut(&mut file, "ledger", "add_note") = tool_mut(&mut file, "ledger", "add_note")
        .clone()
        .with_post_kill_execution(PostKillExecution::Acceptable);
    assert_eq!(
        only(&file, FindingCode::EffectOutlivesKill),
        ["ledger/transfer_funds"]
    );
    // Saying so about the transfer silences it too, whatever its effect.
    *tool_mut(&mut file, "ledger", "transfer_funds") =
        tool_mut(&mut file, "ledger", "transfer_funds")
            .clone()
            .with_post_kill_execution(PostKillExecution::Acceptable);
    assert_none(&file, FindingCode::EffectOutlivesKill);

    // With the check ordered, a tool may say its effect must not outlive a kill: the
    // backend stops it, so there is nothing to warn about.
    let mut file = valid_file();
    *tool_mut(&mut file, "ledger", "transfer_funds") =
        tool_mut(&mut file, "ledger", "transfer_funds")
            .clone()
            .with_post_kill_execution(PostKillExecution::Unacceptable);
    assert_none(&file, FindingCode::EffectOutlivesKill);
}

#[test]
fn a_read_only_tool_has_no_effect_to_outlive_a_kill() {
    let mut file = valid_file();
    *backend_mut(&mut file, "web-search") = file.backends[1]
        .clone()
        .with_revocation_check(RevocationCheck::NotOrdered);
    *tool_mut(&mut file, "web-search", "search") = read_tool("search", "search:read")
        .with_source_labels(SourceLabels::new(true, false))
        .with_post_kill_execution(PostKillExecution::Unacceptable);
    assert_none(&file, FindingCode::EffectOutlivesKill);
    // A tool that records no effect writes, and warns.
    *tool_mut(&mut file, "web-search", "search") =
        bare_tool("search", "search:read").with_source_labels(SourceLabels::new(true, false));
    assert_eq!(
        only(&file, FindingCode::EffectOutlivesKill),
        ["web-search/search"]
    );
}

#[test]
fn a_hosted_server_is_held_to_the_same_rule() {
    let mut file = valid_file();
    let mut remote = RemoteSaasMcpEntry::new(
        backend_name("crm-saas"),
        namespace("tenant-a"),
        "https://crm.example.com",
        resource("https://crm.example.com"),
    )
    .with_trust_tier(TrustTier::new(2).unwrap());
    remote.tools = vec![
        bare_tool("update_contact", "crm:write")
            .with_effect(Effect::Additive)
            .with_source_labels(SourceLabels::new(true, true)),
    ];
    file.remote_saas_mcp = vec![remote.clone()];
    assert_eq!(
        only(&file, FindingCode::EffectOutlivesKill),
        ["crm-saas/update_contact"]
    );
    file.remote_saas_mcp = vec![remote.with_revocation_check(RevocationCheck::OrderedWithCommit)];
    assert_none(&file, FindingCode::EffectOutlivesKill);
}

// What the result is.

fn file_with_every_warning() -> RegistryFile {
    let mut file = valid_file();
    // The ledger's check is left out, and the reviewers accept the note's effect, so the
    // transfer alone can outlive a kill with nothing to stop it.
    *backend_mut(&mut file, "ledger") = without_a_recorded_check(&file.backends[0]);
    *tool_mut(&mut file, "ledger", "add_note") = tool_mut(&mut file, "ledger", "add_note")
        .clone()
        .with_post_kill_execution(PostKillExecution::Acceptable);
    agent_mut(&mut file, "summariser").grants[0]
        .scopes
        .push(scope("ledger:write"));
    *tool_mut(&mut file, "ledger", "get_balance") = read_tool("get_balance", "ledger:read")
        .with_action_classes(vec![ActionClass::ExternalSink]);
    file.groups[0].members = vec![person("person:alice")];
    file.rotas[0] = RotaEntry {
        name: group("finance-approvers"),
        schedule: RotaSchedule::Shifts(Vec::new()),
    };
    *tool_mut(&mut file, "web-search", "search") =
        read_tool("search", "search:read").with_source_labels(SourceLabels::new(false, false));
    file
}

#[test]
fn each_of_the_six_codes_is_reported_once_for_a_file_that_has_all_six() {
    let found = lint(&file_with_every_warning(), T0);
    let codes: Vec<FindingCode> = found
        .iter()
        .map(|f| f.code)
        .filter(|code| !matches!(code, FindingCode::AssuranceGap(_)))
        .collect();
    assert_eq!(
        codes,
        [
            FindingCode::LowAutonomyWriteScope,
            FindingCode::ReadOnlyExternalSink,
            FindingCode::SmallApproverGroup,
            FindingCode::RotaGap,
            FindingCode::UntrustedSourceUnlabelled,
            FindingCode::EffectOutlivesKill,
        ]
    );
}

#[test]
fn the_result_is_sorted_has_no_duplicates_and_is_the_same_every_time() {
    let file = file_with_every_warning();
    let first = lint(&file, T0);
    let mut sorted = first.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(first, sorted);
    assert_eq!(first, lint(&file, T0));
}

#[test]
fn the_order_of_the_entries_in_the_file_does_not_change_the_result() {
    let mut file = file_with_every_warning();
    let expected = lint(&file, T0);
    file.agents.reverse();
    file.backends.reverse();
    for backend in &mut file.backends {
        backend.tools.reverse();
    }
    file.groups.reverse();
    file.rotas.reverse();
    file.approvers.reverse();
    assert_eq!(lint(&file, T0), expected);
}

#[test]
fn a_finding_names_its_code_and_its_subject_and_says_what_is_wrong() {
    let finding = Finding {
        code: FindingCode::RotaGap,
        subject: "finance-approvers".to_owned(),
    };
    let text = finding.to_string();
    assert!(text.starts_with("rota_gap (finance-approvers): "), "{text}");
    assert!(text.contains(FindingCode::RotaGap.describe()));
}

#[test]
fn every_code_has_a_distinct_stable_name_and_a_sentence() {
    let codes = [
        FindingCode::LowAutonomyWriteScope,
        FindingCode::ReadOnlyExternalSink,
        FindingCode::SmallApproverGroup,
        FindingCode::RotaGap,
        FindingCode::UntrustedSourceUnlabelled,
        FindingCode::EffectOutlivesKill,
    ];
    let names: std::collections::BTreeSet<&str> = codes.iter().map(|c| c.as_str()).collect();
    assert_eq!(names.len(), codes.len());
    for code in codes {
        assert!(!code.describe().is_empty());
        assert!(
            code.as_str()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        );
    }
    assert_eq!(ROTA_LOOKAHEAD, Duration::from_secs(86_400));
}

#[test]
fn a_file_that_is_not_valid_is_linted_and_does_not_panic() {
    let mut file = file_with_every_warning();
    // Break the rules in ways that lint reads past: duplicate names, a grant of nothing,
    // a rota of a person who is not an approver, a mismatching pin.
    file.agents.push(file.agents[0].clone());
    file.backends.push(file.backends[0].clone());
    file.groups.push(file.groups[0].clone());
    file.rotas.push(RotaEntry {
        name: group("ghost-rota"),
        schedule: RotaSchedule::Shifts(vec![shift("person:nobody", T0, T0)]),
    });
    backend_mut(&mut file, "ledger").tools[0].pin = crate::common::wrong_pin();
    file.agents[0].grants.push(Grant {
        backend: backend_name("ghost"),
        scopes: Vec::new(),
    });
    let found = lint(&file, T0);
    assert!(!found.is_empty());
    // The empty shift (from == until) covers nothing, so the rota that has only it has a gap.
    assert!(
        found
            .iter()
            .any(|f| f.code == FindingCode::RotaGap && f.subject == "ghost-rota")
    );
}

#[test]
fn the_extremes_of_time_do_not_panic_and_review_assurance_varies_with_time() {
    let file = valid_file();
    for now in [UnixMillis(i64::MIN), UnixMillis(0), UnixMillis(i64::MAX)] {
        let found = lint(&file, now);
        assert!(
            found.iter().all(|f| f.code == FindingCode::RotaGap
                || matches!(f.code, FindingCode::AssuranceGap(_))),
            "{now:?}: {found:?}"
        );
    }
    let empty = RegistryFile::new(1, crate::common::trust_domain(), T0);
    assert!(lint(&empty, T0).is_empty());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// The gap check agrees with asking, for each minute of the next day, whether somebody
    /// is on duty.
    #[test]
    fn the_rota_gap_check_agrees_with_asking_each_minute_of_the_day(
        spans in prop::collection::vec((-180i64..1620, 1i64..900, 0usize..3), 0..6),
    ) {
        const WHO: [&str; 3] = ["person:alice", "person:bob", "person:carol"];
        let shifts: Vec<Shift> = spans
            .iter()
            .map(|(from, len, who)| shift(WHO[*who], minute(*from), minute(from.saturating_add(*len))))
            .collect();
        let file = with_finance_shifts(shifts.clone());

        let uncovered = (0i64..1440).any(|m| {
            let at = minute(m);
            !shifts.iter().any(|s| s.from <= at && at < s.until)
        });
        let warned = lint(&file, T0)
            .iter()
            .any(|f| f.code == FindingCode::RotaGap && f.subject == "finance-approvers");
        prop_assert_eq!(warned, uncovered);
    }
}
