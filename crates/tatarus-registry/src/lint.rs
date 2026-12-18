//! Warnings a reviewer should see before they sign a Registry file.
//!
//! None of these makes a file invalid: each is a combination that is allowed and that is
//! usually a mistake. [`lint`] reads the file as it is, validated or not, and never fails.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use tatarus_core::{ActionClass, AutonomyLevel, Effect, PostKillExecution, ScopeName, UnixMillis};

use crate::approval::RotaSchedule;
use crate::assurance::{self, AssuranceDeny};
use crate::backend::ToolEntry;
use crate::file::RegistryFile;

/// How far ahead [`lint`] looks for a gap in a rota.
pub const ROTA_LOOKAHEAD: Duration = Duration::from_secs(24 * 60 * 60);

/// The kind of a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingCode {
    /// An irreversible grant is denied by the signed route and backend assurance
    /// preflight. The reason is part of the stable code.
    AssuranceGap(AssuranceDeny),
    /// An agent of autonomy level L1 or L2 is granted a scope that contains a tool that
    /// writes. L1 and L2 may use read-only tools only, so the grant is either a mistake or
    /// a level that is set too low.
    LowAutonomyWriteScope,
    /// A tool is declared read-only and in the `external_sink` class. A sink sends data
    /// out, so one of the two declarations is wrong.
    ReadOnlyExternalSink,
    /// An approver group has fewer than two different members, so the two-approver rule can
    /// never be met by it.
    SmallApproverGroup,
    /// A rota has a moment in the next 24 hours at which nobody is on duty.
    RotaGap,
    /// A backend of trust tier 2 or 3 has a tool that is not labelled as a source of
    /// untrusted content. What a partner or untrusted server returns is Zone 3, and a tool
    /// that does not raise the flag lets a tree read it and stay clean.
    UntrustedSourceUnlabelled,
    /// A tool that writes may not take effect after a kill, and its backend records no
    /// revocation check ordered with its commit. A kill stops the platform from issuing
    /// authority; it does not reach a call the backend has accepted. So either the
    /// reviewers accept that the effect can outlive a kill, or the backend has to order
    /// the check, or the call is one the enforcement point will have to refuse. A tool
    /// that records nothing may not run after a kill, so an undeclared file warns here
    /// for every tool that writes until it declares (issue 241).
    EffectOutlivesKill,
}

impl FindingCode {
    /// A stable name for the code, for tooling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssuranceGap(reason) => reason.as_str(),
            Self::LowAutonomyWriteScope => "low_autonomy_write_scope",
            Self::ReadOnlyExternalSink => "read_only_external_sink",
            Self::SmallApproverGroup => "small_approver_group",
            Self::RotaGap => "rota_gap",
            Self::UntrustedSourceUnlabelled => "untrusted_source_unlabelled",
            Self::EffectOutlivesKill => "effect_outlives_kill",
        }
    }

    /// One sentence that says what is wrong.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::AssuranceGap(_) => {
                "an agent grant reaches an irreversible tool without the required route and backend assurance"
            }
            Self::LowAutonomyWriteScope => {
                "an agent of autonomy level L1 or L2 is granted a scope that contains a tool that writes"
            }
            Self::ReadOnlyExternalSink => {
                "a tool is declared read-only and also in the external_sink class"
            }
            Self::SmallApproverGroup => "an approver group has fewer than two different members",
            Self::RotaGap => "a rota has nobody on duty at some moment in the next 24 hours",
            Self::UntrustedSourceUnlabelled => {
                "a tool of a trust tier 2 or 3 backend is not labelled as a source of untrusted content"
            }
            Self::EffectOutlivesKill => {
                "a tool that writes may not take effect after a kill, and its backend orders no revocation check with its commit"
            }
        }
    }
}

/// One warning: what is wrong and which entry it is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Finding {
    /// What kind of warning it is.
    pub code: FindingCode,
    /// The entry it is about, as a path of identifiers: `agent/backend/scope` for a grant,
    /// `backend/tool` for a tool, and the name for a group or a rota.
    pub subject: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.code.as_str(),
            self.subject,
            self.code.describe()
        )
    }
}

/// The warnings for a Registry file, ordered by code and then by subject, each once.
///
/// `now` is the moment the look-ahead of the rota check starts from. It is an argument so
/// that the result is a function of the file and the time given.
#[must_use]
pub fn lint(file: &RegistryFile, now: UnixMillis) -> Vec<Finding> {
    let mut findings = BTreeSet::new();
    let mut warn = |code: FindingCode, subject: String| {
        findings.insert(Finding { code, subject });
    };

    // The scopes of each backend or remote_saas_mcp server that contain a tool that
    // writes. A tool that records no effect is destructive and writes.
    let mut writing_scopes: BTreeMap<&str, BTreeSet<&ScopeName>> = BTreeMap::new();
    for backend in &file.backends {
        let scopes = writing_scopes.entry(backend.name.as_str()).or_default();
        for tool in &backend.tools {
            if tool.effect().is_write() {
                scopes.insert(&tool.scope);
            }
        }

        for tool in &backend.tools {
            let subject = || format!("{}/{}", backend.name.as_str(), tool.name.as_str());
            if tool.effect() == Effect::ReadOnly
                && tool.action_classes().contains(ActionClass::ExternalSink)
            {
                warn(FindingCode::ReadOnlyExternalSink, subject());
            }
            if backend.trust_tier().get() >= 2 && !tool.source_labels().untrusted_content {
                warn(FindingCode::UntrustedSourceUnlabelled, subject());
            }
            if effect_outlives_kill(tool, backend.revocation_check().is_ordered()) {
                warn(FindingCode::EffectOutlivesKill, subject());
            }
        }
    }
    for remote in &file.remote_saas_mcp {
        let scopes = writing_scopes.entry(remote.name.as_str()).or_default();
        for tool in &remote.tools {
            if tool.effect().is_write() {
                scopes.insert(&tool.scope);
            }
        }

        for tool in &remote.tools {
            let subject = || format!("{}/{}", remote.name.as_str(), tool.name.as_str());
            if tool.effect() == Effect::ReadOnly
                && tool.action_classes().contains(ActionClass::ExternalSink)
            {
                warn(FindingCode::ReadOnlyExternalSink, subject());
            }
            if remote.trust_tier().get() >= 2 && !tool.source_labels().untrusted_content {
                warn(FindingCode::UntrustedSourceUnlabelled, subject());
            }
            if effect_outlives_kill(tool, remote.revocation_check().is_ordered()) {
                warn(FindingCode::EffectOutlivesKill, subject());
            }
        }
    }

    for agent in &file.agents {
        for grant in &agent.grants {
            for route in file
                .routes
                .iter()
                .filter(|route| route.backend == grant.backend)
            {
                let backend = file.backends.iter().find(|b| b.name == route.backend);
                let remote = file
                    .remote_saas_mcp
                    .iter()
                    .find(|b| b.name == route.backend);
                let tools = backend
                    .map(|b| b.tools.as_slice())
                    .or_else(|| remote.map(|r| r.tools.as_slice()));
                if let Some(tools) = tools {
                    for tool in tools
                        .iter()
                        .filter(|tool| grant.scopes.contains(&tool.scope))
                    {
                        let result = match (backend, remote) {
                            (Some(backend), _) => assurance::preflight(route, backend, tool, now),
                            (None, Some(remote)) => {
                                assurance::preflight_remote(route, remote, tool)
                            }
                            (None, None) => continue,
                        };
                        if let Err(reason) = result {
                            warn(
                                FindingCode::AssuranceGap(reason),
                                format!(
                                    "{}/{}/{}/{}",
                                    agent.name.as_str(),
                                    route.id.as_str(),
                                    grant.backend.as_str(),
                                    tool.name.as_str()
                                ),
                            );
                        }
                    }
                }
            }
        }
        if !matches!(
            agent.autonomy_level(),
            AutonomyLevel::L1 | AutonomyLevel::L2
        ) {
            continue;
        }
        for grant in &agent.grants {
            let Some(writing) = writing_scopes.get(grant.backend.as_str()) else {
                continue;
            };
            for scope in grant.scopes.iter().filter(|scope| writing.contains(scope)) {
                warn(
                    FindingCode::LowAutonomyWriteScope,
                    format!(
                        "{}/{}/{}",
                        agent.name.as_str(),
                        grant.backend.as_str(),
                        scope.as_str()
                    ),
                );
            }
        }
    }

    for group in &file.groups {
        let distinct: BTreeSet<String> = group
            .members
            .iter()
            .map(crate::rules::canonical_person_key)
            .collect();
        if distinct.len() < 2 {
            warn(
                FindingCode::SmallApproverGroup,
                group.name.as_str().to_owned(),
            );
        }
    }

    let revoked: BTreeSet<String> = file
        .approvers
        .iter()
        .filter(|approver| approver.revoked)
        .map(|approver| crate::rules::canonical_person_key(&approver.person))
        .collect();
    let window_end = now.plus(ROTA_LOOKAHEAD);
    for rota in &file.rotas {
        let covered = match &rota.schedule {
            RotaSchedule::AlwaysOn(people) => people
                .iter()
                .any(|person| !revoked.contains(&crate::rules::canonical_person_key(person))),
            RotaSchedule::Shifts(shifts) => {
                let mut spans: Vec<(UnixMillis, UnixMillis)> = shifts
                    .iter()
                    .filter(|shift| {
                        !revoked.contains(&crate::rules::canonical_person_key(&shift.person))
                    })
                    .map(|shift| (shift.from.max(now), shift.until.min(window_end)))
                    .filter(|(from, until)| from < until)
                    .collect();
                spans.sort_unstable();
                covers(&spans, now, window_end)
            }
        };
        if !covered {
            warn(FindingCode::RotaGap, rota.name.as_str().to_owned());
        }
    }

    findings.into_iter().collect()
}

/// Whether a call to `tool` that its server accepted before a kill could take effect
/// after it with nothing to stop it: the tool writes, the reviewers did not accept that,
/// and the server orders no revocation check with its commit. A read-only tool has no
/// effect to outlive the kill.
fn effect_outlives_kill(tool: &ToolEntry, check_ordered: bool) -> bool {
    tool.effect().is_write()
        && tool.post_kill_execution() == PostKillExecution::Unacceptable
        && !check_ordered
}

/// Whether the sorted spans leave no moment of `[start, end)` uncovered.
fn covers(spans: &[(UnixMillis, UnixMillis)], start: UnixMillis, end: UnixMillis) -> bool {
    let mut covered_to = start;
    for (from, until) in spans {
        if *from > covered_to {
            return false;
        }
        covered_to = covered_to.max(*until);
    }
    covered_to >= end
}
