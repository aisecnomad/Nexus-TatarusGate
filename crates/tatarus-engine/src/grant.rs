//! Task authority checks over the canonical arguments, before Cedar projection
//! can discard a field or convert a number into a decimal extension.
use std::collections::BTreeSet;
use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use tatarus_canon::Value;
use tatarus_core::{GrantBound, OperationId, Sha256Digest, UnixMillis};
use tatarus_policy::GrantContext;

use crate::EngineCallRequest;

/// Deployment-owned relationship lookup. No caller-supplied task-scope
/// boolean is accepted. An unknown relationship is never a positive answer.
pub trait RecordCheck: Send + Sync {
    /// Check the authenticated subject against this exact record.
    fn related(
        &self,
        sub: &tatarus_core::Subject,
        tool: &tatarus_policy::Tool,
        record: &Value,
        now: UnixMillis,
    ) -> bool;
}

/// A proposed charge against one cumulative clause of a signed grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantDebit {
    /// Index in the signed clause list. A class clause shares its limit across tools.
    pub clause: usize,
    /// Amount of this operation in minor units.
    pub amount: u64,
    /// Approved cumulative maximum.
    pub max: u64,
    /// Width of the rolling window.
    pub window_ms: u64,
}

/// Authoritative shared accounting for grants. Implementations must check and
/// persist **all** charges together before returning true. An error, loss of
/// quorum or an unknown outcome returns false. Unsent authorizations stay
/// charged, so a dropped answer cannot increase the remaining authority.
pub trait GrantCounter: Send + Sync {
    /// Returns true only for a durably charged first authorization.
    fn debit(
        &self,
        grant: Sha256Digest,
        operation: &OperationId,
        charges: &[GrantDebit],
        now: UnixMillis,
    ) -> bool;
}

/// Durable single-host counter. All engines must share the same protected
/// directory on a filesystem supporting exclusive file locks and fsync.
/// Multi-host deployments must supply a transactional shared counter instead.
/// A corrupt or oversized journal stops further automated spend. Journal files
/// can be retired only after the corresponding grant's exclusive deadline.
#[derive(Debug)]
pub struct GrantJournal(PathBuf);

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChargeRecord {
    operation: OperationId,
    at: UnixMillis,
    amounts: Vec<(usize, u64)>,
}

impl GrantJournal {
    /// Open journals beneath a pre-provisioned, access-controlled directory.
    #[must_use]
    pub fn new(directory: &Path) -> Self {
        Self(directory.to_path_buf())
    }

    fn charge(
        &self,
        grant: Sha256Digest,
        operation: &OperationId,
        charges: &[GrantDebit],
        now: UnixMillis,
    ) -> Option<()> {
        const LIMIT: u64 = 4 * 1024 * 1024;
        let path = self.0.join(grant.to_hex());
        #[cfg(unix)]
        let mut file = File::from(
            rustix::fs::open(
                &path,
                rustix::fs::OFlags::RDWR
                    | rustix::fs::OFlags::APPEND
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .ok()?,
        );
        #[cfg(not(unix))]
        let mut file = {
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && (!meta.file_type().is_file() || meta.file_type().is_symlink())
            {
                return None;
            }
            let mut opts = OpenOptions::new();
            opts.create(true).read(true).append(true);
            opts.open(&path).ok()?
        };
        // The commit of a call holds the engine. A busy journal must decline
        // this debit promptly so unrelated calls can still reach the engine.
        file.try_lock().ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let size = meta.len();
        if size > LIMIT {
            return None;
        }
        let mut totals: Vec<u64> = charges.iter().map(|c| c.amount).collect();
        let mut reader = BufReader::new(&file);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line).ok()? != 0 {
            // An interrupted append fences this grant, even if the preceding
            // bytes happen to form a parseable JSON document.
            if line.last() != Some(&b'\n') {
                return None;
            }
            let prior: ChargeRecord = serde_json::from_slice(&line).ok()?;
            if prior.operation == *operation || prior.at > now {
                return None;
            }
            let age = u64::try_from(now.0.checked_sub(prior.at.0)?).ok()?;
            for (charge, total) in charges.iter().zip(totals.iter_mut()) {
                if age < charge.window_ms {
                    for (index, amount) in &prior.amounts {
                        if *index == charge.clause {
                            *total = total.checked_add(*amount)?;
                        }
                    }
                }
            }
            line.clear();
        }
        if charges.iter().zip(totals).any(|(c, total)| total > c.max) {
            return None;
        }
        let mut bytes = serde_json::to_vec(&ChargeRecord {
            operation: operation.clone(),
            at: now,
            amounts: charges.iter().map(|c| (c.clause, c.amount)).collect(),
        })
        .ok()?;
        bytes.push(b'\n');
        if size.checked_add(u64::try_from(bytes.len()).ok()?)? > LIMIT {
            return None;
        }
        file.write_all(&bytes).ok()?;
        file.sync_all().ok()?;
        File::open(&self.0).ok()?.sync_all().ok()
    }
}

impl GrantCounter for GrantJournal {
    fn debit(
        &self,
        grant: Sha256Digest,
        operation: &OperationId,
        charges: &[GrantDebit],
        now: UnixMillis,
    ) -> bool {
        self.charge(grant, operation, charges, now).is_some()
    }
}

#[derive(Default)]
pub(crate) struct Assessment {
    pub(crate) facts: GrantContext,
    pub(crate) record_in_scope: bool,
    pub(crate) charges: Vec<GrantDebit>,
}

pub(crate) fn assess(
    req: &EngineCallRequest<'_>,
    arguments: &Value,
    record_argument: Option<&str>,
    check: Option<&dyn RecordCheck>,
    now: UnixMillis,
) -> Assessment {
    let Some(grant) = req.task_grant.as_ref().filter(|grant| {
        grant.applies_to(req.txn, &req.sub, &req.principal.id, now)
            && grant.registry_digest() == *req.registry.digest()
    }) else {
        return Assessment::default();
    };
    let mut clauses = BTreeSet::new();
    let mut charges = Vec::new();
    let mut named = BTreeSet::new();
    let mut within = true;
    let mut record_named = false;
    let mut record_matches = true;
    for (index, clause) in grant.clauses().iter().enumerate() {
        if !clause.matches(&req.tool.backend, &req.tool.name, &req.tool.classes) {
            continue;
        }
        let Ok(encoded) = tatarus_canon::to_value(clause) else {
            return Assessment::default();
        };
        clauses.insert(tatarus_canon::to_canonical_string(&encoded));
        named.insert(clause.argument.as_str());
        // An omitted constrained argument might be assigned a different
        // default at the resource. It cannot satisfy a clause.
        let matches = arguments.get(&clause.argument).map_or_else(
            || matches!(clause.bound, GrantBound::Unbounded),
            |value| match &clause.bound {
                GrantBound::Equals(expected) => {
                    &tatarus_canon::to_canonical_string(value) == expected
                }
                GrantBound::OneOf(options) => {
                    options.contains(&tatarus_canon::to_canonical_string(value))
                }
                GrantBound::Unbounded => true,
                GrantBound::MaxMinorUnits { max, window_ms } => {
                    let Some(amount) = value.as_u64() else {
                        return false;
                    };
                    charges.push(GrantDebit {
                        clause: index,
                        amount,
                        max: *max,
                        window_ms: *window_ms,
                    });
                    amount <= *max && *window_ms > 0
                }
            },
        );
        if record_argument == Some(&clause.argument) {
            record_named = true;
            record_matches &= matches && !matches!(clause.bound, GrantBound::MaxMinorUnits { .. });
        }
        within &= matches;
    }
    // A proposal cannot add a recipient (or any other new parameter) by
    // leaving that argument out of the grant. The issuer can sign an
    // explicit Unbounded clause for an optional free-form argument.
    if req.tool.effect != tatarus_core::Effect::ReadOnly {
        within &= arguments
            .as_object()
            .is_some_and(|values| values.iter().all(|(name, _)| named.contains(name)));
    }
    let record_in_scope = record_named
        && record_matches
        && record_argument
            .and_then(|name| arguments.get(name))
            .zip(check)
            .is_some_and(|(record, check)| check.related(&req.sub, &req.tool, record, now));
    Assessment {
        facts: GrantContext {
            digest: Some(grant.digest()),
            covered: within
                && !clauses.is_empty()
                && (record_argument.is_none() || record_in_scope),
            clauses,
        },
        record_in_scope,
        charges,
    }
}
