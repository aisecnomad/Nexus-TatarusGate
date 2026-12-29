//! Inspect the stopped loopback fixture. These joins cover WAL statements only.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use tatarus_core::{Outcome, Sha256Digest, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_extproc_server::files::read_private;
use tatarus_trust::{TrustRoots, VersionGuard};
use tatarus_wal::statement::MintKind;
use tatarus_wal::store::default_log_options;
use tatarus_wal::{SignedAccess, Statement, VerifiedRecord, WalStore};

use super::common::deployment::canonical_tools_call;
use super::{
    AGENT_RESOURCE, CONNECTOR_NAME, CONNECTOR_RESOURCE, READ_TOOL, SELF_SCOPE, agent, engine, now,
    scope, spiffe, token_service_id,
};

const REPLICAS: usize = 3;
const QUORUM: usize = 2;
const CLUSTER: &str = "local-drill";

struct Observed {
    record: VerifiedRecord,
    replicas: BTreeSet<usize>,
}

#[derive(Default)]
struct Inventory {
    records: HashMap<Sha256Digest, Observed>,
    counts: Vec<u64>,
    access: Option<Sha256Digest>,
}

impl Inventory {
    async fn inspect(
        &mut self,
        root: &Path,
        pin: &Sha256Digest,
        slot: usize,
        at: UnixMillis,
    ) -> Result<()> {
        let role = format!("wal-{slot}");
        let config = root.join("inputs/configs").join(&role);
        let state = root.join("private").join(&role);
        let roots = TrustRoots::load(
            &read_private(&config.join("trust-roots.json"), 1 << 20)?,
            pin,
        )?;
        let signed = SignedAccess::load(
            &read_private(&config.join("access.json"), 1 << 19)?,
            &roots,
            at,
        )?;
        signed.check_valid_at(at)?;
        let guard = VersionGuard::open(&state.join("guard/wal-replica-versions.json"))?;
        ensure!(
            signed.version() == 1
                && signed.replicas().len() == REPLICAS
                && guard.highest("wal-access", CLUSTER)? == Some((1, *signed.digest()))
                && self.access.get_or_insert(*signed.digest()) == signed.digest(),
            "replica access policy differs from installed policy or membership"
        );
        let access = signed.accept_for(CLUSTER, &spiffe("tatarus-system", &role), &guard)?;
        let log = state.join("log");
        ensure!(log.symlink_metadata()?.is_dir(), "missing replica log");
        let (store, report) = WalStore::open(&log, default_log_options())?;
        ensure!(
            report.repeated_entries == 0
                && report.conflicting_entries == 0
                && report.log.dropped_bytes == 0
                && report.log.records > 0,
            "damaged, conflicting or empty replica log"
        );
        let mut after = 0;
        while after < report.log.records {
            let page = store.read_after(after, 128).await?;
            ensure!(
                page.last_position == report.log.records && page.next_after > after,
                "incomplete replica scan"
            );
            after = page.next_after;
            for item in page.records {
                let raw = item.record;
                let seen = match self.records.entry(raw.digest()) {
                    Entry::Vacant(entry) => entry.insert(Observed {
                        record: raw.verify_with_chain(
                            raw.chain().context("missing writer chain")?,
                            &roots,
                            at,
                        )?,
                        replicas: BTreeSet::new(),
                    }),
                    Entry::Occupied(entry) => entry.into_mut(),
                };
                // A digest identifies the envelope only. Compare the attached chain too
                // before reusing a previous verification under the same root pin.
                let verified = &seen.record;
                ensure!(
                    verified.record().canonical_bytes() == raw.canonical_bytes()
                        && verified.record().chain() == raw.chain()
                        && access.may_write(verified.subject(), verified.statement())
                        && seen.replicas.insert(slot),
                    "unexpected WAL writer, chain or duplicate replica entry"
                );
            }
        }
        self.counts.push(after);
        Ok(())
    }

    fn summary(&self, reads: usize) -> Result<Value> {
        ensure!(
            self.counts.len() == REPLICAS,
            "incomplete replica inventory"
        );
        let mut keys = HashSet::new();
        let mut roots = BTreeMap::new();
        let mut intents = BTreeMap::new();
        let mut exchanges = BTreeMap::new();
        let mut outcomes = BTreeMap::new();
        for seen in self.records.values() {
            let statement = seen.record.statement();
            ensure!(
                keys.insert(statement.key()),
                "conflicting statements across replicas"
            );
            match statement {
                Statement::Intent(intent) => {
                    ensure!(
                        intent.node == engine()
                            && intent.actor == agent()
                            && intent.backend.as_str() == CONNECTOR_NAME
                            && intent.tool.as_str() == READ_TOOL
                            && intent.target.as_str() == CONNECTOR_RESOURCE
                            && intent.approval_h.is_none(),
                        "unexpected read intent"
                    );
                    intents.insert(&intent.operation_id, (intent, seen));
                }
                Statement::Outcome(outcome) => {
                    ensure!(
                        outcome.node == engine() && outcome.resolved_by.is_none(),
                        "unexpected outcome writer"
                    );
                    outcomes.insert(&outcome.operation_id, (outcome, seen));
                }
                Statement::Mint(mint) => {
                    ensure!(
                        seen.replicas.len() >= QUORUM
                            && mint.node == token_service_id()
                            && mint.kind == MintKind::Exchange
                            && mint.actor == agent()
                            && mint.approval_h.is_none(),
                        "unexpected mint or missing mint quorum"
                    );
                    if let Some(op) = &mint.operation_id {
                        ensure!(
                            exchanges.insert(op, mint).is_none(),
                            "multiple mints for one operation"
                        );
                    } else {
                        ensure!(
                            mint.audience.as_str() == AGENT_RESOURCE
                                && mint.request_digest.is_none()
                                && mint.scope.as_set() == &BTreeSet::from([scope(SELF_SCOPE)])
                                && roots.insert(&mint.txn, mint).is_none(),
                            "unexpected or repeated root mint"
                        );
                    }
                }
                Statement::TaskGrant(_)
                | Statement::ApprovalUse(_)
                | Statement::RevocationAccepted(_) => {
                    bail!("unexpected statement in the read fixture")
                }
            }
        }
        // One root per scheduled call, plus handshake, denied annotation and quorum loss.
        let expected_roots = reads.saturating_mul(2).saturating_add(3);
        let root_count = roots.len();
        let exchange_count = exchanges.len();
        ensure!(
            root_count == expected_roots && exchange_count == reads,
            "incorrect mint population"
        );
        let digest = |id| sha256(&canonical_tools_call(READ_TOOL, "sample-1", id));
        let mut expected: BTreeSet<_> = (3..u64::try_from(reads)?.saturating_add(3))
            .map(digest)
            .collect();
        let mut failed = false;
        let mut not_sent = false;
        for (op, (intent, seen)) in intents {
            let parent = roots
                .remove(&intent.txn)
                .context("missing or reused root")?;
            ensure!(
                parent.sub == intent.sub && parent.time <= intent.time,
                "read differs from root"
            );
            let outcome = outcomes.remove(op);
            if intent.request_digest == digest(2) {
                // Only wal-0 was running for the single deliberately refused read.
                ensure!(
                    !failed && seen.replicas == BTreeSet::from([0]) && !exchanges.contains_key(op),
                    "unexpected dispatch evidence during quorum loss"
                );
                failed = true;
                if let Some((result, observed)) = outcome {
                    ensure!(
                        result.outcome == Outcome::NotSent
                            && observed.replicas == seen.replicas
                            && observed.record.writer() == seen.record.writer(),
                        "unexpected failed read outcome"
                    );
                    not_sent = true;
                }
                continue;
            }
            let mint = exchanges.remove(op).context("missing read exchange")?;
            let (result, observed) = outcome.context("missing read outcome")?;
            ensure!(
                expected.remove(&intent.request_digest)
                    && seen.replicas.len() >= QUORUM
                    && observed.replicas.len() >= QUORUM
                    && observed.record.writer() == seen.record.writer()
                    && result.outcome == Outcome::Committed
                    && !result.response_withheld,
                "read intent or committed outcome missing quorum or inconsistent"
            );
            ensure!(
                mint.txn == intent.txn
                    && mint.sub == intent.sub
                    && mint.audience == intent.target
                    && mint.request_digest == Some(intent.request_digest)
                    && mint.scope.as_set() == &BTreeSet::from([scope("records:read")])
                    && intent.time <= mint.time
                    && mint.time <= result.time,
                "read exchange differs from signed dispatch"
            );
        }
        ensure!(
            expected.is_empty() && outcomes.is_empty() && exchanges.is_empty(),
            "incomplete read population or orphaned operation records"
        );
        Ok(json!({
            "replicas": self.counts.len(), "quorum": QUORUM, "verified_reads": reads,
            "exchange_mints": exchange_count, "root_mints": root_count,
            "uncommitted_intents": usize::from(failed), "not_sent": usize::from(not_sent),
            "records_per_replica": self.counts, "access_sha256": self.access.context("missing access policy")?.to_hex(),
        }))
    }
}

#[tokio::main(flavor = "current_thread")]
pub(super) async fn run() -> Result<()> {
    let root = PathBuf::from(std::env::var_os("FIXTURE_OUTPUT").context("FIXTURE_OUTPUT")?);
    let meta = root.symlink_metadata()?;
    ensure!(
        root.is_absolute()
            && meta.is_dir()
            && meta.mode() & 0o077 == 0
            && meta.uid() == rustix::process::geteuid().as_raw(),
        "expected private fixture directory"
    );
    let pin = Sha256Digest::from_hex(&std::env::var("FIXTURE_ROOT_SHA256")?)?;
    let reads = std::env::var("FIXTURE_READS")?.parse::<usize>()?;
    ensure!((1..=10_000).contains(&reads), "invalid local read count");
    let mut inventory = Inventory::default();
    let at = now();
    for slot in 0..REPLICAS {
        inventory.inspect(&root, &pin, slot, at).await?;
    }
    writeln!(std::io::stdout().lock(), "{}", inventory.summary(reads)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Fixture;
    use tatarus_core::{
        BackendName, Jti, Namespace, OperationId, ResourceUri, Subject, ToolName, Txn,
    };
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};
    use tatarus_wal::WalRecord;
    use tatarus_wal::statement::{
        BundleVersions, DispatchIntent, DispatchOutcome, MintRecord, Scopes,
    };

    #[test]
    fn quorum_is_checked_per_statement_and_mints_must_match_one_exact_read() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join("inputs/secrets"))?;
        let fixture = Fixture::new(dir.path());
        let at = now();
        let processor = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
        let token = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
        let processor_chain = fixture.node_chain(&engine(), processor.public_key(), at);
        let token_chain = fixture.node_chain(&token_service_id(), token.public_key(), at);
        let observe = |statement: Statement| -> Result<Observed> {
            let (key, chain) = if matches!(statement, Statement::Mint(_)) {
                (&token, &token_chain)
            } else {
                (&processor, &processor_chain)
            };
            Ok(Observed {
                record: WalRecord::sign(&statement, key)?.verify_with_chain(
                    chain,
                    &fixture.roots,
                    at,
                )?,
                replicas: BTreeSet::from([0, 1]),
            })
        };
        let mut inventory = Inventory {
            counts: vec![8, 7, 6],
            access: Some(sha256(b"access")),
            ..Inventory::default()
        };
        let root = |n| MintRecord {
            operation_id: None,
            jti: Jti::from_random([n; 16]),
            txn: Txn::from_random([n; 16]),
            node: token_service_id(),
            time: at,
            kind: MintKind::Exchange,
            sub: Subject::Service(spiffe("finance", "scheduler")),
            actor: agent(),
            audience: ResourceUri::parse(AGENT_RESOURCE).unwrap(),
            scope: Scopes::new(BTreeSet::from([scope(SELF_SCOPE)])).unwrap(),
            hops_left: 2,
            approval_h: None,
            request_digest: None,
        };
        for n in 1..=5 {
            let mut seen = observe(Statement::Mint(root(n)))?;
            seen.replicas.insert(2);
            inventory.records.insert(seen.record.digest(), seen);
        }
        let intent = DispatchIntent {
            operation_id: OperationId::from_random([2; 16]),
            node: engine(),
            time: at,
            txn: root(1).txn,
            sub: root(1).sub,
            actor: agent(),
            backend: BackendName::parse(CONNECTOR_NAME)?,
            tool: ToolName::parse(READ_TOOL)?,
            target: ResourceUri::parse(CONNECTOR_RESOURCE)?,
            request_digest: sha256(&canonical_tools_call(READ_TOOL, "sample-1", 3)),
            idempotency_key_digest: None,
            tool_pin: sha256(b"tool"),
            registry_version: 1,
            policy_bundle_versions: BundleVersions::new(BTreeMap::from([(
                Namespace::parse("platform")?,
                1,
            )]))?,
            revocation_seq: 1,
            call_deadline: at,
            high_impact: false,
            task_grant_digest: None,
            approval_h: None,
        };
        let mut mint = MintRecord {
            operation_id: Some(intent.operation_id.clone()),
            jti: Jti::from_random([6; 16]),
            audience: intent.target.clone(),
            scope: Scopes::new(BTreeSet::from([scope("records:read")]))?,
            request_digest: Some(intent.request_digest),
            ..root(1)
        };
        let outcome = DispatchOutcome {
            operation_id: intent.operation_id.clone(),
            node: engine(),
            time: at,
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        };
        for statement in [Statement::Intent(intent), Statement::Outcome(outcome)] {
            let seen = observe(statement)?;
            inventory.records.insert(seen.record.digest(), seen);
        }
        let mut seen = observe(Statement::Mint(mint.clone()))?;
        let digest = seen.record.digest();
        seen.replicas.remove(&1);
        inventory.records.insert(digest, seen);
        assert!(inventory.summary(1).is_err());
        inventory
            .records
            .get_mut(&digest)
            .unwrap()
            .replicas
            .insert(2);
        assert_eq!(inventory.summary(1)?["verified_reads"], 1);
        mint.jti = Jti::from_random([7; 16]);
        mint.request_digest = Some(sha256(b"wrong request"));
        let other = observe(Statement::Mint(mint))?;
        inventory.records.insert(other.record.digest(), other);
        assert!(inventory.summary(1).is_err());
        inventory.records.remove(&digest);
        assert!(inventory.summary(1).is_err());
        Ok(())
    }
}
