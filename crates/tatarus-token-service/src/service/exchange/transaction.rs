//! The transaction that commits an exchange and records its mint.

use std::collections::BTreeSet;

use tatarus_core::{Jti, OperationId, ScopeName, Txn, UnixMillis};
use tatarus_crypto::random::random_array;
use tatarus_token::{
    Commit, Committed, Intent, MintEntry, MintPorts, Reservation, Snapshot, Standing, Stored,
    Total, TotalKey, TotalsRead, Unavailable, Version,
};
use tatarus_wal::statement::{MintKind, MintRecord, Scopes};

use super::ActiveMintSession;
use crate::service::outcome_quorum::ReservedOperation;

impl MintPorts for ActiveMintSession<'_> {
    fn read_intent(&mut self, operation: &OperationId) -> Result<Option<Intent>, Unavailable> {
        Ok(self
            .store
            .intent_for(operation)
            .map(|held| held.intent.clone()))
    }

    fn read(&mut self, txn: &Txn, parent: &Jti) -> Result<Stored, Unavailable> {
        let Some((tree, version, _)) = self.store.trees.get(txn) else {
            return Ok(Stored::NoTree);
        };
        let Some((lineage, _)) = self.store.lineages.get(parent) else {
            return Ok(Stored::NoLineage);
        };
        Ok(Stored::Found(Snapshot {
            tree: tree.clone(),
            version: *version,
            lineage: lineage.clone(),
        }))
    }

    fn read_totals(
        &mut self,
        keys: &[TotalKey],
        since: UnixMillis,
    ) -> Result<TotalsRead, Unavailable> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let (reservations, version) = self
                .store
                .totals
                .get(key)
                .cloned()
                .unwrap_or_else(|| (Vec::new(), Version(1)));
            let live: Vec<Reservation> = reservations
                .into_iter()
                .filter(|r| r.standing != Standing::Released && r.at >= since)
                .collect();
            out.push(Total {
                key: key.clone(),
                version,
                reservations: live,
            });
        }
        Ok(TotalsRead::Serving(out))
    }

    fn fresh_jti(&mut self) -> Result<Jti, Unavailable> {
        let bytes = random_array::<16>().map_err(|_| Unavailable)?;
        Ok(Jti::from_random(bytes))
    }

    fn commit(&mut self, commit: &Commit<'_>) -> Result<Committed, Unavailable> {
        let child_jti = commit.lineage.jti().clone();
        if self.store.lineages.contains_key(&child_jti) {
            return Ok(Committed::JtiTaken);
        }
        let (intent_writer, outcome_quorum) = if let Some(res) = &commit.reserve {
            if self.store.reserved_ops.contains_key(res.operation) {
                return Ok(Committed::OperationTaken);
            }
            for (key, expected_ver) in res.totals {
                let current_ver = self.store.totals.get(key).map_or(Version(1), |(_, v)| *v);
                if current_ver != *expected_ver {
                    return Ok(Committed::Conflict);
                }
            }
            let held = self.store.intent_for(res.operation).ok_or(Unavailable)?;
            (
                held.writer.clone(),
                held.witnesses.as_ref().map(|votes| votes.quorum),
            )
        } else {
            (None, None)
        };

        // One operation has one token. It is asked here, where the token's records are
        // stored, so that the answer and the mark below are one step.
        if let Some((operation, _)) = &self.pending_meta.operation_binding {
            match self.store.intent_for(operation) {
                Some(held) if held.minted => return Ok(Committed::OperationTaken),
                Some(_) => {}
                None => return Err(Unavailable),
            }
        }

        let txn = commit.tree.txn().clone();
        let Some((stored_tree, stored_ver, txn_rec)) = self.store.trees.get_mut(&txn) else {
            return Err(Unavailable);
        };
        if *stored_ver != commit.read {
            return Ok(Committed::Conflict);
        }

        // All fallible store checks passed. Redeem under the same exclusive
        // service borrow as the operation, reservations and mint counters.
        // A rejected exchange, signing failure or CAS conflict leaves the
        // approval available for the original call.
        if let Some(evidence) = self.approval {
            let (operation, _) = self
                .pending_meta
                .operation_binding
                .as_ref()
                .ok_or(Unavailable)?;
            let redemption = self
                .approvals
                .redeem(
                    &evidence.ticket_id,
                    &evidence.subject,
                    operation.clone(),
                    self.now,
                )
                .map_err(|_| Unavailable)?;
            self.approval_use = Some(redemption.approval_use);
        }
        *stored_tree = commit.tree.clone();
        *stored_ver = Version(stored_ver.0.saturating_add(1));
        txn_rec.calls_minted = txn_rec.calls_minted.saturating_add(1);
        txn_rec.state_isolation = txn_rec.state_isolation.max(self.merged_isolation);
        if let Some(pop_at) = self.direct_actor_pop_at {
            txn_rec.last_actor_pop_at = txn_rec.last_actor_pop_at.max(pop_at);
        }

        if let Some(res) = &commit.reserve {
            self.store.reserved_ops.insert(
                res.operation.clone(),
                ReservedOperation::new(
                    res.totals.iter().map(|(key, _)| key.clone()).collect(),
                    intent_writer,
                    outcome_quorum,
                ),
            );
            for (key, _) in res.totals {
                let entry = self
                    .store
                    .totals
                    .entry(key.clone())
                    .or_insert_with(|| (Vec::new(), Version(1)));
                entry.0.push(Reservation {
                    operation: res.operation.clone(),
                    amount: res.amount,
                    at: res.at,
                    standing: Standing::Reserved,
                });
                entry.1 = Version(entry.1.0.saturating_add(1));
            }
        }

        if let Some((operation, _)) = &self.pending_meta.operation_binding
            && let Some(held) = self.store.intents.get_mut(operation)
        {
            held.minted = true;
        }
        self.store.add_token(
            &txn,
            child_jti,
            commit.lineage.clone(),
            self.pending_meta.clone(),
        );
        Ok(Committed::Stored)
    }

    fn record(&mut self, entry: &MintEntry<'_>) -> Result<(), Unavailable> {
        let scope_set: BTreeSet<ScopeName> = entry.claims.scope.names().cloned().collect();
        let scopes_wal = Scopes::new(scope_set).map_err(|_| Unavailable)?;
        let (op_id, req_digest) = match &self.pending_meta.operation_binding {
            Some((op, dig)) => (Some(op.clone()), Some(*dig)),
            None => match entry.spend {
                Some(s) => (Some(s.operation.clone()), Some(s.request)),
                None => (None, None),
            },
        };
        let actor = entry.claims.act.as_ref().map_or_else(
            || self.pending_meta.actor_spiffe.clone(),
            |c| c.current().clone(),
        );
        let rec = MintRecord {
            operation_id: op_id,
            jti: entry.claims.jti.clone(),
            txn: entry.claims.txn.clone(),
            node: self.service_spiffe.clone(),
            time: entry.at,
            kind: MintKind::Exchange,
            sub: entry.claims.sub.clone(),
            actor,
            audience: entry.claims.aud.clone(),
            scope: scopes_wal,
            hops_left: entry.claims.hops_left,
            approval_h: entry.claims.approval,
            request_digest: req_digest,
        };
        self.recorded = Some(rec);
        Ok(())
    }
}
