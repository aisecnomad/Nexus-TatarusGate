//! The signed, numbered revocation list as an enforcement point holds it
//! (spec: *Revocation and kill switch*, push path, cross-cluster, partition
//! mode).
//!
//! Invariants this module keeps:
//!
//! * **Kill wins.** A kill entry signed by a pinned list key is applied the
//!   moment it arrives, in or out of order, and survives any merge. Applying
//!   a revocation early can only refuse more, never allow more.
//! * **Permissive changes need order and two people.** A lift is applied only
//!   in sequence (or from a signed snapshot) and only with two distinct
//!   authorised people's signatures over the exact entry.
//! * **Gaps are visible.** An entry past the next expected number means we
//!   missed something, possibly a kill. The set reports
//!   [`ApplyOutcome::NeedsSnapshot`] and [`RevocationSet::needs_snapshot`]
//!   stays true until the gap is filled or a full signed snapshot is loaded;
//!   the freshness ladder treats that as stale.
//! * **Replays do nothing.** An entry at or below the last applied number is
//!   ignored; the same number with different content is reported as
//!   equivocation by the list key (a kill in it is still applied).

use std::collections::{BTreeMap, HashMap, HashSet};

use tatarus_canon::{Value, canonical_bytes};
use tatarus_crypto::{Ed25519PublicKey, Sha256Digest};

use crate::RevocationError;
use crate::entry::{
    ENTRY_SIGNING_PREFIX, EntryAction, LIFT_APPROVAL_PREFIX, ListSigner, SignedEntry, TargetKind,
};
use crate::wire::{num, object};

const SNAPSHOT_SIGNING_PREFIX: &[u8] = b"tatarusgate/revocation-snapshot/v1\n";
const SNAPSHOT_SCHEMA: &str = "tatarusgate/revocation-snapshot/v1";
/// Out-of-order entries buffered while waiting for a gap to fill. Beyond
/// this, kills still apply but lifts are dropped until a snapshot arrives.
const MAX_PENDING: usize = 4096;

/// Pinned keys and rules for verifying list entries. Keys are pinned per
/// list, so a cluster can verify a partner cluster's list in partition-mode
/// merges without trusting its key for its own list.
#[derive(Debug, Clone, Default)]
pub struct Verifier {
    list_keys: HashMap<String, HashMap<String, Ed25519PublicKey>>,
    lift_signers: HashMap<String, (String, Ed25519PublicKey)>,
    protected_workloads: Vec<String>,
}

impl Verifier {
    /// An empty verifier: it accepts nothing until keys are pinned.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a list signing key for `list`.
    #[must_use]
    pub fn pin_list_key(mut self, list: &str, key: Ed25519PublicKey) -> Self {
        self.list_keys
            .entry(list.to_owned())
            .or_default()
            .insert(key.key_id(), key);
        self
    }

    /// Authorises `person`'s key to approve lifts. Two keys of the same person
    /// count once.
    #[must_use]
    pub fn authorise_lift_signer(mut self, person: &str, key: Ed25519PublicKey) -> Self {
        self.lift_signers
            .insert(key.key_id(), (person.to_owned(), key));
        self
    }

    /// Marks a workload SPIFFE ID (gateway, controller, Token Service, SPIRE)
    /// as not revocable by a kill entry.
    #[must_use]
    pub fn protect_workload(mut self, spiffe_id: &str) -> Self {
        self.protected_workloads.push(spiffe_id.to_owned());
        self
    }

    fn list_key(&self, list: &str, key_id: &str) -> Option<&Ed25519PublicKey> {
        self.list_keys.get(list)?.get(key_id)
    }

    /// Verifies the list signature, the entry's invariants and, for lifts,
    /// the two-person rule.
    ///
    /// # Errors
    /// [`RevocationError`] naming the first failure.
    pub fn verify(&self, signed: &SignedEntry) -> Result<(), RevocationError> {
        let entry = &signed.entry;
        let key = self
            .list_key(&entry.list, &signed.key_id)
            .ok_or(RevocationError::BadSignature)?;
        key.verify(
            &entry.signing_message(ENTRY_SIGNING_PREFIX)?,
            &signed.signature,
        )
        .map_err(|_| RevocationError::BadSignature)?;
        entry.validate(&self.protected_workloads)?;
        match entry.action {
            EntryAction::Kill => {
                if !signed.lift_approvals.is_empty() {
                    return Err(RevocationError::Invalid("a kill carries no lift approvals"));
                }
            }
            EntryAction::Lift { .. } => {
                let message = entry.signing_message(LIFT_APPROVAL_PREFIX)?;
                let people: HashSet<&str> = signed
                    .lift_approvals
                    .iter()
                    .filter_map(|a| {
                        let (person, key) = self.lift_signers.get(&a.key_id)?;
                        key.verify(&message, &a.signature).ok()?;
                        Some(person.as_str())
                    })
                    .collect();
                if people.len() < 2 {
                    return Err(RevocationError::LiftNeedsTwoSigners);
                }
            }
        }
        Ok(())
    }

    fn verify_list_signature(
        &self,
        list: &str,
        key_id: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), RevocationError> {
        self.list_key(list, key_id)
            .ok_or(RevocationError::BadSignature)?
            .verify(message, signature)
            .map_err(|_| RevocationError::BadSignature)
    }
}

/// The identities behind one request, as gate 2 established them. Any field
/// that matches a live kill refuses the request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestIdentities {
    /// Delegation tree (`txn`).
    pub txn: Option<String>,
    /// Workload SPIFFE ID of the caller.
    pub workload: Option<String>,
    /// Pod instance (`pod_uid`).
    pub pod_uid: Option<String>,
    /// User (`sub`).
    pub sub: Option<String>,
    /// Tool being called.
    pub tool: Option<String>,
    /// Backend being reached.
    pub backend: Option<String>,
    /// Tenant namespace of the route and actor.
    pub tenant: Option<String>,
    /// Key id that signed the presented token.
    pub signing_key: Option<String>,
}

/// Which kill refused a request (for the receipt; never sent to the caller).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    /// The kind of identity that matched.
    pub kind: TargetKind,
    /// The list the kill came from.
    pub list: String,
    /// Its sequence number there.
    pub seq: u64,
}

/// Result of applying one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Applied in sequence.
    Applied,
    /// Already applied, or older than the list position: nothing changed.
    Ignored,
    /// A gap: entries `expected..received` are missing. A kill in this entry
    /// was applied anyway; lifts wait. Load a snapshot before serving fresh.
    NeedsSnapshot {
        /// The next number this set expected.
        expected: u64,
        /// The number that arrived.
        received: u64,
    },
    /// The list key signed two different entries with this number. A kill in
    /// the conflicting entry was applied. Page security.
    Equivocation {
        /// The contested number.
        seq: u64,
    },
}

/// What a partition-mode merge did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// Kills added from the other list.
    pub kills_added: usize,
    /// Two-person lifts applied to the other list's own kills.
    pub lifts_applied: usize,
    /// Entries refused by verification (counted, never applied).
    pub refused: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct KillRef {
    list: String,
    seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KillMeta {
    expires_at_ms: Option<u64>,
}

/// The in-memory revocation set of one enforcement point.
#[derive(Debug, Clone)]
pub struct RevocationSet {
    list: String,
    next_seq: u64,
    baseline: bool,
    kills: HashMap<(TargetKind, String), BTreeMap<KillRef, KillMeta>>,
    seen: HashMap<(String, u64), Sha256Digest>,
    pending: BTreeMap<u64, SignedEntry>,
}

impl RevocationSet {
    /// An empty set for `list`. It reports [`Self::needs_snapshot`] until a
    /// signed snapshot is loaded: a node that has never seen the list cannot
    /// claim to be fresh.
    #[must_use]
    pub fn new(list: &str) -> Self {
        Self {
            list: list.to_owned(),
            next_seq: 1,
            baseline: false,
            kills: HashMap::new(),
            seen: HashMap::new(),
            pending: BTreeMap::new(),
        }
    }

    /// The list this set follows.
    #[must_use]
    pub fn list(&self) -> &str {
        &self.list
    }

    /// The highest sequence number applied in order (0 before any).
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    /// True while the set has no baseline or a gap is unfilled. The freshness
    /// ladder treats such a node as stale.
    #[must_use]
    pub fn needs_snapshot(&self) -> bool {
        !self.baseline || !self.pending.is_empty()
    }

    /// Number of distinct identities currently killed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.kills.len()
    }

    /// Whether nothing is killed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.kills.is_empty()
    }

    /// Verifies and applies one entry of this set's own list.
    ///
    /// # Errors
    /// [`RevocationError`] if the entry is for another list or fails
    /// verification; nothing is applied then.
    pub fn apply(
        &mut self,
        signed: &SignedEntry,
        verifier: &Verifier,
    ) -> Result<ApplyOutcome, RevocationError> {
        if signed.entry.list != self.list {
            return Err(RevocationError::WrongList);
        }
        verifier.verify(signed)?;
        let seq = signed.entry.seq;
        let digest = signed.digest()?;
        if let Some(previous) = self.seen.get(&(self.list.clone(), seq)) {
            if *previous == digest {
                return Ok(ApplyOutcome::Ignored);
            }
            self.apply_kill_only(signed);
            return Ok(ApplyOutcome::Equivocation { seq });
        }
        if seq < self.next_seq {
            return Ok(ApplyOutcome::Ignored);
        }
        if let Some(buffered) = self.pending.get(&seq) {
            if buffered.digest()? == digest {
                return Ok(ApplyOutcome::Ignored);
            }
            self.apply_kill_only(signed);
            return Ok(ApplyOutcome::Equivocation { seq });
        }
        if seq > self.next_seq {
            let expected = self.next_seq;
            self.apply_kill_only(signed);
            if self.pending.len() < MAX_PENDING {
                self.pending.insert(seq, signed.clone());
            }
            return Ok(ApplyOutcome::NeedsSnapshot {
                expected,
                received: seq,
            });
        }
        self.apply_in_order(signed, digest);
        self.drain_pending()?;
        Ok(ApplyOutcome::Applied)
    }

    fn apply_in_order(&mut self, signed: &SignedEntry, digest: Sha256Digest) {
        self.apply_effect(signed);
        self.seen
            .insert((self.list.clone(), signed.entry.seq), digest);
        self.next_seq = signed.entry.seq.saturating_add(1);
    }

    fn drain_pending(&mut self) -> Result<(), RevocationError> {
        self.pending.retain(|seq, _| *seq >= self.next_seq);
        while let Some(next) = self.pending.remove(&self.next_seq) {
            let digest = next.digest()?;
            self.apply_in_order(&next, digest);
        }
        Ok(())
    }

    /// Applies a kill (restrictive, safe in any order); ignores lifts.
    fn apply_kill_only(&mut self, signed: &SignedEntry) {
        if signed.entry.action == EntryAction::Kill {
            self.apply_effect(signed);
        }
    }

    fn apply_effect(&mut self, signed: &SignedEntry) {
        let e = &signed.entry;
        let key = (e.kind, e.target.clone());
        match e.action {
            EntryAction::Kill => {
                self.kills.entry(key).or_default().insert(
                    KillRef {
                        list: e.list.clone(),
                        seq: e.seq,
                    },
                    KillMeta {
                        expires_at_ms: e.expires_at_ms,
                    },
                );
            }
            EntryAction::Lift { lifts_seq } => {
                // A lift removes only the one kill it names, from its own
                // list. A newer kill of the same target, or a kill from
                // another list, keeps the target revoked.
                if let Some(refs) = self.kills.get_mut(&key) {
                    refs.remove(&KillRef {
                        list: e.list.clone(),
                        seq: lifts_seq,
                    });
                    if refs.is_empty() {
                        self.kills.remove(&key);
                    }
                }
            }
        }
    }

    /// Answers gate 2: the first live kill matching any identity, if any.
    #[must_use]
    pub fn is_revoked(&self, ids: &RequestIdentities) -> Option<Revoked> {
        let checks = [
            (TargetKind::Tenant, &ids.tenant),
            (TargetKind::Sub, &ids.sub),
            (TargetKind::Workload, &ids.workload),
            (TargetKind::PodUid, &ids.pod_uid),
            (TargetKind::Txn, &ids.txn),
            (TargetKind::Tool, &ids.tool),
            (TargetKind::Backend, &ids.backend),
            (TargetKind::SigningKey, &ids.signing_key),
        ];
        checks.into_iter().find_map(|(kind, id)| {
            let refs = self.kills.get(&(kind, id.clone()?))?;
            let (first, _) = refs.iter().next()?;
            Some(Revoked {
                kind,
                list: first.list.clone(),
                seq: first.seq,
            })
        })
    }

    /// Drops transaction kills whose tree record has expired: no token can be
    /// minted or presented for that tree any more. Nothing else expires.
    pub fn prune(&mut self, now_ms: u64) {
        self.kills.retain(|(kind, _), refs| {
            if *kind == TargetKind::Txn {
                refs.retain(|_, meta| meta.expires_at_ms.is_none_or(|exp| exp > now_ms));
            }
            !refs.is_empty()
        });
    }

    /// Loads a full signed snapshot of this list (start-up, or after a gap).
    ///
    /// Kills already held that the snapshot neither contains nor lifts with
    /// a verified two-person lift are kept: kill wins over the snapshot too.
    ///
    /// # Errors
    /// [`RevocationError`] if the snapshot or any entry in it fails
    /// verification, or it is older than what this set already holds.
    pub fn load_snapshot(
        &mut self,
        snapshot: &SignedSnapshot,
        verifier: &Verifier,
    ) -> Result<(), RevocationError> {
        if snapshot.list != self.list {
            return Err(RevocationError::WrongList);
        }
        verifier.verify_list_signature(
            &snapshot.list,
            &snapshot.key_id,
            &snapshot.signing_message()?,
            &snapshot.signature,
        )?;
        if self.baseline && snapshot.as_of_seq < self.last_seq() {
            return Err(RevocationError::Invalid(
                "snapshot older than the held list",
            ));
        }
        let mut entries: Vec<&SignedEntry> = snapshot.entries.iter().collect();
        entries.sort_by_key(|e| e.entry.seq);
        for e in &entries {
            if e.entry.list != self.list || e.entry.seq > snapshot.as_of_seq {
                return Err(RevocationError::Invalid("snapshot entry outside its range"));
            }
            verifier.verify(e)?;
        }
        // Kills first, then lifts: a lift names an earlier kill.
        for e in entries
            .iter()
            .filter(|e| e.entry.action == EntryAction::Kill)
        {
            self.apply_effect(e);
            self.seen
                .insert((self.list.clone(), e.entry.seq), e.digest()?);
        }
        for e in entries
            .iter()
            .filter(|e| e.entry.action != EntryAction::Kill)
        {
            self.apply_effect(e);
            self.seen
                .insert((self.list.clone(), e.entry.seq), e.digest()?);
        }
        self.next_seq = self.next_seq.max(snapshot.as_of_seq.saturating_add(1));
        self.baseline = true;
        self.drain_pending()
    }

    /// Partition-mode merge: applies another list's entries. Every verified
    /// kill is added; a lift removes only the other list's own kill it names,
    /// so a kill from either side survives. Refused entries are counted.
    pub fn merge_foreign(&mut self, entries: &[SignedEntry], verifier: &Verifier) -> MergeReport {
        let mut report = MergeReport::default();
        let mut verified: Vec<&SignedEntry> = Vec::new();
        for e in entries {
            if e.entry.list == self.list || verifier.verify(e).is_err() {
                report.refused = report.refused.saturating_add(1);
            } else {
                verified.push(e);
            }
        }
        verified.sort_by_key(|e| e.entry.seq);
        for e in verified
            .iter()
            .filter(|e| e.entry.action == EntryAction::Kill)
        {
            self.apply_effect(e);
            report.kills_added = report.kills_added.saturating_add(1);
        }
        for e in verified
            .iter()
            .filter(|e| e.entry.action != EntryAction::Kill)
        {
            self.apply_effect(e);
            report.lifts_applied = report.lifts_applied.saturating_add(1);
        }
        report
    }
}

/// A full, signed copy of a list up to `as_of_seq`: every kill still in force
/// and the two-person lifts of kills a node may still hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSnapshot {
    /// List identifier.
    pub list: String,
    /// Last sequence number the snapshot covers.
    pub as_of_seq: u64,
    /// When the Revocation service produced it (Unix ms).
    pub issued_at_ms: u64,
    /// The entries, each individually signed.
    pub entries: Vec<SignedEntry>,
    /// Key id of the list key that signed the snapshot.
    pub key_id: String,
    /// Signature over the snapshot message.
    pub signature: [u8; 64],
}

impl SignedSnapshot {
    /// Signs a snapshot (Revocation service side).
    ///
    /// # Errors
    /// [`RevocationError::Invalid`] for out-of-range numbers.
    pub fn sign(
        signer: &ListSigner,
        list: &str,
        as_of_seq: u64,
        issued_at_ms: u64,
        entries: Vec<SignedEntry>,
    ) -> Result<Self, RevocationError> {
        let mut snapshot = Self {
            list: list.to_owned(),
            as_of_seq,
            issued_at_ms,
            entries,
            key_id: String::new(),
            signature: [0; 64],
        };
        let (key_id, signature) = signer.sign_raw(&snapshot.signing_message()?);
        snapshot.key_id = key_id;
        snapshot.signature = signature;
        Ok(snapshot)
    }

    /// The signed message: a prefix and the JCS of the header plus the digest
    /// of every entry, so no entry can be added, removed or swapped.
    fn signing_message(&self) -> Result<Vec<u8>, RevocationError> {
        let digests = self
            .entries
            .iter()
            .map(|e| e.digest().map(|d| Value::from(d.prefixed())))
            .collect::<Result<Vec<_>, _>>()?;
        let body = Value::Object(object([
            ("schema", Value::from(SNAPSHOT_SCHEMA)),
            ("list", Value::from(self.list.as_str())),
            ("as_of_seq", num(self.as_of_seq)?),
            ("issued_at_ms", num(self.issued_at_ms)?),
            ("entries", Value::Array(digests)),
        ])?);
        let mut message = SNAPSHOT_SIGNING_PREFIX.to_vec();
        message.extend_from_slice(
            &canonical_bytes(&body).map_err(|_| RevocationError::Invalid("too deep"))?,
        );
        Ok(message)
    }
}
