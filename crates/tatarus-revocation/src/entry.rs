//! Revocation list entries (spec: *Revocation and kill switch*, "Revocable",
//! "Who may kill", "Every entry: owner + reason").
//!
//! An entry is signed twice over the same canonical bytes when it lifts
//! something: once by the Revocation service's list key (ordering and
//! authenticity), and by two distinct authorised people (the two-person rule
//! for lifting, verified by signature, never by a flag in the entry).

use std::fmt;

use tatarus_canon::{Limits, Value, canonical_bytes, parse};
use tatarus_crypto::{Ed25519Signer, sha256};

use crate::RevocationError;
use crate::wire::{
    b64, exact_fields, get, get_opt_str, get_opt_u64, get_str, get_u64, num, object, opt_num,
    opt_str, unb64_64,
};

/// Domain separation for the list key's signature over an entry.
pub(crate) const ENTRY_SIGNING_PREFIX: &[u8] = b"tatarusgate/revocation-entry/v1\n";
/// Domain separation for a person's signature approving a lift.
pub(crate) const LIFT_APPROVAL_PREFIX: &[u8] = b"tatarusgate/revocation-lift-approval/v1\n";
const ENTRY_SCHEMA: &str = "tatarusgate/revocation-entry/v1";

/// What an entry revokes. A request is refused at gate 2 if any identity
/// behind it matches a live kill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetKind {
    /// One delegation tree (`txn` claim). Expires with the tree's record.
    Txn,
    /// A workload SPIFFE ID.
    Workload,
    /// One pod instance (`pod_uid` claim).
    PodUid,
    /// A user's opaque `sub`: every tree that user started.
    Sub,
    /// A tool, by its Registry name.
    Tool,
    /// A backend (MCP server, A2A agent, model), by its Registry name.
    Backend,
    /// A tenant namespace: every route and workload in it.
    Tenant,
    /// A signing key id (for example a Token Service working key).
    SigningKey,
}

impl TargetKind {
    /// Wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Txn => "txn",
            Self::Workload => "workload",
            Self::PodUid => "pod_uid",
            Self::Sub => "sub",
            Self::Tool => "tool",
            Self::Backend => "backend",
            Self::Tenant => "tenant",
            Self::SigningKey => "signing_key",
        }
    }

    /// Parses a wire name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "txn" => Self::Txn,
            "workload" => Self::Workload,
            "pod_uid" => Self::PodUid,
            "sub" => Self::Sub,
            "tool" => Self::Tool,
            "backend" => Self::Backend,
            "tenant" => Self::Tenant,
            "signing_key" => Self::SigningKey,
            _ => return None,
        })
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kill or lift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryAction {
    /// Revoke the target.
    Kill,
    /// Lift the kill recorded at `lifts_seq` in the same list.
    Lift {
        /// Sequence number of the kill being lifted.
        lifts_seq: u64,
    },
}

/// One numbered entry of a revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEntry {
    /// Identifier of the list (one per cluster, or the global tier). Entries
    /// are bound to their list so they cannot be replayed into another.
    pub list: String,
    /// Position in the list, starting at 1, increasing by exactly 1.
    pub seq: u64,
    /// Kill or lift.
    pub action: EntryAction,
    /// What kind of identity `target` names.
    pub kind: TargetKind,
    /// The identity revoked or lifted.
    pub target: String,
    /// Why (required for every entry).
    pub reason: String,
    /// Who owns the entry (required for every entry).
    pub owner: String,
    /// When the Revocation service committed it (Unix ms).
    pub issued_at_ms: u64,
    /// For transaction kills: the tree record's expiry. Required for `txn`.
    pub expires_at_ms: Option<u64>,
    /// For every other kill: the date it must be reviewed (`YYYY-MM-DD`).
    /// Such entries stay until two people lift them.
    pub review_date: Option<String>,
}

impl RevocationEntry {
    /// Checks the entry's own invariants and the protected-identity rule.
    ///
    /// # Errors
    /// [`RevocationError`] naming the first violated rule.
    pub fn validate(&self, protected_workloads: &[String]) -> Result<(), RevocationError> {
        if self.list.is_empty() {
            return Err(RevocationError::Invalid("list is empty"));
        }
        if self.seq == 0 {
            return Err(RevocationError::Invalid("seq starts at 1"));
        }
        if self.target.is_empty() || self.target.len() > 1024 {
            return Err(RevocationError::Invalid("target must be 1..=1024 bytes"));
        }
        if self.reason.is_empty() || self.reason.len() > 256 {
            return Err(RevocationError::Invalid("reason must be 1..=256 bytes"));
        }
        if self.owner.is_empty() {
            return Err(RevocationError::Invalid("owner is required"));
        }
        if let Some(date) = &self.review_date {
            if !is_iso_date(date) {
                return Err(RevocationError::Invalid("review_date must be YYYY-MM-DD"));
            }
        }
        match self.action {
            EntryAction::Kill => {
                if self.kind == TargetKind::Txn {
                    if self.expires_at_ms.is_none() {
                        return Err(RevocationError::Invalid(
                            "txn kill must carry the record expiry",
                        ));
                    }
                } else if self.review_date.is_none() {
                    return Err(RevocationError::Invalid("kill must carry a review date"));
                }
                if self.kind == TargetKind::Workload
                    && protected_workloads.iter().any(|p| p == &self.target)
                {
                    return Err(RevocationError::ProtectedIdentity);
                }
            }
            EntryAction::Lift { lifts_seq } => {
                if self.kind == TargetKind::Txn {
                    return Err(RevocationError::UnliftableTxn);
                }
                if lifts_seq == 0 || lifts_seq >= self.seq {
                    return Err(RevocationError::Invalid("a lift names an earlier entry"));
                }
            }
        }
        Ok(())
    }

    /// Canonical JSON form. Absent optional fields are `null`, so the field
    /// set is fixed and the signed bytes have exactly one spelling.
    ///
    /// # Errors
    /// [`RevocationError::Invalid`] for numbers beyond 2^53 − 1.
    pub fn to_value(&self) -> Result<Value, RevocationError> {
        let (action, lifts) = match self.action {
            EntryAction::Kill => ("kill", Value::Null),
            EntryAction::Lift { lifts_seq } => ("lift", num(lifts_seq)?),
        };
        Ok(Value::Object(object([
            ("schema", Value::from(ENTRY_SCHEMA)),
            ("list", Value::from(self.list.as_str())),
            ("seq", num(self.seq)?),
            ("action", Value::from(action)),
            ("lifts_seq", lifts),
            ("kind", Value::from(self.kind.as_str())),
            ("target", Value::from(self.target.as_str())),
            ("reason", Value::from(self.reason.as_str())),
            ("owner", Value::from(self.owner.as_str())),
            ("issued_at_ms", num(self.issued_at_ms)?),
            ("expires_at_ms", opt_num(self.expires_at_ms)?),
            ("review_date", opt_str(self.review_date.as_deref())),
        ])?))
    }

    /// Reads the canonical form strictly (exact field set).
    ///
    /// # Errors
    /// [`RevocationError::Malformed`].
    pub fn from_value(value: &Value) -> Result<Self, RevocationError> {
        let o = exact_fields(
            value,
            &[
                "schema",
                "list",
                "seq",
                "action",
                "lifts_seq",
                "kind",
                "target",
                "reason",
                "owner",
                "issued_at_ms",
                "expires_at_ms",
                "review_date",
            ],
        )?;
        if get_str(o, "schema")? != ENTRY_SCHEMA {
            return Err(RevocationError::Malformed("unknown entry schema"));
        }
        let action = match get_str(o, "action")? {
            "kill" => {
                if !get(o, "lifts_seq")?.is_null() {
                    return Err(RevocationError::Malformed("kill with lifts_seq"));
                }
                EntryAction::Kill
            }
            "lift" => EntryAction::Lift {
                lifts_seq: get_u64(o, "lifts_seq")?,
            },
            _ => return Err(RevocationError::Malformed("unknown action")),
        };
        Ok(Self {
            list: get_str(o, "list")?.to_owned(),
            seq: get_u64(o, "seq")?,
            action,
            kind: TargetKind::parse(get_str(o, "kind")?)
                .ok_or(RevocationError::Malformed("unknown kind"))?,
            target: get_str(o, "target")?.to_owned(),
            reason: get_str(o, "reason")?.to_owned(),
            owner: get_str(o, "owner")?.to_owned(),
            issued_at_ms: get_u64(o, "issued_at_ms")?,
            expires_at_ms: get_opt_u64(o, "expires_at_ms")?,
            review_date: get_opt_str(o, "review_date")?,
        })
    }

    /// The canonical bytes every signature covers.
    ///
    /// # Errors
    /// As [`Self::to_value`].
    pub fn canonical(&self) -> Result<Vec<u8>, RevocationError> {
        canonical_bytes(&self.to_value()?).map_err(|_| RevocationError::Invalid("too deep"))
    }

    pub(crate) fn signing_message(&self, prefix: &[u8]) -> Result<Vec<u8>, RevocationError> {
        let mut message = prefix.to_vec();
        message.extend_from_slice(&self.canonical()?);
        Ok(message)
    }
}

fn is_iso_date(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

/// A person's signature approving a lift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonApproval {
    /// Key id (`tatarus_crypto::Ed25519PublicKey::key_id`) of the signer.
    pub key_id: String,
    /// Ed25519 signature over the lift-approval message.
    pub signature: [u8; 64],
}

impl PersonApproval {
    /// Signs a lift approval with a person's key (held on their hardware
    /// token in production; in memory here for tests and tooling).
    ///
    /// # Errors
    /// As [`RevocationEntry::canonical`].
    pub fn sign(entry: &RevocationEntry, person: &Ed25519Signer) -> Result<Self, RevocationError> {
        let message = entry.signing_message(LIFT_APPROVAL_PREFIX)?;
        Ok(Self {
            key_id: person.public_key().key_id(),
            signature: person.sign(&message),
        })
    }
}

/// An entry with the list key's signature and, for lifts, people's approvals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEntry {
    /// The entry.
    pub entry: RevocationEntry,
    /// Key id of the list signing key.
    pub key_id: String,
    /// Ed25519 signature over [`ENTRY_SIGNING_PREFIX`] ‖ JCS(entry).
    pub signature: [u8; 64],
    /// Two-person approvals (lifts only; must be empty for kills).
    pub lift_approvals: Vec<PersonApproval>,
}

impl SignedEntry {
    /// SHA-256 over the signed message, identifying this exact entry.
    ///
    /// # Errors
    /// As [`RevocationEntry::canonical`].
    pub fn digest(&self) -> Result<tatarus_crypto::Sha256Digest, RevocationError> {
        Ok(sha256(&self.entry.signing_message(ENTRY_SIGNING_PREFIX)?))
    }

    /// Wire JSON (canonical).
    ///
    /// # Errors
    /// As [`RevocationEntry::to_value`].
    pub fn to_json(&self) -> Result<Vec<u8>, RevocationError> {
        let approvals = self
            .lift_approvals
            .iter()
            .map(|a| {
                object([
                    ("key_id", Value::from(a.key_id.as_str())),
                    ("signature", Value::from(b64(&a.signature))),
                ])
                .map(Value::Object)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let value = Value::Object(object([
            ("entry", self.entry.to_value()?),
            ("key_id", Value::from(self.key_id.as_str())),
            ("signature", Value::from(b64(&self.signature))),
            ("lift_approvals", Value::Array(approvals)),
        ])?);
        canonical_bytes(&value).map_err(|_| RevocationError::Invalid("too deep"))
    }

    /// Parses wire JSON strictly. Parsing does not verify signatures; use
    /// [`crate::Verifier`].
    ///
    /// # Errors
    /// [`RevocationError::Malformed`].
    pub fn from_json(bytes: &[u8]) -> Result<Self, RevocationError> {
        let value =
            parse(bytes, &Limits::CONTROL).map_err(|_| RevocationError::Malformed("not JSON"))?;
        let o = exact_fields(&value, &["entry", "key_id", "signature", "lift_approvals"])?;
        let approvals = get(o, "lift_approvals")?
            .as_array()
            .ok_or(RevocationError::Malformed(
                "lift_approvals must be an array",
            ))?
            .iter()
            .map(|a| {
                let ao = exact_fields(a, &["key_id", "signature"])?;
                Ok(PersonApproval {
                    key_id: get_str(ao, "key_id")?.to_owned(),
                    signature: unb64_64(get_str(ao, "signature")?)?,
                })
            })
            .collect::<Result<Vec<_>, RevocationError>>()?;
        Ok(Self {
            entry: RevocationEntry::from_value(get(o, "entry")?)?,
            key_id: get_str(o, "key_id")?.to_owned(),
            signature: unb64_64(get_str(o, "signature")?)?,
            lift_approvals: approvals,
        })
    }
}

/// The Revocation service's side: signs entries with the list key. Lives
/// here so the service, tools and tests share one signing path.
#[derive(Debug)]
pub struct ListSigner {
    key: Ed25519Signer,
}

impl ListSigner {
    /// Wraps the list signing key.
    #[must_use]
    pub fn new(key: Ed25519Signer) -> Self {
        Self { key }
    }

    /// The public key verifiers pin.
    #[must_use]
    pub fn public_key(&self) -> tatarus_crypto::Ed25519PublicKey {
        self.key.public_key()
    }

    /// Signs an entry (validation is the verifier's job, and the service's
    /// before it commits).
    ///
    /// # Errors
    /// As [`RevocationEntry::canonical`].
    pub fn sign(
        &self,
        entry: RevocationEntry,
        lift_approvals: Vec<PersonApproval>,
    ) -> Result<SignedEntry, RevocationError> {
        let message = entry.signing_message(ENTRY_SIGNING_PREFIX)?;
        Ok(SignedEntry {
            key_id: self.key.public_key().key_id(),
            signature: self.key.sign(&message),
            entry,
            lift_approvals,
        })
    }

    pub(crate) fn sign_raw(&self, message: &[u8]) -> (String, [u8; 64]) {
        (self.key.public_key().key_id(), self.key.sign(message))
    }
}
