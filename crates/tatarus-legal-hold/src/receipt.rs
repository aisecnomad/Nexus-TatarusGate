//! The receipt a placement or a lifting leaves (OBS-111).

use serde::Serialize;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, Sha256Digest, UnixMillis};
use tatarus_crypto::sha256;

use crate::error::LegalHoldError;
use crate::hold::{Actor, Endorsement, HoldId, HoldReason, HoldTarget};

/// The schema name every hold receipt carries, so a reader can tell one from
/// any other receipt body before parsing further.
pub const HOLD_RECEIPT_SCHEMA: &str = "tatarus.legal-hold.receipt.v2";

/// Whether the receipt records a placement or a lifting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReceiptKind {
    /// The hold was placed.
    Placed,
    /// The hold was lifted.
    Lifted,
}

/// What is hashed: the receipt's fields as RFC 8785 canonical JSON. The
/// member order here does not matter, since canonical JSON sorts members;
/// the time is written as RFC 3339 text so that a reader and a verifier see
/// the same value and no integer leaves the range canonical JSON allows.
#[derive(Serialize)]
struct Body<'a> {
    schema: &'static str,
    tenant: &'a Namespace,
    endorsed_by: Option<&'a Actor>,
    endorsed_at: Option<String>,
    kind: HoldReceiptKind,
    hold_id: HoldId,
    targets: &'a [HoldTarget],
    actor: &'a Actor,
    at: String,
    reason: &'a str,
}

/// The receipt of placing or lifting one hold.
///
/// It carries its own canonical bytes and their SHA-256 digest, so the
/// embedding service can append it to its receipt chain without re-encoding.
/// Two receipts built from the same inputs, in different registers or on
/// different days, have the same bytes and the same digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldReceipt {
    tenant: Namespace,
    endorsement: Option<Endorsement>,
    kind: HoldReceiptKind,
    hold_id: HoldId,
    targets: Vec<HoldTarget>,
    actor: Actor,
    at: UnixMillis,
    reason: HoldReason,
    canonical: Vec<u8>,
    digest: Sha256Digest,
}

pub(crate) fn validate_time(at: UnixMillis) -> Result<(), LegalHoldError> {
    // UnixMillis::to_rfc3339 clamps times beyond the end of year 9999.
    // Every timestamp covered by a receipt must be exactly representable.
    if !(1..=253_402_300_799_999).contains(&at.as_millis()) {
        return Err(LegalHoldError::InvalidTime);
    }
    Ok(())
}

impl HoldReceipt {
    pub(crate) fn new(
        tenant: &Namespace,
        hold_id: HoldId,
        targets: &[HoldTarget],
        actor: &Actor,
        at: UnixMillis,
        reason: &HoldReason,
        endorsement: Option<&Endorsement>,
    ) -> Result<Self, LegalHoldError> {
        let kind = if endorsement.is_some() {
            HoldReceiptKind::Lifted
        } else {
            HoldReceiptKind::Placed
        };
        validate_time(at)?;
        if let Some(first) = endorsement {
            validate_time(first.at)?;
        }
        let body = Body {
            tenant,
            endorsed_by: endorsement.map(|e| &e.by),
            endorsed_at: endorsement.map(|e| e.at.to_rfc3339()),
            schema: HOLD_RECEIPT_SCHEMA,
            kind,
            hold_id,
            targets,
            actor,
            at: at.to_rfc3339(),
            reason: reason.as_str(),
        };
        let canonical =
            canonical_bytes_of(&body).map_err(|e| LegalHoldError::Encoding(e.to_string()))?;
        let digest = sha256(&canonical);
        Ok(Self {
            tenant: tenant.clone(),
            endorsement: endorsement.cloned(),
            kind,
            hold_id,
            targets: targets.to_vec(),
            actor: actor.clone(),
            at,
            reason: reason.clone(),
            canonical,
            digest,
        })
    }

    /// The tenant owning this case.
    #[must_use]
    pub fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// The independently authenticated endorsement of a lift.
    #[must_use]
    pub fn endorsement(&self) -> Option<&Endorsement> {
        self.endorsement.as_ref()
    }

    /// Placement or lifting.
    #[must_use]
    pub fn kind(&self) -> HoldReceiptKind {
        self.kind
    }

    /// The hold the receipt is about.
    #[must_use]
    pub fn hold_id(&self) -> HoldId {
        self.hold_id
    }

    /// The subjects and trees the hold names, sorted.
    #[must_use]
    pub fn targets(&self) -> &[HoldTarget] {
        &self.targets
    }

    /// Who placed or lifted the hold.
    #[must_use]
    pub fn actor(&self) -> &Actor {
        &self.actor
    }

    /// When the hold was placed or lifted.
    #[must_use]
    pub fn at(&self) -> UnixMillis {
        self.at
    }

    /// The hold's reason, as given when it was placed.
    #[must_use]
    pub fn reason(&self) -> &HoldReason {
        &self.reason
    }

    /// The receipt as RFC 8785 canonical JSON. This is what [`digest`](Self::digest)
    /// covers and what a ledger appends.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    /// SHA-256 of [`canonical_bytes`](Self::canonical_bytes).
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }
}
