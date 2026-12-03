//! Approvers, their authenticators, their groups and the rotas that say who is on duty.

use serde::{Deserialize, Serialize};
use tatarus_core::{GroupName, PersonId, UnixMillis, UserHandle};
use tatarus_crypto::{PublicKey, b64url_decode_strict};

/// The shortest credential ID WebAuthn authenticators produce, in bytes. A shorter one
/// is not an authenticator's output and is easier to guess.
const CREDENTIAL_ID_MIN_BYTES: usize = 16;

/// The longest credential ID WebAuthn allows, in bytes.
const CREDENTIAL_ID_MAX_BYTES: usize = 1023;

/// Why a string is not a credential ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialIdError {
    /// The text is not the one canonical spelling of unpadded base64url.
    #[error("a credential id must be canonical unpadded base64url")]
    NotBase64Url,
    /// The decoded identifier is shorter than 16 bytes or longer than 1023.
    #[error("a credential id must be 16 to 1023 bytes")]
    Length,
}

/// The identifier of a WebAuthn credential, as the Approval Verifier receives it: the
/// canonical unpadded base64url text of 16 to 1023 bytes.
///
/// There is one spelling of each identifier, so two entries that name one credential
/// cannot hide behind two spellings of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CredentialId(String);

impl CredentialId {
    /// Reads the text form.
    ///
    /// # Errors
    /// Returns [`CredentialIdError`] when the text is not canonical unpadded base64url,
    /// or decodes to fewer than 16 or more than 1023 bytes.
    pub fn parse(text: &str) -> Result<Self, CredentialIdError> {
        // The text is at most 4/3 of the longest identifier. Checking the length first
        // keeps the decoder away from a long input.
        if text.len() > CREDENTIAL_ID_MAX_BYTES.saturating_mul(4).div_ceil(3) {
            return Err(CredentialIdError::Length);
        }
        let bytes = b64url_decode_strict(text).map_err(|_| CredentialIdError::NotBase64Url)?;
        if !(CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&bytes.len()) {
            return Err(CredentialIdError::Length);
        }
        Ok(Self(text.to_owned()))
    }

    /// The text form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CredentialId {
    type Error = CredentialIdError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<CredentialId> for String {
    fn from(id: CredentialId) -> Self {
        id.0
    }
}

/// One authenticator an approver enrolled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    /// The credential ID. No two credentials of the Registry share one.
    pub credential_id: CredentialId,
    /// The credential's public key. Only ES256 keys are accepted in a loaded file.
    pub public_key: PublicKey,
    /// The relying-party ID the credential is scoped to: the domain of the Approval
    /// Verifier's origin.
    pub rp_id: String,
    /// When the authenticator was enrolled, under a second administrator's signature.
    pub enrolled_at: UnixMillis,
}

/// A person who may approve calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverEntry {
    /// The person, as two-person rules count them.
    pub person: PersonId,
    /// The same person as a user, so that "the approver is the user in sub" and "the
    /// approver is not the user in sub" can both be decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<UserHandle>,
    /// The authenticators. At least one in a loaded file.
    pub credentials: Vec<Credential>,
    /// Whether the person's authority has been withdrawn. A revoked approver stays in the
    /// file so that old receipts still resolve, and is never on duty.
    pub revoked: bool,
}

/// A group of approvers that a rule can name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupEntry {
    /// The name of the group.
    pub name: GroupName,
    /// The members. Each is an approver in a loaded file.
    pub members: Vec<PersonId>,
}

/// One person's turn on a rota: `from <= t < until`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shift {
    /// The person on duty.
    pub person: PersonId,
    /// The first moment of the shift.
    pub from: UnixMillis,
    /// The first moment after the shift. A loaded file has `from < until`.
    pub until: UnixMillis,
}

/// When the people of a rota are on duty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotaSchedule {
    /// These people are always on duty.
    AlwaysOn(Vec<PersonId>),
    /// Each person is on duty during their shifts.
    Shifts(Vec<Shift>),
}

/// The members of a rota as they are written in the file.
///
/// A rota is either always on or a list of shifts, never both and never neither. The
/// file says so with two optional members, and reading them through this type turns the
/// other three cases into errors so that [`RotaEntry`] cannot hold them.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRota {
    name: GroupName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    always_on: Option<Vec<PersonId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shifts: Option<Vec<Shift>>,
}

/// A rota: who is on duty for a group, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRota", into = "RawRota")]
pub struct RotaEntry {
    /// The name of the rota.
    pub name: GroupName,
    /// When the people are on duty.
    pub schedule: RotaSchedule,
}

impl TryFrom<RawRota> for RotaEntry {
    type Error = &'static str;

    fn try_from(raw: RawRota) -> Result<Self, Self::Error> {
        let schedule = match (raw.always_on, raw.shifts) {
            (Some(people), None) => RotaSchedule::AlwaysOn(people),
            (None, Some(shifts)) => RotaSchedule::Shifts(shifts),
            (Some(_), Some(_)) => return Err("a rota is either always_on or shifts, not both"),
            (None, None) => return Err("a rota needs always_on or shifts"),
        };
        Ok(Self {
            name: raw.name,
            schedule,
        })
    }
}

impl From<RotaEntry> for RawRota {
    fn from(rota: RotaEntry) -> Self {
        match rota.schedule {
            RotaSchedule::AlwaysOn(people) => Self {
                name: rota.name,
                always_on: Some(people),
                shifts: None,
            },
            RotaSchedule::Shifts(shifts) => Self {
                name: rota.name,
                always_on: None,
                shifts: Some(shifts),
            },
        }
    }
}
