//! Exact, short-lived first-party task for the reversible annotation pilot.
//!
//! The workflow and record authorizer must approve the same bytes that the
//! enrolled sender signs. Independent pins come from trusted operator storage,
//! never from a request, its issuer metadata or the envelope.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{
    Namespace, PodUid, ResourceUri, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis,
};
use tatarus_crypto::{PublicKey, dsse};

/// Specifies exactly one idempotent annotate_record call. All fields are
/// covered by each of the three signatures.
pub const PAYLOAD_TYPE: &str = "application/vnd.tatarus.annotation-task.v1+json";

/// Inputs to a task signature. The request digest includes the record,
/// complete note, idempotency key and MCP request ID.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnotationTask {
    /// Owner of the backend in the signed Registry.
    pub tenant: Namespace,
    /// First-party connector resource.
    pub audience: ResourceUri,
    /// Digest of the reviewed tool definition.
    pub pin: Sha256Digest,
    /// Verified caller workload.
    pub actor: SpiffeId,
    /// Enrolled pod instance.
    pub pod: PodUid,
    /// Verified task origin.
    pub subject: Subject,
    /// Delegation tree.
    pub txn: Txn,
    /// SHA-256 of the exact inbound access token.
    pub parent: Sha256Digest,
    /// Certificate digest for the gateway that connects to the connector.
    pub gateway: Sha256Digest,
    /// SHA-256 of the canonical MCP request.
    pub request: Sha256Digest,
    /// First valid instant.
    pub issued: UnixMillis,
    /// First invalid instant.
    pub expires: UnixMillis,
}

/// Independently authenticated transaction and transport facts at use time.
pub struct AnnotationUse<'a> {
    /// Delegating principal from the verified token.
    pub subject: &'a Subject,
    /// Delegation tree.
    pub txn: &'a Txn,
    /// Agent from the authenticated caller or token chain.
    pub actor: &'a SpiffeId,
    /// Registered resource of the connector.
    pub audience: &'a ResourceUri,
    /// DER certificate digest of the authenticated gateway.
    pub gateway: &'a Sha256Digest,
    /// Digest of the request bytes being dispatched.
    pub request: &'a Sha256Digest,
}

/// An operator-provisioned task. This type is deliberately not deserializable.
pub struct AnnotationGrant(AnnotationTask);

/// Refuse the whole profile on any malformed input or failed signature.
#[derive(Debug, thiserror::Error)]
#[error("invalid first-party annotation task or signing pins")]
pub struct InvalidTask;

impl AnnotationGrant {
    /// Load a single task from a trusted directory. No private key is loaded.
    ///
    /// # Errors
    /// Fails on missing or oversized inputs or if verification fails.
    pub fn load(dir: &Path, now: UnixMillis) -> Result<Self, InvalidTask> {
        let read = |name: &str| {
            let mut bytes = Vec::new();
            std::fs::File::open(dir.join(name))
                .ok()?
                .take(16_385)
                .read_to_end(&mut bytes)
                .ok()?;
            (bytes.len() <= 16_384).then_some(bytes)
        };
        let key = |name| {
            PublicKey::from_spki_der(&read(name).ok_or(InvalidTask)?).map_err(|_| InvalidTask)
        };
        Self::verify(
            &read("task.dsse").ok_or(InvalidTask)?,
            [
                key("workflow.der")?,
                key("entitlement.der")?,
                key("sender.der")?,
            ],
            now,
        )
    }

    /// Verify a canonical envelope against three distinct, independently provisioned keys.
    ///
    /// # Errors
    /// Fails unless each role signed the exact, current task and the lifetime is at most 60 seconds.
    pub fn verify(
        bytes: &[u8],
        keys: [PublicKey; 3],
        now: UnixMillis,
    ) -> Result<Self, InvalidTask> {
        if bytes.len() > 16_384 {
            return Err(InvalidTask);
        }
        let envelope: dsse::Envelope =
            parse_as(bytes, &Limits::DEFAULT).map_err(|_| InvalidTask)?;
        if canonical_bytes_of(&envelope).map_err(|_| InvalidTask)? != bytes {
            return Err(InvalidTask);
        }
        let verified = dsse::verify(
            &envelope,
            &|id| keys.iter().find(|k| k.key_id() == *id).cloned(),
            4096,
        )
        .map_err(|_| InvalidTask)?;
        if verified.payload_type() != PAYLOAD_TYPE
            || verified.signers().len() != 3
            || verified.invalid_signatures() != 0
            || verified.unknown_keys() != 0
        {
            return Err(InvalidTask);
        }
        let task: AnnotationTask =
            parse_as(verified.payload(), &Limits::DEFAULT).map_err(|_| InvalidTask)?;
        if canonical_bytes_of(&task).map_err(|_| InvalidTask)? != verified.payload()
            || task.issued > now
            || now >= task.expires
            || task.expires.since(task.issued) > Duration::from_secs(60)
        {
            return Err(InvalidTask);
        }
        Ok(Self(task))
    }

    /// The verified fields for independent comparisons against Registry and transport.
    #[must_use]
    pub fn task(&self) -> &AnnotationTask {
        &self.0
    }

    /// Recheck the shared facts at the time of use. Only the gateway also
    /// sees the parent credential, Registry pin and caller's original pod.
    #[must_use]
    pub fn covers(&self, usage: &AnnotationUse<'_>, now: UnixMillis) -> bool {
        let t = &self.0;
        t.issued <= now
            && now < t.expires
            && &t.subject == usage.subject
            && &t.txn == usage.txn
            && &t.actor == usage.actor
            && &t.audience == usage.audience
            && &t.gateway == usage.gateway
            && &t.request == usage.request
    }
}
