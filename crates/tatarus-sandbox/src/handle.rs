//! The call handle: the token a sandboxed server's outbound request must
//! carry before the egress enforcement point adds a credential to it
//! (`SBX-042` to `SBX-053`).
//!
//! A handle is a compact JWS that the Token Service signs when it mints for a
//! call to a sandboxed server. It names one call ([`OperationId`]) in one
//! delegation tree, the user, the tool and scope, one pinned origin and the
//! one pod it was given to, and it expires at the call's deadline.
//!
//! # What the signature covers, and what it does not
//!
//! [`verify`] accepts a handle only when all of the following hold, checked
//! in this order:
//!
//! 1. The text is at most [`MAX_HANDLE_LEN`] bytes of canonical compact JWS.
//! 2. Its header names, by `kid`, a key in the [`HandleKeys`] the caller
//!    pinned. The unauthenticated header chooses the key and nothing else.
//! 3. The signature verifies under that key, in the low-S spelling for ES256.
//! 4. The authenticated header is exactly `alg`, `kid` and `typ`
//!    [`HANDLE_TYPE`]. A delegation token carries `typ` `at+jwt`, so a token
//!    of one kind never passes as the other, even under one signing key.
//! 5. The claims parse strictly: every member present once, none unknown,
//!    each identifier in its own alphabet.
//! 6. The handle is inside its lifetime, and that lifetime is no longer than
//!    [`MAX_HANDLE_LIFETIME`].
//! 7. The peer that presented it is the pod it names, and the request's
//!    destination is the origin it names.
//!
//! A handle limits **where** a credential can go and **for which call**. It
//! does not limit which request the server sends to that origin (`SBX-054`):
//! that is the operation template's job, which takes a
//! [`VerifiedCallHandle`] as its input and is not part of this module.
//!
//! Whether the call is still open, and whether its tree was killed, are not
//! facts a signature can carry. [`crate::gate::HandleGate`] checks them.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::Limits;
use tatarus_core::{
    BackendName, KeyId, Namespace, OperationId, ScopeName, Sha256Digest, SpiffeId, Subject,
    ToolName, Txn, UnixMillis,
};
use tatarus_crypto::jws::{JwsError, sign_compact, split_compact, verify_compact_pinned_low_s};
use tatarus_crypto::{PublicKey, Signer, frame_fields, sha256};
use tatarus_egress::PinnedOrigin;
use zeroize::Zeroize;

/// The `typ` header of every call handle.
pub const HANDLE_TYPE: &str = "tatarus-call-handle+jwt";

/// The longest call handle, in bytes, that is signed or read.
pub const MAX_HANDLE_LEN: usize = 4096;

/// How long a call to a sandboxed server may run when its Registry entry sets
/// no deadline of its own (`SBX-020`, `SBX-048`).
pub const DEFAULT_CALL_DEADLINE: Duration = Duration::from_secs(30);

/// The longest lifetime a handle may have. A handle expires at its call's
/// deadline; no call to a sandboxed server may run longer than this.
pub const MAX_HANDLE_LIFETIME: Duration = Duration::from_secs(300);

/// How far ahead of the verifier's clock a handle's issue time may be.
pub const MAX_ISSUE_SKEW: Duration = Duration::from_secs(5);

/// What a call handle says. Every field is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallHandleClaims {
    /// The dispatched call this handle belongs to.
    pub op: OperationId,
    /// The delegation tree of the call. Killing the tree voids the handle.
    pub txn: Txn,
    /// The user (or scheduled workload) the call acts for. Only this
    /// subject's credential may be added to a request (`SBX-050`).
    pub sub: Subject,
    /// The tenant the call belongs to.
    pub tenant: Namespace,
    /// The Registry entry of the sandboxed server.
    pub backend: BackendName,
    /// The tool that was called.
    pub tool: ToolName,
    /// The scope the decision granted at that backend.
    pub scope: ScopeName,
    /// The one origin a credential may be sent to (`SBX-044`).
    pub origin: PinnedOrigin,
    /// The SPIFFE ID of the pod the handle was given to (`SBX-045`).
    pub pod: SpiffeId,
    /// The approval digest `H` when the call was approved (`SBX-047`).
    pub approval: Option<Sha256Digest>,
    /// When the Token Service minted the handle.
    pub issued_at: UnixMillis,
    /// The call's deadline. The handle is dead from this instant on.
    pub expires_at: UnixMillis,
}

/// The claims as they travel. Times are milliseconds since the Unix epoch,
/// under names that cannot be mistaken for a JWT `NumericDate` in seconds.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireClaims {
    op: OperationId,
    txn: Txn,
    sub: Subject,
    tenant: Namespace,
    backend: BackendName,
    tool: ToolName,
    scope: ScopeName,
    origin: PinnedOrigin,
    pod: SpiffeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approval: Option<Sha256Digest>,
    issued_at_ms: i64,
    expires_at_ms: i64,
}

/// Domain tag of [`CallHandleClaims::fingerprint`].
const FINGERPRINT_DOMAIN: &[u8] = b"tatarusgate/call-handle-claims/v1";

impl CallHandleClaims {
    /// A digest of every claim. Two handles have the same fingerprint
    /// exactly when they say the same thing, whichever signature each
    /// carries. The egress gate uses it to hold a call to one handle.
    #[must_use]
    pub fn fingerprint(&self) -> Sha256Digest {
        let origin = self.origin.canonical_string();
        let approval = self.approval.map(|digest| digest.to_hex());
        sha256(&frame_fields(&[
            FINGERPRINT_DOMAIN,
            self.op.as_str().as_bytes(),
            self.txn.as_str().as_bytes(),
            self.sub.as_str().as_bytes(),
            self.tenant.as_str().as_bytes(),
            self.backend.as_str().as_bytes(),
            self.tool.as_str().as_bytes(),
            self.scope.as_str().as_bytes(),
            origin.as_bytes(),
            self.pod.as_str().as_bytes(),
            // "no approval" and an approval are different lengths, so they
            // cannot frame to the same bytes.
            approval.as_deref().unwrap_or_default().as_bytes(),
            &self.issued_at.as_millis().to_be_bytes(),
            &self.expires_at.as_millis().to_be_bytes(),
        ]))
    }
}

impl From<&CallHandleClaims> for WireClaims {
    fn from(claims: &CallHandleClaims) -> Self {
        Self {
            op: claims.op.clone(),
            txn: claims.txn.clone(),
            sub: claims.sub.clone(),
            tenant: claims.tenant.clone(),
            backend: claims.backend.clone(),
            tool: claims.tool.clone(),
            scope: claims.scope.clone(),
            origin: claims.origin.clone(),
            pod: claims.pod.clone(),
            approval: claims.approval,
            issued_at_ms: claims.issued_at.as_millis(),
            expires_at_ms: claims.expires_at.as_millis(),
        }
    }
}

impl From<WireClaims> for CallHandleClaims {
    fn from(wire: WireClaims) -> Self {
        Self {
            op: wire.op,
            txn: wire.txn,
            sub: wire.sub,
            tenant: wire.tenant,
            backend: wire.backend,
            tool: wire.tool,
            scope: wire.scope,
            origin: wire.origin,
            pod: wire.pod,
            approval: wire.approval,
            issued_at: UnixMillis(wire.issued_at_ms),
            expires_at: UnixMillis(wire.expires_at_ms),
        }
    }
}

/// Whether `issued_at` and `expires_at` describe a lifetime a handle may
/// have: it ends after it starts and is no longer than
/// [`MAX_HANDLE_LIFETIME`]. The subtraction is checked, so a pair of extreme
/// values is refused and cannot wrap into a short lifetime.
fn lifetime_is_valid(issued_at: UnixMillis, expires_at: UnixMillis) -> bool {
    let max = i64::try_from(MAX_HANDLE_LIFETIME.as_millis()).unwrap_or(i64::MAX);
    expires_at
        .as_millis()
        .checked_sub(issued_at.as_millis())
        .is_some_and(|lifetime| lifetime > 0 && lifetime <= max)
}

/// A signed call handle as text.
///
/// A handle is a credential for the length of one call. `Debug` prints its
/// length only, and the text is erased when the value is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct CallHandle(String);

impl CallHandle {
    /// Wraps handle text received with an inbound call. The signature is not
    /// checked here: the shim carries a handle, and the egress enforcement
    /// point is the one that verifies it. The text is checked for shape,
    /// because the shim writes it into a header: it must be no longer than
    /// [`MAX_HANDLE_LEN`] and made only of the characters a compact JWS has.
    ///
    /// # Errors
    /// [`HandleError::Malformed`] for empty text, text that is too long, and
    /// text with any other character, a space or a line break included.
    pub fn from_received(text: String) -> Result<Self, HandleError> {
        let shaped = !text.is_empty()
            && text.len() <= MAX_HANDLE_LEN
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if shaped {
            Ok(Self(text))
        } else {
            Err(HandleError::Malformed)
        }
    }

    /// The handle text, to put on the wire.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CallHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CallHandle(<{} bytes>)", self.0.len())
    }
}

impl Drop for CallHandle {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// When a call that starts at `issued_at` must end, and so when its handle
/// expires (`SBX-020`, `SBX-048`): `configured` after the start where the
/// Registry entry sets a deadline, and [`DEFAULT_CALL_DEADLINE`] after it
/// where the entry sets none.
///
/// # Errors
/// [`MintError::Lifetime`] for a configured deadline of zero or longer than
/// [`MAX_HANDLE_LIFETIME`], and for a start so late that the deadline is not
/// a representable time. A wrong entry is refused here; it is not clamped,
/// because a clamped deadline would be one nobody reviewed.
pub fn call_deadline(
    issued_at: UnixMillis,
    configured: Option<Duration>,
) -> Result<UnixMillis, MintError> {
    let span = configured.unwrap_or(DEFAULT_CALL_DEADLINE);
    let millis = i64::try_from(span.as_millis()).map_err(|_| MintError::Lifetime)?;
    let expires_at = issued_at
        .as_millis()
        .checked_add(millis)
        .map(UnixMillis)
        .ok_or(MintError::Lifetime)?;
    if lifetime_is_valid(issued_at, expires_at) {
        Ok(expires_at)
    } else {
        Err(MintError::Lifetime)
    }
}

/// Why a handle was not minted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// The handle would expire at or before its issue time, or live longer
    /// than [`MAX_HANDLE_LIFETIME`].
    #[error("the handle's lifetime is empty or longer than a call may run")]
    Lifetime,
    /// The claims could not be encoded.
    #[error("the handle's claims could not be encoded")]
    Encoding,
    /// The signed handle would be longer than [`MAX_HANDLE_LEN`].
    #[error("the signed handle would exceed the size limit")]
    TooLong,
    /// The signer failed. This is an outage, never a refusal.
    #[error("the signer failed")]
    Signer,
}

#[derive(Serialize)]
struct HeaderOut<'a> {
    alg: &'a str,
    kid: &'a str,
    typ: &'a str,
}

/// Signs `claims` as a call handle. The Token Service calls this at gate 7,
/// after the decision, for a call it forwards to a sandboxed server
/// (`SBX-043`).
///
/// The header is `{"alg":<the signer's algorithm>,"kid":<its key
/// id>,"typ":"tatarus-call-handle+jwt"}`.
///
/// # Errors
/// [`MintError::Lifetime`] for a handle that would be dead on arrival or
/// outlive [`MAX_HANDLE_LIFETIME`], [`MintError::TooLong`] for one over
/// [`MAX_HANDLE_LEN`], and [`MintError::Signer`] when the signer fails.
pub fn mint(claims: &CallHandleClaims, signer: &dyn Signer) -> Result<CallHandle, MintError> {
    if !lifetime_is_valid(claims.issued_at, claims.expires_at) {
        return Err(MintError::Lifetime);
    }
    let key_id = signer.key_id();
    let header = serde_json::to_vec(&HeaderOut {
        alg: signer.algorithm().as_str(),
        kid: key_id.as_str(),
        typ: HANDLE_TYPE,
    })
    .map_err(|_| MintError::Encoding)?;
    let payload = serde_json::to_vec(&WireClaims::from(claims)).map_err(|_| MintError::Encoding)?;
    let token = sign_compact(&header, &payload, signer).map_err(|error| match error {
        JwsError::Sign(_) => MintError::Signer,
        JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding
        | JwsError::Signature(_)
        | JwsError::Header
        | JwsError::AlgMismatch
        | JwsError::Critical => MintError::Encoding,
    })?;
    if token.len() > MAX_HANDLE_LEN {
        return Err(MintError::TooLong);
    }
    Ok(CallHandle(token))
}

/// The Token Service keys a verifier accepts call handles from, by key id.
///
/// The set is pinned by the caller, from the signed trust bundle. A handle
/// never brings its own key.
#[derive(Debug, Clone, Default)]
pub struct HandleKeys {
    keys: BTreeMap<KeyId, PublicKey>,
}

impl HandleKeys {
    /// An empty set, which verifies nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins `key` under its own identifier (its RFC 7638 thumbprint), so a
    /// caller cannot file a key under another key's name.
    pub fn pin(&mut self, key: PublicKey) {
        self.keys.insert(key.key_id(), key);
    }

    /// Removes a key, for example when the Token Service's key is revoked.
    /// Every handle signed with it stops verifying at once.
    pub fn unpin(&mut self, key_id: &KeyId) {
        self.keys.remove(key_id);
    }

    /// How many keys are pinned.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no key is pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// The facts of the outbound request a handle is presented with. All three
/// come from the egress enforcement point itself, never from the request.
#[derive(Debug, Clone, Copy)]
pub struct Presentation<'a> {
    /// The SPIFFE ID in the client certificate of the connection the handle
    /// arrived on.
    pub peer: &'a SpiffeId,
    /// The origin the outbound request is going to, as the egress point will
    /// dial it.
    pub destination: &'a PinnedOrigin,
    /// The verifier's clock.
    pub now: UnixMillis,
}

/// Why a handle was not accepted. A request whose handle fails any of these
/// gets no credential (`SBX-053`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HandleError {
    /// Not canonical compact JWS, or longer than [`MAX_HANDLE_LEN`].
    #[error("the handle is not a well-formed token")]
    Malformed,
    /// The header's `kid` names no pinned key.
    #[error("the handle names no pinned key")]
    UnknownKey,
    /// The signature does not verify under the pinned key.
    #[error("the handle's signature does not verify")]
    Signature,
    /// The authenticated header is not exactly a call handle's.
    #[error("the token is not a call handle")]
    NotAHandle,
    /// The authenticated claims are not a call handle's claims.
    #[error("the handle's claims are malformed")]
    Claims,
    /// The handle's lifetime is empty or longer than [`MAX_HANDLE_LIFETIME`].
    #[error("the handle's lifetime is not one a call may have")]
    Lifetime,
    /// The handle was issued further in the future than [`MAX_ISSUE_SKEW`].
    #[error("the handle is not valid yet")]
    NotYetValid,
    /// The call's deadline has passed (`SBX-048`).
    #[error("the handle has expired")]
    Expired,
    /// The handle was presented by a pod other than the one it names
    /// (`SBX-045`).
    #[error("the handle belongs to another pod")]
    WrongPod,
    /// The request is going to an origin other than the one the handle names
    /// (`SBX-044`).
    #[error("the handle is for another origin")]
    WrongOrigin,
}

/// A call handle whose signature, lifetime, pod and origin have been checked.
///
/// The fields are private, so only [`verify`] makes one. It is evidence that
/// the Token Service authorised this pod to have this subject's credential
/// added to requests for this origin until the deadline. It is **not**
/// evidence that the call is still open: see [`crate::gate::HandleGate`].
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedCallHandle {
    claims: CallHandleClaims,
    key_id: KeyId,
}

impl VerifiedCallHandle {
    /// The signed claims.
    #[must_use]
    pub const fn claims(&self) -> &CallHandleClaims {
        &self.claims
    }

    /// The key that verified the handle.
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderIn {
    alg: Option<String>,
    kid: Option<String>,
    typ: Option<String>,
}

/// The largest claims document read. A handle is at most [`MAX_HANDLE_LEN`]
/// bytes, so its payload is smaller still; the depth and node limits are
/// those of a flat object with a dozen members.
const CLAIMS_LIMITS: Limits = Limits::new(MAX_HANDLE_LEN, 2, 64);

/// Verifies a call handle presented with an outbound request.
///
/// # Errors
/// The first [`HandleError`] in the order the module documentation lists.
/// Nothing in the claims is read before the signature has verified.
pub fn verify(
    token: &str,
    keys: &HandleKeys,
    presentation: &Presentation<'_>,
) -> Result<VerifiedCallHandle, HandleError> {
    let parts = split_compact(token, MAX_HANDLE_LEN).map_err(|_| HandleError::Malformed)?;
    // The unauthenticated header chooses the key and nothing else.
    let chosen: HeaderIn = tatarus_canon::parse_as(parts.unverified_header(), &CLAIMS_LIMITS)
        .map_err(|_| HandleError::Malformed)?;
    let kid = chosen
        .kid
        .as_deref()
        .and_then(|kid| KeyId::parse(kid).ok())
        .ok_or(HandleError::Malformed)?;
    let key = keys.keys.get(&kid).ok_or(HandleError::UnknownKey)?;
    let verified = verify_compact_pinned_low_s(&parts, key).map_err(|error| match error {
        JwsError::AlgMismatch | JwsError::Header | JwsError::Critical => HandleError::NotAHandle,
        JwsError::Signature(_) | JwsError::Sign(_) => HandleError::Signature,
        JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding => HandleError::Malformed,
    })?;
    // The same bytes, now authenticated.
    let header: HeaderIn = tatarus_canon::parse_as(verified.header(), &CLAIMS_LIMITS)
        .map_err(|_| HandleError::NotAHandle)?;
    // One spelling of the algorithm: `Ed25519`, never the older `EdDSA`,
    // which the JWS layer also accepts for an Ed25519 key.
    if header.typ.as_deref() != Some(HANDLE_TYPE)
        || header.alg.as_deref() != Some(key.algorithm().as_str())
    {
        return Err(HandleError::NotAHandle);
    }
    let wire: WireClaims = tatarus_canon::parse_as(verified.payload(), &CLAIMS_LIMITS)
        .map_err(|_| HandleError::Claims)?;
    let claims = CallHandleClaims::from(wire);

    if !lifetime_is_valid(claims.issued_at, claims.expires_at) {
        return Err(HandleError::Lifetime);
    }
    if claims.issued_at > presentation.now.plus(MAX_ISSUE_SKEW) {
        return Err(HandleError::NotYetValid);
    }
    // The deadline itself is outside the lifetime: at `expires_at` the call
    // is over. No leeway is added, because the direction that is safe when
    // two clocks disagree is the one that withholds the credential.
    if presentation.now >= claims.expires_at {
        return Err(HandleError::Expired);
    }
    if &claims.pod != presentation.peer {
        return Err(HandleError::WrongPod);
    }
    if &claims.origin != presentation.destination {
        return Err(HandleError::WrongOrigin);
    }
    Ok(VerifiedCallHandle {
        claims,
        key_id: kid,
    })
}
