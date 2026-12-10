//! Offline attenuation of a delegation token for a default-mode hop
//! (ADR 0029, `CR-14`).
//!
//! The Token Service mints every root token and serves every high-assurance
//! hop. For a default-mode hop the gateway that forwards the call appends an
//! *attenuation block* to the token it holds instead of asking the Token
//! Service for a child. A block can only take authority away. It names
//! exactly one audience, which the tree's ceiling names and the Registry
//! grants the parent's audience, a scope there within the ceiling, the grant
//! and what the lineage held, one hop fewer than the parent, a call slice
//! smaller than the parent's, an expiry no later than the parent's and a new
//! key binding for the callee. It is
//! signed with ES256 by the gateway's own key, it names the gateway's SPIFFE
//! ID as its attenuator, and it is chained to its parent by the parent's
//! `jti` and a digest of the parent's signed bytes.
//!
//! [`attenuate`] is what the gateway runs. It holds no key: the block is
//! signed through [`AttenuationSigner`], which the gateway implements over
//! its key manager or module. [`verify_attenuated`] is what every reader of
//! an attenuated token runs in place of [`verify`]. Both live here so that
//! the writer and the readers of a block cannot drift apart.
//!
//! # The wire form
//!
//! The root token's compact JWS, then each block's compact JWS, joined by
//! [`BLOCK_SEPARATOR`] (`~`), which is outside the base64url alphabet and is
//! not `.`, so the split is unambiguous. A token with no block is the root
//! token as it is. The whole is at most [`MAX_ATTENUATED_LEN`] bytes and
//! carries at most [`MAX_BLOCKS`] blocks ([`AttenuatedToken`]).
//!
//! A block's header is exactly `{"alg":"ES256","kid":<thumbprint>,"typ":"att+jwt"}`.
//! Its type is not the root's `at+jwt`, so [`verify`] never reads a block as
//! an access token, and [`verify_attenuated`] never reads an access token as
//! a block. Its payload is the RFC 8785 canonical JSON of [`BlockClaims`],
//! and a payload in any other spelling is refused.
//!
//! # What [`verify_attenuated`] checks
//!
//! In this order, and each failure is final:
//!
//! 1. The wire form is at most [`MAX_ATTENUATED_LEN`] bytes, has no empty
//!    segment and at most [`MAX_BLOCKS`] blocks.
//! 2. The root verifies under the issuer's pinned keys with [`verify`],
//!    unchanged, and was not signed by a key pinned as an attenuator's. The
//!    call slice the caller gives for it is at most [`CALLS_PER_TREE`].
//! 3. The revocation view names neither the tree nor its user. A view that
//!    cannot answer is a dependency failure.
//! 4. The root's lineage record is [`Lineage::root`] for a root with no actor
//!    chain. For a root that has one, the caller supplies the record the
//!    Token Service stored for it, which is checked as [`crate::exchange()`]
//!    checks a parent's.
//! 5. The tree's ceiling ([`TreeCeiling`]) the caller supplies, if any, has
//!    the digest the root names as its `ceiling` claim. A token with a block
//!    needs both: a root that names no ceiling cannot be attenuated, and a
//!    verifier that holds none cannot bound a block.
//! 6. For each block in order: its `kid` names a key pinned in the
//!    [`AttenuatorKeys`] and not a key pinned for the issuer; the signature
//!    verifies under that key; the authenticated header is exactly `ES256`,
//!    that `kid` and `att+jwt`; the claims parse and are canonical; `att` is
//!    the identity the key is pinned for; the block lies inside the key's
//!    certificate; the revocation view names neither the attenuator nor its
//!    key; `txn` is the root's; `parent_jti` and `parent_digest` are the
//!    parent's; the block's `jti` is not one already used in the chain; the
//!    attenuator is allowed for the parent's audience
//!    ([`AllowedAttenuators`]); `hops_left` is exactly one below the
//!    parent's; `calls_left` is below the parent's; `exp` is no later than
//!    the parent's; `iat` is no earlier than the parent's and before `exp`;
//!    the block's audience is one the ceiling names and the Registry grants
//!    the parent's audience ([`AudienceGrants`]); the scope is within the
//!    ceiling there, the grant, and what the lineage held there; the
//!    effective actor chain, the root's with each attenuator nested in
//!    front, stays within [`MAX_ACTOR_DEPTH`](crate::MAX_ACTOR_DEPTH); and
//!    `iat` is not ahead of the clock. The block's scope is never compared
//!    with its parent's, which is for another audience (exchange rule 12).
//! 7. The last block is current: the clock is before its `exp`.
//! 8. The token was presented to its audience by the holder of its key: the
//!    effective audience is the receiver's own ([`Presentation::audience`]),
//!    and the receiver's check ([`PossessionCheck`]) says the presenter
//!    proved the effective `cnf`. A check that cannot answer is a dependency
//!    failure.
//! 9. The last block is recorded in the caller's seen-set ([`SeenBlocks`])
//!    under the root's `jti` and its own until its `exp`. One seen before is
//!    a replay, and a seen-set that cannot answer is a dependency failure.
//!    Recorded only after every other check, so bytes copied off the wire
//!    and presented by someone without the key spend nothing.
//!
//! The result is a [`VerifiedAttenuated`], which nothing else constructs.
//!
//! # What [`attenuate`] refuses
//!
//! Whatever [`verify_attenuated`] would refuse that the gateway can see: a
//! block past [`MAX_BLOCKS`], a parent with no hop or no call left, a call
//! slice that does not shrink, a parent whose root names no ceiling or that
//! was verified without it, an audience outside the ceiling or not granted
//! to the parent's audience, a scope wider than the ceiling, the grant or
//! what the lineage held at the audience, an actor chain past
//! [`MAX_ACTOR_DEPTH`](crate::MAX_ACTOR_DEPTH), a `jti` already in the chain, a lifetime under two
//! seconds, a parent with less than a second left, a block longer than
//! [`MAX_TOKEN_LEN`] or a token longer than [`MAX_ATTENUATED_LEN`], and a
//! block outside the key's certificate. It signs only with an ES256 key whose
//! `kid` is its thumbprint, and with a certificate only when that certificate
//! is a token-signing certificate for the signer's key and names the
//! attenuator. A hop it refuses is not attenuable offline, and goes to the
//! Token Service as every hop does without this module.
//!
//! # What is the caller's
//!
//! The revocation view ([`RevocationView`]), the Registry's allowed
//! attenuators ([`AllowedAttenuators`]) and grants ([`AudienceGrants`]), the
//! certificates of the attenuator keys ([`AttenuatorKeys::certified`]), the
//! seen-set ([`SeenBlocks`]), the tree's ceiling, the root's lineage record
//! when the root carries an actor chain, the call slice reserved for the
//! root ([`AttenuationContext::root_calls`]), and for each request the
//! receiver's audience and proof-of-possession check ([`Presentation`]).
//! This module reads no clock, file or network.
//!
//! # The call slice bounds a chain, not its fan-out
//!
//! Every block's `calls_left` is below its parent's, so one chain of blocks
//! spends at most the root's slice. Two blocks with one parent each carry a
//! slice below the parent's, and nothing here counts them against each other:
//! an attenuator can sign as many siblings as it forwards calls, within the
//! parent's lifetime of at most sixty seconds, and each one names it. Each
//! block is accepted once per seen-set.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::freshness::FreshnessPolicy;
use tatarus_core::limits::delegation::{CALLS_PER_TREE, HOPS_CEILING, TOKEN_MAX_TTL};
use tatarus_core::{
    Jti, KeyCustody, KeyId, Reason, Refusal, ResourceUri, Sha256Digest, SpiffeId, Stage, Subject,
    Txn, UnixMillis,
};
use tatarus_crypto::jws::{JwsError, sign_compact, split_compact, verify_compact_pinned};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, Signer, frame_fields, sha256};
use tatarus_trust::{CertifiedKey, WorkingKeyClass};

use crate::exchange::{MIN_REQUESTED_LIFETIME, too_short};
use crate::signed::{ALG, HeaderIn, Window, compact_len, header_json};
use crate::wire::{ConfirmationIn, ConfirmationOut, confirmation, parsed, seconds};
use crate::{
    ActorChain, ClaimsError, Confirmation, DelegationClaims, IssuerKeys, Lineage, MAX_TOKEN_LEN,
    PinError, Scope, TokenError, TreeCeiling, VerifiedToken, verify,
};

/// The `typ` header of every attenuation block.
pub const BLOCK_TYPE: &str = "att+jwt";

/// What joins the root token and its blocks on the wire.
pub const BLOCK_SEPARATOR: char = '~';

/// The most blocks one attenuated token carries. Every block spends one hop
/// and no token starts with more than [`HOPS_CEILING`], so no valid chain
/// could carry more.
pub const MAX_BLOCKS: usize = 3;

/// The longest attenuated token [`verify_attenuated`] reads, in bytes,
/// checked before anything is decoded: the root and every block at
/// [`MAX_TOKEN_LEN`] each, less the separators. [`attenuate`] refuses a block
/// that would make the token longer.
pub const MAX_ATTENUATED_LEN: usize = 32 * 1024;

/// How many attenuator keys one [`AttenuatorKeys`] may pin: a gateway's
/// current key and the one it replaced, for each gateway of a fleet.
pub const MAX_ATTENUATOR_KEYS: usize = 1024;

/// The `schema` member of an [`AttenuationRecord`]'s canonical JSON.
pub const ATTENUATION_RECORD_SCHEMA: &str = "tatarusgate/attenuation-record/v1";

/// The domain of a parent digest, so that it is not the digest of anything
/// else this workspace hashes.
const PARENT_DIGEST_DOMAIN: &[u8] = b"tatarusgate/token/attenuation-parent/v1";

/// The limits a block's payload is parsed under: one object of twelve
/// members, one of them an object of one.
const BLOCK_LIMITS: Limits = Limits::new(MAX_TOKEN_LEN, 4, 64);

/// Why an attenuated token was refused.
///
/// The variant is for the verifier's log. A caller is told only
/// [`AttenuationError::reason`], through [`AttenuationError::refusal`]: the
/// token was refused, revoked, or could not be checked for want of a
/// dependency, and not which rule refused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttenuationError {
    /// The token is longer than [`MAX_ATTENUATED_LEN`] or has an empty
    /// segment.
    #[error("the attenuated token is not well formed")]
    Malformed,
    /// The token carries more than [`MAX_BLOCKS`] blocks.
    #[error("the attenuated token carries too many blocks")]
    TooManyBlocks,
    /// The root token did not verify under the issuer's keys, or was signed
    /// by a key pinned as an attenuator's.
    #[error("the root token was refused: {0}")]
    Root(TokenError),
    /// The call slice the verifier was given for the root is above
    /// [`CALLS_PER_TREE`]. The verifier's configuration is at fault.
    #[error("the root's call slice is above the tree's bound")]
    RootCallsOutOfBounds,
    /// The revocation view names the tree or its user.
    #[error("the tree is revoked")]
    Revoked,
    /// The lineage record given for the root is not the root's, or none was
    /// given for a root that carries an actor chain.
    #[error("the lineage record is not the root token's")]
    LineageMismatch,
    /// The ceiling the verifier was given is not the one the root names: its
    /// digest differs, or the root names none.
    #[error("the ceiling is not the root token's")]
    CeilingMismatch,
    /// The token carries a block and its root names no ceiling: a tree the
    /// Token Service did not bound for offline hops cannot be attenuated.
    #[error("the root token cannot be attenuated")]
    NotAttenuable,
    /// The token carries a block and the verifier was given no ceiling for a
    /// root that names one. The verifier's configuration is at fault.
    #[error("no ceiling was given for the root token")]
    CeilingUnknown,
    /// A block is longer than [`MAX_TOKEN_LEN`] or not canonical compact JWS.
    #[error("a block is not a well-formed compact JWS")]
    BlockMalformed,
    /// A block's header is not exactly `alg` `ES256`, its `kid` and `typ`
    /// `att+jwt`, each once.
    #[error("a block header is not an attenuation block's")]
    BlockHeader,
    /// A block's `kid` names no key pinned for an attenuator, or names a key
    /// that is also pinned for the issuer.
    #[error("a block names a key that is not a pinned attenuator key")]
    UnknownAttenuatorKey,
    /// A block's signature does not verify under its pinned key.
    #[error("a block signature does not verify")]
    BlockSignature,
    /// A block's payload is not the canonical claims of a block.
    #[error("a block's claims are invalid: {0}")]
    BlockClaims(ClaimsError),
    /// A block's `att` is not the identity its key is pinned for.
    #[error("a block names another attenuator than its key's")]
    AttenuatorMismatch,
    /// A block does not lie inside the certificate of the key that signed
    /// it. [`attenuate`] never writes one.
    #[error("a block is outside its key's certificate")]
    KeyNotInForce,
    /// The revocation view names a block's attenuator or its key.
    #[error("an attenuator is revoked")]
    AttenuatorRevoked,
    /// A block's attenuator is not allowed to attenuate for the previous
    /// audience.
    #[error("an attenuator is not allowed for the previous audience")]
    AttenuatorNotAllowed,
    /// A block's audience is not one the tree's ceiling names.
    #[error("a block's audience is outside the tree")]
    AudienceOutsideTree,
    /// The Registry grants the previous audience nothing at the block's
    /// audience.
    #[error("the previous audience is not granted the block's audience")]
    AudienceNotGranted,
    /// A block's `txn` is not the root's.
    #[error("a block is not of the root's tree")]
    WrongTree,
    /// A block's `parent_jti` is not its parent's `jti`: a block taken from
    /// another chain, or blocks out of order.
    #[error("a block names another parent")]
    ParentMismatch,
    /// A block's `parent_digest` is not the digest of its parent's signed
    /// bytes.
    #[error("a block's parent digest does not match its parent")]
    ParentDigestMismatch,
    /// A block's `jti` is the root's or an earlier block's.
    #[error("a block reuses a jti of its chain")]
    JtiReused,
    /// A block names a scope that is not within the tree's ceiling at its
    /// audience, the Registry's grant of the previous audience there, or what
    /// the lineage held there.
    #[error("a block widens the scope")]
    ScopeWidened,
    /// A block's `hops_left` is not exactly one below its parent's. A parent
    /// with no hop left cannot be attenuated.
    #[error("a block does not spend exactly one hop")]
    HopsNotDecreased,
    /// A block's `calls_left` is not below its parent's. A parent with no
    /// call left cannot be attenuated.
    #[error("a block does not shrink the call slice")]
    CallsNotDecreased,
    /// A block expires after its parent.
    #[error("a block outlives its parent")]
    ExpiryExtended,
    /// A block was issued before its parent, or expires no later than it was
    /// issued.
    #[error("a block's lifetime is outside its parent's")]
    LifetimeOutOfBounds,
    /// The effective actor chain would be longer than any token may carry.
    #[error("the effective actor chain is too deep")]
    ChainTooDeep,
    /// A block's `iat` is later than the verifier's clock allows.
    #[error("a block is not valid yet")]
    NotYetValid,
    /// The last block has expired.
    #[error("the attenuated token has expired")]
    Expired,
    /// The token was presented to another audience than the one it leaves
    /// its holder.
    #[error("the token is for another audience")]
    WrongAudience,
    /// The presenter did not prove the key the token binds.
    #[error("the presenter did not prove the token's key")]
    PossessionNotProven,
    /// The proof-of-possession check could not answer.
    #[error("the proof-of-possession check could not answer")]
    PossessionUnavailable,
    /// The seen-set has seen the last block before.
    #[error("the last block was presented before")]
    Replayed,
    /// The revocation view could not answer.
    #[error("the revocation view could not answer")]
    RevocationUnavailable,
    /// The seen-set could not answer.
    #[error("the seen-set could not answer")]
    SeenUnavailable,
}

impl AttenuationError {
    /// The reason a caller is given, from the platform's fixed list.
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::Revoked | Self::AttenuatorRevoked => Reason::Revoked,
            Self::RevocationUnavailable | Self::SeenUnavailable | Self::PossessionUnavailable => {
                Reason::DependencyUnavailable
            }
            Self::RootCallsOutOfBounds | Self::CeilingUnknown => Reason::PolicyError,
            Self::Malformed
            | Self::TooManyBlocks
            | Self::Root(_)
            | Self::LineageMismatch
            | Self::CeilingMismatch
            | Self::NotAttenuable
            | Self::BlockMalformed
            | Self::BlockHeader
            | Self::UnknownAttenuatorKey
            | Self::BlockSignature
            | Self::BlockClaims(_)
            | Self::AttenuatorMismatch
            | Self::KeyNotInForce
            | Self::AttenuatorNotAllowed
            | Self::AudienceOutsideTree
            | Self::AudienceNotGranted
            | Self::WrongTree
            | Self::ParentMismatch
            | Self::ParentDigestMismatch
            | Self::JtiReused
            | Self::ScopeWidened
            | Self::HopsNotDecreased
            | Self::CallsNotDecreased
            | Self::ExpiryExtended
            | Self::LifetimeOutOfBounds
            | Self::ChainTooDeep
            | Self::NotYetValid
            | Self::Expired
            | Self::WrongAudience
            | Self::PossessionNotProven
            | Self::Replayed => Reason::InvalidToken,
        }
    }

    /// Whether the failure is of a dependency rather than of the token: the
    /// revocation view, the proof-of-possession check or the seen-set could
    /// not answer. The call may be tried again; anything else is final for
    /// this token.
    #[must_use]
    pub const fn is_dependency_failure(self) -> bool {
        matches!(
            self,
            Self::RevocationUnavailable | Self::PossessionUnavailable | Self::SeenUnavailable
        )
    }

    /// The refusal an enforcement point returns at `stage`.
    #[must_use]
    pub fn refusal(self, stage: Stage) -> Refusal {
        Refusal::new(self.reason(), stage)
    }
}

/// Why a gateway could not attenuate a token.
///
/// Every variant but the dependency failures means the hop is not attenuable
/// offline. The gateway may send it to the Token Service as it would any
/// other hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttenuateError {
    /// The parent already carries [`MAX_BLOCKS`] blocks.
    #[error("the parent carries the most blocks a token may")]
    TooManyBlocks,
    /// The signer's key is not an ES256 key.
    #[error("the attenuator's key is not an ES256 key")]
    WrongAlgorithm,
    /// The signer's key identifier is not the RFC 7638 thumbprint of its own
    /// key, so no verifier would find the key under it.
    #[error("the attenuator's key id is not its key's thumbprint")]
    KeyId,
    /// The certificate given with the signer is not a token-signing
    /// certificate, names another identity than the attenuator, or is for
    /// another key.
    #[error("the certificate is not the attenuator's")]
    Certificate,
    /// The parent's root names no ceiling: the Token Service did not bound
    /// the tree for offline hops.
    #[error("the parent cannot be attenuated")]
    NotAttenuable,
    /// The parent was verified without the ceiling its root names, so there
    /// is nothing to bound the block by.
    #[error("the parent was verified without its ceiling")]
    CeilingUnknown,
    /// The audience asked for is not one the tree's ceiling names.
    #[error("the audience is outside the tree")]
    AudienceOutsideTree,
    /// The Registry grants the parent's audience nothing at the audience
    /// asked for.
    #[error("the parent's audience is not granted the audience")]
    AudienceNotGranted,
    /// The parent has no hop left.
    #[error("the parent has no hop left")]
    HopBudgetExhausted,
    /// The parent has no call left in its slice.
    #[error("the parent has no call left")]
    CallBudgetExhausted,
    /// The call slice asked for is not below the parent's.
    #[error("the call slice does not shrink")]
    CallsNotDecreased,
    /// The scope asked for is wider than the tree's ceiling at the audience,
    /// the Registry's grant of the parent's audience there, or what the
    /// lineage held there.
    #[error("the scope is wider than the tree allows")]
    ScopeWidened,
    /// The effective actor chain would be longer than any token may carry.
    #[error("the actor chain is too deep")]
    ChainTooDeep,
    /// The lifetime asked for is under two seconds.
    #[error("malformed lifetime")]
    MalformedLifetime,
    /// The parent has less than a second left.
    #[error("the parent has expired")]
    ParentExpired,
    /// The signer's certificate does not cover the block. The gateway has no
    /// key to sign with until its next one is certified.
    #[error("the attenuator's certificate does not cover the block")]
    KeyNotInForce,
    /// The `jti` asked for is the root's or a block's of the parent's chain.
    #[error("the jti is already in the chain")]
    JtiReused,
    /// The block would be longer than [`MAX_TOKEN_LEN`], or the token longer
    /// than [`MAX_ATTENUATED_LEN`].
    #[error("the block or the token would be too long")]
    TooLong,
    /// The claims could not be written.
    #[error("the block could not be encoded")]
    Encoding,
    /// The signer failed: a key manager or a module did not answer or
    /// refused.
    #[error("the attenuator's signer failed")]
    Signer,
}

impl AttenuateError {
    /// The reason a caller is given, from the platform's fixed list.
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::TooManyBlocks
            | Self::ChainTooDeep
            | Self::TooLong
            | Self::NotAttenuable
            | Self::AudienceNotGranted => Reason::PolicyDenied,
            Self::WrongAlgorithm
            | Self::KeyId
            | Self::Certificate
            | Self::JtiReused
            | Self::CeilingUnknown
            | Self::Encoding => Reason::PolicyError,
            Self::AudienceOutsideTree => Reason::InvalidTarget,
            Self::HopBudgetExhausted => Reason::HopBudgetExhausted,
            Self::CallBudgetExhausted => Reason::CallBudgetExhausted,
            Self::CallsNotDecreased | Self::MalformedLifetime => Reason::MalformedRequest,
            Self::ScopeWidened => Reason::InsufficientScope,
            Self::ParentExpired => Reason::InvalidToken,
            Self::KeyNotInForce | Self::Signer => Reason::DependencyUnavailable,
        }
    }

    /// Whether the failure is of a dependency rather than of the hop: the
    /// signer failed, or the key's certificate does not cover the block.
    #[must_use]
    pub const fn is_dependency_failure(self) -> bool {
        matches!(self, Self::Signer | Self::KeyNotInForce)
    }

    /// The refusal an enforcement point returns at `stage`.
    #[must_use]
    pub fn refusal(self, stage: Stage) -> Refusal {
        Refusal::new(self.reason(), stage)
    }
}

/// An attenuated token as it travels: the root token, then its blocks in
/// order.
///
/// A token is a credential. `Debug` prints lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct AttenuatedToken {
    root: String,
    blocks: Vec<String>,
}

impl AttenuatedToken {
    /// Splits the wire form into the root and its blocks. Nothing is decoded
    /// or authenticated here.
    ///
    /// # Errors
    /// [`AttenuationError::Malformed`] for a token longer than
    /// [`MAX_ATTENUATED_LEN`] or with an empty segment, and
    /// [`AttenuationError::TooManyBlocks`] for more than [`MAX_BLOCKS`]
    /// blocks.
    pub fn parse(wire: &str) -> Result<Self, AttenuationError> {
        if wire.len() > MAX_ATTENUATED_LEN {
            return Err(AttenuationError::Malformed);
        }
        let mut segments = wire.split(BLOCK_SEPARATOR);
        let root = segments
            .next()
            .filter(|root| !root.is_empty())
            .ok_or(AttenuationError::Malformed)?;
        let mut blocks = Vec::new();
        for block in segments {
            if blocks.len() >= MAX_BLOCKS {
                return Err(AttenuationError::TooManyBlocks);
            }
            if block.is_empty() {
                return Err(AttenuationError::Malformed);
            }
            blocks.push(block.to_owned());
        }
        Ok(Self {
            root: root.to_owned(),
            blocks,
        })
    }

    /// The wire form: the root, then each block, joined by
    /// [`BLOCK_SEPARATOR`].
    #[must_use]
    pub fn to_wire(&self) -> String {
        let mut wire = String::with_capacity(self.wire_len());
        wire.push_str(&self.root);
        for block in &self.blocks {
            wire.push(BLOCK_SEPARATOR);
            wire.push_str(block);
        }
        wire
    }

    /// The root token's compact JWS.
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Each block's compact JWS, in order.
    #[must_use]
    pub fn blocks(&self) -> &[String] {
        &self.blocks
    }

    /// The length of the wire form in bytes.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.blocks.iter().fold(self.root.len(), |len, block| {
            len.saturating_add(BLOCK_SEPARATOR.len_utf8())
                .saturating_add(block.len())
        })
    }
}

impl fmt::Debug for AttenuatedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttenuatedToken")
            .field("root_len", &self.root.len())
            .field(
                "block_lens",
                &self.blocks.iter().map(String::len).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// The claims of one attenuation block.
///
/// The fields are public because claims are data: a value of this type
/// carries no trust of its own. Trust comes from the signature over them,
/// which [`attenuate`] makes and [`verify_attenuated`] checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockClaims {
    /// `att`: the SPIFFE ID of the gateway that attenuated, the identity its
    /// key is pinned for.
    pub att: SpiffeId,
    /// `aud`: exactly one audience, as its canonical resource URI. On the
    /// wire a JSON string, never an array.
    pub aud: ResourceUri,
    /// `scope`: what the callee may do at `aud`. Every name was the
    /// parent's.
    pub scope: Scope,
    /// `hops_left`: exactly one below the parent's.
    pub hops_left: u8,
    /// `calls_left`: the call slice the holder may still spend, below the
    /// parent's.
    pub calls_left: u32,
    /// `iat`, in whole seconds since the Unix epoch. No earlier than the
    /// parent's.
    pub iat: i64,
    /// `exp`, in whole seconds since the Unix epoch. After `iat` and no later
    /// than the parent's.
    pub exp: i64,
    /// `jti`: the block's own identifier, fresh and random.
    pub jti: Jti,
    /// `txn`: the root delegation ID, copied from the root.
    pub txn: Txn,
    /// `parent_jti`: the `jti` of the root, for the first block, or of the
    /// block before.
    pub parent_jti: Jti,
    /// `parent_digest`: SHA-256 over a domain string and the parent's signed
    /// bytes (`header.payload`, as they are on the wire), in lowercase hex.
    /// The signature is left out, since an ES256 signature has two valid
    /// forms, so a block chains to its parent's claims and not to one
    /// spelling of its signature.
    pub parent_digest: Sha256Digest,
    /// `cnf`: the key the callee must prove, `x5t#S256` or `jkt`.
    pub cnf: Confirmation,
}

impl BlockClaims {
    /// The claims as RFC 8785 canonical JSON: members in code-point order,
    /// no whitespace.
    ///
    /// # Errors
    /// [`ClaimsError::Shape`] if the canonical writer fails. It cannot for
    /// these values, which hold only strings and integers within 2^53, but
    /// the error is passed on rather than assumed away.
    pub fn to_json(&self) -> Result<Vec<u8>, ClaimsError> {
        let payload = BlockOut {
            att: self.att.as_str(),
            aud: self.aud.as_str(),
            calls_left: self.calls_left,
            cnf: ConfirmationOut::from(self.cnf),
            exp: self.exp,
            hops_left: self.hops_left,
            iat: self.iat,
            jti: self.jti.as_str(),
            parent_digest: self.parent_digest.to_hex(),
            parent_jti: self.parent_jti.as_str(),
            scope: self.scope.to_claim(),
            txn: self.txn.as_str(),
        };
        canonical_bytes_of(&payload).map_err(|_| ClaimsError::Shape)
    }

    /// Parses a block's payload, refusing anything that is not exactly the
    /// canonical claims of a block.
    ///
    /// The JSON is read by `tatarus_canon`, which refuses a member twice; a
    /// member the block does not have, a `null` and a value of the wrong JSON
    /// type are refused here. Each value must then pass the parser the
    /// platform uses for it, and the payload must be the bytes
    /// [`BlockClaims::to_json`] writes for the claims it carries.
    ///
    /// # Errors
    /// [`ClaimsError::Shape`] for a payload that is not one canonical JSON
    /// object of the block's members, [`ClaimsError::Missing`] for an absent
    /// claim and [`ClaimsError::Malformed`] for a value of the wrong form.
    pub fn from_json(payload: &[u8]) -> Result<Self, ClaimsError> {
        let wire: BlockIn = parse_as(payload, &BLOCK_LIMITS).map_err(|_| ClaimsError::Shape)?;
        let claims = Self {
            att: parsed("att", wire.att, SpiffeId::parse)?,
            aud: parsed("aud", wire.aud, ResourceUri::parse)?,
            scope: parsed("scope", wire.scope, Scope::parse)?,
            hops_left: wire.hops_left.ok_or(ClaimsError::Missing("hops_left"))?,
            calls_left: wire.calls_left.ok_or(ClaimsError::Missing("calls_left"))?,
            iat: seconds("iat", wire.iat)?,
            exp: seconds("exp", wire.exp)?,
            jti: parsed("jti", wire.jti, Jti::parse)?,
            txn: parsed("txn", wire.txn, Txn::parse)?,
            parent_jti: parsed("parent_jti", wire.parent_jti, Jti::parse)?,
            parent_digest: parsed("parent_digest", wire.parent_digest, Sha256Digest::from_hex)?,
            cnf: confirmation(wire.cnf.ok_or(ClaimsError::Missing("cnf"))?)?,
        };
        // One spelling: what was signed is what would be written for these
        // claims, so two verifiers never read one block two ways.
        if claims.to_json()? != payload {
            return Err(ClaimsError::Shape);
        }
        Ok(claims)
    }
}

/// The payload as it is written. The canonical writer orders the members.
#[derive(Serialize)]
struct BlockOut<'a> {
    att: &'a str,
    aud: &'a str,
    calls_left: u32,
    cnf: ConfirmationOut,
    exp: i64,
    hops_left: u8,
    iat: i64,
    jti: &'a str,
    parent_digest: String,
    parent_jti: &'a str,
    scope: String,
    txn: &'a str,
}

/// The payload as it is read. Every member is optional here so that a
/// missing claim can be named; serde refuses unknown members and `null`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockIn {
    #[serde(default, deserialize_with = "crate::wire::present")]
    att: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    aud: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    calls_left: Option<u32>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    cnf: Option<ConfirmationIn>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    exp: Option<i64>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    hops_left: Option<u8>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    iat: Option<i64>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    jti: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    parent_digest: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    parent_jti: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    scope: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    txn: Option<String>,
}

/// The keys a verifier trusts to sign attenuation blocks, each pinned under
/// its RFC 7638 thumbprint with the identity it signs for.
///
/// A deployment pins the gateways' keys by their certificates
/// ([`AttenuatorKeys::certified`]). Keys that nothing certifies are pinned
/// with the identity given for them ([`AttenuatorKeys::uncertified`]), and
/// the blocks they verify carry evaluation custody.
#[derive(Clone)]
pub struct AttenuatorKeys {
    keys: BTreeMap<KeyId, PinnedAttenuator>,
}

/// One pinned attenuator key, the identity it signs for and what vouches for
/// it.
#[derive(Clone)]
struct PinnedAttenuator {
    key: PublicKey,
    attenuator: SpiffeId,
    window: Option<Window>,
    custody: KeyCustody,
}

impl AttenuatorKeys {
    /// Pins the gateways' working keys, each under its thumbprint, for the
    /// identity its certificate names.
    ///
    /// `keys` are certificates the caller has verified against its pinned
    /// roots with [`tatarus_trust::verify_key_certificate`] for
    /// [`WorkingKeyClass::TokenSigning`]: the issuer root, through the Token
    /// Service, certifies a gateway's key to the gateway's SPIFFE ID, which
    /// is how the Token Service delegates the right to attenuate. A
    /// certificate for `token_service` itself is refused, as
    /// [`IssuerKeys::certified`] refuses every other subject, so a key that
    /// may sign root tokens never signs a block and the reverse.
    ///
    /// # Errors
    /// [`PinError`] for no key, more than [`MAX_ATTENUATOR_KEYS`], a
    /// certificate of another class, a certificate for the Token Service, a
    /// key that is not ES256, or one key twice.
    pub fn certified(
        token_service: &SpiffeId,
        keys: impl IntoIterator<Item = CertifiedKey>,
    ) -> Result<Self, PinError> {
        let mut pinned = BTreeMap::new();
        for certified in keys {
            if pinned.len() >= MAX_ATTENUATOR_KEYS {
                return Err(PinError::TooMany);
            }
            if certified.class() != WorkingKeyClass::TokenSigning {
                return Err(PinError::WrongClass);
            }
            if certified.subject() == token_service {
                return Err(PinError::WrongSubject);
            }
            if certified.public_key().algorithm() != SignatureAlgorithm::Es256 {
                return Err(PinError::WrongAlgorithm);
            }
            let entry = PinnedAttenuator {
                key: certified.public_key().clone(),
                attenuator: certified.subject().clone(),
                window: Some(Window::of(&certified)),
                custody: certified.custody(),
            };
            if pinned.insert(certified.key_id(), entry).is_some() {
                return Err(PinError::DuplicateKey);
            }
        }
        if pinned.is_empty() {
            return Err(PinError::Empty);
        }
        Ok(Self { keys: pinned })
    }

    /// Pins `keys` with no certificate, each for the attenuator given with
    /// it and under its thumbprint.
    ///
    /// Nothing vouches for these keys. This is for the conformance corpus, a
    /// developer machine and tests. A block verified under one of them has
    /// no certificate to lie inside, and the chain carries
    /// [`KeyCustody::Evaluation`], on which the platform refuses high-impact
    /// routes.
    ///
    /// # Errors
    /// [`PinError`] for no key, more than [`MAX_ATTENUATOR_KEYS`], a key that
    /// is not ES256, or one key twice.
    pub fn uncertified(
        keys: impl IntoIterator<Item = (SpiffeId, PublicKey)>,
    ) -> Result<Self, PinError> {
        let mut pinned = BTreeMap::new();
        for (attenuator, key) in keys {
            if pinned.len() >= MAX_ATTENUATOR_KEYS {
                return Err(PinError::TooMany);
            }
            if key.algorithm() != SignatureAlgorithm::Es256 {
                return Err(PinError::WrongAlgorithm);
            }
            let key_id = key.key_id();
            let entry = PinnedAttenuator {
                key,
                attenuator,
                window: None,
                custody: KeyCustody::Evaluation,
            };
            if pinned.insert(key_id, entry).is_some() {
                return Err(PinError::DuplicateKey);
            }
        }
        if pinned.is_empty() {
            return Err(PinError::Empty);
        }
        Ok(Self { keys: pinned })
    }

    /// Whether a key is pinned under `key_id`, its thumbprint.
    #[must_use]
    pub fn contains(&self, key_id: &KeyId) -> bool {
        self.keys.contains_key(key_id)
    }

    /// The identity the key pinned under `key_id` signs for.
    #[must_use]
    pub fn attenuator(&self, key_id: &KeyId) -> Option<&SpiffeId> {
        self.keys.get(key_id).map(|pinned| &pinned.attenuator)
    }
}

impl fmt::Debug for AttenuatorKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttenuatorKeys")
            .field("key_ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Which gateways may attenuate a token for which audience: the Registry's
/// record, as the verifier holds it.
///
/// A block's attenuator must be allowed for the audience of the block's
/// parent. The gateway that fronts an audience speaks for it, which is the
/// offline form of exchange rule 2: only the audience exchanges. An audience
/// with no entry allows no attenuator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedAttenuators {
    by_audience: BTreeMap<ResourceUri, BTreeSet<SpiffeId>>,
}

impl AllowedAttenuators {
    /// The set of (audience, attenuator) pairs given.
    #[must_use]
    pub fn new(pairs: impl IntoIterator<Item = (ResourceUri, SpiffeId)>) -> Self {
        let mut allowed = Self::default();
        for (audience, attenuator) in pairs {
            allowed.allow(audience, attenuator);
        }
        allowed
    }

    /// Allows `attenuator` to attenuate tokens whose audience is `audience`.
    pub fn allow(&mut self, audience: ResourceUri, attenuator: SpiffeId) {
        self.by_audience
            .entry(audience)
            .or_default()
            .insert(attenuator);
    }

    /// Whether `attenuator` may attenuate a token for `audience`.
    #[must_use]
    pub fn allows(&self, audience: &ResourceUri, attenuator: &SpiffeId) -> bool {
        self.by_audience
            .get(audience)
            .is_some_and(|attenuators| attenuators.contains(attenuator))
    }
}

/// What the Registry grants each audience at each other: for an agent's
/// audience, the audiences it may call and the most scope at each, as the
/// verifier holds them.
///
/// A block is for a call the agent at its parent's audience makes, so the
/// block's audience must be one that agent is granted, and its scope within
/// the grant. That is the offline form of the policy maximum
/// [`crate::exchange()`] holds a child to (`ExchangeContext::policy_max`).
/// An audience with no entry is granted nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudienceGrants {
    by_caller: BTreeMap<ResourceUri, BTreeMap<ResourceUri, Scope>>,
}

impl AudienceGrants {
    /// The set of (caller, target, scope) grants given, a later grant for one
    /// pair in place of an earlier one.
    #[must_use]
    pub fn new(grants: impl IntoIterator<Item = (ResourceUri, ResourceUri, Scope)>) -> Self {
        let mut table = Self::default();
        for (caller, target, scope) in grants {
            table.grant(caller, target, scope);
        }
        table
    }

    /// Grants the agent at `caller` `scope` at `target`, in place of any
    /// earlier grant for that pair.
    pub fn grant(&mut self, caller: ResourceUri, target: ResourceUri, scope: Scope) {
        self.by_caller
            .entry(caller)
            .or_default()
            .insert(target, scope);
    }

    /// The most scope the agent at `caller` may hold at `target`, or `None`
    /// when it is granted nothing there.
    #[must_use]
    pub fn granted(&self, caller: &ResourceUri, target: &ResourceUri) -> Option<&Scope> {
        self.by_caller
            .get(caller)
            .and_then(|targets| targets.get(target))
    }

    /// Every grant of the agent at `caller`, by target.
    fn of(&self, caller: &ResourceUri) -> BTreeMap<ResourceUri, Scope> {
        self.by_caller.get(caller).cloned().unwrap_or_default()
    }
}

/// What the verifier's copy of the revocation list says about one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Listing {
    /// The list is current and does not name it.
    Clear,
    /// The list names it.
    Listed,
    /// The list cannot be read, or is not current enough to decide. Refused
    /// as a dependency failure.
    Unknown,
}

/// The verifier's signed copy of the revocation list (ADR 0011).
///
/// [`verify_attenuated`] never fetches: it asks this view, and refuses on
/// [`Listing::Listed`] and [`Listing::Unknown`] alike.
pub trait RevocationView {
    /// Whether the list names the tree `txn`, or its user `sub`.
    fn tree(&self, txn: &Txn, sub: &Subject) -> Listing;

    /// Whether the list names the gateway `attenuator`, or the key it signed
    /// with by its thumbprint `key_id`.
    fn attenuator(&self, attenuator: &SpiffeId, key_id: &KeyId) -> Listing;
}

/// Whether a block was seen before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Seen {
    /// The block was not on record and now is, until its `exp`.
    First,
    /// The block is on record: this presentation is a replay.
    Again,
}

/// The seen-set could not answer: it is unreachable, or full of blocks that
/// have not expired. [`verify_attenuated`] refuses the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the seen-set could not answer")]
pub struct SeenUnavailable;

/// The blocks a verifier has accepted, keyed by the root's `jti` and the
/// block's own, each kept until the block's `exp`.
///
/// One block is one forwarded call, as one mint is one call. The record and
/// the question are one operation, so that two concurrent verifications of
/// one block cannot both be told [`Seen::First`]. An implementation shared
/// by several verifiers must make it atomic across them.
pub trait SeenBlocks {
    /// Records the block `block_jti` of the root `root_jti` until `until`,
    /// at `now`, and says whether it was on record already.
    ///
    /// # Errors
    /// [`SeenUnavailable`] when the set cannot answer. Never answer
    /// [`Seen::First`] in its place.
    fn record(
        &self,
        root_jti: &Jti,
        block_jti: &Jti,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<Seen, SeenUnavailable>;
}

/// What the receiver found when it asked whether the presenter holds the key
/// a token binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Possession {
    /// The presenter proved the key, for this request: the mutual-TLS peer's
    /// certificate has the `x5t#S256` thumbprint, or a DPoP proof for this
    /// request verifies under the `jkt` key.
    Proven,
    /// The presenter did not prove it: no proof, a proof of another key, or
    /// one that does not verify.
    NotProven,
    /// The check could not be made, for want of something it depends on.
    /// Refused as a dependency failure.
    Unknown,
}

/// The receiver's proof-of-possession check for the key a token binds.
///
/// [`verify_attenuated`] asks it about the effective `cnf` only after
/// everything else about the token holds, and records the last block in the
/// seen-set only once it answers [`Possession::Proven`]: bytes taken from the
/// wire, presented without the key, are refused without spending the block.
/// A closure from [`Confirmation`] to [`Possession`] is one.
pub trait PossessionCheck {
    /// Whether whoever presented the token proved the key `cnf` names.
    fn possession(&self, cnf: &Confirmation) -> Possession;
}

impl<F: Fn(&Confirmation) -> Possession> PossessionCheck for F {
    fn possession(&self, cnf: &Confirmation) -> Possession {
        self(cnf)
    }
}

/// How a token reached the verifier: whose audience it was presented to, and
/// how its presenter proves the key it binds. Built for each request.
#[derive(Clone, Copy)]
pub struct Presentation<'a> {
    /// The receiver's own canonical resource URI. The token's effective
    /// audience must be it.
    pub audience: &'a ResourceUri,
    /// The receiver's check of the presenter's key.
    pub possession: &'a dyn PossessionCheck,
}

impl fmt::Debug for Presentation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presentation")
            .field("audience", self.audience)
            .finish_non_exhaustive()
    }
}

/// A [`SeenBlocks`] in this process's memory, for a single-process verifier
/// and for tests. A shared store is the service's.
///
/// It holds at most `capacity` blocks. When it is full it drops the blocks
/// that have expired, and when every block it holds is live it refuses to
/// answer rather than forget one.
pub struct MemorySeenBlocks {
    capacity: usize,
    entries: Mutex<BTreeMap<(Jti, Jti), UnixMillis>>,
}

impl MemorySeenBlocks {
    /// An empty set that holds at most `capacity` live blocks.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(BTreeMap::new()),
        }
    }
}

impl SeenBlocks for MemorySeenBlocks {
    fn record(
        &self,
        root_jti: &Jti,
        block_jti: &Jti,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<Seen, SeenUnavailable> {
        let mut entries = self.entries.lock().map_err(|_| SeenUnavailable)?;
        let key = (root_jti.clone(), block_jti.clone());
        if entries.get(&key).is_some_and(|kept| *kept > now) {
            return Ok(Seen::Again);
        }
        if entries.len() >= self.capacity {
            entries.retain(|_, kept| *kept > now);
            if entries.len() >= self.capacity {
                return Err(SeenUnavailable);
            }
        }
        entries.insert(key, until);
        Ok(Seen::First)
    }
}

impl fmt::Debug for MemorySeenBlocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySeenBlocks")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

/// What a verifier was given to check an attenuated token with.
///
/// Every field is a value already read from its source. A source the
/// verifier could not read is an outage, and this function is not called in
/// its place, except for the revocation view and the seen-set, which say so
/// themselves.
#[derive(Clone, Copy)]
pub struct AttenuationContext<'a> {
    /// The keys pinned for the Token Service, which signed the root.
    pub issuer_keys: &'a IssuerKeys,
    /// The keys pinned for the gateways, which sign the blocks.
    pub attenuator_keys: &'a AttenuatorKeys,
    /// Which gateways may attenuate for which audience.
    pub allowed: &'a AllowedAttenuators,
    /// The verifier's copy of the revocation list.
    pub revocation: &'a dyn RevocationView,
    /// The blocks this verifier has accepted.
    pub seen: &'a dyn SeenBlocks,
    /// The lineage record the Token Service stored for the root, or `None`
    /// for a root with no actor chain, whose record is [`Lineage::root`]. A
    /// root that carries an actor chain is refused without one.
    pub root_lineage: Option<&'a Lineage>,
    /// The call slice the root mint reserved for the root's holder: the
    /// slice the first block must shrink. At most [`CALLS_PER_TREE`].
    pub root_calls: u32,
    /// The tree's ceiling, from the Token Service's record of the tree or
    /// the Registry, or `None` when the verifier holds none. When given it
    /// must be the one whose digest the root names as `ceiling`. A token that
    /// carries a block is refused without it.
    pub ceiling: Option<&'a TreeCeiling>,
    /// What the Registry grants each audience at each other.
    pub grants: &'a AudienceGrants,
}

impl fmt::Debug for AttenuationContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttenuationContext")
            .field("issuer_keys", self.issuer_keys)
            .field("attenuator_keys", self.attenuator_keys)
            .field("allowed", self.allowed)
            .field("root_lineage", &self.root_lineage)
            .field("root_calls", &self.root_calls)
            .field("ceiling", &self.ceiling)
            .field("grants", self.grants)
            .finish_non_exhaustive()
    }
}

/// What a chain of blocks leaves its last holder: the last block's audience,
/// scope, hops, calls, lifetime and key binding, with the root's subject and
/// tree and the effective actor chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveClaims {
    /// The root's `sub`, which never changes down the tree.
    pub sub: Subject,
    /// The root's `txn`.
    pub txn: Txn,
    /// The `jti` of the last block, or of the root when there is none.
    pub jti: Jti,
    /// The last block's audience, or the root's.
    pub aud: ResourceUri,
    /// The last block's scope, or the root's. It is what the holder may do
    /// at [`EffectiveClaims::aud`] and nowhere else: a scope belongs to its
    /// audience, so no scope of an earlier token of the chain, which was for
    /// another audience, is compared with it or folded into it (exchange
    /// rule 12). Every block's scope was checked against the tree's ceiling,
    /// the Registry's grant and the lineage at its own audience.
    pub scope: Scope,
    /// The last block's `hops_left`.
    pub hops_left: u8,
    /// The last block's `calls_left`, or the root's slice.
    pub calls_left: u32,
    /// The last block's `iat`.
    pub iat: i64,
    /// The last block's `exp`, the earliest of the chain.
    pub exp: i64,
    /// The key the presenter must prove: the last block's `cnf`.
    pub cnf: Confirmation,
    /// The root's actor chain with each attenuator nested in front, nearest
    /// first. `None` only for a root with no actor chain and no block.
    pub act: Option<ActorChain>,
}

/// One block that passed [`verify_attenuated`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlock {
    claims: BlockClaims,
    key_id: KeyId,
    digest: Sha256Digest,
    custody: KeyCustody,
}

impl VerifiedBlock {
    /// The block's claims.
    #[must_use]
    pub fn claims(&self) -> &BlockClaims {
        &self.claims
    }

    /// The thumbprint of the key the block verified under, computed from the
    /// pinned key.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The digest of the block's signed bytes, which a child block names as
    /// its `parent_digest`.
    #[must_use]
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// The custody of the key's chain of trust.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }
}

/// An attenuated token that passed [`verify_attenuated`].
///
/// A value of this type exists only as the result of [`verify_attenuated`],
/// so code that holds one knows the root and every block are authentic, that
/// every block stayed within the tree and narrowed its parent, that the
/// chain was current, presented to its audience by the holder of its key
/// and new to the verifier's seen-set when it was checked. [`attenuate`]
/// takes the parent only as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttenuated {
    token: AttenuatedToken,
    root: VerifiedToken,
    root_digest: Sha256Digest,
    blocks: Vec<VerifiedBlock>,
    effective: EffectiveClaims,
    lineage: Lineage,
    custody: KeyCustody,
    /// The ceiling the root names, when the verifier was given it.
    ceiling: Option<TreeCeiling>,
    /// The Registry's grants of the effective audience, which a child block
    /// is for a call of.
    grants: BTreeMap<ResourceUri, Scope>,
}

impl VerifiedAttenuated {
    /// The token as it was verified.
    #[must_use]
    pub fn token(&self) -> &AttenuatedToken {
        &self.token
    }

    /// The root token, as [`verify`] accepted it.
    #[must_use]
    pub fn root(&self) -> &VerifiedToken {
        &self.root
    }

    /// Every block, in order.
    #[must_use]
    pub fn blocks(&self) -> &[VerifiedBlock] {
        &self.blocks
    }

    /// What the chain leaves its last holder.
    #[must_use]
    pub fn effective(&self) -> &EffectiveClaims {
        &self.effective
    }

    /// The lineage record of the last token of the chain: the root's, with
    /// each block's scope at its audience.
    #[must_use]
    pub fn lineage(&self) -> &Lineage {
        &self.lineage
    }

    /// The weakest custody of every key in the chain: the root's signing
    /// key's and each attenuator key's. The platform refuses high-impact
    /// routes unless this is [`KeyCustody::Hardware`].
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        self.custody
    }

    /// The tree's ceiling the root names, when the verifier was given it.
    #[must_use]
    pub fn ceiling(&self) -> Option<&TreeCeiling> {
        self.ceiling.as_ref()
    }

    /// One record for each block, in order, as [`attenuate`] returned it to
    /// the gateway that signed the block.
    #[must_use]
    pub fn records(&self) -> Vec<AttenuationRecord> {
        let root_jti = &self.root.claims().jti;
        self.blocks
            .iter()
            .map(|block| {
                AttenuationRecord::of(root_jti, &block.claims, &block.key_id, block.digest)
            })
            .collect()
    }

    /// The digest a child of this chain names as its `parent_digest`.
    fn tip_digest(&self) -> Sha256Digest {
        self.blocks
            .last()
            .map_or(self.root_digest, |block| block.digest)
    }

    /// Whether `jti` is the root's or a block's of this chain.
    fn uses_jti(&self, jti: &Jti) -> bool {
        self.root.claims().jti == *jti || self.blocks.iter().any(|block| block.claims.jti == *jti)
    }
}

/// The evidence of one attenuation: what [`attenuate`] returns with the
/// block, for the receipt of the call the gateway forwards, and what
/// [`VerifiedAttenuated::records`] gives a verifier for each block it
/// accepted. A record names the block by its `jti` and its digest, never by
/// its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttenuationRecord {
    /// The tree.
    pub txn: Txn,
    /// The root token's `jti`.
    pub root_jti: Jti,
    /// The parent's `jti`.
    pub parent_jti: Jti,
    /// The digest of the parent's signed bytes.
    pub parent_digest: Sha256Digest,
    /// The block's `jti`.
    pub block_jti: Jti,
    /// The digest of the block's signed bytes.
    pub block_digest: Sha256Digest,
    /// The gateway that attenuated.
    pub attenuator: SpiffeId,
    /// The thumbprint of the key it signed with.
    pub key_id: KeyId,
    /// The block's audience.
    pub aud: ResourceUri,
    /// The block's scope.
    pub scope: Scope,
    /// The block's `hops_left`.
    pub hops_left: u8,
    /// The block's `calls_left`.
    pub calls_left: u32,
    /// The block's `iat`.
    pub iat: i64,
    /// The block's `exp`.
    pub exp: i64,
}

impl AttenuationRecord {
    fn of(root_jti: &Jti, claims: &BlockClaims, key_id: &KeyId, digest: Sha256Digest) -> Self {
        Self {
            txn: claims.txn.clone(),
            root_jti: root_jti.clone(),
            parent_jti: claims.parent_jti.clone(),
            parent_digest: claims.parent_digest,
            block_jti: claims.jti.clone(),
            block_digest: digest,
            attenuator: claims.att.clone(),
            key_id: key_id.clone(),
            aud: claims.aud.clone(),
            scope: claims.scope.clone(),
            hops_left: claims.hops_left,
            calls_left: claims.calls_left,
            iat: claims.iat,
            exp: claims.exp,
        }
    }

    /// The record as RFC 8785 canonical JSON, with `schema`
    /// [`ATTENUATION_RECORD_SCHEMA`], digests in lowercase hex and times in
    /// whole seconds: the bytes a receipt carries.
    ///
    /// # Errors
    /// [`ClaimsError::Shape`] if the canonical writer fails, which it cannot
    /// for these values.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, ClaimsError> {
        let record = RecordOut {
            schema: ATTENUATION_RECORD_SCHEMA,
            txn: self.txn.as_str(),
            root_jti: self.root_jti.as_str(),
            parent_jti: self.parent_jti.as_str(),
            parent_digest: self.parent_digest.to_hex(),
            block_jti: self.block_jti.as_str(),
            block_digest: self.block_digest.to_hex(),
            attenuator: self.attenuator.as_str(),
            key_id: self.key_id.as_str(),
            aud: self.aud.as_str(),
            scope: self.scope.to_claim(),
            hops_left: self.hops_left,
            calls_left: self.calls_left,
            iat: self.iat,
            exp: self.exp,
        };
        canonical_bytes_of(&record).map_err(|_| ClaimsError::Shape)
    }
}

#[derive(Serialize)]
struct RecordOut<'a> {
    schema: &'static str,
    txn: &'a str,
    root_jti: &'a str,
    parent_jti: &'a str,
    parent_digest: String,
    block_jti: &'a str,
    block_digest: String,
    attenuator: &'a str,
    key_id: &'a str,
    aud: &'a str,
    scope: String,
    hops_left: u8,
    calls_left: u32,
    iat: i64,
    exp: i64,
}

/// The gateway's signing key, as the gateway holds it.
///
/// This crate holds no key material. The block is signed through
/// [`Signer::sign`], which a gateway implements over its key manager or
/// module, and this trait adds who the key signs for and what vouches for
/// it.
pub trait AttenuationSigner: Signer {
    /// The gateway's SPIFFE ID, which every block it signs names as `att`.
    fn attenuator(&self) -> &SpiffeId;

    /// The key's certificate, as the gateway got it from the key manager and
    /// checked it against its pinned roots, or `None` for a key nothing
    /// certifies (tests, the conformance corpus). A key with a certificate
    /// signs only blocks that lie inside it.
    fn certificate(&self) -> Option<&CertifiedKey>;
}

/// What a gateway asks [`attenuate`] for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttenuationRequest {
    /// The callee's canonical resource URI.
    pub audience: ResourceUri,
    /// What the callee may do there. Every name must be the parent's.
    pub scope: Scope,
    /// The key the callee must prove.
    pub cnf: Confirmation,
    /// The call slice the callee may spend, below the parent's.
    pub calls_left: u32,
    /// A fresh, random `jti` for the block.
    pub jti: Jti,
    /// The lifetime asked for: sixty seconds unless shorter, and never past
    /// the parent's expiry.
    pub lifetime: Option<Duration>,
}

/// A block that [`attenuate`] signed: the token with the block appended, and
/// the record of the attenuation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attenuated {
    /// The parent's token with the new block appended.
    pub token: AttenuatedToken,
    /// The evidence of the attenuation, for the receipt of the forwarded
    /// call.
    pub record: AttenuationRecord,
}

/// Appends a block to `parent` for `request`, signed by `signer`, at `now`.
///
/// `parent` is a [`VerifiedAttenuated`], which only [`verify_attenuated`]
/// makes: the chain the gateway is asked to forward, as its own verification
/// accepted it, ceiling and grants included. A chain of no block is a root
/// token, verified with no seen-set entry. Every check is made before the signer is asked to sign.
/// See the module documentation for what is refused.
///
/// # Errors
/// [`AttenuateError`]. [`AttenuateError::Signer`] and
/// [`AttenuateError::KeyNotInForce`] are dependency failures; any other means
/// the hop is not attenuable offline.
pub fn attenuate(
    parent: &VerifiedAttenuated,
    request: &AttenuationRequest,
    signer: &dyn AttenuationSigner,
    now: UnixMillis,
) -> Result<Attenuated, AttenuateError> {
    if parent.blocks.len() >= MAX_BLOCKS {
        return Err(AttenuateError::TooManyBlocks);
    }
    let (key_id, window) = attenuator_key(signer)?;
    let tip = &parent.effective;

    // Narrowing: one hop fewer and a smaller slice.
    let hops_left = tip
        .hops_left
        .checked_sub(1)
        .ok_or(AttenuateError::HopBudgetExhausted)?;
    if tip.calls_left == 0 {
        return Err(AttenuateError::CallBudgetExhausted);
    }
    if request.calls_left >= tip.calls_left {
        return Err(AttenuateError::CallsNotDecreased);
    }
    // The tree: an audience its ceiling names and the parent's audience is
    // granted, and no more scope there than the ceiling, the grant or the
    // lineage holds. The parent's scope is for another audience and is not
    // compared with the block's (exchange rule 12).
    if parent.root.claims().ceiling.is_none() {
        return Err(AttenuateError::NotAttenuable);
    }
    let ceiling = parent
        .ceiling
        .as_ref()
        .ok_or(AttenuateError::CeilingUnknown)?;
    let most = ceiling
        .at(&request.audience)
        .ok_or(AttenuateError::AudienceOutsideTree)?;
    let granted = parent
        .grants
        .get(&request.audience)
        .ok_or(AttenuateError::AudienceNotGranted)?;
    let within_lineage = parent
        .lineage
        .scope_at(&request.audience)
        .is_none_or(|earlier| request.scope.is_within(earlier));
    if !request.scope.is_within(most) || !request.scope.is_within(granted) || !within_lineage {
        return Err(AttenuateError::ScopeWidened);
    }
    if nest(tip.act.as_ref(), signer.attenuator()).is_none() {
        return Err(AttenuateError::ChainTooDeep);
    }
    if parent.uses_jti(&request.jti) {
        return Err(AttenuateError::JtiReused);
    }

    // The lifetime: no longer than asked, than sixty seconds or than the
    // parent, and issued no earlier than the parent.
    let lifetime = request.lifetime.unwrap_or(TOKEN_MAX_TTL);
    if lifetime < MIN_REQUESTED_LIFETIME {
        return Err(AttenuateError::MalformedLifetime);
    }
    let iat = now.as_secs().max(tip.iat);
    let exp = now.plus(lifetime.min(TOKEN_MAX_TTL)).as_secs().min(tip.exp);
    if too_short(exp, now) || exp <= iat {
        return Err(AttenuateError::ParentExpired);
    }

    let claims = BlockClaims {
        att: signer.attenuator().clone(),
        aud: request.audience.clone(),
        scope: request.scope.clone(),
        hops_left,
        calls_left: request.calls_left,
        iat,
        exp,
        jti: request.jti.clone(),
        txn: tip.txn.clone(),
        parent_jti: tip.jti.clone(),
        parent_digest: parent.tip_digest(),
        cnf: request.cnf,
    };
    let header = header_json(key_id.as_str(), BLOCK_TYPE).map_err(|_| AttenuateError::Encoding)?;
    let payload = claims.to_json().map_err(|_| AttenuateError::Encoding)?;
    let block_len = compact_len(header.len(), payload.len())
        .filter(|len| *len <= MAX_TOKEN_LEN)
        .ok_or(AttenuateError::TooLong)?;
    let token_len = parent
        .token
        .wire_len()
        .saturating_add(BLOCK_SEPARATOR.len_utf8())
        .saturating_add(block_len);
    if token_len > MAX_ATTENUATED_LEN {
        return Err(AttenuateError::TooLong);
    }
    // The claims are checked before the key, so a hop no key could sign is
    // refused as not attenuable and never as an outage.
    if window.is_some_and(|window| !window.covers_span(iat, exp)) {
        return Err(AttenuateError::KeyNotInForce);
    }

    let block = sign_compact(&header, &payload, signer).map_err(|error| match error {
        JwsError::Sign(_) => AttenuateError::Signer,
        JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding
        | JwsError::Signature(_)
        | JwsError::Header
        | JwsError::AlgMismatch
        | JwsError::Critical => AttenuateError::Encoding,
    })?;
    let digest = link_digest(&block).ok_or(AttenuateError::Encoding)?;
    let record = AttenuationRecord::of(&parent.root.claims().jti, &claims, &key_id, digest);
    let mut blocks = parent.token.blocks.clone();
    blocks.push(block);
    Ok(Attenuated {
        token: AttenuatedToken {
            root: parent.token.root.clone(),
            blocks,
        },
        record,
    })
}

/// The key id of a signer that may sign blocks, an ES256 key whose `kid` is
/// its own thumbprint, and the window of its certificate if it has one.
fn attenuator_key(
    signer: &dyn AttenuationSigner,
) -> Result<(KeyId, Option<Window>), AttenuateError> {
    if signer.algorithm() != SignatureAlgorithm::Es256 {
        return Err(AttenuateError::WrongAlgorithm);
    }
    let public = signer.public_key();
    let key_id = signer.key_id();
    if key_id != public.key_id() {
        return Err(AttenuateError::KeyId);
    }
    let window = match signer.certificate() {
        None => None,
        Some(certificate) => {
            if certificate.class() != WorkingKeyClass::TokenSigning
                || certificate.subject() != signer.attenuator()
                || *certificate.public_key() != public
            {
                return Err(AttenuateError::Certificate);
            }
            Some(Window::of(certificate))
        }
    };
    Ok((key_id, window))
}

/// Verifies an attenuated token presented as `presentation` describes, at
/// `now`. See the module documentation for every check, in order.
///
/// # Errors
/// [`AttenuationError`]. Only its [`AttenuationError::reason`] may reach the
/// caller.
pub fn verify_attenuated(
    token: &str,
    ctx: &AttenuationContext<'_>,
    presentation: &Presentation<'_>,
    now: UnixMillis,
) -> Result<VerifiedAttenuated, AttenuationError> {
    // 1. The wire form.
    let wire = AttenuatedToken::parse(token)?;

    // 2. The root, as every reader verifies it, signed by an issuer key and
    //    not by a key pinned as an attenuator's.
    let root = verify(&wire.root, ctx.issuer_keys, now).map_err(AttenuationError::Root)?;
    if ctx.attenuator_keys.contains(root.key_id()) {
        return Err(AttenuationError::Root(TokenError::UnknownKey));
    }
    let root_digest =
        link_digest(&wire.root).ok_or(AttenuationError::Root(TokenError::Malformed))?;
    if ctx.root_calls > CALLS_PER_TREE {
        return Err(AttenuationError::RootCallsOutOfBounds);
    }
    let root_claims = root.claims();

    // 3. The tree and its user are not revoked.
    match ctx.revocation.tree(&root_claims.txn, &root_claims.sub) {
        Listing::Clear => {}
        Listing::Listed => return Err(AttenuationError::Revoked),
        Listing::Unknown => return Err(AttenuationError::RevocationUnavailable),
    }

    // 4. The root's lineage record.
    let mut lineage = root_lineage(root_claims, ctx.root_lineage)?;

    // 5. The tree's ceiling: the one the root names, and one is needed for
    //    any block.
    let ceiling = checked_ceiling(root_claims, ctx.ceiling)?;
    if !wire.blocks.is_empty() {
        block_ceiling(root_claims, ceiling)?;
    }

    // 6. Each block, against its parent and the tree.
    let mut parent = Link {
        aud: root_claims.aud.clone(),
        scope: root_claims.scope.clone(),
        hops_left: root_claims.hops_left,
        calls_left: ctx.root_calls,
        iat: root_claims.iat,
        exp: root_claims.exp,
        jti: root_claims.jti.clone(),
        digest: root_digest,
    };
    let mut act = root_claims.act.clone();
    let mut cnf = root_claims.cnf;
    let mut custody = root.custody();
    let mut used = BTreeSet::from([root_claims.jti.clone()]);
    let mut blocks = Vec::with_capacity(wire.blocks.len());
    for segment in &wire.blocks {
        let block = verify_block(segment, ctx)?;
        let claims = &block.claims;
        if claims.txn != root_claims.txn {
            return Err(AttenuationError::WrongTree);
        }
        if claims.parent_jti != parent.jti {
            return Err(AttenuationError::ParentMismatch);
        }
        if claims.parent_digest != parent.digest {
            return Err(AttenuationError::ParentDigestMismatch);
        }
        if !used.insert(claims.jti.clone()) {
            return Err(AttenuationError::JtiReused);
        }
        // Asked only of a block shown to be this parent's child: the
        // gateway that fronts the parent's audience speaks for it.
        if !ctx.allowed.allows(&parent.aud, &claims.att) {
            return Err(AttenuationError::AttenuatorNotAllowed);
        }
        narrows(claims, &parent)?;
        within_tree(
            claims,
            &parent.aud,
            block_ceiling(root_claims, ceiling)?,
            ctx.grants,
            &lineage,
        )?;
        act = Some(nest(act.as_ref(), &claims.att).ok_or(AttenuationError::ChainTooDeep)?);
        if FreshnessPolicy::DEFAULT.is_not_yet_valid(UnixMillis::from_secs(claims.iat), now) {
            return Err(AttenuationError::NotYetValid);
        }

        // The chain so far is sound: carry it to the next block.
        lineage = lineage.child(claims.jti.clone(), claims.aud.clone(), claims.scope.clone());
        cnf = claims.cnf;
        custody = custody.weakest(block.custody);
        parent = Link {
            aud: claims.aud.clone(),
            scope: claims.scope.clone(),
            hops_left: claims.hops_left,
            calls_left: claims.calls_left,
            iat: claims.iat,
            exp: claims.exp,
            jti: claims.jti.clone(),
            digest: block.digest,
        };
        blocks.push(block);
    }

    // 7. The chain is current. The root was checked by `verify`, and every
    //    block expires no later than its parent, so the last decides.
    if FreshnessPolicy::DEFAULT.is_expired(UnixMillis::from_secs(parent.exp), now) {
        return Err(AttenuationError::Expired);
    }

    // 8. It was presented to its audience by the holder of its key. Asked
    //    before the seen-set, so bytes taken off the wire and presented
    //    elsewhere or without the key spend nothing.
    if parent.aud != *presentation.audience {
        return Err(AttenuationError::WrongAudience);
    }
    match presentation.possession.possession(&cnf) {
        Possession::Proven => {}
        Possession::NotProven => return Err(AttenuationError::PossessionNotProven),
        Possession::Unknown => return Err(AttenuationError::PossessionUnavailable),
    }

    // 9. The last block is new to this verifier. Recorded last, so a chain
    //    refused for any other reason leaves no entry.
    if let Some(last) = blocks.last() {
        let until = UnixMillis::from_secs(last.claims.exp);
        match ctx
            .seen
            .record(&root_claims.jti, &last.claims.jti, until, now)
        {
            Ok(Seen::First) => {}
            Ok(Seen::Again) => return Err(AttenuationError::Replayed),
            Err(SeenUnavailable) => return Err(AttenuationError::SeenUnavailable),
        }
    }

    let grants = ctx.grants.of(&parent.aud);
    let effective = EffectiveClaims {
        sub: root_claims.sub.clone(),
        txn: root_claims.txn.clone(),
        jti: parent.jti,
        aud: parent.aud,
        scope: parent.scope,
        hops_left: parent.hops_left,
        calls_left: parent.calls_left,
        iat: parent.iat,
        exp: parent.exp,
        cnf,
        act,
    };
    Ok(VerifiedAttenuated {
        token: wire,
        root,
        root_digest,
        blocks,
        effective,
        lineage,
        custody,
        ceiling: ceiling.cloned(),
        grants,
    })
}

/// What a block is checked against: its parent, the root or the block
/// before.
struct Link {
    aud: ResourceUri,
    scope: Scope,
    hops_left: u8,
    calls_left: u32,
    iat: i64,
    exp: i64,
    jti: Jti,
    digest: Sha256Digest,
}

/// A block's signature, header and claims, who signed it, and whether that
/// gateway or its key is revoked: the checks of step 5 that need no parent.
fn verify_block(
    segment: &str,
    ctx: &AttenuationContext<'_>,
) -> Result<VerifiedBlock, AttenuationError> {
    let parts =
        split_compact(segment, MAX_TOKEN_LEN).map_err(|_| AttenuationError::BlockMalformed)?;
    // The unauthenticated header chooses the key and nothing else.
    let chosen =
        HeaderIn::parse(parts.unverified_header()).map_err(|_| AttenuationError::BlockHeader)?;
    let pinned = ctx
        .attenuator_keys
        .keys
        .get(&chosen.kid)
        .ok_or(AttenuationError::UnknownAttenuatorKey)?;
    let key_id = pinned.key.key_id();
    if ctx.issuer_keys.pins_thumbprint(&key_id) {
        return Err(AttenuationError::UnknownAttenuatorKey);
    }
    let verified = verify_compact_pinned(&parts, &pinned.key).map_err(|error| match error {
        JwsError::Signature(_) | JwsError::Sign(_) => AttenuationError::BlockSignature,
        JwsError::Header | JwsError::AlgMismatch | JwsError::Critical => {
            AttenuationError::BlockHeader
        }
        JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding => AttenuationError::BlockMalformed,
    })?;
    let header = HeaderIn::parse(verified.header()).map_err(|_| AttenuationError::BlockHeader)?;
    if header.alg != ALG || header.typ != BLOCK_TYPE || header.kid != chosen.kid {
        return Err(AttenuationError::BlockHeader);
    }
    let claims =
        BlockClaims::from_json(verified.payload()).map_err(AttenuationError::BlockClaims)?;
    if claims.att != pinned.attenuator {
        return Err(AttenuationError::AttenuatorMismatch);
    }
    if pinned
        .window
        .is_some_and(|window| !window.covers_span(claims.iat, claims.exp))
    {
        return Err(AttenuationError::KeyNotInForce);
    }
    match ctx.revocation.attenuator(&claims.att, &key_id) {
        Listing::Clear => {}
        Listing::Listed => return Err(AttenuationError::AttenuatorRevoked),
        Listing::Unknown => return Err(AttenuationError::RevocationUnavailable),
    }
    let digest = digest_of(parts.signing_input());
    Ok(VerifiedBlock {
        claims,
        key_id,
        digest,
        custody: pinned.custody,
    })
}

/// The narrowing rules of one block against its parent: exactly one hop
/// fewer, a smaller slice, and a lifetime inside the parent's. The parent's
/// scope is for another audience and is not compared with the block's
/// (exchange rule 12): [`within_tree`] bounds the scope.
fn narrows(block: &BlockClaims, parent: &Link) -> Result<(), AttenuationError> {
    if parent.hops_left.checked_sub(1) != Some(block.hops_left) || block.hops_left > HOPS_CEILING {
        return Err(AttenuationError::HopsNotDecreased);
    }
    if block.calls_left >= parent.calls_left {
        return Err(AttenuationError::CallsNotDecreased);
    }
    if block.exp > parent.exp {
        return Err(AttenuationError::ExpiryExtended);
    }
    if block.iat < parent.iat || block.exp <= block.iat {
        return Err(AttenuationError::LifetimeOutOfBounds);
    }
    Ok(())
}

/// The bounds the tree sets a block at its own audience, as
/// [`crate::exchange()`] bounds a child at its target: the audience is one the
/// tree's ceiling names and the Registry grants the parent's audience, and
/// the scope is within the ceiling there, the grant, and what the lineage
/// held there.
fn within_tree(
    block: &BlockClaims,
    parent_aud: &ResourceUri,
    ceiling: &TreeCeiling,
    grants: &AudienceGrants,
    lineage: &Lineage,
) -> Result<(), AttenuationError> {
    let most = ceiling
        .at(&block.aud)
        .ok_or(AttenuationError::AudienceOutsideTree)?;
    let granted = grants
        .granted(parent_aud, &block.aud)
        .ok_or(AttenuationError::AudienceNotGranted)?;
    let within_lineage = lineage
        .scope_at(&block.aud)
        .is_none_or(|earlier| block.scope.is_within(earlier));
    if !block.scope.is_within(most) || !block.scope.is_within(granted) || !within_lineage {
        return Err(AttenuationError::ScopeWidened);
    }
    Ok(())
}

/// The ceiling the verifier was given, when the root names it. A root that
/// names none leaves the verifier's ceiling unused: no block may follow it.
fn checked_ceiling<'c>(
    root: &DelegationClaims,
    supplied: Option<&'c TreeCeiling>,
) -> Result<Option<&'c TreeCeiling>, AttenuationError> {
    match (root.ceiling, supplied) {
        (None, _) | (_, None) => Ok(None),
        (Some(named), Some(ceiling)) if ceiling.digest() == named => Ok(Some(ceiling)),
        (Some(_), Some(_)) => Err(AttenuationError::CeilingMismatch),
    }
}

/// The ceiling a block is bounded by: refused for a root that names none, and
/// for a verifier that holds none.
fn block_ceiling<'c>(
    root: &DelegationClaims,
    ceiling: Option<&'c TreeCeiling>,
) -> Result<&'c TreeCeiling, AttenuationError> {
    if root.ceiling.is_none() {
        return Err(AttenuationError::NotAttenuable);
    }
    ceiling.ok_or(AttenuationError::CeilingUnknown)
}

/// The root's lineage record: the one given, checked as [`crate::exchange()`]
/// checks a parent's, or [`Lineage::root`] for a root with no actor chain.
fn root_lineage(
    root: &DelegationClaims,
    supplied: Option<&Lineage>,
) -> Result<Lineage, AttenuationError> {
    match supplied {
        None => Lineage::root(root).ok_or(AttenuationError::LineageMismatch),
        Some(lineage) => {
            let depth = root.act.as_ref().map_or(0, ActorChain::depth);
            if lineage.jti() != &root.jti
                || lineage.scope_at(&root.aud) != Some(&root.scope)
                || lineage.len() > depth.saturating_add(1)
            {
                return Err(AttenuationError::LineageMismatch);
            }
            Ok(lineage.clone())
        }
    }
}

/// `attenuator` nested in front of `chain`, or a chain of `attenuator` alone
/// for a root with none. `None` past [`MAX_ACTOR_DEPTH`](crate::MAX_ACTOR_DEPTH).
fn nest(chain: Option<&ActorChain>, attenuator: &SpiffeId) -> Option<ActorChain> {
    match chain {
        Some(chain) => chain.nest_under(attenuator.clone()),
        None => Some(ActorChain::new(attenuator.clone())),
    }
}

/// The digest a child names as `parent_digest` for the compact JWS `compact`:
/// over its signed bytes, everything before the last `.`. `None` for a
/// string that has no `.`.
fn link_digest(compact: &str) -> Option<Sha256Digest> {
    compact
        .rsplit_once('.')
        .map(|(signing_input, _)| digest_of(signing_input.as_bytes()))
}

/// SHA-256 over the parent-digest domain and `signing_input`, each framed by
/// its length.
fn digest_of(signing_input: &[u8]) -> Sha256Digest {
    sha256(&frame_fields(&[PARENT_DIGEST_DOMAIN, signing_input]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_block_bound_is_the_hop_ceiling() {
        assert_eq!(MAX_BLOCKS, usize::from(HOPS_CEILING));
        // Every segment at its longest, with the separators, does not fit:
        // the whole-token bound is the one that decides.
        let longest = MAX_TOKEN_LEN.checked_mul(MAX_BLOCKS.checked_add(1).unwrap());
        assert!(longest.unwrap() >= MAX_ATTENUATED_LEN);
    }

    #[test]
    fn the_wire_form_splits_on_the_separator_and_refuses_empty_segments() {
        let token = AttenuatedToken::parse("a.b.c~d.e.f~g.h.i").unwrap();
        assert_eq!(token.root(), "a.b.c");
        assert_eq!(token.blocks(), ["d.e.f".to_owned(), "g.h.i".to_owned()]);
        assert_eq!(token.to_wire(), "a.b.c~d.e.f~g.h.i");
        assert_eq!(token.wire_len(), token.to_wire().len());
        for bad in ["", "~a.b.c", "a.b.c~", "a.b.c~~d.e.f"] {
            assert_eq!(
                AttenuatedToken::parse(bad),
                Err(AttenuationError::Malformed),
                "{bad:?}"
            );
        }
        assert_eq!(
            AttenuatedToken::parse("r~1~2~3~4"),
            Err(AttenuationError::TooManyBlocks)
        );
        let long = "a".repeat(MAX_ATTENUATED_LEN + 1);
        assert_eq!(
            AttenuatedToken::parse(&long),
            Err(AttenuationError::Malformed)
        );
        assert!(!format!("{token:?}").contains("a.b.c"));
    }

    #[test]
    fn a_memory_seen_set_answers_once_and_refuses_when_full_of_live_blocks() {
        let jti =
            |n: u8| Jti::parse(&format!("{n:02x}0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70")).unwrap();
        let now = UnixMillis(1_000_000);
        let later = UnixMillis(2_000_000);
        let seen = MemorySeenBlocks::new(2);
        assert_eq!(seen.record(&jti(0), &jti(1), later, now), Ok(Seen::First));
        assert_eq!(seen.record(&jti(0), &jti(1), later, now), Ok(Seen::Again));
        assert_eq!(seen.record(&jti(0), &jti(2), later, now), Ok(Seen::First));
        // Full of live blocks: it refuses rather than forget one.
        assert_eq!(
            seen.record(&jti(0), &jti(3), later, now),
            Err(SeenUnavailable)
        );
        // Once they have expired they make room.
        assert_eq!(
            seen.record(&jti(0), &jti(3), UnixMillis(3_000_000), later),
            Ok(Seen::First)
        );
        assert_eq!(
            MemorySeenBlocks::new(0).record(&jti(0), &jti(1), later, now),
            Err(SeenUnavailable)
        );
    }

    #[test]
    fn every_refusal_maps_to_a_reason_from_the_fixed_list() {
        assert_eq!(AttenuationError::Revoked.reason(), Reason::Revoked);
        assert_eq!(
            AttenuationError::AttenuatorRevoked.reason(),
            Reason::Revoked
        );
        assert_eq!(
            AttenuationError::SeenUnavailable.reason(),
            Reason::DependencyUnavailable
        );
        assert!(AttenuationError::RevocationUnavailable.is_dependency_failure());
        assert!(!AttenuationError::Replayed.is_dependency_failure());
        assert_eq!(AttenuationError::Replayed.reason(), Reason::InvalidToken);
        assert_eq!(
            AttenuationError::Root(TokenError::Signature).reason(),
            Reason::InvalidToken
        );
        assert_eq!(
            AttenuateError::ScopeWidened.reason(),
            Reason::InsufficientScope
        );
        assert!(AttenuateError::Signer.is_dependency_failure());
        assert!(AttenuateError::KeyNotInForce.is_dependency_failure());
        assert!(!AttenuateError::HopBudgetExhausted.is_dependency_failure());
    }

    #[test]
    fn the_tree_and_presentation_refusals_map_to_reasons_from_the_fixed_list() {
        for invalid in [
            AttenuationError::CeilingMismatch,
            AttenuationError::NotAttenuable,
            AttenuationError::AudienceOutsideTree,
            AttenuationError::AudienceNotGranted,
            AttenuationError::WrongAudience,
            AttenuationError::PossessionNotProven,
        ] {
            assert_eq!(invalid.reason(), Reason::InvalidToken, "{invalid:?}");
            assert!(!invalid.is_dependency_failure(), "{invalid:?}");
        }
        assert_eq!(
            AttenuationError::CeilingUnknown.reason(),
            Reason::PolicyError
        );
        assert!(!AttenuationError::CeilingUnknown.is_dependency_failure());
        assert_eq!(
            AttenuationError::PossessionUnavailable.reason(),
            Reason::DependencyUnavailable
        );
        assert!(AttenuationError::PossessionUnavailable.is_dependency_failure());
        assert_eq!(
            AttenuateError::AudienceOutsideTree.reason(),
            Reason::InvalidTarget
        );
        assert_eq!(
            AttenuateError::AudienceNotGranted.reason(),
            Reason::PolicyDenied
        );
        assert_eq!(AttenuateError::NotAttenuable.reason(), Reason::PolicyDenied);
        assert_eq!(AttenuateError::CeilingUnknown.reason(), Reason::PolicyError);
        for not_a_dependency in [
            AttenuateError::NotAttenuable,
            AttenuateError::CeilingUnknown,
            AttenuateError::AudienceOutsideTree,
            AttenuateError::AudienceNotGranted,
        ] {
            assert!(!not_a_dependency.is_dependency_failure());
        }
    }

    #[test]
    fn audience_grants_answer_per_pair_and_a_later_grant_replaces_an_earlier() {
        let uri = |host: &str| ResourceUri::parse(&format!("https://{host}/mcp")).unwrap();
        let grants = AudienceGrants::new([
            (
                uri("a.example"),
                uri("b.example"),
                Scope::parse("x").unwrap(),
            ),
            (
                uri("a.example"),
                uri("b.example"),
                Scope::parse("y").unwrap(),
            ),
        ]);
        assert_eq!(
            grants.granted(&uri("a.example"), &uri("b.example")),
            Some(&Scope::parse("y").unwrap())
        );
        assert_eq!(grants.granted(&uri("b.example"), &uri("a.example")), None);
        assert_eq!(grants.of(&uri("c.example")), BTreeMap::new());
    }
}
