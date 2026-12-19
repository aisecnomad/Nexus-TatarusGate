//! Gates 1 and 2 for a user's request at the edge of Nexus TatarusGate: an
//! OAuth 2.1 resource server for the endpoints the gateway exposes.
//!
//! A user's client presents an access token from the enterprise identity
//! provider. The edge checks it as an RFC 9068 JWT access token against the
//! authorization servers and keys configuration pins, accepts a DPoP proof
//! (RFC 9449) when the client offers one, holds a session that has used DPoP
//! to DPoP, and refuses with the challenges of RFC 6750, RFC 9449, RFC 9470
//! and RFC 9728. ADR 0025 records the decisions.
//!
//! | Module | Contents |
//! |---|---|
//! | [`EdgeConfig`], [`Route`] | The resource, the issuers and their pinned keys, and each route's `requireDpop` and `maxAuthAge` |
//! | [`verify_access_token`] | Gate 2 for the access token |
//! | [`verify_proof`] | A DPoP proof's checks, short of the replay check |
//! | [`Gate`] | Both gates in their fixed order, with the replay and session stores |
//! | [`Refusal`] | The status, the error code and the `WWW-Authenticate` challenges |
//! | [`metadata_document`] | The RFC 9728 document, made from configuration alone |
//!
//! The crate reads no clock, opens no socket and holds no private key. The
//! HTTP server around it passes the method and the header values, and
//! writes the answer the gate gives.

mod access;
mod config;
mod credentials;
mod dpop;
mod gate;
mod json;
mod metadata;
mod refusal;
mod state;
mod uri;

pub use access::{
    MAX_CLAIM_LEN, MAX_JTI_LEN, MAX_TOKEN_LEN, TokenRefusal, VerifiedAccessToken,
    verify_access_token,
};
pub use config::{
    ConfigError, DEFAULT_LEEWAY, DEFAULT_MAX_TOKEN_LIFETIME, DEFAULT_SESSION_HOLD, EdgeConfig,
    EdgeSpec, Issuer, IssuerSpec, MAX_ISSUER_LEN, MAX_ISSUERS, MAX_KEYS_PER_ISSUER, MAX_KID_LEN,
    MAX_LEEWAY, MAX_MAX_AUTH_AGE, MAX_MAX_TOKEN_LIFETIME, MAX_SESSION_HOLD, MIN_MAX_TOKEN_LIFETIME,
    MIN_SESSION_HOLD, Route,
};
pub use credentials::Scheme;
pub use dpop::{
    MAX_PROOF_AHEAD, MAX_PROOF_JTI_LEN, MAX_PROOF_LEN, ProofRefusal, ProofRequest, VerifiedProof,
    token_hash, verify_proof,
};
pub use gate::{Admitted, Binding, EdgeRequest, Gate};
pub use metadata::{DPOP_ALGORITHMS, WELL_KNOWN_PATH, metadata_document, metadata_url};
pub use refusal::{ErrorCode, Reason, Refusal};
pub use state::{
    DEFAULT_CAPACITY, DEFAULT_PROOFS_PER_KEY, DEFAULT_PROOFS_PER_PRINCIPAL,
    DEFAULT_SESSIONS_PER_KEY, DpopSessions, MIN_PROOFS_PER_PRINCIPAL, MemoryDpopSessions,
    MemoryProofReplay, PRINCIPALS_SHARING_CAPACITY, ProofReplayStore, ProofUse, SeenProof,
    SessionHoldError, SessionId, StoreUnavailable, fair_share_per_principal,
};
pub use tatarus_crypto::pinned::{IssuerKey, PinnedKey};
pub use uri::{HttpsUri, MAX_URI_LEN, UriError};
