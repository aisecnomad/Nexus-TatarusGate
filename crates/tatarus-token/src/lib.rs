//! TatarusGate delegation token profile.
//!
//! Spec sections *Identity* and *Delegation*: every hop gets a new token that
//! is an RFC 9068 `at+jwt`, signed `ES256` by a Token Service working key,
//! valid for at most 60 seconds, for exactly one audience, bound to the
//! presenter's key (`cnf`), carrying the delegation tree id (`txn`), the hop
//! budget (`hops_left`), the pod instance (`pod_uid`) and the nested actor
//! chain (`act`). Authority only narrows: [`exchange()`] implements the twelve
//! RFC 8693 exchange rules as a pure function the Token Service calls inside
//! its mint transaction.
//!
//! What this crate guarantees:
//!
//! * A [`VerifiedToken`] can only be built by [`verify`]: signature checked
//!   against a pinned `(iss, kid)` key with its pinned algorithm, header and
//!   claims parsed by the strict `tatarus-canon` parser (duplicate keys
//!   refused), every claim validated, unknown claims refused.
//! * [`mint`] refuses claims that [`verify`] would refuse, so the Token
//!   Service cannot issue a token its own gateways reject.
//! * No function reads the clock; callers pass `now` (Unix seconds).
//!
//! What it does not do: decide policy, look up taint, verify approval
//! assertions or consult the revocation list. The exchange context carries
//! the results of those checks; this crate enforces how they combine.

mod b64;
pub mod binding;
pub mod claims;
mod error;
pub mod exchange;
pub mod jws;
pub mod limits;
pub mod mint_txn;
pub mod revocation_keys;
pub mod scope;
pub mod txn;

pub use binding::{Confirmation, Presenter, check_key_binding, jwk_thumbprint_p256, x5t_s256};
pub use claims::{Actor, DelegationClaims, MAX_ACT_DEPTH, MAX_TOKEN_LIFETIME_SECS};
pub use error::{BindingError, ExchangeError, MintError, OAuthErrorCode, VerifyError};
pub use exchange::{ActorProof, CalleeKind, ExchangeContext, ExchangeRequest, exchange};
pub use jws::{Alg, IssuerKeys, PinnedKey, VerifiedToken, VerifyPolicy, mint, verify};
pub use limits::{
    Ceiling, ClusterRole, Counter, LimitError, LimitRule, RebuiltEntry, Reservation, Reserved,
    RunningTotals,
};
pub use mint_txn::{
    DurableIntent, IntentLog, IntentLogUnavailable, MintCall, MintGrant, MintLedger, MintRefusal,
    PresentedApproval, SettleError, Spend,
};
pub use revocation_keys::{RevocationKeys, RevocationSubject};
pub use scope::{Scope, ScopeError};
pub use txn::{RootParams, StateIsolation, TxnError, TxnId, TxnRecord, effective_taint_window};
