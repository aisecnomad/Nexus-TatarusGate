//! Errors returned across the Token Service API.

use tatarus_core::{BackendName, Namespace, OperationId, PodUid, ResourceUri, SpiffeId, ToolName};
use tatarus_crypto::RandomError;
use tatarus_federation::FederationError;
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::Refusal as SessionRefusal;
use tatarus_registry::StateIsolation;
use tatarus_token::{MintError as CoreMintError, SpendError};

use crate::approvals::ApprovalRefusal;
use crate::claims::ResourceVerifyError;

#[cfg(doc)]
use super::{ExchangeRequest, MAX_INTENT_CALL_WINDOW, RevocationSet, TokenService};
#[cfg(doc)]
use tatarus_core::limits::delegation::RENEWAL_WINDOW;
#[cfg(doc)]
use tatarus_federation::FederationRouter;
#[cfg(doc)]
use tatarus_idp_session::SessionPolicy;
#[cfg(doc)]
use tatarus_token::MAX_TARGETS;

/// Errors returned by [`TokenService`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// The approval an exchange carried was not redeemed, or a ticket was not held
    /// ([`ApprovalRefusal`]). A decision; the ticket is as it was unless it says otherwise.
    #[error("approval refused: {0}")]
    Approval(#[from] ApprovalRefusal),
    /// Caller is not an authorized edge initiator for `mint_root`.
    #[error("caller `{0}` is not an authorized edge initiator")]
    UnauthorizedEdgeInitiator(SpiffeId),
    /// Unknown or unregistered agent or backend (`RMP-045` registration-spoofing).
    #[error("unregistered workload or target `{0}`")]
    UnregisteredEntry(String),
    /// Subject token failed cryptographic or OAuth 2.1 validation (`RMP-030`, `RMP-045`).
    #[error("subject token verification failed: {0}")]
    InvalidSubjectToken(#[from] ResourceVerifyError),
    /// Confused-deputy / audience-substitution blocked (`RMP-045`).
    #[error(
        "confused-deputy blocked: caller `{caller}` may not exchange token addressed to `{token_aud}`"
    )]
    ConfusedDeputy {
        /// Calling workload.
        caller: SpiffeId,
        /// `aud` inside the presented subject token.
        token_aud: ResourceUri,
    },
    /// Non-agentic backend attempted to initiate a downstream delegation (`DEL-080`).
    #[error("non-agentic workload `{0}` is forbidden from exchanging downstream tokens")]
    NonAgenticCaller(SpiffeId),
    /// Requested scopes are empty, exceed `MAX_SCOPE_NAMES`, or are not granted to the agent for `target_backend`.
    #[error("requested scopes are not granted to `{agent}` for target `{target}`")]
    UnauthorizedScopes {
        /// Requesting agent.
        agent: BackendName,
        /// Target backend.
        target: BackendName,
    },
    /// Hop budget exhausted (`hops_left == 0` when calling an agentic target) or requested hops exceed ceiling (`RMP-031`, `RMP-045`).
    #[error("delegation hop budget exhausted or exceeds ceiling")]
    HopBudgetExhausted,
    /// The tree has ended or would end within a second, its call budget
    /// (`CALLS_PER_TREE = 200`) is used up, or the token presented has less than a second left.
    #[error("delegation tree or presented token expired, or call budget exhausted")]
    TreeExpiredOrExhausted,
    /// Renewal requested outside the 15-minute [`RENEWAL_WINDOW`] without fresh actor PoP (`RMP-031`).
    #[error("15-minute renewal window expired; fresh actor proof-of-possession required")]
    RenewalWindowExpired,
    /// The presented token was already renewed. Its successor is the token to renew (`RMP-031`).
    #[error("token was already renewed; renew its successor")]
    TokenAlreadyRenewed,
    /// A token minted for one operation, or carrying an approval, is not renewed: one operation
    /// has one token. The caller exchanges again under a new operation.
    #[error("a token bound to one operation or approval is not renewed")]
    OperationBoundTokenNotRenewable,
    /// The entry agent's grants reach more targets than one tree may name ([`MAX_TARGETS`]).
    #[error("entry agent `{0}` reaches more targets than one delegation tree may name")]
    TooManyReachableTargets(BackendName),
    /// High-Assurance Mode (`high_assurance = true`) requires fresh actor proof-of-possession on every hop and renewal (`RMP-031`).
    #[error("high-assurance mode requires fresh cryptographic actor proof-of-possession")]
    HighAssuranceRequiresFreshPop,
    /// Forwarded SVID exchange proof failed verification or replay check (`ADR 0006`).
    #[error("forwarded actor SVID exchange proof failed: {0}")]
    InvalidActorProof(String),
    /// State isolation violation (`PerTxnPod` pod reused across `txn`s, or `SingleUser` pod reused across `sub`s — `RMP-031`, `RMP-045`).
    #[error("state isolation `{isolation:?}` violated on pod `{pod_uid}`")]
    StateIsolationViolation {
        /// Declared state isolation of the workload.
        isolation: StateIsolation,
        /// Pod instance UID where cross-tree or cross-user reuse was attempted.
        pod_uid: PodUid,
    },
    /// Target, actor, pod, tree, user, session, or tenant is on the active [`RevocationSet`] (`REV-012..023`, `RMP-033`).
    #[error("mint/renewal refused by active revocation ({kind}, advisory={advisory})")]
    Revoked {
        /// Revocation selector class that matched.
        kind: &'static str,
        /// `true` iff matched an advisory logical agent label (`REV-023`).
        advisory: bool,
    },
    /// Transactional [`tatarus_token::mint`] core refusal or dependency outage.
    #[error("transactional mint core error: {0}")]
    CoreMint(CoreMintError),
    /// Two dispatch intent records were read for an operation. An enforcement point writes
    /// one intent for a call, so from the second on every record offered for the operation
    /// is refused, the first too, and none is given to a mint for it.
    #[error("two dispatch intent records were read for operation `{0}`")]
    ConflictingIntent(OperationId),
    /// A dispatch intent's call deadline is not after its own time or is more than
    /// [`MAX_INTENT_CALL_WINDOW`] after it, or its time is further ahead of this service's
    /// clock than a Receipt WAL replica allows. No enforcement point writes such an intent.
    /// When a record is already held for the operation, the answer is
    /// [`MintError::ConflictingIntent`] instead.
    #[error(
        "the dispatch intent for operation `{0}` has a call window no enforcement point writes"
    )]
    IntentOutsideCallWindow(OperationId),
    /// The service has as many dispatch intents on record as it keeps
    /// ([`TokenService::set_intent_capacity`]) and takes no more until the oldest have aged
    /// out. The intent was not taken and is not remembered: its reader offers it again, and
    /// nothing is minted for its call until it is taken.
    #[error("the dispatch intent for operation `{0}` was not taken: too many are on record")]
    TooManyIntents(OperationId),
    /// A token was already minted for the operation. One operation has one token, whether
    /// or not the first reached its caller: a new attempt at the call is a new operation,
    /// with a dispatch intent of its own.
    #[error("a token was already minted for operation `{0}`")]
    OperationAlreadyMinted(OperationId),
    /// Only an exchange under a dispatch intent can issue a token for a high-impact
    /// or limited tool ([`ExchangeRequest::operation_binding`]).
    #[error("a token for high-impact tool `{tool}` of `{backend}` requires an operation")]
    OperationRequired {
        /// The backend entry.
        backend: BackendName,
        /// The high-impact tool.
        tool: ToolName,
    },
    /// A token for every tool of the backend would reach high-impact or limited
    /// tools without an intent. The mint must name the tool.
    #[error("a token for `{0}`, which has high-impact tools, must name the tool it is for")]
    ToolSelectorRequired(BackendName),
    /// The tool is under a cumulative limit and the exchange carries no canonical request to
    /// read the amount from ([`ExchangeRequest::canonical_request`], `RMP-037`).
    #[error(
        "a call of `{tool}` of `{backend}` is under a cumulative limit and the exchange carries no canonical request"
    )]
    RequestBytesRequired {
        /// The backend entry.
        backend: BackendName,
        /// The tool under the limit.
        tool: ToolName,
    },
    /// The canonical request the exchange carries does not hash to the request digest its
    /// operation binding names. The amount would be read from bytes other than the ones the
    /// enforcement point decided on, so nothing is read.
    #[error("the canonical request of operation `{0}` is not the one its binding names")]
    RequestDigestMismatch(OperationId),
    /// The amount a call under a cumulative limit spends could not be read from its canonical
    /// request (`RMP-037`). A call whose spend is unknown is never minted for.
    #[error("the amount the call spends could not be read: {0}")]
    Spend(#[from] SpendError),
    /// A user's root mint names an identity provider no [`SessionPolicy`] is configured for
    /// ([`TokenService::set_session_policy`]). Without one the service would not know whether
    /// to poll the provider, so no session of it is taken.
    #[error("no session policy is configured for identity provider `{0}`")]
    UnknownSessionIssuer(IssuerName),
    /// The session key the root mint names is on record for another person, tenant, provider
    /// or expectation. One session belongs to one person; a mint that says otherwise is
    /// refused rather than merged.
    #[error("the session key is on record for another person, tenant or identity provider")]
    SessionIdentityMismatch,
    /// The service requires a user's root mint to name the session the edge verified
    /// ([`TokenService::require_edge_sessions`]) and this one names none.
    #[error("a user's root mint must name the identity-provider session the edge verified")]
    SessionRequired,
    /// The identity-provider session allows no tree now: the provider ended it, its last edge
    /// token has expired with no check proving it alive, or it holds as many live trees as it
    /// may (`RMP-033`, ADR 0024). The refusal names the failed check for the receipt.
    #[error("the identity-provider session allows no token: {0}")]
    SessionRefused(#[from] SessionRefusal),
    /// A federated root mint reached a service with no [`FederationRouter`]
    /// ([`TokenService::set_federation_router`]).
    #[error("no federation router is configured")]
    FederationNotConfigured,
    /// The federated credential was refused by the provider's adapter, or no adapter is
    /// configured for the provider and tenant (`RMP-032`, `RMP-034`).
    #[error("federated credential refused: {0}")]
    Federation(#[from] FederationError),
    /// A verified workload has no signed mapping to a registered service.
    #[error("federated workload requires a signed workload binding")]
    FederatedWorkloadUnsupported,
    /// The entry agent is not in the tenant the federated credential is for, or the
    /// credential's adapter is configured for another tenant. A tenant's credential opens
    /// trees in that tenant alone.
    #[error(
        "federated credential for tenant `{credential}` cannot open a tree for an agent in `{agent}`"
    )]
    FederatedTenantMismatch {
        /// The tenant the credential and its adapter are for.
        credential: Namespace,
        /// The entry agent's namespace.
        agent: Namespace,
    },
    /// Invalid `client_id` or tree TTL parameter.
    #[error("invalid mint request parameter: {0}")]
    InvalidParameter(&'static str),
    /// Key Manager or certificate error.
    #[error("key manager / working certificate error: {0}")]
    KeyManagement(String),
    /// CSPRNG failure.
    #[error("CSPRNG failure: {0}")]
    Random(#[from] RandomError),
}
