//! The messages of the Token Service's endpoints.
//!
//! ADR 0015 fixes the rules: bodies are JSON, read by `tatarus-canon` (size and depth limits,
//! duplicate members refused) into types that deny unknown members; an error is a
//! [`Refusal`](tatarus_core::Refusal) and has no free-text member; nothing in a header or a body
//! names the caller, whose identity is the mutual TLS peer's. The exchange endpoint uses the
//! parameter names of RFC 8693 in a JSON body, which the ADR records as its one deviation.
//!
//! Two members need a word. `actor` is not RFC 8693's `actor_token`: a forwarding gateway that
//! exchanges on an agent's behalf (ADR 0006) names the agent and sends the agent's own X.509-SVID
//! chain, which the service checks against its own trust bundle before it holds the agent as the
//! actor; the gateway's say-so is never what the actor is. And `canonical_request` carries the
//! bytes whose digest the operation binding names, so that the amount a call spends is read from
//! them by the service and from nothing the caller says.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_canon::Limits;
use tatarus_core::{
    BackendName, Jti, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, ToolName, Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;

/// `POST`: exchange a token held by an agent for one for the next hop.
pub const EXCHANGE_PATH: &str = "/v1/token/exchange";
/// `POST`: renew a token inside its tree's renewal window.
pub const RENEW_PATH: &str = "/v1/token/renew";
/// `POST`: open a delegation tree for a user or scheduled service the edge has authenticated.
pub const ROOT_PATH: &str = "/v1/token/root";
/// `POST`: open a delegation tree from a credential of a configured identity provider.
pub const FEDERATED_ROOT_PATH: &str = "/v1/token/root/federated";
/// `GET`: whether the service can mint.
pub const HEALTH_PATH: &str = "/v1/token/health";
/// `GET`: the certificates of the working keys that sign the service's tokens.
pub const KEYS_PATH: &str = "/v1/token/keys";

/// The `grant_type` of an exchange (RFC 8693, section 2.1).
pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// The `subject_token_type` and `issued_token_type` of every token the service handles.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The largest request body. A `tools/call` body is at most one mebibyte
/// ([`tatarus_core::limits::size::MCP_REQUEST_MAX`]) and travels base64url-encoded, which is four
/// thirds of that, with room for a certificate chain and the rest of the message.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// The limits for reading a request body.
pub const REQUEST_LIMITS: Limits = Limits::new(MAX_REQUEST_BYTES, 8, 4096);

/// The most certificates in a forwarded chain. The same bound [`tatarus_net`] holds a chain to.
pub const MAX_CHAIN_CERTIFICATES: usize = 4;

/// A key a token is bound to (RFC 8705 and RFC 9449).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfirmationBody {
    /// The SHA-256 thumbprint of the presenter's X.509-SVID (`x5t#S256`).
    X5tS256(Sha256Digest),
    /// The SHA-256 thumbprint of the presenter's DPoP key (`jkt`).
    Jkt(Sha256Digest),
}

/// A dispatch and the digest of the final request that will be sent for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationBody {
    /// The operation the Engine opened.
    pub operation_id: OperationId,
    /// Digest to wait for on the service's independently verified WAL feed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_digest: Option<Sha256Digest>,
    /// The digest of the canonical request the call forwards.
    pub request_digest: Sha256Digest,
}

/// The proof an upstream agent signed for one exchange (ADR 0006, high-assurance mode).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofBody {
    /// The compact `dpop+jwt` the agent signed with its SVID key.
    pub compact_proof: String,
    /// The HTTP method of the outbound request the proof binds (`htm`).
    pub method: String,
    /// The outbound canonical body the proof hashes, base64url without padding.
    pub body: String,
}

impl std::fmt::Debug for ProofBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofBody")
            .field("compact_proof", &"<redacted>")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// The agent a forwarding gateway exchanges for (ADR 0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorBody {
    /// The agent's SPIFFE ID. The chain must prove exactly this.
    pub spiffe_id: SpiffeId,
    /// The agent's pod instance. The chain must prove exactly this.
    pub pod_uid: PodUid,
    /// The agent's X.509-SVID chain, leaf first, each certificate DER encoded as standard base64.
    pub certificate_chain: Vec<String>,
    /// The agent's request-bound proof. Present for a high-assurance exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<ProofBody>,
}

/// The egress forwarding gateway whose public X.509-SVID binds the minted token's
/// `cnf` (`x5t#S256`) when a processing gateway authenticates to the Token Service
/// with its own distinct workload identity rather than sharing Envoy's private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressBody {
    /// The egress gateway's SPIFFE ID. The chain must prove exactly this.
    pub spiffe_id: SpiffeId,
    /// The egress gateway's pod instance. The chain must prove exactly this.
    pub pod_uid: PodUid,
    /// The egress gateway's X.509-SVID chain, leaf first, each certificate DER encoded as standard base64.
    pub certificate_chain: Vec<String>,
}

/// `POST /v1/token/exchange`: RFC 8693 token exchange, in JSON.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeBody {
    /// Must be [`TOKEN_EXCHANGE_GRANT`].
    pub grant_type: String,
    /// The token the calling agent holds.
    pub subject_token: String,
    /// Must be [`ACCESS_TOKEN_TYPE`].
    pub subject_token_type: String,
    /// Must be [`ACCESS_TOKEN_TYPE`] when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_token_type: Option<String>,
    /// The Registry name of the backend or agent the new token is for (RFC 8693 `audience`).
    pub audience: BackendName,
    /// The tool the call is for, where it is for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolName>,
    /// What the new token may do at the audience.
    pub scope: BTreeSet<ScopeName>,
    /// The operation the connector must consume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<OperationBody>,
    /// The canonical request, base64url without padding. Required for a tool under a cumulative
    /// limit and for an approved call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_request: Option<String>,
    /// The agent, when a forwarding gateway exchanges for it. Absent when the agent is the peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorBody>,
    /// Optional attested egress forwarding gateway whose public certificate binds `cnf`
    /// (`x5t#S256`) without sharing its private key across pods. Permitted only alongside `actor`
    /// from a registered forwarding gateway peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressBody>,
}

impl std::fmt::Debug for ExchangeBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeBody")
            .field("subject_token", &"<redacted>")
            .field("audience", &self.audience)
            .field("tool", &self.tool)
            .field("scope", &self.scope)
            .field("operation", &self.operation)
            .field("actor", &self.actor)
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

/// `POST /v1/token/renew`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewBody {
    /// The token to renew.
    pub subject_token: String,
    /// The backend the token is for.
    pub audience: BackendName,
}

impl std::fmt::Debug for RenewBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewBody")
            .field("subject_token", &"<redacted>")
            .field("audience", &self.audience)
            .finish()
    }
}

/// What the edge verified of the user's session at the identity provider (ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionBody {
    /// The service's key for the session.
    pub key: String,
    /// The session policy to run it under, by name.
    pub issuer: String,
    /// The provider's issuer an `active` answer must name.
    pub expect_issuer: String,
    /// The person's subject at the provider an `active` answer must name.
    pub expect_subject: String,
    /// The client id an `active` answer must name.
    pub expect_client_id: String,
    /// The `sid` an `active` answer must name, where the edge token carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_sid: Option<String>,
    /// The `jti` an `active` answer must name, where the edge token carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_jti: Option<String>,
}

/// `POST /v1/token/root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootBody {
    /// The edge application's `client_id`.
    pub client_id: String,
    /// The originating principal: an opaque user handle or a scheduled service's SPIFFE ID.
    pub sub: Subject,
    /// When the person's session started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_started_at: Option<UnixMillis>,
    /// When the session the edge verified ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_ends_at: Option<UnixMillis>,
    /// The first agent, by Registry name.
    pub entry_agent: BackendName,
    /// The first agent's pod instance.
    pub agent_pod_uid: PodUid,
    /// The key the first token is bound to.
    pub agent_cnf: ConfirmationBody,
    /// The backend or agent the first token is for.
    pub audience: BackendName,
    /// The tool the first token is for, where it is for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolName>,
    /// What the first token may do.
    pub scope: BTreeSet<ScopeName>,
    /// The hop budget asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_hops: Option<u8>,
    /// The tree lifetime asked for, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_tree_ttl_secs: Option<u64>,
    /// Whether the tree runs in high-assurance mode.
    #[serde(default)]
    pub high_assurance: bool,
    /// A logical agent label, recorded as advisory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_label: Option<String>,
    /// The identity-provider session the edge verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionBody>,
}

/// The providers a federated root mint can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderBody {
    /// A Keycloak realm.
    Keycloak,
    /// Microsoft Entra ID.
    Entra,
    /// Okta or PingFederate.
    Okta,
    /// AWS Security Token Service.
    AwsSts,
    /// Google Cloud Security Token Service.
    GcpSts,
}

/// Whether a federated credential is a person's or a workload's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowBody {
    /// A workload's, with no person.
    TwoLegged,
    /// A person's session.
    ThreeLegged,
}

/// `POST /v1/token/root/federated`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedRootBody {
    /// The edge application's `client_id`.
    pub client_id: String,
    /// The provider the credential is from.
    pub provider: ProviderBody,
    /// A person's credential or a workload's.
    pub flow: FlowBody,
    /// The tenant the tree runs in.
    pub tenant: Namespace,
    /// The provider's credential, compact. Verified, never stored.
    pub credential: String,
    /// When the person's session at the provider started, if the edge knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_started_at: Option<UnixMillis>,
    /// The session policy to run the person's session under, by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_issuer: Option<String>,
    /// The first agent, by Registry name.
    pub entry_agent: BackendName,
    /// The first agent's pod instance.
    pub agent_pod_uid: PodUid,
    /// The key the first token is bound to.
    pub agent_cnf: ConfirmationBody,
    /// The backend or agent the first token is for.
    pub audience: BackendName,
    /// The tool the first token is for, where it is for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolName>,
    /// What the first token may do.
    pub scope: BTreeSet<ScopeName>,
    /// The hop budget asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_hops: Option<u8>,
    /// The tree lifetime asked for, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_tree_ttl_secs: Option<u64>,
    /// Whether the tree runs in high-assurance mode.
    #[serde(default)]
    pub high_assurance: bool,
    /// A logical agent label, recorded as advisory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_label: Option<String>,
}

impl std::fmt::Debug for FederatedRootBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederatedRootBody")
            .field("provider", &self.provider)
            .field("flow", &self.flow)
            .field("tenant", &self.tenant)
            .field("credential", &"<redacted>")
            .field("entry_agent", &self.entry_agent)
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

/// The answer to a mint: RFC 8693, section 2.2.1, with the tree and token a receipt names.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenResponse {
    /// The compact `at+jwt`.
    pub access_token: String,
    /// Always [`ACCESS_TOKEN_TYPE`].
    pub issued_token_type: String,
    /// Always `Bearer`: the token is bound to the presenter's key (`cnf`), and a presenter that
    /// does not hold that key gets nothing from it.
    pub token_type: String,
    /// Seconds until `exp`.
    pub expires_in: u64,
    /// What the token allows at its audience, space delimited.
    pub scope: String,
    /// The resource the token is for: the token's `aud`. A client that asked for one backend
    /// checks that this is that backend's resource before it sends the token anywhere, so a
    /// service that minted for a different audience than the one asked for is caught at the
    /// client and not at the backend.
    pub audience: ResourceUri,
    /// The key the token is bound to: the token's `cnf`. A client checks that it is the key it
    /// will present the token with.
    pub cnf: ConfirmationBody,
    /// The delegation tree.
    pub txn: Txn,
    /// The token's identifier.
    pub jti: Jti,
    /// How many more delegations to another agent the token allows.
    pub hops_left: u8,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .field("audience", &self.audience)
            .field("cnf", &self.cnf)
            .field("txn", &self.txn)
            .field("jti", &self.jti)
            .field("hops_left", &self.hops_left)
            .finish_non_exhaustive()
    }
}

/// `GET /v1/token/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthBody {
    /// The version of the signed entry catalog the service mints under.
    pub catalog_version: u64,
    /// Whether the revocation view can clear a mint now.
    pub revocation_current: bool,
    /// Whole seconds the active working key's certificate has left. The service mints nothing
    /// once it has ended, so the process replaces the key well before: a value under an hour
    /// means that it has not been able to, and the service answers a health check with a
    /// refusal from then on.
    pub working_key_valid_secs: u64,
}

/// The limits an answer to a request for the keys is read under: room for 64 certificates, the
/// most a verifier pins, of about a kibibyte each.
pub const KEYS_LIMITS: Limits = Limits::new(256 * 1024, 8, 2048);

/// `GET /v1/token/keys`: the certificates of the working keys that sign the service's tokens.
///
/// Each is a certificate the issuer root in the Key Manager signed, as an envelope that nothing
/// here has checked. A verifier checks each against its own pinned roots, pins the keys of those
/// that verify, and ignores the rest: what the service says is not what a verifier trusts. The
/// list holds the active key's certificate and the superseded ones still in their grace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysBody {
    /// The certificates, the superseded ones first.
    pub certificates: Vec<Envelope>,
}
