//! Signed OIDC routes for the Token Service (RMP-032 to RMP-034).
//!
//! Only the signed entry catalog selects an issuer, its public keys, the edge, the
//! entry agent and the expiry policy. An edge cannot opt out by omitting a field.
//! The access-token verifier checks the RFC 9068 profile first. The existing
//! federation adapters then check each provider's own flow and replay rules.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{BackendName, Namespace, ResourceUri, SpiffeId, UnixMillis, UserHandle};
use tatarus_crypto::{PublicKey, rsa::RsaPublicKey};
use tatarus_edge_auth::{
    EdgeConfig, EdgeSpec, IssuerKey, IssuerSpec, MAX_ISSUERS, MAX_KEYS_PER_ISSUER, PinnedKey,
    verify_access_token,
};
use tatarus_federation::{
    AuthFlow, EntraAdapter, EntraConfig, FederationError, FederationRouter, KeycloakAdapter,
    KeycloakConfig, OktaAdapter, OktaConfig, PinnedKeySet, ProviderKind,
};
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::{SessionPolicy, Signals};
use tatarus_token::Confirmation;

use crate::{CatalogError, FederatedRootMintRequest, MintError, SignedEntryCatalog};

/// The provider's signed claim profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    /// A Keycloak realm.
    Keycloak,
    /// Entra v2 with the tenant ID pinned in the issuer URI.
    Entra,
    /// An Okta authorization server.
    Okta,
}

/// Only public JWK members are admitted. Key type pins the signing algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kty", deny_unknown_fields)]
pub enum PublicJwk {
    /// A P-256 key for ES256.
    #[serde(rename = "EC")]
    Ec {
        /// Curve name.
        crv: String,
        /// Base64url x coordinate.
        x: String,
        /// Base64url y coordinate.
        y: String,
    },
    /// An RSA key for RS256.
    #[serde(rename = "RSA")]
    Rsa {
        /// Base64url modulus.
        n: String,
        /// Base64url exponent.
        e: String,
    },
}

impl PublicJwk {
    fn parse(&self) -> Result<IssuerKey, CatalogError> {
        let bytes = canonical_bytes_of(self).map_err(|_| CatalogError::InvalidFederation)?;
        match self {
            Self::Ec { .. } => {
                let key =
                    PublicKey::from_jwk(&bytes).map_err(|_| CatalogError::InvalidFederation)?;
                IssuerKey::es256(key).map_err(|_| CatalogError::InvalidFederation)
            }
            Self::Rsa { .. } => RsaPublicKey::from_jwk(&bytes)
                .map(IssuerKey::Rs256)
                .map_err(|_| CatalogError::InvalidFederation),
        }
    }
}

/// Explicit service-account mapping in the reviewed catalog. The owner's
/// handle records accountability and grants no delegated user authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadBinding {
    /// Exact provider subject (sub).
    pub subject: String,
    /// Must equal the signed entry agent's identity, including after reload.
    pub spiffe_id: SpiffeId,
    /// Opaque reference to the human owner on record.
    pub owner: UserHandle,
    /// Exact service principal object ID. Required for Entra only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entra_object_id: Option<String>,
}

// Omission preserves the original user route. Explicit null is a configuration error.
fn workload<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<WorkloadBinding>, D::Error> {
    WorkloadBinding::deserialize(d).map(Some)
}

/// An authorization server, the one edge allowed to present its access
/// tokens and the one client and entry agent those tokens may start trees for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    /// Short, unique policy name (an RFC 1123 label).
    pub name: BackendName,
    /// Registered edge's workload identity.
    pub edge: SpiffeId,
    /// The entry agent determines the tenant.
    pub entry_agent: BackendName,
    /// Provider-specific claim profile.
    pub provider: Provider,
    /// Exact issuer URL.
    pub issuer: ResourceUri,
    /// Exact resource identifier of the edge.
    pub audience: ResourceUri,
    /// OAuth client ID, matched to the token and to the edge's request.
    pub client_id: BackendName,
    /// One to eight issuer keys, by exact key ID.
    pub keys: BTreeMap<String, PublicJwk>,
    /// Absent selects users only. Present selects the named workload only.
    #[serde(
        default,
        deserialize_with = "workload",
        skip_serializing_if = "Option::is_none"
    )]
    pub workload: Option<WorkloadBinding>,
}

pub(crate) struct Routes {
    pub(crate) router: FederationRouter,
    checks: BTreeMap<(Namespace, ProviderKind), Check>,
}

struct Check {
    edge: SpiffeId,
    agent: BackendName,
    client: BackendName,
    policy: IssuerName,
    verifier: EdgeConfig,
    workload: Option<WorkloadGrant>,
}

pub(crate) struct WorkloadGrant {
    subject: String,
    principal: String,
    spiffe_id: SpiffeId,
}

impl WorkloadGrant {
    pub(crate) fn resolve(
        &self,
        identity: &tatarus_federation::FederatedIdentity,
    ) -> Result<SpiffeId, MintError> {
        if identity.flow != AuthFlow::TwoLegged
            || identity.subject != self.subject
            || identity.principal != self.principal
            || identity.session_id.is_some()
        {
            return Err(FederationError::FlowMismatch.into());
        }
        Ok(self.spiffe_id.clone())
    }
}

impl Routes {
    pub(crate) fn compile(catalog: &SignedEntryCatalog) -> Result<Option<Self>, CatalogError> {
        let bindings = &catalog.federation;
        if bindings.is_empty() {
            return Ok(None);
        }
        if bindings.len() > MAX_ISSUERS {
            return Err(CatalogError::InvalidFederation);
        }
        let mut router = FederationRouter::new();
        let mut checks = BTreeMap::new();
        let mut issuers = BTreeSet::new();
        let mut names = BTreeSet::new();
        for binding in bindings {
            if !catalog.is_edge_initiator(&binding.edge)
                || !issuers.insert(&binding.issuer)
                || !names.insert(&binding.name)
                || !(1..=MAX_KEYS_PER_ISSUER).contains(&binding.keys.len())
            {
                return Err(CatalogError::InvalidFederation);
            }
            let agent = catalog
                .agent_by_name(&binding.entry_agent)
                .ok_or(CatalogError::InvalidFederation)?;
            let mut keys = PinnedKeySet::new();
            let mut pins = Vec::new();
            for (kid, key) in &binding.keys {
                let key = key.parse()?;
                keys.insert_issuer_key(kid.clone(), key.clone())
                    .map_err(|_| CatalogError::InvalidFederation)?;
                pins.push(PinnedKey {
                    kid: Some(kid.clone()),
                    key,
                });
            }
            let verifier = EdgeConfig::new(EdgeSpec {
                resource: binding.audience.as_str().to_owned(),
                issuers: vec![IssuerSpec {
                    issuer: binding.issuer.as_str().to_owned(),
                    keys: pins,
                    max_token_lifetime: None,
                }],
                leeway: Some(Duration::ZERO),
                session_hold: None,
            })
            .map_err(|_| CatalogError::InvalidFederation)?;
            let kind = binding.register(&mut router, agent.namespace.clone(), keys)?;
            let policy = IssuerName::parse(binding.name.as_str())
                .map_err(|_| CatalogError::InvalidFederation)?;
            checks.insert(
                (agent.namespace.clone(), kind),
                Check {
                    edge: binding.edge.clone(),
                    agent: binding.entry_agent.clone(),
                    client: binding.client_id.clone(),
                    policy,
                    verifier,
                    workload: binding.workload_grant(&agent.spiffe_id)?,
                },
            );
        }
        Ok(Some(Self { router, checks }))
    }

    pub(crate) fn policies(&self) -> BTreeMap<IssuerName, SessionPolicy> {
        self.checks
            .values()
            .filter(|check| check.workload.is_none())
            .map(|check| {
                (
                    check.policy.clone(),
                    SessionPolicy::with_defaults(Signals::Neither),
                )
            })
            .collect()
    }

    pub(crate) fn bind(
        &self,
        req: &mut FederatedRootMintRequest,
        now: UnixMillis,
    ) -> Result<Option<&WorkloadGrant>, MintError> {
        let route = self
            .checks
            .get(&(req.tenant.clone(), req.provider))
            .ok_or(FederationError::ProviderNotConfigured)?;
        if req.edge_caller != route.edge
            || req.entry_agent != route.agent
            || req.client_id != route.client.as_str()
            || (req.flow == AuthFlow::TwoLegged) != route.workload.is_some()
            || req
                .session_issuer
                .as_ref()
                .is_some_and(|issuer| issuer != &route.policy)
        {
            return Err(FederationError::TenantMismatch.into());
        }
        let token = verify_access_token(&req.credential, &route.verifier, now)
            .map_err(|_| FederationError::MalformedCredential)?;
        // The federated endpoint carries no DPoP proof. A sender constraint
        // that cannot be proved here must never be treated as a bearer token.
        if token.bound_key().is_some() || token.client_id() != req.client_id {
            return Err(FederationError::FlowMismatch.into());
        }
        if let Some(grant) = &route.workload {
            if req.session_issuer.is_some()
                || req.session_started_at.is_some()
                || !matches!(req.agent_cnf, Confirmation::SvidThumbprint(_))
                || token.subject() != grant.subject
                || token.session_id().is_some()
                || token.auth_time().is_some()
            {
                return Err(FederationError::FlowMismatch.into());
            }
            return Ok(Some(grant));
        }
        if let Some(start) = token.auth_time() {
            req.session_started_at = Some(req.session_started_at.map_or(start, |at| at.min(start)));
        }
        req.session_issuer = Some(route.policy.clone());
        Ok(None)
    }
}

impl Binding {
    // Pin both the token subject and the provider's stable account identity.
    // Entra identifies an application by directory and object ID, not sub alone.
    fn workload_grant(&self, agent: &SpiffeId) -> Result<Option<WorkloadGrant>, CatalogError> {
        let Some(pin) = &self.workload else {
            return Ok(None);
        };
        let sub = &pin.subject;
        if pin.spiffe_id != *agent
            || sub.is_empty()
            || sub.len() > 512
            || sub
                .chars()
                .any(|c| c == ':' || c.is_control() || c.is_whitespace())
        {
            return Err(CatalogError::InvalidFederation);
        }
        let client = self.client_id.as_str();
        let principal = match (self.provider, pin.entra_object_id.as_deref()) {
            (Provider::Keycloak, None) => format!("keycloak:sa:{client}:{sub}"),
            (Provider::Okta, None) if sub == client => format!("okta:client:{client}"),
            (Provider::Entra, Some(oid)) if guid(oid) => {
                let tenant = self.directory()?;
                format!("entra:app:{tenant}:{oid}")
            }
            _ => return Err(CatalogError::InvalidFederation),
        };
        Ok(Some(WorkloadGrant {
            subject: sub.clone(),
            principal,
            spiffe_id: agent.clone(),
        }))
    }

    fn directory(&self) -> Result<&str, CatalogError> {
        self.issuer
            .as_str()
            .strip_prefix("https://login.microsoftonline.com/")
            .and_then(|rest| rest.strip_suffix("/v2.0"))
            .filter(|id| guid(id))
            .ok_or(CatalogError::InvalidFederation)
    }

    fn register(
        &self,
        router: &mut FederationRouter,
        namespace: Namespace,
        keys: PinnedKeySet,
    ) -> Result<ProviderKind, CatalogError> {
        let issuer = self.issuer.as_str().to_owned();
        let audience = self.audience.as_str().to_owned();
        let allowed_clients = BTreeSet::from([self.client_id.as_str().to_owned()]);
        let allowed_typs = BTreeSet::from(["at+jwt".to_owned(), "application/at+jwt".to_owned()]);
        let invalid = |_| CatalogError::InvalidFederation;
        match self.provider {
            Provider::Keycloak => {
                router
                    .register_keycloak(KeycloakAdapter::new(KeycloakConfig {
                        issuer,
                        audience,
                        // The dual-profile adapter requires a positive service-account
                        // marker. bind() selects exactly one flow before verification.
                        two_legged_clients: if self.workload.is_some() {
                            allowed_clients.clone()
                        } else {
                            BTreeSet::new()
                        },
                        three_legged_clients: allowed_clients,
                        allowed_typs,
                        namespace,
                        keys,
                    }))
                    .map_err(invalid)?;
                Ok(ProviderKind::Keycloak)
            }
            Provider::Entra => {
                let tenant_id = self.directory()?.to_owned();
                router
                    .register_entra(EntraAdapter::new(EntraConfig {
                        tenant_id,
                        issuer,
                        audience,
                        allowed_clients,
                        allowed_typs,
                        namespace,
                        keys,
                    }))
                    .map_err(invalid)?;
                Ok(ProviderKind::Entra)
            }
            Provider::Okta => {
                router
                    .register_okta(OktaAdapter::new(OktaConfig {
                        issuer,
                        audience,
                        allowed_clients,
                        allowed_typs,
                        namespace,
                        keys,
                    }))
                    .map_err(invalid)?;
                Ok(ProviderKind::Okta)
            }
        }
    }
}

/// Lower case only: Entra emits it and both IDs are compared exactly, so upper case never matches.
fn guid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, octet)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                octet == b'-'
            } else {
                matches!(octet, b'0'..=b'9' | b'a'..=b'f')
            }
        })
}
