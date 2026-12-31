//! Configuration that arms Gate 5, the OPA advisor, the receipt spool and
//! Gate 7 on the shipped processing server.
//!
//! A missing file, a partial file, or a value the adapters refuse stops the
//! process before it listens. Nothing here substitutes a default that would
//! let a call through.

mod ledger;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use tatarus_advisor_opa::{DecisionPath, OpaAdvisor, OpaConfig};
use tatarus_audit_ledger::NodeInstanceId;
use tatarus_core::{BackendName, Clock, Namespace, RouteId, SpiffeId};
use tatarus_crypto::aead::SealingKey;
use tatarus_crypto::{Secret, Signer};
use tatarus_net::{Address, Client, Destination, ExpectedServer, IdentitySource, PeerCredPolicy};
use tatarus_receipt_spool::{NoObserver, Spool, SpoolConfig};
use tatarus_registry::Registry;
use tatarus_relationship::{
    MAX_CACHE_ENTRIES, MAX_CACHE_TTL, Relation, RelationshipAdapter, StoreId,
};
use tatarus_relationship_openfga::{BearerToken, Mapping, ModelId, OpenFgaConfig, OpenFgaStore};
use tatarus_vault::{CredentialKind, ExternalVaultKind, RouteKind, VaultBroker, VaultSecretRef};
use tatarus_vault_hashicorp::{CertLogin, HashiCorpConfig, HashiCorpVault, SecretSpec};

use super::exchange::ExchangeSource;
use super::relationship::{RelationshipGate, RelationshipRouteRule, route_in_tenant};
use super::vault::{VaultBrokerExchange, VaultRouteBinding};
use super::{Deployment, DeploymentError};

/// Why the shipped server refused to arm its security adapters.
#[derive(Debug, thiserror::Error)]
pub enum SecurityAdapterError {
    /// The file could not be read or is not a private regular file.
    #[error("security adapter configuration: {0}")]
    Io(String),
    /// The file is not the expected JSON object.
    #[error("security adapter configuration is not valid: {0}")]
    Parse(String),
    /// A value names an adapter the process cannot start.
    #[error("security adapter configuration was refused: {0}")]
    Refused(String),
    /// The deployment could not be built around the adapters.
    #[error(transparent)]
    Deployment(#[from] DeploymentError),
}

/// Adapters built from one configuration file.
pub struct SecurityAdapters {
    advisor: OpaAdvisor,
    relationship: Arc<RelationshipGate>,
    spool: Spool,
    stream: NodeInstanceId,
    vault_broker: VaultBroker,
    vault: HashiCorpVault,
    vault_routes: BTreeMap<BackendName, VaultRouteBinding>,
    tenant: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    opa: OpaFile,
    relationship: RelationshipFile,
    receipt_spool: SpoolFile,
    vault: VaultFile,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpaFile {
    socket: PathBuf,
    uid: u32,
    #[serde(default)]
    gid: Option<u32>,
    decision_path: String,
    rule_owner: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationshipFile {
    host: String,
    port: u16,
    server_spiffe_id: String,
    store_id: String,
    model_id: String,
    tenant: String,
    #[serde(default)]
    bearer_token: Option<PathBuf>,
    routes: Vec<RelationshipRouteFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationshipRouteFile {
    route: RouteId,
    relation: String,
    record_arg: String,
    record_type: String,
    require_record: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpoolFile {
    directory: PathBuf,
    capacity: u64,
    sealing_key: PathBuf,
    ledger_socket: PathBuf,
    ledger_uid: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    host: String,
    port: u16,
    server_spiffe_id: String,
    login_role: String,
    tenant: String,
    routes: Vec<VaultRouteFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultRouteFile {
    backend: BackendName,
    reference: String,
    vault_path: String,
    engine: String,
    field: String,
    #[serde(default = "default_kind")]
    kind: String,
}

fn default_kind() -> String {
    "short_lived_access_token".to_owned()
}

impl File {
    /// Bind only the rules the operator selected. An unrelated Registry
    /// entry may use the ordinary path, but a misspelled rule must never
    /// silently leave its intended route or backend on that path, and every
    /// route targeting a relationship-protected backend must carry a rule (`N6`).
    /// A relationship route must lie in the relationship tenant, as a vault
    /// backend must lie in the vault tenant: the gate asks one tenant's
    /// store, and a route in another tenant would be judged by it.
    fn check_bindings(&self, registry: &Registry) -> Result<(), SecurityAdapterError> {
        let relationship_tenant = Namespace::parse(&self.relationship.tenant).map_err(|error| {
            SecurityAdapterError::Refused(format!("relationship tenant: {error}"))
        })?;
        let mut configured_routes = std::collections::BTreeSet::new();
        let mut protected_backends = std::collections::BTreeSet::new();
        for rule in &self.relationship.routes {
            let Some(entry) = registry.route(&rule.route) else {
                return Err(SecurityAdapterError::Refused(format!(
                    "relationship route {} is absent from the signed Registry",
                    rule.route
                )));
            };
            if !route_in_tenant(registry, entry, &relationship_tenant) {
                return Err(SecurityAdapterError::Refused(format!(
                    "relationship route {} reaches backend {} in namespace {}, not {}",
                    rule.route, entry.backend, entry.namespace, relationship_tenant
                )));
            }
            configured_routes.insert(rule.route.clone());
            protected_backends.insert(entry.backend.clone());
        }
        for entry in registry.routes() {
            if protected_backends.contains(&entry.backend) && !configured_routes.contains(&entry.id)
            {
                return Err(SecurityAdapterError::Refused(format!(
                    "route {} targets relationship-protected backend {} without a relationship rule",
                    entry.id, entry.backend
                )));
            }
        }
        for route in &self.vault.routes {
            let Some(backend) = registry.backend_by_name(&route.backend) else {
                return Err(SecurityAdapterError::Refused(format!(
                    "vault backend {} is absent from the signed Registry",
                    route.backend
                )));
            };
            let vault_tenant = Namespace::parse(&self.vault.tenant)
                .map_err(|error| SecurityAdapterError::Refused(format!("vault tenant: {error}")))?;
            if backend.namespace != vault_tenant {
                return Err(SecurityAdapterError::Refused(format!(
                    "vault backend {} belongs to namespace {}, not {}",
                    route.backend, backend.namespace, vault_tenant
                )));
            }
        }
        Ok(())
    }
}

impl SecurityAdapters {
    /// Checks all configured relationship routes and vault backends against
    /// the verified startup Registry before starting an adapter or opening
    /// the receipt spool. Other Registry entries retain their ordinary path.
    ///
    /// # Errors
    /// [`SecurityAdapterError`] when the file or any adapter is refused.
    pub fn load(
        path: &Path,
        registry: &Registry,
        identity: Arc<IdentitySource>,
        node: NodeInstanceId,
        signer: Arc<dyn Signer>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SecurityAdapterError> {
        let file = read_file(path)?;
        file.check_bindings(registry)?;
        let advisor = OpaAdvisor::start(OpaConfig::local(
            file.opa.socket,
            PeerCredPolicy {
                uid: file.opa.uid,
                gid: file.opa.gid,
            },
            DecisionPath::parse(&file.opa.decision_path).map_err(|error| {
                SecurityAdapterError::Refused(format!("OPA decision path: {error}"))
            })?,
            Namespace::parse(&file.opa.rule_owner).map_err(|error| {
                SecurityAdapterError::Refused(format!("OPA rule owner: {error}"))
            })?,
        ))
        .map_err(|error| SecurityAdapterError::Refused(format!("OPA advisor: {error}")))?;

        let mut routes = BTreeMap::new();
        for route in file.relationship.routes {
            let rule = RelationshipRouteRule::new(
                Relation::parse(&route.relation).map_err(|error| {
                    SecurityAdapterError::Refused(format!("relationship relation: {error}"))
                })?,
                route.record_arg,
                route.record_type,
                route.require_record,
            )
            .map_err(|error| {
                SecurityAdapterError::Refused(format!("relationship rule: {error}"))
            })?;
            if routes.insert(route.route, rule).is_some() {
                return Err(SecurityAdapterError::Refused(
                    "a relationship route is repeated".to_owned(),
                ));
            }
        }
        if routes.is_empty() {
            return Err(SecurityAdapterError::Refused(
                "the relationship gate names no route".to_owned(),
            ));
        }
        let fga_config = OpenFgaConfig {
            server: Destination {
                address: Address::new(&file.relationship.host, file.relationship.port).map_err(
                    |error| SecurityAdapterError::Refused(format!("relationship address: {error}")),
                )?,
                expected: ExpectedServer::Exact(
                    SpiffeId::parse(&file.relationship.server_spiffe_id).map_err(|error| {
                        SecurityAdapterError::Refused(format!("relationship server: {error}"))
                    })?,
                ),
            },
            store_id: StoreId::parse(&file.relationship.store_id).map_err(|error| {
                SecurityAdapterError::Refused(format!("relationship store: {error}"))
            })?,
            model_id: ModelId::parse(&file.relationship.model_id).map_err(|error| {
                SecurityAdapterError::Refused(format!("relationship model: {error}"))
            })?,
            mapping: Mapping::standard().map_err(|error| {
                SecurityAdapterError::Refused(format!("relationship mapping: {error}"))
            })?,
        };
        let fga_client = Client::new(Arc::clone(&identity));
        let store = match file.relationship.bearer_token.as_deref() {
            Some(token_path) => {
                let token = BearerToken::from_private_file(token_path).map_err(|error| {
                    SecurityAdapterError::Refused(format!("OpenFGA bearer token: {error}"))
                })?;
                OpenFgaStore::start_authenticated(fga_config, fga_client, token)
            }
            None => OpenFgaStore::start(fga_config, fga_client),
        }
        .map_err(|error| SecurityAdapterError::Refused(format!("OpenFGA: {error}")))?;
        let relationship = Arc::new(RelationshipGate::new(
            RelationshipAdapter::new(MAX_CACHE_TTL, MAX_CACHE_ENTRIES),
            Box::new(store),
            Namespace::parse(&file.relationship.tenant).map_err(|error| {
                SecurityAdapterError::Refused(format!("relationship tenant: {error}"))
            })?,
            StoreId::parse(&file.relationship.store_id).map_err(|error| {
                SecurityAdapterError::Refused(format!("relationship store: {error}"))
            })?,
            routes,
        ));

        let sealing = read_sealing_key(&file.receipt_spool.sealing_key)?;
        let link = ledger::SocketLedger::new(
            file.receipt_spool.ledger_socket,
            file.receipt_spool.ledger_uid,
            node.clone(),
        )?;
        let spool = Spool::open(
            SpoolConfig::new(
                file.receipt_spool.directory,
                node.clone(),
                file.receipt_spool.capacity,
            ),
            sealing,
            signer,
            Arc::clone(&clock),
            Box::new(link),
            Arc::new(NoObserver),
        )
        .map_err(|error| SecurityAdapterError::Refused(format!("receipt spool: {error}")))?;

        let mut vault_routes = BTreeMap::new();
        let mut secrets = Vec::new();
        for route in file.vault.routes {
            let backend = route.backend;
            let secret = VaultSecretRef::new(
                ExternalVaultKind::HashiCorpVault,
                &file.vault.tenant,
                &route.reference,
            )
            .map_err(|error| SecurityAdapterError::Refused(format!("vault reference: {error}")))?;
            let kind = credential_kind(&route.kind)?;
            secrets.push(SecretSpec {
                tenant_id: file.vault.tenant.clone(),
                reference: route.reference.clone(),
                vault_path: route.vault_path,
                engine: route.engine,
                field: route.field,
                header_name: "authorization".to_owned(),
                header_prefix: "Bearer".to_owned(),
                kind,
            });
            if vault_routes
                .insert(
                    backend.clone(),
                    VaultRouteBinding::new(&backend, RouteKind::ToolBackend, secret),
                )
                .is_some()
            {
                return Err(SecurityAdapterError::Refused(
                    "a vault backend is repeated".to_owned(),
                ));
            }
        }
        if vault_routes.is_empty() {
            return Err(SecurityAdapterError::Refused(
                "the vault broker names no backend".to_owned(),
            ));
        }
        let vault = HashiCorpVault::start(
            HashiCorpConfig {
                server: Destination {
                    address: Address::new(&file.vault.host, file.vault.port).map_err(|error| {
                        SecurityAdapterError::Refused(format!("vault address: {error}"))
                    })?,
                    expected: ExpectedServer::Exact(
                        SpiffeId::parse(&file.vault.server_spiffe_id).map_err(|error| {
                            SecurityAdapterError::Refused(format!("vault server: {error}"))
                        })?,
                    ),
                },
                login: CertLogin::cert(&file.vault.login_role),
                secrets,
            },
            Client::new(identity),
            clock,
        )
        .map_err(|error| SecurityAdapterError::Refused(format!("vault: {error}")))?;

        Ok(Self {
            advisor,
            relationship,
            spool,
            stream: node,
            vault_broker: VaultBroker::default(),
            vault,
            vault_routes,
            tenant: file.vault.tenant,
        })
    }

    /// Wraps `fallback` so configured backends broker credentials, and fails
    /// closed when the release authority cannot be created.
    ///
    /// # Errors
    /// [`SecurityAdapterError::Deployment`] when the proof key cannot be drawn.
    pub fn wrap_exchange<X: ExchangeSource>(
        self,
        fallback: X,
        clock: Arc<dyn Clock>,
    ) -> Result<ArmedExchange<X>, SecurityAdapterError> {
        let exchange = VaultBrokerExchange::new(
            fallback,
            self.vault_broker,
            Box::new(self.vault),
            self.vault_routes,
            self.tenant,
            clock,
        )?;
        Ok((
            exchange,
            self.advisor,
            self.relationship,
            self.spool,
            self.stream,
        ))
    }
}

type ArmedExchange<X> = (
    VaultBrokerExchange<X>,
    OpaAdvisor,
    Arc<RelationshipGate>,
    Spool,
    NodeInstanceId,
);

/// Attaches the advisor, relationship gate and receipt spool to `deployment`.
///
/// # Errors
/// [`DeploymentError`] when the spool gate cannot draw its argument key.
pub fn attach_gates<X: ExchangeSource>(
    deployment: Deployment<X>,
    advisor: OpaAdvisor,
    relationship: Arc<RelationshipGate>,
    spool: &Spool,
    stream: NodeInstanceId,
) -> Result<Deployment<X>, DeploymentError> {
    deployment
        .with_opa_advisor(advisor)
        .with_relationship_gate(relationship)
        .with_receipt_spool(spool.recorder(), stream, 1)
}

fn read_file(path: &Path) -> Result<File, SecurityAdapterError> {
    let bytes = crate::files::read_private(path, crate::files::MAX_SMALL_FILE_BYTES)
        .map_err(|error| SecurityAdapterError::Io(error.to_string()))?;
    parse_json_object(&bytes).map_err(|error| SecurityAdapterError::Parse(error.to_string()))
}

fn parse_json_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, serde_json::Error> {
    struct ObjectOnly<T>(std::marker::PhantomData<T>);

    impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for ObjectOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    use serde::Deserializer as _;

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = de.deserialize_map(ObjectOnly(std::marker::PhantomData))?;
    de.end()?;
    Ok(value)
}

fn read_sealing_key(path: &Path) -> Result<SealingKey, SecurityAdapterError> {
    // `read_seed` opens the descriptor with `O_NOFOLLOW`, checks the owner,
    // mode, and length on that descriptor, and wipes the seed when it drops.
    let seed = crate::files::read_seed(path)
        .map_err(|error| SecurityAdapterError::Io(format!("sealing key: {error}")))?;
    let secret = Secret::<32>::from_slice(seed.as_ref()).ok_or_else(|| {
        SecurityAdapterError::Refused("the receipt spool sealing key must be 32 bytes".to_owned())
    })?;
    SealingKey::new(&secret)
        .map_err(|error| SecurityAdapterError::Refused(format!("sealing key: {error}")))
}

fn credential_kind(kind: &str) -> Result<CredentialKind, SecurityAdapterError> {
    match kind {
        "short_lived_access_token" => Ok(CredentialKind::ShortLivedAccessToken),
        "short_lived_api_key" => Ok(CredentialKind::ShortLivedApiKey),
        _ => Err(SecurityAdapterError::Refused(format!(
            "vault credential kind {kind} is not a short-lived kind"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_spool_requires_a_named_ledger_and_peer_uid() {
        let mut config = serde_json::json!({
            "directory": "/data/spool",
            "capacity": 1048576,
            "sealing_key": "/data/seal"
        });
        assert!(serde_json::from_value::<SpoolFile>(config.clone()).is_err());
        config["ledger_socket"] = "/run/audit/ledger.sock".into();
        assert!(serde_json::from_value::<SpoolFile>(config.clone()).is_err());
        config["ledger_uid"] = 10007.into();
        assert!(serde_json::from_value::<SpoolFile>(config).is_ok());
    }

    #[test]
    fn parse_json_object_rejects_arrays_and_trailing_bytes() {
        let valid = br#"{"directory":"/data/spool","capacity":1048576,"sealing_key":"/data/seal","ledger_socket":"/run/audit/ledger.sock","ledger_uid":10007}"#;
        assert!(parse_json_object::<SpoolFile>(valid).is_ok());
        assert!(
            parse_json_object::<SpoolFile>(
                br#"["/data/spool",1048576,"/data/seal","/run/audit/ledger.sock",10007]"#
            )
            .is_err()
        );
        let mut with_trailing = valid.to_vec();
        with_trailing.extend_from_slice(b" {}");
        assert!(parse_json_object::<SpoolFile>(&with_trailing).is_err());
        assert!(parse_json_object::<SpoolFile>(b"null").is_err());
    }
}
