//! Configuration that arms Gate 5, the OPA advisor, the receipt spool and
//! Gate 7 on the shipped processing server.
//!
//! A missing file, a partial file, or a value the adapters refuse stops the
//! process before it listens. Nothing here substitutes a default that would
//! let a call through.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tatarus_advisor_opa::{DecisionPath, OpaAdvisor, OpaConfig};
use tatarus_audit_ledger::NodeInstanceId;
use tatarus_core::{BackendName, Clock, Namespace, RouteId, SpiffeId};
use tatarus_crypto::aead::SealingKey;
use tatarus_crypto::{Secret, Signer};
use tatarus_net::{Address, Client, Destination, ExpectedServer, IdentitySource, PeerCredPolicy};
use tatarus_receipt_spool::{
    LedgerLink, LinkError, NoObserver, Position, Spool, SpoolConfig, Spooled,
};
use tatarus_relationship::{
    MAX_CACHE_ENTRIES, MAX_CACHE_TTL, Relation, RelationshipAdapter, StoreId,
};
use tatarus_relationship_openfga::{Mapping, ModelId, OpenFgaConfig, OpenFgaStore};
use tatarus_vault::{CredentialKind, ExternalVaultKind, RouteKind, VaultBroker, VaultSecretRef};
use tatarus_vault_hashicorp::{CertLogin, HashiCorpConfig, HashiCorpVault, SecretSpec};

use super::exchange::ExchangeSource;
use super::relationship::{RelationshipGate, RelationshipRouteRule};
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
    routes: Vec<RelationshipRouteFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationshipRouteFile {
    route: String,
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
    backend: String,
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

struct HoldingLedger;

impl LedgerLink for HoldingLedger {
    fn position(&mut self) -> Result<Position, LinkError> {
        Ok(Position {
            receipts: 0,
            checkpoints: 0,
        })
    }

    fn deliver(&mut self, _entries: &[Spooled]) -> Result<(), LinkError> {
        Err(LinkError::Unavailable)
    }

    fn close_flushed(&mut self) -> Result<(), LinkError> {
        Ok(())
    }
}

impl SecurityAdapters {
    /// Reads `path` and starts every adapter. A failure starts none of the
    /// listeners the process would serve on.
    ///
    /// # Errors
    /// [`SecurityAdapterError`] when the file or any adapter is refused.
    pub fn load(
        path: &Path,
        identity: Arc<IdentitySource>,
        node: NodeInstanceId,
        signer: Arc<dyn Signer>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SecurityAdapterError> {
        let file = read_file(path)?;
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
            let id = RouteId::parse(&route.route).map_err(|error| {
                SecurityAdapterError::Refused(format!("relationship route: {error}"))
            })?;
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
            if routes.insert(id, rule).is_some() {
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
        let store = OpenFgaStore::start(
            OpenFgaConfig {
                server: Destination {
                    address: Address::new(&file.relationship.host, file.relationship.port)
                        .map_err(|error| {
                            SecurityAdapterError::Refused(format!("relationship address: {error}"))
                        })?,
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
            },
            Client::new(Arc::clone(&identity)),
        )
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
        let spool = Spool::open(
            SpoolConfig::new(
                file.receipt_spool.directory,
                node.clone(),
                file.receipt_spool.capacity,
            ),
            sealing,
            signer,
            Arc::clone(&clock),
            Box::new(HoldingLedger),
            Arc::new(NoObserver),
        )
        .map_err(|error| SecurityAdapterError::Refused(format!("receipt spool: {error}")))?;

        let mut vault_routes = BTreeMap::new();
        let mut secrets = Vec::new();
        for route in file.vault.routes {
            let backend = BackendName::parse(&route.backend).map_err(|error| {
                SecurityAdapterError::Refused(format!("vault backend: {error}"))
            })?;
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
            vault_broker: VaultBroker::new(Duration::from_millis(250)),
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
    let metadata = fs::metadata(path).map_err(|error| {
        SecurityAdapterError::Io(format!("cannot read {}: {error}", path.display()))
    })?;
    if !metadata.is_file() {
        return Err(SecurityAdapterError::Io(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mode = metadata.permissions().mode() & 0o077;
    if mode != 0 {
        return Err(SecurityAdapterError::Io(format!(
            "{} is writable by group or others",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(|error| {
        SecurityAdapterError::Io(format!("cannot read {}: {error}", path.display()))
    })?;
    serde_json::from_slice(&bytes).map_err(|error| SecurityAdapterError::Parse(error.to_string()))
}

fn read_sealing_key(path: &Path) -> Result<SealingKey, SecurityAdapterError> {
    let metadata = fs::metadata(path).map_err(|error| {
        SecurityAdapterError::Io(format!("sealing key {}: {error}", path.display()))
    })?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(SecurityAdapterError::Io(format!(
            "sealing key {} is readable by group or others",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(|error| {
        SecurityAdapterError::Io(format!("sealing key {}: {error}", path.display()))
    })?;
    let secret = Secret::<32>::from_slice(&bytes).ok_or_else(|| {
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
