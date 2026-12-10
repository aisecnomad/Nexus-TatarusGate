//! Start-up: every file the configuration names is read, verified and
//! turned into a port, or the gateway does not start.
//!
//! The order is fixed, and the first failure ends it with a
//! [`StartupError`] whose message names the part, never a path or a value:
//!
//! 1. values: SPIFFE IDs, digests, URIs, tiers and limits parse, and the
//!    decision deadline sits below the declared Envoy `message_timeout`;
//! 2. the declared Envoy configuration passes `audit_envoy_config`, and the
//!    stream settings derived from it pass `audit_stream_settings`;
//! 3. the trust roots match their pinned digest;
//! 4. the gateway's own X.509-SVID loads and a mutual-TLS handshake with
//!    itself yields its verified [`PeerIdentity`], which names a pod
//!    instance and is the egress certificate the configuration declares:
//!    the Token Service binds exchanged credentials to it;
//! 5. the platform policy bundle verifies (two policy signers, rollback
//!    guard, floor monotonicity);
//! 6. the Registry verifies (two reviewers, rollback guard) and every tool's
//!    input schema compiles;
//! 7. the WAL replica opens, the audit key's node chain verifies, and its
//!    custody attestation proves hardware custody when the Registry has a
//!    high-impact tool;
//! 8. the revocation authority's entry and freshness keys load;
//! 9. the Token Service starts from its key store and signed entry catalog.
//!
//! The caller of each request is verified against the same identity source
//! as the gateway's own listener ([`ForwardedChainVerifier`]): its trust
//! bundle, its certificate deny list and its clock.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    Clock, ResourceUri, Sha256Digest, SpiffeId, SystemClock, TrustDomain, TrustTier,
};
use tatarus_crypto::sig::PublicKey;
use tatarus_crypto::{KeyHandle, SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore};
use tatarus_envoy::{audit_envoy_config, audit_stream_settings};
use tatarus_net::{
    Address, Client, ExpectedServer, IdentityPaths, IdentitySource, PeerIdentity, ServerTls,
    ServerTlsPolicy, client_config, server_config,
};
use tatarus_registry::Registry;
use tatarus_revocation_api::DistributionClient;
use tatarus_revocation_state::revocation::Replica;
use tatarus_token_service::{MIN_ENTRY_REVIEWERS, SignedEntryCatalog, TokenService};
use tatarus_trust::{NodeChain, TrustRoots, VersionGuard};
use tatarus_wal::client::ReplicaSpec;
use tatarus_wal::{NodeSigner, Replication, WalClient};

use crate::adapters::caller::ForwardedChainVerifier;
use crate::adapters::engine::{BundleError, EnginePolicy, PrincipalDefaults, load_bundle};
use crate::adapters::registry::RegistryCatalog;
use crate::adapters::revocation::ReplicaRevocation;
use crate::adapters::token::TokenServiceAdapter;
use crate::adapters::tree::ReplicaTreeState;
use crate::adapters::wal::{IntentDefaults, LocalReplica, WalIntentLog};
use crate::config::{GatewayConfig, StartupError};
use crate::ports::{Admission, Backends};
use crate::server::ServeOptions;
use crate::service::{Gateway, GatewaySettings};

/// The largest file start-up reads.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Everything the binary runs.
pub struct Assembled {
    /// The gRPC service.
    pub gateway: Arc<Gateway>,
    /// The listener's TLS configuration.
    pub tls: Arc<ServerTls>,
    /// The listener's options, with Envoy's pinned identity.
    pub options: ServeOptions,
    /// The revocation copy, to be fed.
    pub revocation: ReplicaRevocation,
    /// The client that feeds it.
    pub distribution: DistributionClient,
    /// How often to pull.
    pub poll_interval: Duration,
}

impl std::fmt::Debug for Assembled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assembled")
            .field("gateway", &self.gateway)
            .field("options", &self.options)
            .field("revocation", &self.revocation)
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

/// Reads at most [`MAX_FILE_BYTES`] of `path`.
fn read_file(path: &Path, error: StartupError) -> Result<Vec<u8>, StartupError> {
    let file = std::fs::File::open(path).map_err(|_| error)?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| error)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_FILE_BYTES) {
        return Err(error);
    }
    Ok(bytes)
}

/// Reads the configuration file at `path`.
///
/// # Errors
/// [`StartupError::Config`] when it cannot be read or parsed.
pub fn read_config(path: &Path) -> Result<GatewayConfig, StartupError> {
    GatewayConfig::parse(&read_file(path, StartupError::Config)?)
}

fn millis(ms: u64) -> Result<Duration, StartupError> {
    if ms == 0 {
        return Err(StartupError::Value);
    }
    Ok(Duration::from_millis(ms))
}

fn spiffe(text: &str) -> Result<SpiffeId, StartupError> {
    SpiffeId::parse(text).map_err(|_| StartupError::Value)
}

fn digest(text: &str) -> Result<Sha256Digest, StartupError> {
    Sha256Digest::from_hex(text).map_err(|_| StartupError::Value)
}

fn address(text: &str) -> Result<Address, StartupError> {
    let (host, port) = text.rsplit_once(':').ok_or(StartupError::Value)?;
    let port: u16 = port.parse().map_err(|_| StartupError::Value)?;
    Address::new(host, port).map_err(|_| StartupError::Value)
}

/// The values that are not files, parsed.
struct Values {
    envoy: SpiffeId,
    egress: Sha256Digest,
    trust_domains: BTreeSet<TrustDomain>,
    roots_digest: Sha256Digest,
    node: SpiffeId,
    token_service: SpiffeId,
    issuer: ResourceUri,
    authority: SpiffeId,
    authority_address: Address,
    trust_tier: TrustTier,
    check_deadline: Duration,
    decision_deadline: Duration,
    handle_ttl: Duration,
    handshake_timeout: Duration,
    drain_timeout: Duration,
    wal_deadline: Duration,
    call_window: Duration,
    poll_interval: Duration,
}

fn values(config: &GatewayConfig) -> Result<Values, StartupError> {
    let limits = &config.limits;
    let trust_domains = config
        .tls
        .trust_domains
        .iter()
        .map(|d| TrustDomain::parse(d).map_err(|_| StartupError::Value))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let values = Values {
        envoy: spiffe(&config.envoy.spiffe_id)?,
        egress: digest(&config.envoy.egress_certificate_sha256)?,
        trust_domains,
        roots_digest: digest(&config.trust_roots.sha256)?,
        node: spiffe(&config.wal.node_spiffe_id)?,
        token_service: spiffe(&config.token_service.spiffe_id)?,
        issuer: ResourceUri::parse(&config.token_service.issuer)
            .map_err(|_| StartupError::Value)?,
        authority: spiffe(&config.revocation.authority_spiffe_id)?,
        authority_address: address(&config.revocation.authority)?,
        trust_tier: TrustTier::new(config.engine.trust_tier).map_err(|_| StartupError::Value)?,
        check_deadline: millis(limits.check_deadline_ms)?,
        decision_deadline: millis(limits.decision_deadline_ms)?,
        handle_ttl: millis(limits.handle_ttl_ms)?,
        handshake_timeout: millis(limits.handshake_timeout_ms)?,
        drain_timeout: millis(limits.drain_timeout_ms)?,
        wal_deadline: millis(limits.wal_deadline_ms)?,
        call_window: millis(limits.call_window_ms)?,
        poll_interval: millis(config.revocation.poll_interval_ms)?,
    };
    let sizes_ok = limits.max_message_bytes > 0
        && limits.max_handles > 0
        && limits.max_in_flight > 0
        && limits.max_connections > 0
        && limits.max_concurrent_streams > 0
        && limits.max_header_list_bytes > 0;
    let ordered = values.wal_deadline < values.decision_deadline
        && config
            .envoy
            .runtime
            .ext_proc
            .message_timeout
            .is_some_and(|timeout| values.decision_deadline < timeout);
    if values.trust_domains.is_empty()
        || !values
            .trust_domains
            .iter()
            .any(|domain| domain.as_str() == values.envoy.trust_domain())
        || config.engine.tenant.is_empty()
        || config.revocation.tenant.is_empty()
        || !sizes_ok
        || !ordered
    {
        return Err(StartupError::Value);
    }
    Ok(values)
}

/// A mutual-TLS handshake of the gateway with itself, in memory: the
/// [`PeerIdentity`] the server side verifies is the gateway's own, which
/// the Token Service binds into child tokens as the forwarder.
async fn own_identity(
    tls: &ServerTls,
    source: Arc<IdentitySource>,
) -> Result<PeerIdentity, StartupError> {
    let own = source.current().spiffe_id().clone();
    let client =
        client_config(source, ExpectedServer::Exact(own)).map_err(|_| StartupError::Identity)?;
    let (outbound, inbound) = tokio::io::duplex(64 * 1024);
    let (server, client) = tokio::join!(tls.accept(inbound), client.connect(outbound));
    client.map_err(|_| StartupError::Identity)?;
    let (_, peer) = server.map_err(|_| StartupError::Identity)?;
    Ok(peer)
}

/// Builds every part of the gateway from `config`.
///
/// # Errors
/// The [`StartupError`] of the first part that does not verify.
pub async fn assemble(config: &GatewayConfig) -> Result<Assembled, StartupError> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let values = values(config)?;

    // 2. The declared Envoy configuration.
    audit_envoy_config(&config.envoy.runtime).map_err(|_| StartupError::EnvoyConfig)?;
    let stream = config.envoy.stream_settings();
    audit_stream_settings(&stream).map_err(|_| StartupError::EnvoyConfig)?;

    // 3. Trust roots.
    let roots = TrustRoots::load(
        &read_file(&config.trust_roots.path, StartupError::TrustRoots)?,
        &values.roots_digest,
    )
    .map_err(|_| StartupError::TrustRoots)?;
    if !values.trust_domains.contains(roots.trust_domain()) {
        return Err(StartupError::TrustRoots);
    }

    // 4. The gateway's own identity.
    let source = IdentitySource::from_files(
        IdentityPaths {
            certificate_chain: config.tls.certificate_chain.clone(),
            private_key: config.tls.private_key.clone(),
            trust_bundle: config.tls.trust_bundle.clone(),
        },
        Arc::clone(&clock),
    )
    .map_err(|_| StartupError::Identity)?;
    let tls = server_config(
        Arc::clone(&source),
        ServerTlsPolicy {
            allowed_trust_domains: values.trust_domains.clone(),
            require_pod_uid: false,
        },
    )
    .map_err(|_| StartupError::Identity)?;
    let gateway_peer = own_identity(&tls, Arc::clone(&source)).await?;
    // The Token Service admits a forwarder only with a pod instance, and
    // binds what it mints to the forwarder's certificate, which Envoy must
    // present upstream: anything else refuses every exchange, so it refuses
    // here instead.
    if gateway_peer.pod_uid().is_none() || gateway_peer.certificate_thumbprint() != &values.egress {
        return Err(StartupError::Identity);
    }
    let callers = Arc::new(ForwardedChainVerifier::new(Arc::clone(&source)));

    // 5. The policy bundle.
    let now = clock.now();
    let bundle = load_bundle(
        &read_file(&config.policy_bundle.path, StartupError::PolicyBundle)?,
        roots.trust_domain(),
        &roots,
        &config.policy_bundle.version_state,
        now,
    )
    .map_err(|_| StartupError::PolicyBundle)?;

    // 6. The Registry, and the Engine over both.
    let guard =
        VersionGuard::open(&config.registry.version_state).map_err(|_| StartupError::Registry)?;
    let registry = Registry::load(
        &read_file(&config.registry.path, StartupError::Registry)?,
        &roots,
        &guard,
        now,
    )
    .map_err(|_| StartupError::Registry)?;
    let catalog = Arc::new(RegistryCatalog::new(registry));
    let engine = EnginePolicy::new(
        bundle.store,
        Arc::clone(&catalog),
        config.engine.tenant.clone(),
        PrincipalDefaults {
            trust_tier: values.trust_tier,
            autonomy_level: config.engine.autonomy_level,
            key_custody: roots.custody(),
        },
        Arc::clone(&clock),
    )
    .map_err(|e| match e {
        BundleError::Schema => StartupError::Registry,
        BundleError::Rejected | BundleError::NotPlatform => StartupError::PolicyBundle,
    })?;

    // 7. The WAL.
    let key = SigningKey::from_pkcs8(
        SignatureAlgorithm::Ed25519,
        &read_file(&config.wal.node_key_pkcs8, StartupError::Wal)?,
    )
    .map_err(|_| StartupError::Wal)?;
    let chain: NodeChain =
        serde_json::from_slice(&read_file(&config.wal.node_chain, StartupError::Wal)?)
            .map_err(|_| StartupError::Wal)?;
    let signing: Arc<dyn Signer> = Arc::new(key);
    let signer =
        NodeSigner::new(signing, chain.clone(), &roots, now).map_err(|_| StartupError::Wal)?;
    if signer.subject() != &values.node {
        return Err(StartupError::Wal);
    }
    // A high-impact dispatch intent is signed only under attested hardware
    // custody. Refuse here rather than with a 503 on every such call.
    if !signer.custody().permits_high_impact() && catalog.has_high_impact_tool() {
        return Err(StartupError::WalCustody);
    }
    let local = LocalReplica::open(
        &config.wal.directory,
        values.node.clone(),
        chain,
        roots.clone(),
        Arc::clone(&clock),
    )
    .map_err(|_| StartupError::Wal)?;
    let wal = WalClient::with_deadline(
        Replication::single(ReplicaSpec {
            address: Address::from(config.listen),
            identity: values.node.clone(),
        }),
        Arc::new(local),
        values.wal_deadline,
    );
    let intents = WalIntentLog::new(
        wal,
        signer,
        Arc::clone(&clock),
        IntentDefaults {
            registry_version: catalog.version(),
            policy_bundle_version: bundle.version,
            call_window: values.call_window,
        },
        tokio::runtime::Handle::current(),
    );

    // 8. Revocation.
    let entry_key = PublicKey::from_jwk(&read_file(
        &config.revocation.entry_key_jwk,
        StartupError::Revocation,
    )?)
    .map_err(|_| StartupError::Revocation)?;
    let freshness_key = PublicKey::from_jwk(&read_file(
        &config.revocation.freshness_key_jwk,
        StartupError::Revocation,
    )?)
    .map_err(|_| StartupError::Revocation)?;
    let replica = Replica::new(&config.revocation.cluster, entry_key, freshness_key)
        .map_err(|_| StartupError::Revocation)?;
    let revocation = ReplicaRevocation::new(replica, config.revocation.tenant.clone());
    let distribution = DistributionClient::new(
        Client::new(Arc::clone(&source)),
        values.authority_address.clone(),
        values.authority.clone(),
    );

    // 9. The Token Service.
    let keys = SoftwareKeyStore::open(&config.token_service.key_store)
        .map_err(|_| StartupError::TokenService)?;
    let keys = KeyHandle::bind(Arc::new(keys), values.token_service.clone());
    let entries = SignedEntryCatalog::load_from_bytes(
        &read_file(
            &config.token_service.entry_catalog,
            StartupError::TokenService,
        )?,
        &roots,
        MIN_ENTRY_REVIEWERS,
        now,
    )
    .map_err(|_| StartupError::TokenService)?;
    let mut service = TokenService::new(
        values.token_service.clone(),
        values.issuer.clone(),
        SignatureAlgorithm::Es256,
        &keys,
        &roots,
        entries,
        now,
    )
    .map_err(|_| StartupError::TokenService)?;
    service.set_tree_state_lookup(Arc::new(ReplicaTreeState::new(
        revocation.clone(),
        Arc::clone(&catalog),
    )));
    let tokens = Arc::new(TokenServiceAdapter::new(
        service,
        roots,
        values.issuer,
        values.token_service,
        gateway_peer,
        Arc::clone(&clock),
    ));

    let limits = &config.limits;
    let backends = Backends {
        callers,
        catalog,
        tokens: tokens.clone(),
        revocation: Arc::new(revocation.clone()),
        engine: Arc::new(engine),
        intents: Arc::new(intents),
        exchange: tokens,
        admission: Arc::new(Admission::new(limits.max_in_flight)),
    };
    let gateway = Gateway::new(
        backends,
        GatewaySettings {
            max_message_bytes: limits.max_message_bytes,
            check_deadline: values.check_deadline,
            decision_deadline: values.decision_deadline,
            handle_ttl: values.handle_ttl,
            max_handles: limits.max_handles,
            stream,
            sender_cnf_thumbprint: values.egress,
            forward_client_cert: config.envoy.forward_client_cert_details,
        },
    );
    Ok(Assembled {
        gateway: Arc::new(gateway),
        tls: Arc::new(tls),
        options: ServeOptions {
            envoy_identity: values.envoy,
            handshake_timeout: values.handshake_timeout,
            max_connections: limits.max_connections,
            max_concurrent_streams: limits.max_concurrent_streams,
            max_header_list_size: limits.max_header_list_bytes,
            drain_timeout: values.drain_timeout,
        },
        revocation,
        distribution,
        poll_interval: values.poll_interval,
    })
}
