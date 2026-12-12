use std::collections::BTreeSet;
use std::future::Future;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, Sha256Digest, SpiffeId, SystemClock};
use tatarus_crypto::dsse::Envelope;
use tatarus_net::{
    Address, Client, IdentityPaths, IdentitySource, ServerTls, ServerTlsPolicy, server_config,
};
use tatarus_revocation_api::events::{EventPolicy, EventWriter, serve_events};
use tatarus_revocation_api::{DistributionClient, ReaderPolicy, serve_distribution};
use tatarus_revocation_state::{local_file, revocation::Authority};
use tatarus_trust::{TrustRoots, VersionGuard};
use tokio::net::TcpListener;
use tokio::sync::watch;

const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;
const RELOAD_INTERVAL: Duration = Duration::from_secs(5);
const WORKLOAD_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(10);
const POLICY_VERSION_STATE: &str = "reader-policy-versions.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PemFiles {
    certificate_chain: PathBuf,
    private_key: PathBuf,
    trust_bundle: PathBuf,
}

impl From<PemFiles> for IdentityPaths {
    fn from(files: PemFiles) -> Self {
        Self {
            certificate_chain: files.certificate_chain,
            private_key: files.private_key,
            trust_bundle: files.trust_bundle,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadFiles {
    workload_api_socket: PathBuf,
    spiffe_id: SpiffeId,
    #[serde(default)]
    spire_agent_uid: Option<u32>,
    #[serde(default)]
    spire_agent_gid: Option<u32>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum IdentityFiles {
    Workload(WorkloadFiles),
    Pem(PemFiles),
}

impl IdentityFiles {
    async fn load(self) -> Result<Arc<IdentitySource>> {
        let clock = Arc::new(SystemClock);
        match self {
            Self::Workload(files) => {
                if let Some(uid) = files.spire_agent_uid {
                    let policy = tatarus_net::PeerCredPolicy {
                        uid,
                        gid: files.spire_agent_gid,
                    };
                    Ok(IdentitySource::from_workload_api_with_peer_policy(
                        files.workload_api_socket,
                        files.spiffe_id,
                        clock,
                        WORKLOAD_BOOTSTRAP_TIMEOUT,
                        Some(policy),
                    )
                    .await?)
                } else {
                    Ok(IdentitySource::from_workload_api(
                        files.workload_api_socket,
                        files.spiffe_id,
                        clock,
                        WORKLOAD_BOOTSTRAP_TIMEOUT,
                    )
                    .await?)
                }
            }
            Self::Pem(files) => {
                let source = IdentitySource::from_files_pinned(files.into(), clock)?;
                // The file watcher holds a weak reference to the source.
                drop(source.spawn_reloader(RELOAD_INTERVAL));
                Ok(source)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerFiles {
    bind: SocketAddr,
    identity: IdentityFiles,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    reader_policy: PathBuf,
    #[serde(default)]
    idp_events: Option<EventFiles>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventFiles {
    bind: SocketAddr,
    policy: PathBuf,
    mapper_host: String,
    mapper_port: u16,
}

struct EventListener {
    listener: TcpListener,
    policy: EventPolicy,
    client: Client,
    mapper: Address,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientFiles {
    host: String,
    port: u16,
    authority: SpiffeId,
    identity: IdentityFiles,
}

pub(crate) struct Listener {
    listener: TcpListener,
    tls: ServerTls,
    readers: BTreeSet<SpiffeId>,
    events: Option<EventListener>,
    _versions: VersionGuard,
}

impl Listener {
    pub(crate) async fn open(config: &Path, socket_dir: &Path, cluster: &str) -> Result<Self> {
        let files: ServerFiles =
            crate::read_checkpoint(config).context("read revocation listener config")?;
        let roots = TrustRoots::load(
            &read_policy_file(&files.trust_roots)?,
            &files.trust_roots_sha256,
        )
        .context("load pinned deployment trust roots")?;
        let identity = files
            .identity
            .load()
            .await
            .context("load the revocation authority's SVID")?;
        let envelope: Envelope = parse_as(
            &read_policy_file(&files.reader_policy)?,
            &Limits {
                max_bytes: usize::try_from(MAX_POLICY_FILE_BYTES)?,
                ..Limits::DEFAULT
            },
        )
        .context("read signed revocation reader policy")?;
        let tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: [roots.trust_domain().clone()].into(),
                require_pod_uid: true,
            },
        )
        .context("configure revocation mTLS")?;
        let listener = TcpListener::bind(files.bind)
            .await
            .context("bind revocation mTLS listener")?;
        let versions = VersionGuard::open(&socket_dir.join(POLICY_VERSION_STATE))
            .context("open durable revocation reader policy versions")?;
        let readers = ReaderPolicy::verify(
            &envelope,
            &roots,
            &versions,
            cluster,
            identity.current().spiffe_id(),
            SystemClock.now(),
        )?
        .into_readers();
        let events = if let Some(files) = files.idp_events {
            let envelope: Envelope = parse_as(
                &read_policy_file(&files.policy)?,
                &Limits {
                    max_bytes: usize::try_from(MAX_POLICY_FILE_BYTES)?,
                    ..Limits::DEFAULT
                },
            )
            .context("read signed IdP delivery policy")?;
            let mapper = Address::new(&files.mapper_host, files.mapper_port)
                .context("invalid subject mapper address")?;
            let listener = TcpListener::bind(files.bind)
                .await
                .context("bind IdP event listener")?;
            let policy = EventPolicy::verify(
                &envelope,
                &roots,
                &versions,
                cluster,
                identity.current().spiffe_id(),
                SystemClock.now(),
            )
            .context("verify IdP delivery policy")?;
            Some(EventListener {
                listener,
                policy,
                client: Client::new(identity),
                mapper,
            })
        } else {
            None
        };
        Ok(Self {
            listener,
            tls,
            readers,
            events,
            _versions: versions,
        })
    }

    pub(crate) async fn run(
        self,
        authority: Arc<Mutex<Authority>>,
        updates: watch::Sender<()>,
        shutdown: impl Future<Output = ()>,
    ) {
        let Some(events) = self.events else {
            serve_distribution(
                self.listener,
                self.tls,
                authority,
                self.readers,
                updates.subscribe(),
                shutdown,
            )
            .await;
            return;
        };
        let (stop, mut stopped) = watch::channel(());
        let distribution = serve_distribution(
            self.listener,
            self.tls.clone(),
            authority.clone(),
            self.readers,
            updates.subscribe(),
            async move {
                shutdown.await;
                stop.send_replace(());
            },
        );
        let writer = EventWriter {
            authority,
            updates,
            client: events.client,
            mapper: events.mapper,
            clock: Arc::new(SystemClock),
        };
        let intake = serve_events(
            events.listener,
            self.tls,
            events.policy,
            writer,
            async move {
                let _stopped = stopped.changed().await;
            },
        );
        tokio::join!(distribution, intake);
    }
}

pub(crate) async fn client(config: &Path) -> Result<DistributionClient> {
    let files: ClientFiles =
        crate::read_checkpoint(config).context("read revocation watcher config")?;
    let address =
        Address::new(&files.host, files.port).context("invalid revocation authority address")?;
    let identity = files
        .identity
        .load()
        .await
        .context("load the revocation watcher's SVID")?;
    Ok(DistributionClient::new(
        Client::new(identity),
        address,
        files.authority,
    ))
}

fn read_policy_file(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    local_file::open_trusted_read(path)?
        .take(MAX_POLICY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len())? <= MAX_POLICY_FILE_BYTES,
        "revocation policy file exceeds 1 MiB"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;

    use serde_json::{Value, json};
    use tatarus_canon::canonical_bytes_of;
    use tatarus_core::{KeyCustody, PersonId, PodUid, TrustDomain};
    use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
    use tatarus_devpki::DevCa;
    use tatarus_revocation_api::ReaderPolicyError;
    use tatarus_revocation_state::revocation::{Head, PullEnd, PullRequest, Replica, unix_ms};
    use tatarus_trust::{
        Role, TrustRoot, TrustRootsDocument, TrustSigner, payload_type, sign_statement,
    };
    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn network_identity_selects_one_source() {
        let native = json!({
            "workload_api_socket": "/run/spire/agent.sock",
            "spiffe_id": "spiffe://drill.example/ns/rehearsal/sa/reader-0"
        });
        assert!(matches!(
            serde_json::from_value::<IdentityFiles>(native.clone()),
            Ok(IdentityFiles::Workload(_))
        ));
        let mut mixed = native;
        mixed
            .as_object_mut()
            .unwrap()
            .insert("certificate_chain".into(), json!("/cert.pem"));
        assert!(serde_json::from_value::<IdentityFiles>(mixed).is_err());
    }

    fn pem_files(dir: &Path, ca: &DevCa, id: &SpiffeId, pod: &PodUid) -> Result<Value> {
        fs::create_dir(dir)?;
        let leaf =
            ca.issue_workload(id, Some(pod), Duration::from_secs(3600), SystemClock.now())?;
        let chain = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let bundle = dir.join("bundle.pem");
        crate::write_new(&chain, leaf.cert_chain_pem().as_bytes())?;
        crate::write_new(&key, leaf.private_key_pem().as_bytes())?;
        crate::write_new(&bundle, ca.bundle_pem().as_bytes())?;
        Ok(json!({"certificate_chain":chain, "private_key":key, "trust_bundle":bundle}))
    }

    #[tokio::test]
    async fn listener_uses_signed_cluster_readers_and_refuses_rollback_on_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let now = SystemClock.now();
        let domain = TrustDomain::parse("drill.example")?;
        let authority = SpiffeId::parse("spiffe://drill.example/ns/rig/sa/revocation")?;
        let reader = SpiffeId::parse("spiffe://drill.example/ns/rig/sa/reader")?;
        let ca = DevCa::generate(&domain)?;
        let server_pem = pem_files(
            &dir.path().join("server"),
            &ca,
            &authority,
            &PodUid::parse("server-pod")?,
        )?;
        let reader_pem = pem_files(
            &dir.path().join("reader"),
            &ca,
            &reader,
            &PodUid::parse("reader-pod")?,
        )?;
        let signer = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
        let root = SigningKey::generate(SignatureAlgorithm::Es256)?;
        let expires = now.plus(Duration::from_secs(3600));
        let roots = TrustRootsDocument::new(
            domain,
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: tatarus_crypto::keymanager::RootKeyClass::Issuer,
                key: root.public_key(),
                not_before: now,
                not_after: expires,
            }],
            vec![TrustSigner {
                subject: PersonId::parse("person:drill-admin")?,
                key: signer.public_key(),
                roles: [Role::PlatformAdmin].into(),
                not_after: expires,
            }],
        )
        .to_canonical_bytes()?;
        let roots_path = dir.path().join("roots.json");
        crate::write_new(&roots_path, &roots)?;

        let policy_path = dir.path().join("reader-policy.json");
        let write_policy = |cluster: &str, version: u64| -> Result<()> {
            let payload = canonical_bytes_of(&json!({
                "cluster":cluster, "version":version, "authority":authority, "readers":[reader],
            }))?;
            let envelope = sign_statement(payload_type::REVOCATION_READERS, &payload, &[&signer])?;
            fs::write(&policy_path, canonical_bytes_of(&envelope)?)?;
            Ok(())
        };
        let server_config = dir.path().join("server-config.json");
        crate::write_new(
            &server_config,
            &canonical_bytes_of(&json!({
                "bind":"127.0.0.1:0", "identity":server_pem, "trust_roots": roots_path,
                "trust_roots_sha256":sha256(&roots), "reader_policy":policy_path,
            }))?,
        )?;

        write_policy("different-cluster", 9)?;
        assert!(matches!(
            Listener::open(&server_config, dir.path(), "drill").await,
            Err(error) if matches!(error.downcast_ref(), Some(ReaderPolicyError::Scope)),
        ));
        write_policy("drill", 2)?;
        let listener = Listener::open(&server_config, dir.path(), "drill").await?;
        assert!(listener.events.is_none());
        drop(listener);
        let event_path = dir.path().join("delivery.dsse.json");
        let events_config = dir.path().join("event-server.json");
        let mut config: Value = crate::read_checkpoint(&server_config)?;
        config["idp_events"] = json!({
            "bind":"127.0.0.1:0", "policy":event_path,
            "mapper_host":"127.0.0.1", "mapper_port":8443
        });
        crate::write_new(&events_config, &canonical_bytes_of(&config)?)?;
        let provider = SigningKey::generate(SignatureAlgorithm::Es256)?;
        let delivery = |version: u64| -> Result<()> {
            let payload = canonical_bytes_of(&json!({
                "cluster":"drill", "version":version, "authority":authority, "expires_at":expires,
                "relay":"spiffe://drill.example/ns/rig/sa/relay",
                "mapper":"spiffe://drill.example/ns/rig/sa/mapper",
                "audience":"https://example.org/events",
                "issuers":[{
                    "name":"acme","issuer":"https://acme.example", "tenant":"acme",
                    "subject_issuers":["https://acme.example"],
                    "events":["https://schemas.openid.net/secevent/caep/event-type/session-revoked"],
                    "keys":[{"algorithm":"ES256","jwk":provider.public_key()}],
                }]
            }))?;
            let signed = sign_statement(payload_type::IDP_DELIVERY, &payload, &[&signer])?;
            fs::write(&event_path, canonical_bytes_of(&signed)?)?;
            Ok(())
        };
        assert!(
            Listener::open(&events_config, dir.path(), "drill")
                .await
                .is_err()
        );
        delivery(5)?;
        let listener = Listener::open(&events_config, dir.path(), "drill").await?;
        let events = listener.events.as_ref().context("event listener missing")?;
        assert_ne!(
            events.listener.local_addr()?,
            listener.listener.local_addr()?
        );
        let address = listener.listener.local_addr()?;
        let client_config = dir.path().join("reader-config.json");
        crate::write_new(
            &client_config,
            &canonical_bytes_of(&json!({
                "host":"127.0.0.1", "port":address.port(), "identity":reader_pem, "authority":authority,
            }))?,
        )?;

        let journal = dir.path().join("journal");
        Authority::initialize(&journal)?;
        let entry = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
        let freshness = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
        let mut replica = Replica::new("drill", entry.public_key(), freshness.public_key())?;
        let journal = Arc::new(Mutex::new(Authority::open(
            &journal, "drill", entry, freshness,
        )?));
        let (updates, _events) = watch::channel(());
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(listener.run(journal, updates, async {
            let _stop = stopped.await;
        }));
        let request = PullRequest {
            head: Head::default(),
            challenge: [42; 32],
        };
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(5))
            .context("test deadline")?;
        let page = client(&client_config)
            .await?
            .pull(&request, deadline)
            .await?;
        assert!(page.entries.is_empty());
        let PullEnd::Heartbeat(heartbeat) = page.end else {
            anyhow::bail!("expected the signed empty head");
        };
        replica.apply_pull_heartbeat(&heartbeat, unix_ms()?, Instant::now(), request.challenge)?;
        stop.send(())
            .map_err(|()| anyhow::anyhow!("listener closed early"))?;
        tokio::time::timeout(Duration::from_secs(5), server).await??;

        delivery(4)?;
        assert!(matches!(
            Listener::open(&events_config, dir.path(), "drill").await,
            Err(error) if matches!(error.downcast_ref(), Some(tatarus_revocation_api::events::PolicyError::Version(_))),
        ));
        write_policy("drill", 1)?;
        assert!(matches!(
            Listener::open(&server_config, dir.path(), "drill").await,
            Err(error) if matches!(error.downcast_ref(), Some(ReaderPolicyError::Version(_))),
        ));
        Ok(())
    }
}
