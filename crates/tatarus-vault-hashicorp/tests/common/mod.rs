//! What the adapter needs around it, made for a test: a workload
//! certificate authority, client identities, and a stand-in for a Vault
//! server behind a listener that speaks mutual TLS.
//!
//! The stand-in answers a certificate login and reads of secrets in the
//! shapes a real Vault 1.18.5 answers in (read from one by hand): a login
//! reply with `auth.client_token`, a leased secret with `lease_id` and
//! `lease_duration`, `403` with `permission denied` for a token it does not
//! know, `404` with an empty `errors` list. A test can queue an answer of
//! its own for the next read.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_core::{Clock, ManualClock, SpiffeId, SystemClock, TrustDomain, UnixMillis};
use tatarus_devpki::DevCa;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, PeerIdentity, ServerLimits,
    ServerTls, ServerTlsPolicy, WorkloadIdentity, read_limited, serve, server_config,
};
use tatarus_vault::{CredentialKind, ExternalVaultKind, VaultSecretRef};
use tatarus_vault_hashicorp::{CertLogin, HashiCorpConfig, HashiCorpVault, SecretSpec};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub(crate) const DOMAIN: &str = "dev.example";
pub(crate) const ROLE: &str = "tatarus";
pub(crate) const TENANT: &str = "acme";
pub(crate) const REFERENCE: &str = "billing/api-key";
pub(crate) const VAULT_PATH: &str = "database/creds/billing";
pub(crate) const FIELD: &str = "password";
/// The time the adapter's clock reads.
pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const HOUR: Duration = Duration::from_secs(60 * 60);

pub(crate) fn spiffe(account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{account}")).unwrap()
}

/// The identity of the egress gateway, which Vault admits.
pub(crate) fn gateway() -> SpiffeId {
    spiffe("gateway")
}

/// The identity Vault's listener proves.
pub(crate) fn vault_id() -> SpiffeId {
    spiffe("vault")
}

/// The reference a route names for the billing credential.
pub(crate) fn reference() -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, TENANT, REFERENCE).unwrap()
}

/// The billing credential: a leased password from Vault's database engine,
/// sent as an API key.
pub(crate) fn billing() -> SecretSpec {
    SecretSpec {
        tenant_id: TENANT.to_owned(),
        reference: REFERENCE.to_owned(),
        vault_path: VAULT_PATH.to_owned(),
        field: FIELD.to_owned(),
        header_name: "x-api-key".to_owned(),
        header_prefix: String::new(),
        kind: CredentialKind::ShortLivedApiKey,
    }
}

/// A secret at `vault_path`, named by `reference`.
pub(crate) fn spec(reference: &str, vault_path: &str) -> SecretSpec {
    SecretSpec {
        reference: reference.to_owned(),
        vault_path: vault_path.to_owned(),
        ..billing()
    }
}

/// A certificate authority and a runtime for the servers of one test.
pub(crate) struct World {
    pub(crate) ca: DevCa,
    runtime: tokio::runtime::Runtime,
}

impl World {
    pub(crate) fn new() -> Self {
        Self {
            ca: DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap(),
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
        }
    }

    pub(crate) fn identity(&self, id: &SpiffeId) -> Arc<IdentitySource> {
        let issued = self
            .ca
            .issue_workload(id, None, HOUR, SystemClock.now())
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(identity, Arc::new(SystemClock))
    }

    /// A client that presents `id`'s certificate.
    pub(crate) fn client(&self, id: &SpiffeId) -> Client {
        Client::new(self.identity(id))
    }

    /// An adapter for the Vault at `address` with `secrets`, as the
    /// gateway, dating credentials from [`T0`].
    pub(crate) fn vault_at(&self, address: SocketAddr, secrets: Vec<SecretSpec>) -> HashiCorpVault {
        self.vault_as(&gateway(), address, secrets)
    }

    /// As [`World::vault_at`], presenting `id`.
    pub(crate) fn vault_as(
        &self,
        id: &SpiffeId,
        address: SocketAddr,
        secrets: Vec<SecretSpec>,
    ) -> HashiCorpVault {
        HashiCorpVault::start(
            config(address, secrets),
            self.client(id),
            Arc::new(ManualClock::new(T0)),
        )
        .unwrap()
    }
}

pub(crate) fn config(address: SocketAddr, secrets: Vec<SecretSpec>) -> HashiCorpConfig {
    HashiCorpConfig {
        server: Destination {
            address: Address::from(address),
            expected: ExpectedServer::Exact(vault_id()),
        },
        login: CertLogin::cert(ROLE),
        secrets,
    }
}

/// What the stand-in does with a read in place of answering it.
#[derive(Clone)]
pub(crate) enum Script {
    /// This status and body.
    Answer { status: u16, body: Vec<u8> },
    /// Nothing for this long, and then the usual answer.
    Silence(Duration),
}

impl Script {
    pub(crate) fn status(status: u16, body: &str) -> Self {
        Self::Answer {
            status,
            body: body.as_bytes().to_vec(),
        }
    }

    /// A `200` with `body`.
    pub(crate) fn ok(body: &str) -> Self {
        Self::status(200, body)
    }
}

/// A secret the stand-in holds.
#[derive(Clone)]
pub(crate) enum Stored {
    /// A new value under a new lease of this many seconds at each read, as
    /// a dynamic secrets engine gives.
    Leased { lease_seconds: u64 },
}

/// One request as the stand-in received it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) token: Option<String>,
    pub(crate) tokens: usize,
    pub(crate) body: Vec<u8>,
    pub(crate) caller: SpiffeId,
}

struct State {
    /// Tokens the stand-in issued and has not revoked.
    tokens: Mutex<BTreeSet<String>>,
    /// The life of the tokens it issues, in seconds.
    token_seconds: Mutex<u64>,
    /// Who may log in.
    admitted: Mutex<BTreeSet<SpiffeId>>,
    secrets: Mutex<BTreeMap<String, Stored>>,
    /// Paths a token's policy does not allow.
    denied: Mutex<BTreeSet<String>>,
    scripts: Mutex<VecDeque<Script>>,
    held: Mutex<Option<Script>>,
    seen: Mutex<Vec<Seen>>,
    /// The values it handed out, in order.
    issued: Mutex<Vec<String>>,
    counter: AtomicU64,
}

/// A stand-in for Vault behind a mutual TLS listener.
pub(crate) struct FakeVault {
    pub(crate) address: SocketAddr,
    state: Arc<State>,
    stop: Option<oneshot::Sender<()>>,
}

impl FakeVault {
    /// Starts a stand-in that proves Vault's identity, admits the gateway
    /// and holds the billing credential.
    pub(crate) fn start(world: &World) -> Self {
        Self::start_as(world, &world.ca, &vault_id())
    }

    /// Starts a stand-in that proves `id` with a certificate from `ca`.
    pub(crate) fn start_as(world: &World, ca: &DevCa, id: &SpiffeId) -> Self {
        let tls = server_tls(world, ca, id);
        let state = Arc::new(State {
            tokens: Mutex::new(BTreeSet::new()),
            token_seconds: Mutex::new(300),
            admitted: Mutex::new(BTreeSet::from([gateway()])),
            secrets: Mutex::new(BTreeMap::from([(
                VAULT_PATH.to_owned(),
                Stored::Leased { lease_seconds: 240 },
            )])),
            denied: Mutex::new(BTreeSet::new()),
            scripts: Mutex::new(VecDeque::new()),
            held: Mutex::new(None),
            seen: Mutex::new(Vec::new()),
            issued: Mutex::new(Vec::new()),
            counter: AtomicU64::new(0),
        });
        let (stop, stopped) = oneshot::channel::<()>();
        let handler_state = state.clone();
        let address = world.runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
                answer(handler_state.clone(), request, peer.spiffe_id().clone())
            };
            tokio::spawn(serve(
                listener,
                tls,
                ServerLimits::default(),
                handler,
                async move {
                    drop(stopped.await);
                },
            ));
            address
        });
        Self {
            address,
            state,
            stop: Some(stop),
        }
    }

    /// Queues what happens to the next read.
    pub(crate) fn next(&self, script: Script) {
        self.state.scripts.lock().unwrap().push_back(script);
    }

    /// Makes `script` what happens to every read that has none queued,
    /// until [`FakeVault::release`].
    pub(crate) fn hold(&self, script: Script) {
        *self.state.held.lock().unwrap() = Some(script);
    }

    /// Ends [`FakeVault::hold`].
    pub(crate) fn release(&self) {
        *self.state.held.lock().unwrap() = None;
    }

    /// Forgets every token it issued, as a revocation or a restart does.
    pub(crate) fn revoke_tokens(&self) {
        self.state.tokens.lock().unwrap().clear();
    }

    /// Issues tokens that live `seconds`.
    pub(crate) fn token_life(&self, seconds: u64) {
        *self.state.token_seconds.lock().unwrap() = seconds;
    }

    /// Lets `id` log in, or not.
    pub(crate) fn admit(&self, id: &SpiffeId, admitted: bool) {
        let mut set = self.state.admitted.lock().unwrap();
        if admitted {
            set.insert(id.clone());
        } else {
            set.remove(id);
        }
    }

    /// Makes the token's policy refuse `path`.
    pub(crate) fn deny(&self, path: &str) {
        self.state.denied.lock().unwrap().insert(path.to_owned());
    }

    /// Holds a leased secret at `path`.
    pub(crate) fn store(&self, path: &str, stored: Stored) {
        self.state
            .secrets
            .lock()
            .unwrap()
            .insert(path.to_owned(), stored);
    }

    /// The requests received so far.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    /// How many logins it received.
    pub(crate) fn logins(&self) -> usize {
        self.seen()
            .iter()
            .filter(|seen| seen.method == Method::POST)
            .count()
    }

    /// How many reads it received.
    pub(crate) fn reads(&self) -> usize {
        self.seen()
            .iter()
            .filter(|seen| seen.method == Method::GET)
            .count()
    }

    /// The values it handed out, in order.
    pub(crate) fn issued(&self) -> Vec<String> {
        self.state.issued.lock().unwrap().clone()
    }

    /// Stops listening. Connections that are open are closed.
    pub(crate) fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

impl Drop for FakeVault {
    fn drop(&mut self) {
        self.stop();
    }
}

fn json(status: u16, body: impl Into<Vec<u8>>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.into())))
        .unwrap()
}

async fn answer(
    state: Arc<State>,
    request: Request<Incoming>,
    caller: SpiffeId,
) -> Response<Full<Bytes>> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let tokens: Vec<String> = request
        .headers()
        .get_all("x-vault-token")
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    let body = read_limited(request.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    state.seen.lock().unwrap().push(Seen {
        method: method.clone(),
        path: path.clone(),
        token: tokens.first().cloned(),
        tokens: tokens.len(),
        body: body.clone(),
        caller: caller.clone(),
    });
    if method == Method::POST && path == "/v1/auth/cert/login" {
        let admitted = state.admitted.lock().unwrap().contains(&caller);
        if !admitted || body != format!("{{\"name\":\"{ROLE}\"}}").as_bytes() {
            return json(
                400,
                r#"{"errors":["failed to match all constraints for this login certificate"]}"#,
            );
        }
        let n = state.counter.fetch_add(1, Ordering::SeqCst);
        let token = format!("hvs.CAESIstandin{n:04}");
        state.tokens.lock().unwrap().insert(token.clone());
        let seconds = *state.token_seconds.lock().unwrap();
        return json(
            200,
            format!(
                r#"{{"request_id":"r-{n}","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{{"client_token":"{token}","accessor":"a-{n}","policies":["default","egress"],"token_policies":["default","egress"],"metadata":{{"cert_name":"{ROLE}"}},"lease_duration":{seconds},"renewable":true,"entity_id":"e","token_type":"service","orphan":true,"mfa_requirement":null,"num_uses":0}},"mount_type":""}}"#
            ),
        );
    }
    if method != Method::GET {
        return json(405, r#"{"errors":[]}"#);
    }
    let script = {
        let queued = state.scripts.lock().unwrap().pop_front();
        queued.or_else(|| state.held.lock().unwrap().clone())
    };
    match script {
        Some(Script::Answer { status, body }) => return json(status, body),
        Some(Script::Silence(wait)) => tokio::time::sleep(wait).await,
        None => {}
    }
    let known = tokens.len() == 1
        && tokens
            .first()
            .is_some_and(|token| state.tokens.lock().unwrap().contains(token));
    let Some(vault_path) = path.strip_prefix("/v1/") else {
        return json(404, r#"{"errors":[]}"#);
    };
    if !known || state.denied.lock().unwrap().contains(vault_path) {
        return json(403, r#"{"errors":["permission denied"]}"#);
    }
    let stored = state.secrets.lock().unwrap().get(vault_path).cloned();
    match stored {
        Some(Stored::Leased { lease_seconds }) => {
            let n = state.counter.fetch_add(1, Ordering::SeqCst);
            let value = format!("A1a-stand-in-password-{n:04}");
            state.issued.lock().unwrap().push(value.clone());
            json(
                200,
                format!(
                    r#"{{"request_id":"r-{n}","lease_id":"{vault_path}/lease-{n}","renewable":true,"lease_duration":{lease_seconds},"data":{{"password":"{value}","username":"v-cert-{n}"}},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"database"}}"#
                ),
            )
        }
        None => json(404, r#"{"errors":[]}"#),
    }
}

/// The TLS side of a listener that proves `id` with a certificate from `ca`
/// and accepts clients of `world`.
fn server_tls(world: &World, ca: &DevCa, id: &SpiffeId) -> ServerTls {
    let issued = ca
        .issue_workload(id, None, HOUR, SystemClock.now())
        .unwrap();
    let identity = WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        world.ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    server_config(
        IdentitySource::fixed(identity, Arc::new(SystemClock)),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
            require_pod_uid: false,
        },
    )
    .unwrap()
}
