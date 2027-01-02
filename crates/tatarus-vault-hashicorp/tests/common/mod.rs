//! What the adapter needs around it, made for a test: a workload
//! certificate authority, client identities, and a stand-in for a Vault
//! server behind a listener that speaks mutual TLS.
//!
//! The stand-in answers a certificate login, the question of what is
//! mounted at a path, and reads of secrets, in the shapes a real Vault
//! 1.18.5 answers in (read from one by hand): a login reply with
//! `auth.client_token`, a mount with `data.type` and `data.path`, a leased
//! secret with `lease_id` and `lease_duration`, `403` with `permission
//! denied` for a token it does not know, `404` with an empty `errors` list.
//! A test can queue an answer of its own for the next read, or for the
//! next question about a mount.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
use tokio::sync::{Notify, oneshot};

pub(crate) const DOMAIN: &str = "dev.example";
pub(crate) const ROLE: &str = "tatarus";
pub(crate) const TENANT: &str = "acme";
pub(crate) const REFERENCE: &str = "billing/api-key";
pub(crate) const VAULT_PATH: &str = "database/creds/billing";
pub(crate) const ENGINE: &str = "database";
pub(crate) const FIELD: &str = "password";
/// Where Vault says what is mounted at a path.
pub(crate) const MOUNTS: &str = "/v1/sys/internal/ui/mounts/";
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
        engine: ENGINE.to_owned(),
        field: FIELD.to_owned(),
        header_name: "x-api-key".to_owned(),
        header_prefix: String::new(),
        kind: CredentialKind::ShortLivedApiKey,
    }
}

/// A second tenant, with a credential of its own.
pub(crate) const GLOBEX: &str = "globex";
/// The second tenant names its credential as the first names its own: the
/// shape two tenants' configurations normally have.
pub(crate) const GLOBEX_REFERENCE: &str = REFERENCE;
pub(crate) const GLOBEX_PATH: &str = "database/creds/globex";

/// The second tenant's credential: a leased password from another role of
/// the database engine, at another Vault path, under the same reference.
pub(crate) fn globex() -> SecretSpec {
    SecretSpec {
        tenant_id: GLOBEX.to_owned(),
        reference: GLOBEX_REFERENCE.to_owned(),
        vault_path: GLOBEX_PATH.to_owned(),
        ..billing()
    }
}

/// The reference a route of the second tenant names for its credential.
pub(crate) fn globex_reference() -> VaultSecretRef {
    VaultSecretRef::new(ExternalVaultKind::HashiCorpVault, GLOBEX, GLOBEX_REFERENCE).unwrap()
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
    /// Nothing for this long, and then the usual answer. A request the
    /// caller gives up on in the meantime is dropped, and nothing is
    /// issued for it.
    Silence(Duration),
    /// The usual answer, issued at once and sent this much later.
    Late(Duration),
    /// Advance the adapter's credential clock before returning the answer.
    Advance(Arc<ManualClock>, Duration),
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
    /// The same value at each read, under a lease of this many seconds, as
    /// a key value version 1 mount with `leased_passthrough` answers.
    Passthrough { lease_seconds: u64, value: String },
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
    /// How long a login takes.
    login_delay: Mutex<Duration>,
    login_waits_for_mount: Mutex<Option<Arc<Notify>>>,
    /// A status every login is answered with, in place of logging in.
    login_status: Mutex<Option<u16>>,
    secrets: Mutex<BTreeMap<String, Stored>>,
    /// The engines mounted, by the path they are mounted at (with its `/`).
    mounts: Mutex<BTreeMap<String, String>>,
    /// Paths a token's policy does not allow to be read.
    denied: Mutex<BTreeSet<String>>,
    /// Paths under a mount the token's policy allows nothing on.
    denied_mounts: Mutex<BTreeSet<String>>,
    /// Whether replies leave `mount_type` out, as OpenBao's do.
    no_mount_type: AtomicBool,
    scripts: Mutex<VecDeque<Script>>,
    mount_scripts: Mutex<VecDeque<Script>>,
    held: Mutex<Option<Script>>,
    seen: Mutex<Vec<Seen>>,
    /// The values it handed out, in order, each with the path it was read
    /// from.
    issued: Mutex<Vec<(String, String)>>,
    /// Lease IDs currently active on the stand-in.
    live_leases: Mutex<BTreeSet<String>>,
    /// Lease IDs synchronously revoked via `PUT /v1/sys/leases/revoke`.
    revoked_leases: Mutex<Vec<String>>,
    revoke_gate: Mutex<Option<oneshot::Receiver<()>>>,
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
            login_delay: Mutex::new(Duration::ZERO),
            login_waits_for_mount: Mutex::new(None),
            login_status: Mutex::new(None),
            secrets: Mutex::new(BTreeMap::from([(
                VAULT_PATH.to_owned(),
                Stored::Leased { lease_seconds: 240 },
            )])),
            mounts: Mutex::new(BTreeMap::from([(
                "database/".to_owned(),
                ENGINE.to_owned(),
            )])),
            denied: Mutex::new(BTreeSet::new()),
            denied_mounts: Mutex::new(BTreeSet::new()),
            no_mount_type: AtomicBool::new(false),
            scripts: Mutex::new(VecDeque::new()),
            mount_scripts: Mutex::new(VecDeque::new()),
            held: Mutex::new(None),
            seen: Mutex::new(Vec::new()),
            issued: Mutex::new(Vec::new()),
            live_leases: Mutex::new(BTreeSet::new()),
            revoked_leases: Mutex::new(Vec::new()),
            revoke_gate: Mutex::new(None),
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

    /// Queues what happens to the next question about a mount.
    pub(crate) fn next_mount(&self, script: Script) {
        self.state.mount_scripts.lock().unwrap().push_back(script);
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

    /// Takes `delay` over each login.
    pub(crate) fn login_delay(&self, delay: Duration) {
        *self.state.login_delay.lock().unwrap() = delay;
    }

    /// Keep the replacement token unavailable until discovery starts.
    pub(crate) fn hold_login_until_mount(&self) {
        *self.state.login_waits_for_mount.lock().unwrap() = Some(Arc::new(Notify::new()));
    }

    /// Answers each login with `status`, or, with `None`, logs in again.
    pub(crate) fn login_status(&self, status: Option<u16>) {
        *self.state.login_status.lock().unwrap() = status;
    }

    /// Mounts an engine of type `engine` at `path`, which ends with `/`.
    pub(crate) fn mount(&self, path: &str, engine: &str) {
        self.state
            .mounts
            .lock()
            .unwrap()
            .insert(path.to_owned(), engine.to_owned());
    }

    /// Makes the token's policy allow nothing under the mount of `path`.
    pub(crate) fn deny_mount(&self, path: &str) {
        self.state
            .denied_mounts
            .lock()
            .unwrap()
            .insert(path.to_owned());
    }

    /// Leaves `mount_type` out of the replies, as OpenBao does.
    pub(crate) fn as_openbao(&self) {
        self.state.no_mount_type.store(true, Ordering::SeqCst);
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

    /// Makes the token's policy allow `path` again.
    pub(crate) fn allow(&self, path: &str) {
        self.state.denied.lock().unwrap().remove(path);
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

    /// How many reads of secrets it received.
    pub(crate) fn reads(&self) -> usize {
        self.secret_reads().len()
    }

    /// The reads of secrets it received.
    pub(crate) fn secret_reads(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|seen| seen.method == Method::GET && !seen.path.starts_with(MOUNTS))
            .collect()
    }

    /// How many questions about a mount it received.
    pub(crate) fn mount_checks(&self) -> usize {
        self.seen()
            .iter()
            .filter(|seen| seen.method == Method::GET && seen.path.starts_with(MOUNTS))
            .count()
    }

    /// The values it handed out, in order.
    pub(crate) fn issued(&self) -> Vec<String> {
        self.state
            .issued
            .lock()
            .unwrap()
            .iter()
            .map(|(_, value)| value.clone())
            .collect()
    }

    /// The value it handed out last from `vault_path`, if any.
    pub(crate) fn issued_at(&self, vault_path: &str) -> Option<String> {
        self.state
            .issued
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(path, _)| path == vault_path)
            .map(|(_, value)| value.clone())
    }

    /// Hold one revoke until the caller has observed the read refusal.
    pub(crate) fn hold_next_revoke(&self) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        *self.state.revoke_gate.lock().unwrap() = Some(rx);
        tx
    }

    /// Currently unrevoked lease IDs issued by this stand-in.
    pub(crate) fn live_leases(&self) -> BTreeSet<String> {
        self.state.live_leases.lock().unwrap().clone()
    }

    /// Lease IDs synchronously revoked via `PUT /v1/sys/leases/revoke`.
    pub(crate) fn revoked_leases(&self) -> Vec<String> {
        self.state.revoked_leases.lock().unwrap().clone()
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
    let content_type = request
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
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
        let mount = state.login_waits_for_mount.lock().unwrap().clone();
        if let Some(mount) = mount {
            tokio::time::timeout(Duration::from_secs(1), mount.notified())
                .await
                .expect("no mount request while the login was pending");
        }
        let delay = *state.login_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let status = *state.login_status.lock().unwrap();
        if let Some(status) = status {
            return json(status, r#"{"errors":["the stand-in's login status"]}"#);
        }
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
    let known = tokens.len() == 1
        && tokens
            .first()
            .is_some_and(|token| state.tokens.lock().unwrap().contains(token));
    if method == Method::PUT && path == "/v1/sys/leases/revoke" {
        if !known || state.denied.lock().unwrap().contains("sys/leases/revoke") {
            return json(403, r#"{"errors":["permission denied"]}"#);
        }
        if content_type.as_deref() != Some("application/json") {
            return json(
                400,
                r#"{"errors":["missing application/json content-type"]}"#,
            );
        }
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body) else {
            return json(400, r#"{"errors":["invalid json body"]}"#);
        };
        let Some(lease_id) = payload.get("lease_id").and_then(serde_json::Value::as_str) else {
            return json(400, r#"{"errors":["missing lease_id"]}"#);
        };
        if payload.get("sync").and_then(serde_json::Value::as_bool) != Some(true) {
            return json(400, r#"{"errors":["sync must be true"]}"#);
        }
        let gate = state.revoke_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            drop(tokio::time::timeout(Duration::from_secs(2), gate).await);
        }
        if !state.live_leases.lock().unwrap().remove(lease_id) {
            return json(400, r#"{"errors":["unknown lease_id"]}"#);
        }
        state
            .revoked_leases
            .lock()
            .unwrap()
            .push(lease_id.to_owned());
        return json(204, "");
    }
    if method != Method::GET {
        return json(405, r#"{"errors":[]}"#);
    }
    if let Some(asked) = path.strip_prefix(MOUNTS) {
        if let Some(mount) = state.login_waits_for_mount.lock().unwrap().take() {
            mount.notify_one();
        }
        return mount_answer(&state, asked, known).await;
    }
    let script = {
        let queued = state.scripts.lock().unwrap().pop_front();
        queued.or_else(|| state.held.lock().unwrap().clone())
    };
    let mut late = None;
    match script {
        Some(Script::Answer { status, body }) => {
            if (200..300).contains(&status)
                && let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&body)
                && parsed
                    .get("lease_duration")
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|secs| secs > 0)
                && let Some(id) = parsed.get("lease_id").and_then(serde_json::Value::as_str)
                && !id.is_empty()
            {
                state.live_leases.lock().unwrap().insert(id.to_owned());
            }
            return json(status, body);
        }
        Some(Script::Silence(wait)) => tokio::time::sleep(wait).await,
        Some(Script::Late(wait)) => late = Some(wait),
        Some(Script::Advance(clock, wait)) => clock.advance(wait),
        None => {}
    }
    let Some(vault_path) = path.strip_prefix("/v1/") else {
        return json(404, r#"{"errors":[]}"#);
    };
    if !known || state.denied.lock().unwrap().contains(vault_path) {
        return json(403, r#"{"errors":["permission denied"]}"#);
    }
    let mount_type = if state.no_mount_type.load(Ordering::SeqCst) {
        String::new()
    } else {
        let engine = mount_of(&state, vault_path).map_or(String::new(), |(_, engine)| engine);
        format!(",\"mount_type\":\"{engine}\"")
    };
    let stored = state.secrets.lock().unwrap().get(vault_path).cloned();
    let answer = match stored {
        Some(Stored::Leased { lease_seconds }) => {
            let n = state.counter.fetch_add(1, Ordering::SeqCst);
            let value = format!("A1a-stand-in-password-{n:04}");
            let lease_id = format!("{vault_path}/lease-{n}");
            state.live_leases.lock().unwrap().insert(lease_id.clone());
            state
                .issued
                .lock()
                .unwrap()
                .push((vault_path.to_owned(), value.clone()));
            json(
                200,
                format!(
                    r#"{{"request_id":"r-{n}","lease_id":"{lease_id}","renewable":true,"lease_duration":{lease_seconds},"data":{{"password":"{value}","username":"v-cert-{n}"}},"wrap_info":null,"warnings":null,"auth":null{mount_type}}}"#
                ),
            )
        }
        Some(Stored::Passthrough {
            lease_seconds,
            value,
        }) => {
            let n = state.counter.fetch_add(1, Ordering::SeqCst);
            let lease_id = format!("{vault_path}/passthrough-{n}");
            state.live_leases.lock().unwrap().insert(lease_id.clone());
            state
                .issued
                .lock()
                .unwrap()
                .push((vault_path.to_owned(), value.clone()));
            json(
                200,
                format!(
                    r#"{{"request_id":"r-{n}","lease_id":"{lease_id}","renewable":true,"lease_duration":{lease_seconds},"data":{{"password":"{value}","ttl":"{lease_seconds}s"}},"wrap_info":null,"warnings":null,"auth":null{mount_type}}}"#
                ),
            )
        }
        None => json(404, r#"{"errors":[]}"#),
    };
    if let Some(wait) = late {
        tokio::time::sleep(wait).await;
    }
    answer
}

/// The mount `vault_path` is under and its engine: the longest that
/// matches.
fn mount_of(state: &State, vault_path: &str) -> Option<(String, String)> {
    let under = format!("{vault_path}/");
    state
        .mounts
        .lock()
        .unwrap()
        .iter()
        .filter(|(mount, _)| under.starts_with(mount.as_str()))
        .max_by_key(|(mount, _)| mount.len())
        .map(|(mount, engine)| (mount.clone(), engine.clone()))
}

/// What Vault answers to `GET /v1/sys/internal/ui/mounts/<asked>`: what is
/// mounted there, for a token whose policy allows something under the
/// mount, and `403` otherwise, for a mount that does not exist as well.
async fn mount_answer(state: &State, asked: &str, known: bool) -> Response<Full<Bytes>> {
    let script = state.mount_scripts.lock().unwrap().pop_front();
    match script {
        Some(Script::Answer { status, body }) => return json(status, body),
        Some(Script::Silence(wait) | Script::Late(wait)) => tokio::time::sleep(wait).await,
        Some(Script::Advance(clock, wait)) => clock.advance(wait),
        None => {}
    }
    if !known {
        return json(403, r#"{"errors":["permission denied"]}"#);
    }
    let refused = json(
        403,
        format!(
            r#"{{"errors":["preflight capability check returned 403, please ensure client's policies grant access to path \"{asked}/\""]}}"#
        ),
    );
    if state.denied_mounts.lock().unwrap().contains(asked) {
        return refused;
    }
    let Some((mount, engine)) = mount_of(state, asked) else {
        return refused;
    };
    let n = state.counter.load(Ordering::SeqCst);
    json(
        200,
        format!(
            r#"{{"request_id":"m-{n}","lease_id":"","renewable":false,"lease_duration":0,"data":{{"accessor":"{engine}_1","config":{{"default_lease_ttl":0,"force_no_cache":false,"max_lease_ttl":0}},"description":"","external_entropy_access":false,"local":false,"options":null,"path":"{mount}","plugin_version":"","running_plugin_version":"v1.18.5+builtin.vault","running_sha256":"","seal_wrap":false,"type":"{engine}","uuid":"u-{n}"}},"wrap_info":null,"warnings":null,"auth":null}}"#
        ),
    )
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
