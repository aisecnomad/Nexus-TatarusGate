#![allow(dead_code)]
//! The deterministic world the Token Service's integration tests share: a development
//! authority, workloads issued by it, a signed entry catalog and the endpoint on a loopback
//! socket.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::Serialize;
use serde_json::Value;
use tatarus_core::{
    BackendName, KeyCustody, ManualClock, Namespace, PersonId, PodUid, Refusal, ResourceUri,
    ScopeName, Sha256Digest, SpiffeId, Subject, TrustDomain, UnixMillis,
};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, SigningKey, SoftwareKeyStore, b64_encode, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, PeerIdentity, ServerLimits,
    ServerTls, ServerTlsPolicy, WorkloadIdentity, server_config,
};
use tatarus_registry::StateIsolation;
use tatarus_token_api::TokenServiceClient;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    Introspector, IssuerName, MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc,
    RevocationSelector, RevocationSet, SessionPolicy, Signals, SignedEntryCatalog, TokenService,
    TreeRevocationSink, sign_minimal_entry_catalog,
};
use tatarus_tokend::mintlog::BoxFuture;
use tatarus_tokend::wire::{
    ACCESS_TOKEN_TYPE, ActorBody, ConfirmationBody, ExchangeBody, ROOT_PATH, RootBody,
    TOKEN_EXCHANGE_GRANT, TokenResponse,
};
use tatarus_tokend::{
    AdmissionLimits, EndpointParts, MintLog, MintLogUnavailable, POD_BINDINGS_DIR,
    PodBindingJournal, RevocationSource, StaleRevocation, TokenEndpoint,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner,
};
use tatarus_wal::statement::MintRecord;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub(crate) const DOMAIN: &str = "prod.tatarus.internal";
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);
/// How long every identity the harness issues is valid: long enough that a test can move the
/// clock a day and still be talking to a server that can verify its peers.
pub(crate) const SVID_LIFETIME: Duration = Duration::from_secs(48 * 60 * 60);

pub(crate) fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

pub(crate) fn pod(n: u32) -> PodUid {
    PodUid::parse(&format!("pod-00000000-0000-4000-8000-{n:012}")).unwrap()
}

pub(crate) fn name(text: &str) -> BackendName {
    BackendName::parse(text).unwrap()
}

pub(crate) fn scopes(names: &[&str]) -> BTreeSet<ScopeName> {
    names
        .iter()
        .map(|text| ScopeName::parse(text).unwrap())
        .collect()
}

// ---- Test doubles for what the process is wired to ------------------------------------------

/// A revocation source whose set and freshness a test sets.
pub(crate) struct FixedRevocation {
    pub(crate) set: Mutex<RevocationSet>,
    pub(crate) fresh: AtomicBool,
    /// Holds the next caller of `current` until the test lets it go.
    gate: Mutex<Option<Gate>>,
}

/// A caller of the revocation source that has been stopped: it says it is there, and waits.
struct Gate {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

/// What a test holds of a [`Gate`].
pub(crate) struct GateHandle {
    /// Resolves once a caller is inside the revocation read.
    pub(crate) entered: mpsc::Receiver<()>,
    /// Lets the caller go.
    pub(crate) release: mpsc::Sender<()>,
}

impl FixedRevocation {
    /// Stops the next caller of `current` inside it, until the handle's `release` is used.
    pub(crate) fn hold_next(&self) -> GateHandle {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *self.gate.lock().unwrap() = Some(Gate {
            entered: entered_tx,
            release: release_rx,
        });
        GateHandle {
            entered: entered_rx,
            release: release_tx,
        }
    }
}

impl RevocationSource for FixedRevocation {
    fn current(&self) -> Result<Arc<RevocationSet>, StaleRevocation> {
        let gate = self.gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.entered.send(()).ok();
            gate.release.recv_timeout(PATIENCE).ok();
        }
        if self.fresh.load(Ordering::SeqCst) {
            Ok(Arc::new(self.set.lock().unwrap().clone()))
        } else {
            Err(StaleRevocation)
        }
    }
}

/// A mint log that keeps what it was given, or refuses it. It can be made slow, as a Receipt WAL
/// quorum is when a replica is.
#[derive(Default)]
pub(crate) struct RecordingLog {
    pub(crate) records: Mutex<Vec<MintRecord>>,
    pub(crate) refuse: AtomicBool,
    /// How long a record takes to be acknowledged. A record is kept only when it has been
    /// acknowledged, so a request that gave up on a slow log leaves nothing here.
    pub(crate) delay: Mutex<Duration>,
    /// Hold the next acknowledgement until a concurrent session check finishes.
    pub(crate) resume: Mutex<Option<Arc<tokio::sync::Notify>>>,
    gate: Mutex<Option<AckGate>>,
}

struct AckGate {
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl RecordingLog {
    /// Signal when the next record arrives and wait for the test to allow its acknowledgement.
    pub(crate) fn hold_next(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, arrival) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        *self.gate.lock().unwrap() = Some(AckGate { entered, release });
        (arrival, resume)
    }
}

impl MintLog for RecordingLog {
    fn record<'a>(
        &'a self,
        record: &'a MintRecord,
    ) -> BoxFuture<'a, Result<(), MintLogUnavailable>> {
        Box::pin(async move {
            let resume = self.resume.lock().unwrap().take();
            if let Some(resume) = resume {
                resume.notified().await;
            }
            let gate = self.gate.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.entered.send(()).unwrap();
                gate.release.await.unwrap();
            }
            let delay = *self.delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if self.refuse.load(Ordering::SeqCst) {
                return Err(MintLogUnavailable::outage());
            }
            self.records.lock().unwrap().push(record.clone());
            Ok(())
        })
    }
}

// ---- The world --------------------------------------------------------------------------------

/// A workload that can call the endpoint: its identity, its client, its certificate.
pub(crate) struct Workload {
    pub(crate) id: SpiffeId,
    pub(crate) pod: PodUid,
    pub(crate) client: Client,
    pub(crate) leaf_der: Vec<u8>,
    pub(crate) thumbprint: Sha256Digest,
}

// ---- The process's own log --------------------------------------------------------------------

/// A writer that keeps what the process logs.
#[derive(Clone, Default)]
pub(crate) struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

static LOG: OnceLock<Captured> = OnceLock::new();

/// Installs the service's own logger for this test binary, once. It is process-wide because the
/// endpoint answers from tasks on other threads; a test finds its own lines by the trace
/// identifier its refusal carries.
pub(crate) fn install_log() -> &'static Captured {
    LOG.get_or_init(|| {
        let captured = Captured::default();
        tracing::subscriber::set_global_default(tatarus_tokend::log::Log::new(captured.clone()))
            .ok();
        captured
    })
}

/// Every line the process has logged so far.
pub(crate) fn logged() -> Vec<String> {
    let bytes = install_log().0.lock().unwrap().clone();
    String::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The one line logged for the refusal that carries `trace`.
pub(crate) fn line_for(trace: &str) -> String {
    let lines: Vec<String> = logged()
        .into_iter()
        .filter(|line| line.contains(trace))
        .collect();
    assert_eq!(lines.len(), 1, "lines for trace {trace}: {lines:#?}");
    lines.into_iter().next().unwrap()
}

/// The trace identifier a refusal was given.
pub(crate) fn trace_of(body: &Bytes) -> String {
    refusal(body)
        .trace_id
        .expect("a refusal carries a trace identifier")
        .as_str()
        .to_owned()
}

/// A Key Manager that can be made to refuse, as one that cannot be reached does.
pub(crate) struct FlakyKeys {
    pub(crate) inner: Arc<SoftwareKeyStore>,
    pub(crate) down: AtomicBool,
    /// How long a call takes. The Key Manager is a synchronous call that the service makes
    /// holding its lock, so a slow one stalls every request that is waiting for it.
    pub(crate) delay: Mutex<Duration>,
    /// Set when a call has started to wait.
    pub(crate) waiting: AtomicBool,
}

impl FlakyKeys {
    fn guard(&self) -> Result<(), KeyManagerError> {
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            self.waiting.store(true, Ordering::SeqCst);
            std::thread::sleep(delay);
            self.waiting.store(false, Ordering::SeqCst);
        }
        if self.down.load(Ordering::SeqCst) {
            Err(KeyManagerError::Unavailable)
        } else {
            Ok(())
        }
    }
}

impl KeyManager for FlakyKeys {
    fn custody(&self) -> KeyCustody {
        self.inner.custody()
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.guard()?;
        self.inner.root_public_key(class)
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.guard()?;
        self.inner.sign_with_root(class, caller, message)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.guard()?;
        self.inner.derive(master, caller, info)
    }
}

pub(crate) struct Harness {
    pub(crate) ca: DevCa,
    pub(crate) clock: Arc<ManualClock>,
    pub(crate) address: Address,
    pub(crate) server_id: SpiffeId,
    pub(crate) revocation: Arc<FixedRevocation>,
    pub(crate) log: Arc<RecordingLog>,
    pub(crate) endpoint: Arc<TokenEndpoint>,
    pub(crate) roots: Arc<TrustRoots>,
    pub(crate) keys: Arc<FlakyKeys>,
    pub(crate) stop: Option<oneshot::Sender<()>>,
    pub(crate) _dir: TempDir,
}

impl Harness {
    pub(crate) fn workload(&self, id: &SpiffeId, pod: PodUid) -> Workload {
        let issued = self
            .ca
            .issue_workload(
                id,
                Some(&pod),
                SVID_LIFETIME,
                tatarus_core::Clock::now(self.clock.as_ref()),
            )
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            self.ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let thumbprint = *identity.certificate_thumbprint();
        let source = IdentitySource::fixed(identity, self.clock.clone());
        Workload {
            id: id.clone(),
            pod,
            client: Client::new(source),
            leaf_der: issued.certificate_der().to_vec(),
            thumbprint,
        }
    }

    /// One request, as `who`, with the whole answer read.
    pub(crate) async fn send(
        &self,
        who: &Workload,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Bytes) {
        let (status, _, body) = self.send_whole(who, method, path, body).await;
        (status, body)
    }

    /// As [`Harness::send`], with the answer's headers.
    pub(crate) async fn send_whole(
        &self,
        who: &Workload,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let destination = Destination {
            address: self.address.clone(),
            expected: ExpectedServer::Exact(self.server_id.clone()),
        };
        let response = who
            .client
            .send(&destination, request, PATIENCE)
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }

    pub(crate) async fn post<T: Serialize>(
        &self,
        who: &Workload,
        path: &str,
        body: &T,
    ) -> (StatusCode, Bytes) {
        self.send(who, Method::POST, path, serde_json::to_vec(body).unwrap())
            .await
    }

    pub(crate) fn records(&self) -> Vec<MintRecord> {
        self.log.records.lock().unwrap().clone()
    }

    pub(crate) fn set_fresh(&self, fresh: bool) {
        self.revocation.fresh.store(fresh, Ordering::SeqCst);
    }

    pub(crate) fn revoke(&self, selector: RevocationSelector) {
        self.revocation.set.lock().unwrap().insert(selector);
    }

    pub(crate) async fn start() -> Self {
        Self::start_with_timeout(Duration::from_secs(5)).await
    }

    /// As [`Harness::start`], with the endpoint's request deadline set to `request_timeout`.
    pub(crate) async fn start_with_timeout(request_timeout: Duration) -> Self {
        Self::start_with(request_timeout, AdmissionLimits::default()).await
    }

    /// As [`Harness::start`], with each kind of caller held to `admission`.
    pub(crate) async fn start_with_admission(admission: AdmissionLimits) -> Self {
        Self::start_with(Duration::from_secs(5), admission).await
    }

    async fn start_with(request_timeout: Duration, admission: AdmissionLimits) -> Self {
        Self::with_catalog(request_timeout, admission, catalog_doc()).await
    }

    pub(crate) async fn with_catalog(
        request_timeout: Duration,
        admission: AdmissionLimits,
        catalog: MinimalEntryCatalogDoc,
    ) -> Self {
        Self::start_configured(request_timeout, admission, catalog, false, None).await
    }

    pub(crate) async fn start_configured(
        request_timeout: Duration,
        admission: AdmissionLimits,
        catalog: MinimalEntryCatalogDoc,
        proofs: bool,
        shared: Option<Arc<tatarus_tokend::MemoryReplayStore>>,
    ) -> Self {
        Self::start_at(
            request_timeout,
            admission,
            catalog,
            proofs,
            shared,
            T0,
            |endpoint| endpoint,
        )
        .await
    }

    /// A real database and the mTLS fixture must agree on token time.
    pub(crate) async fn start_at(
        request_timeout: Duration,
        admission: AdmissionLimits,
        catalog: MinimalEntryCatalogDoc,
        proofs: bool,
        shared: Option<Arc<tatarus_tokend::MemoryReplayStore>>,
        now: UnixMillis,
        attach: impl FnOnce(TokenEndpoint) -> TokenEndpoint,
    ) -> Self {
        Self::start_with_parts(
            request_timeout,
            admission,
            catalog,
            proofs,
            shared,
            now,
            |parts| attach(TokenEndpoint::new(parts)),
        )
        .await
    }

    pub(crate) async fn start_with_parts(
        request_timeout: Duration,
        admission: AdmissionLimits,
        catalog: MinimalEntryCatalogDoc,
        proofs: bool,
        shared: Option<Arc<tatarus_tokend::MemoryReplayStore>>,
        now: UnixMillis,
        make_endpoint: impl FnOnce(EndpointParts) -> TokenEndpoint,
    ) -> Self {
        install_log();
        let dir = TempDir::new().unwrap();
        let domain = TrustDomain::parse(DOMAIN).unwrap();
        let ca = DevCa::generate(&domain).unwrap();
        let clock = Arc::new(ManualClock::new(now));
        let server_id = spiffe("tatarus-system", "token-service");

        // Keys and trust roots, as the deployment's signed files would hold them.
        let store = Arc::new(
            SoftwareKeyStore::create(
                &dir.path().join("km"),
                AccessPolicy {
                    issuer: server_id.clone(),
                    revocation: spiffe("tatarus-system", "revocation"),
                    freshness: spiffe("tatarus-system", "freshness"),
                    enrolment: spiffe("tatarus-system", "enrolment"),
                    ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
                    agent_card: spiffe("tatarus-system", "registry"),
                    argument_hash: spiffe("tatarus-system", "gateway-hash"),
                    session_seal: spiffe("tatarus-system", "gateway-session"),
                    approval_code: spiffe("tatarus-system", "approval-verifier"),
                    subject_map: server_id.clone(),
                },
            )
            .unwrap(),
        );
        let km = Arc::new(FlakyKeys {
            inner: store,
            down: AtomicBool::new(false),
            delay: Mutex::new(Duration::ZERO),
            waiting: AtomicBool::new(false),
        });
        let lifetime = Duration::from_secs(100 * 24 * 60 * 60);
        let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let document = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: domain.clone(),
            custody: KeyCustody::Evaluation,
            roots: RootKeyClass::ALL
                .into_iter()
                .map(|class| TrustRoot {
                    class,
                    key: km.root_public_key(class).unwrap(),
                    not_before: now,
                    not_after: now.plus(lifetime),
                })
                .collect(),
            signers: [
                (&reviewer_a, "person:7f3a9c01"),
                (&reviewer_b, "person:7f3a9c02"),
            ]
            .into_iter()
            .map(|(key, person)| TrustSigner {
                subject: PersonId::parse(person).unwrap(),
                key: key.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after: now.plus(lifetime),
            })
            .collect(),
        };
        let bytes = tatarus_canon::canonical_bytes_of(&document).unwrap();
        let roots = Arc::new(TrustRoots::load(&bytes, &sha256(&bytes)).unwrap());

        let signers: [&dyn tatarus_crypto::Signer; 2] = [&reviewer_a, &reviewer_b];
        let signed = sign_minimal_entry_catalog(&catalog, &roots, &signers, 2, now).unwrap();
        let catalog = SignedEntryCatalog::load_from_bytes(&signed, &roots, 2, now).unwrap();
        let mut service = TokenService::new(
            server_id.clone(),
            ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
            SignatureAlgorithm::Es256,
            km.as_ref(),
            catalog,
            now,
        )
        .unwrap();
        // The pod binding journal, in the harness's own directory, as the process keeps it
        // under `state_dir`.
        let (bindings, _) =
            PodBindingJournal::open(&dir.path().join(POD_BINDINGS_DIR), &mut service).unwrap();

        // The server's own identity and listener.
        let (identity, tls) = server_side(&ca, &clock, &server_id);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();

        let revocation = Arc::new(FixedRevocation {
            set: Mutex::new(RevocationSet::new()),
            fresh: AtomicBool::new(true),
            gate: Mutex::new(None),
        });
        let log = Arc::new(RecordingLog::default());
        let parts = EndpointParts {
            service,
            roots: roots.clone(),
            revocation: revocation.clone(),
            log: log.clone(),
            key_manager: km.clone(),
            clock: clock.clone(),
            identity,
            replay: shared.or_else(|| {
                proofs.then(|| Arc::new(tatarus_tokend::MemoryReplayStore::new(clock.clone())))
            }),
            request_timeout,
            admission,
            bindings,
        };
        let endpoint = Arc::new(make_endpoint(parts));
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(tatarus_tokend::serve(
            listener,
            tls,
            ServerLimits::default(),
            endpoint.clone(),
            async {
                stopped.await.ok();
            },
        ));
        Self {
            ca,
            clock,
            address,
            server_id,
            revocation,
            log,
            endpoint,
            roots,
            keys: km,
            stop: Some(stop),
            _dir: dir,
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

/// A server's identity and TLS settings, as the development authority issues them.
pub(crate) fn server_side(
    ca: &DevCa,
    clock: &Arc<ManualClock>,
    id: &SpiffeId,
) -> (Arc<IdentitySource>, ServerTls) {
    let issued = ca
        .issue_workload(
            id,
            None,
            SVID_LIFETIME,
            tatarus_core::Clock::now(clock.as_ref()),
        )
        .unwrap();
    let identity = IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            issued.cert_chain_pem().as_bytes(),
            issued.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        clock.clone(),
    );
    let tls = server_config(
        identity.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
            require_pod_uid: true,
        },
    )
    .unwrap();
    (identity, tls)
}

/// What a scripted service answers every request with.
#[derive(Clone)]
pub(crate) struct Canned {
    pub(crate) status: StatusCode,
    pub(crate) content_type: Option<&'static str>,
    pub(crate) body: Vec<u8>,
    /// How long the service takes before it answers.
    pub(crate) delay: Duration,
}

impl Canned {
    pub(crate) fn json(status: StatusCode, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: Some("application/json"),
            body,
            delay: Duration::ZERO,
        }
    }
}

/// One request a scripted service received.
pub(crate) struct Received {
    pub(crate) path: String,
    pub(crate) body: Vec<u8>,
}

/// A server that has the Token Service's identity and says whatever a test tells it to, so that a
/// client can be shown answers the real endpoint would never give. It keeps every request it
/// received, as a path and a body.
pub(crate) struct Scripted {
    pub(crate) address: Address,
    pub(crate) answer: Arc<Mutex<Canned>>,
    pub(crate) seen: Arc<Mutex<Vec<Received>>>,
    stop: Option<oneshot::Sender<()>>,
}

impl Scripted {
    pub(crate) fn say(&self, canned: Canned) {
        *self.answer.lock().unwrap() = canned;
    }

    pub(crate) fn requests(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
    }
}

impl Harness {
    /// A scripted service with the same identity as the real one.
    pub(crate) async fn scripted(&self, first: Canned) -> Scripted {
        let (_identity, tls) = server_side(&self.ca, &self.clock, &self.server_id);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        let answer = Arc::new(Mutex::new(first));
        let seen: Arc<Mutex<Vec<Received>>> = Arc::default();
        let (stop, stopped) = oneshot::channel::<()>();
        let handler = {
            let answer = answer.clone();
            let seen = seen.clone();
            move |request: Request<Incoming>, _peer: Arc<PeerIdentity>| {
                let answer = answer.clone();
                let seen = seen.clone();
                async move {
                    let (parts, body) = request.into_parts();
                    let bytes = body
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();
                    seen.lock().unwrap().push(Received {
                        path: parts.uri.path().to_owned(),
                        body: bytes.to_vec(),
                    });
                    let canned = answer.lock().unwrap().clone();
                    tokio::time::sleep(canned.delay).await;
                    let mut response = Response::builder().status(canned.status);
                    if let Some(content_type) = canned.content_type {
                        response = response.header("content-type", content_type);
                    }
                    response.body(Full::new(Bytes::from(canned.body))).unwrap()
                }
            }
        };
        tokio::spawn(tatarus_net::serve(
            listener,
            tls,
            ServerLimits::default(),
            handler,
            async {
                stopped.await.ok();
            },
        ));
        Scripted {
            address,
            answer,
            seen,
            stop: Some(stop),
        }
    }

    /// A client of the real endpoint, as `who`.
    pub(crate) fn token_client(&self, who: &Workload) -> TokenServiceClient {
        TokenServiceClient::new(
            who.client.clone(),
            self.address.clone(),
            self.server_id.clone(),
        )
    }
}

/// The entry catalog: one edge initiator, one forwarding gateway, a planner that starts trees, a
/// specialist that is called by it, and the payments backend the specialist calls.
pub(crate) fn catalog_doc() -> MinimalEntryCatalogDoc {
    let finance = Namespace::parse("finance").unwrap();
    let invoke = ScopeName::parse("a2a:invoke").unwrap();
    let refund = ScopeName::parse("payments:refund").unwrap();
    MinimalEntryCatalogDoc {
        federation: Vec::new(),
        schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
        version: 1,
        trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        edge_initiators: BTreeSet::from([spiffe("tatarus-system", "gateway-edge")]),
        forwarding_gateways: BTreeSet::from([spiffe("tatarus-system", "gateway-egress")]),
        agents: vec![
            MinimalAgentEntry {
                name: name("planner-agent"),
                namespace: finance.clone(),
                spiffe_id: spiffe("finance", "planner-agent"),
                resource_uri: Some(ResourceUri::parse("https://planner.internal/a2a").unwrap()),
                image_digest: sha256(b"planner-image-v1"),
                state_isolation: Some(StateIsolation::PerTxnPod),
                max_hops: Some(2),
                supported_scopes: BTreeSet::new(),
                allowed_targets: BTreeMap::from([(
                    name("specialist-agent"),
                    BTreeSet::from([invoke.clone()]),
                )]),
            },
            MinimalAgentEntry {
                name: name("specialist-agent"),
                namespace: finance.clone(),
                spiffe_id: spiffe("finance", "specialist-agent"),
                resource_uri: Some(ResourceUri::parse("https://specialist.internal/a2a").unwrap()),
                image_digest: sha256(b"specialist-image-v1"),
                state_isolation: Some(StateIsolation::SingleUser),
                max_hops: Some(2),
                supported_scopes: BTreeSet::from([invoke.clone()]),
                allowed_targets: BTreeMap::from([
                    (name("payments-mcp"), BTreeSet::from([refund.clone()])),
                    // A root addressed to the agent it is bound to, the first hop of a tree.
                    (name("specialist-agent"), BTreeSet::from([invoke.clone()])),
                ]),
            },
        ],
        backends: vec![MinimalBackendEntry {
            name: name("payments-mcp"),
            namespace: finance,
            spiffe_id: spiffe("finance", "payments-mcp"),
            resource_uri: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
            agentic: Some(false),
            supported_scopes: BTreeSet::from([refund.clone()]),
            cumulative_limits: BTreeMap::new(),
            high_impact_tools: BTreeSet::new(),
            read_only_tools: BTreeMap::from([(
                tatarus_core::ToolName::parse("pay.lookup").unwrap(),
                refund.clone(),
            )]),
            external_sink: false,
            destructive_scopes: BTreeSet::new(),
        }],
    }
}

// ---- Requests ---------------------------------------------------------------------------------

pub(crate) fn root_body(planner_cnf: Sha256Digest, planner_pod: u32) -> RootBody {
    RootBody {
        client_id: "edge-web".to_owned(),
        sub: Subject::Service(spiffe("finance", "scheduler")),
        session_started_at: None,
        session_ends_at: None,
        entry_agent: name("planner-agent"),
        agent_pod_uid: pod(planner_pod),
        agent_cnf: ConfirmationBody::X5tS256(planner_cnf),
        audience: name("specialist-agent"),
        tool: None,
        scope: scopes(&["a2a:invoke"]),
        requested_hops: Some(2),
        requested_tree_ttl_secs: None,
        high_assurance: false,
        advisory_label: None,
        session: None,
    }
}

pub(crate) fn exchange_body(subject_token: String, actor: Option<ActorBody>) -> ExchangeBody {
    ExchangeBody {
        grant_type: TOKEN_EXCHANGE_GRANT.to_owned(),
        subject_token,
        subject_token_type: ACCESS_TOKEN_TYPE.to_owned(),
        requested_token_type: None,
        audience: name("payments-mcp"),
        tool: None,
        scope: scopes(&["payments:refund"]),
        operation: None,
        canonical_request: None,
        actor,
        egress: None,
    }
}

pub(crate) fn refusal(body: &Bytes) -> Refusal {
    serde_json::from_slice(body).unwrap_or_else(|_| panic!("not a refusal: {body:?}"))
}

/// A refusal carries a fixed set of members and nothing a caller could read free text from.
pub(crate) fn assert_fixed_refusal(body: &Bytes) {
    let value: Value = serde_json::from_slice(body).unwrap();
    let members: BTreeSet<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let allowed = BTreeSet::from([
        "reason",
        "stage",
        "trace_id",
        "retry_after_secs",
        "operation_id",
    ]);
    assert!(
        members.is_subset(&allowed),
        "unexpected members: {members:?}"
    );
}

pub(crate) struct World {
    pub(crate) harness: Harness,
    pub(crate) edge: Workload,
    pub(crate) egress: Workload,
    pub(crate) specialist: Workload,
    pub(crate) stranger: Workload,
}

impl World {
    pub(crate) async fn with_checks(
        provider: Arc<dyn Introspector>,
        sink: Arc<dyn TreeRevocationSink>,
    ) -> Self {
        Self::over(
            Harness::start_with_parts(
                Duration::from_secs(5),
                AdmissionLimits::default(),
                catalog_doc(),
                false,
                None,
                T0,
                |parts| {
                    TokenEndpoint::new_with_session_checks(
                        parts,
                        tatarus_tokend::SessionChecks {
                            policies: [(
                                IssuerName::parse("keycloak-prod").unwrap(),
                                SessionPolicy::with_defaults(Signals::IntrospectionOnly),
                            )]
                            .into(),
                            provider,
                            sink,
                        },
                    )
                },
            )
            .await,
        )
    }

    pub(crate) async fn with_replay() -> Self {
        Self::over(
            Harness::start_configured(
                Duration::from_secs(5),
                AdmissionLimits::default(),
                catalog_doc(),
                true,
                None,
            )
            .await,
        )
    }

    pub(crate) async fn start() -> Self {
        Self::start_with_timeout(Duration::from_secs(5)).await
    }

    pub(crate) async fn with_required_gateway_intent() -> Self {
        Self::over(
            Harness::start_with_parts(
                Duration::from_secs(5),
                AdmissionLimits::default(),
                catalog_doc(),
                false,
                None,
                T0,
                |parts| TokenEndpoint::new(parts).with_require_gateway_intent(true),
            )
            .await,
        )
    }

    /// As [`World::start`], with the endpoint's request deadline set to `request_timeout`.
    pub(crate) async fn start_with_timeout(request_timeout: Duration) -> Self {
        Self::over(Harness::start_with_timeout(request_timeout).await)
    }

    /// As [`World::start`], with each kind of caller held to `admission`.
    pub(crate) async fn start_with_admission(admission: AdmissionLimits) -> Self {
        Self::over(Harness::start_with_admission(admission).await)
    }

    pub(crate) fn over(harness: Harness) -> Self {
        let edge = harness.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
        let egress = harness.workload(&spiffe("tatarus-system", "gateway-egress"), pod(91));
        let specialist = harness.workload(&spiffe("finance", "specialist-agent"), pod(2));
        let stranger = harness.workload(&spiffe("finance", "stranger"), pod(3));
        Self {
            harness,
            edge,
            egress,
            specialist,
            stranger,
        }
    }

    /// The edge starts a tree from the planner on pod 1; the answer's token is addressed to the
    /// specialist.
    pub(crate) async fn root(&self) -> TokenResponse {
        self.root_on(1).await
    }

    /// As [`World::root`], with the planner on pod `planner_pod`. The planner is under
    /// `PerTxnPod` isolation, so each tree needs a pod of its own.
    pub(crate) async fn root_on(&self, planner_pod: u32) -> TokenResponse {
        let (status, body) = self
            .harness
            .post(
                &self.edge,
                ROOT_PATH,
                &root_body(sha256(b"planner"), planner_pod),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        serde_json::from_slice(&body).unwrap()
    }

    /// The edge starts a tree whose entry agent is the specialist itself, bound to the
    /// specialist's own certificate: the first hop, the only one a forwarding gateway can vouch
    /// for.
    pub(crate) async fn self_root(&self) -> TokenResponse {
        let mut body = root_body(self.specialist.thumbprint, 1);
        body.entry_agent = name("specialist-agent");
        body.agent_pod_uid = self.specialist.pod.clone();
        let (status, answer) = self.harness.post(&self.edge, ROOT_PATH, &body).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&answer)
        );
        serde_json::from_slice(&answer).unwrap()
    }

    pub(crate) fn actor_for(&self, workload: &Workload) -> ActorBody {
        ActorBody {
            spiffe_id: workload.id.clone(),
            pod_uid: workload.pod.clone(),
            certificate_chain: vec![b64_encode(&workload.leaf_der)],
            proof: None,
        }
    }
}
