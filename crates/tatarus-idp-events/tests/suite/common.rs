//! Issuers, keys, tokens and recording dependencies for the receiver's tests.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rcgen::{KeyPair, PKCS_RSA_SHA256, RsaKeySize, SigningKey as _};
use serde_json::{Value, json};
use tatarus_core::{Namespace, UnixMillis, UserHandle};
use tatarus_crypto::{
    RsaPublicKey, SignatureAlgorithm, SigningKey, b64url_encode, frame_fields, sha256,
};
use tatarus_idp_events::event_types::{
    CAEP_SESSION_REVOKED, RISC_ACCOUNT_DISABLED, RISC_ACCOUNT_PURGED, SCIM_DEACTIVATE,
};
use tatarus_idp_events::{
    Cause, Delivery, IdpSubject, IssuerKey, IssuerName, IssuerSpec, MemoryReplayStore, PinnedKey,
    Receiver, ReceiverConfig, RevocationSink, ScimLookup, ScimUserResource, SubjectResolver,
    Unavailable, UserRevocation,
};

/// The receiver's clock in every test: 2027-01-15T08:00:00Z.
pub const NOW_SECS: i64 = 1_800_000_000;

pub fn now() -> UnixMillis {
    UnixMillis::from_secs(NOW_SECS)
}

/// This receiver's audience.
pub const AUDIENCE: &str = "https://revocation.gate.example/v1/revocations/idp-events";

/// The relay the tests present. Production passes the SPIFFE ID the listener
/// authenticated; these tests use the same gate with a fixed id.
pub const RELAY_PEER: &str = "spiffe://dev.example/ns/system/sa/relay";

/// [`tatarus_idp_events::push::handle`] as the listener calls it, after the
/// peer has matched the configured relay.
pub fn handle<R, S, P>(
    receiver: &tatarus_idp_events::Receiver<R, S, P>,
    request: &http::Request<bytes::Bytes>,
    now: UnixMillis,
) -> (
    http::Response<bytes::Bytes>,
    Option<tatarus_idp_events::Delivery>,
)
where
    R: tatarus_idp_events::EventResolver,
    S: tatarus_idp_events::RevocationSink,
    P: tatarus_idp_events::ReplayStore,
{
    tatarus_idp_events::push::handle(
        receiver,
        request,
        now,
        tatarus_idp_events::TransportPrincipal::authenticated(RELAY_PEER),
        RELAY_PEER,
    )
}

/// Issuer A: an Okta-like organisation of tenant `acme`, signing with ES256
/// under two keys (a rotation in progress). Its users' tokens come from its
/// authorisation server, a different issuer string.
pub const OKTA: &str = "https://acme.okta.example";
pub const OKTA_USERS: &str = "https://acme.okta.example/oauth2/default";
pub const OKTA_TENANT: &str = "acme";

/// Issuer B: an Entra-like directory of tenant `globex`, signing with RS256
/// under one key and no `kid`. Its users' tokens come from the same issuer.
pub const ENTRA: &str = "https://login.entra.example/9188040d/v2.0";
pub const ENTRA_TENANT: &str = "globex";

/// A key that signs tokens the way an identity provider would.
pub trait Signer: Send + Sync {
    /// The JOSE algorithm name the key signs with.
    fn alg(&self) -> &'static str;
    /// The `kid` the issuer writes for this key, if any.
    fn kid(&self) -> Option<&str>;
    /// A signature over `signing_input` in JWS form.
    fn sign(&self, signing_input: &[u8]) -> Vec<u8>;
    /// The key as configuration pins it.
    fn pinned(&self) -> PinnedKey;
}

pub struct Es256 {
    key: SigningKey,
    kid: Option<String>,
}

impl Es256 {
    pub fn new(kid: Option<&str>) -> Self {
        Self {
            key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            kid: kid.map(str::to_owned),
        }
    }
}

impl Signer for Es256 {
    fn alg(&self) -> &'static str {
        "ES256"
    }

    fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn sign(&self, signing_input: &[u8]) -> Vec<u8> {
        self.key.sign(signing_input).unwrap()
    }

    fn pinned(&self) -> PinnedKey {
        PinnedKey {
            kid: self.kid.clone(),
            key: IssuerKey::es256(self.key.public_key()).unwrap(),
        }
    }
}

/// An RSA key generated and used by `rcgen` on its own code path, so the
/// RS256 signatures these tests make do not come from the verifier's crate.
pub struct Rs256 {
    key: KeyPair,
    public: RsaPublicKey,
    kid: Option<String>,
}

impl Rs256 {
    pub fn new(kid: Option<&str>) -> Self {
        let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap();
        let (n, e) = pkcs1_components(key.public_key_raw());
        Self {
            public: RsaPublicKey::from_components(&n, &e).unwrap(),
            key,
            kid: kid.map(str::to_owned),
        }
    }
}

impl Signer for Rs256 {
    fn alg(&self) -> &'static str {
        "RS256"
    }

    fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn sign(&self, signing_input: &[u8]) -> Vec<u8> {
        self.key.sign(signing_input).unwrap()
    }

    fn pinned(&self) -> PinnedKey {
        PinnedKey {
            kid: self.kid.clone(),
            key: IssuerKey::Rs256(self.public.clone()),
        }
    }
}

/// Reads `SEQUENCE { INTEGER n, INTEGER e }` (an RFC 8017 RSAPublicKey) and
/// returns both integers without leading zero bytes.
fn pkcs1_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn read(der: &[u8], tag: u8) -> (&[u8], &[u8]) {
        assert_eq!(der[0], tag);
        let (len, header) = match der[1] {
            short if short < 0x80 => (usize::from(short), 2),
            long => {
                let count = usize::from(long & 0x7f);
                let len = der[2..2 + count]
                    .iter()
                    .fold(0_usize, |acc, byte| (acc << 8) | usize::from(*byte));
                (len, 2 + count)
            }
        };
        (&der[header..header + len], &der[header + len..])
    }
    let (sequence, _) = read(der, 0x30);
    let (n, rest) = read(sequence, 0x02);
    let (e, _) = read(rest, 0x02);
    let strip = |v: &[u8]| {
        v.iter()
            .skip_while(|b| **b == 0)
            .copied()
            .collect::<Vec<u8>>()
    };
    (strip(n), strip(e))
}

/// The keys of the two issuers, generated once per test run: RSA key
/// generation is slow.
pub struct Keys {
    pub okta_current: Es256,
    pub okta_next: Es256,
    pub entra: Rs256,
}

pub fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| Keys {
        okta_current: Es256::new(Some("okta-2026-11")),
        okta_next: Es256::new(Some("okta-2027-01")),
        entra: Rs256::new(None),
    })
}

/// A key no configuration pins.
pub fn stranger() -> &'static Es256 {
    static KEY: OnceLock<Es256> = OnceLock::new();
    KEY.get_or_init(|| Es256::new(Some("okta-2026-11")))
}

pub fn okta_spec() -> IssuerSpec {
    IssuerSpec {
        issuer: OKTA.to_owned(),
        name: IssuerName::parse("okta-prod").unwrap(),
        tenant: Namespace::parse(OKTA_TENANT).unwrap(),
        keys: vec![keys().okta_current.pinned(), keys().okta_next.pinned()],
        subject_issuers: vec![OKTA_USERS.to_owned()],
        events: vec![
            (CAEP_SESSION_REVOKED.to_owned(), Cause::SessionRevoked),
            (RISC_ACCOUNT_DISABLED.to_owned(), Cause::UserDisabled),
            (SCIM_DEACTIVATE.to_owned(), Cause::UserDisabled),
        ],
        max_age: None,
        writes_per_minute: None,
    }
}

pub fn entra_spec() -> IssuerSpec {
    IssuerSpec {
        issuer: ENTRA.to_owned(),
        name: IssuerName::parse("entra-globex").unwrap(),
        tenant: Namespace::parse(ENTRA_TENANT).unwrap(),
        keys: vec![keys().entra.pinned()],
        subject_issuers: vec![ENTRA.to_owned()],
        events: vec![
            (CAEP_SESSION_REVOKED.to_owned(), Cause::SessionRevoked),
            (RISC_ACCOUNT_DISABLED.to_owned(), Cause::UserDisabled),
            (RISC_ACCOUNT_PURGED.to_owned(), Cause::UserDeleted),
            (SCIM_DEACTIVATE.to_owned(), Cause::UserDisabled),
        ],
        max_age: Some(Duration::from_secs(10 * 60)),
        writes_per_minute: None,
    }
}

pub fn config() -> ReceiverConfig {
    ReceiverConfig::new(AUDIENCE, vec![okta_spec(), entra_spec()]).unwrap()
}

/// The handle the test's Token Service gives a person: the first eight bytes
/// of a hash of tenant, issuer and subject. A stand-in for the real keyed
/// derivation, with the same property the receiver relies on: every person
/// has exactly one handle per tenant.
pub fn handle_of(tenant: &str, issuer: &str, subject: &str) -> UserHandle {
    let digest = sha256(&frame_fields(&[
        tenant.as_bytes(),
        issuer.as_bytes(),
        subject.as_bytes(),
    ]));
    UserHandle::from_bytes(digest.as_bytes()[..8].try_into().unwrap())
}

#[derive(Default)]
pub struct Resolver {
    pub down: AtomicBool,
    pub calls: AtomicUsize,
}

impl SubjectResolver for Resolver {
    fn enrolled_scim_user(
        &self,
        tenant: &Namespace,
        transmitter: &str,
        path: &ScimUserResource,
    ) -> Result<ScimLookup, Unavailable> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Unavailable);
        }
        let pair = match (tenant.as_str(), transmitter, path.as_str()) {
            (OKTA_TENANT, OKTA, "/Users/directory-42") => (OKTA_USERS, "u-scim"),
            (ENTRA_TENANT, ENTRA, "/Users/directory-42") => (ENTRA, "distinct-enrolled-person"),
            (OKTA_TENANT, OKTA, "/Users/misconfigured") => (ENTRA, "user-of-another-issuer"),
            _ => return Ok(ScimLookup::NotEnrolled),
        };
        IdpSubject::from_enrollment(pair.0, pair.1)
            .map(ScimLookup::Enrolled)
            .ok_or(Unavailable)
    }

    fn resolve(&self, tenant: &Namespace, subject: &IdpSubject) -> Result<UserHandle, Unavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(Unavailable);
        }
        Ok(handle_of(
            tenant.as_str(),
            subject.issuer(),
            subject.subject(),
        ))
    }
}

#[derive(Default)]
pub struct Sink {
    pub down: AtomicBool,
    pub written: Mutex<Vec<UserRevocation>>,
}

impl Sink {
    pub fn writes(&self) -> Vec<UserRevocation> {
        self.written.lock().unwrap().clone()
    }
}

impl RevocationSink for Sink {
    fn revoke_user(&self, revocation: &UserRevocation) -> Result<(), Unavailable> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Unavailable);
        }
        self.written.lock().unwrap().push(revocation.clone());
        Ok(())
    }
}

/// A receiver over recording dependencies, with handles on them.
pub struct Harness {
    pub resolver: Arc<Resolver>,
    pub sink: Arc<Sink>,
    pub replay: Arc<MemoryReplayStore>,
    pub receiver: Receiver<Arc<Resolver>, Arc<Sink>, Arc<MemoryReplayStore>>,
}

impl Harness {
    pub fn new() -> Self {
        Self::with_replay(MemoryReplayStore::default())
    }

    pub fn with_replay(replay: MemoryReplayStore) -> Self {
        let resolver = Arc::new(Resolver::default());
        let sink = Arc::new(Sink::default());
        let replay = Arc::new(replay);
        let receiver = Receiver::new(config(), resolver.clone(), sink.clone(), replay.clone());
        Self {
            resolver,
            sink,
            replay,
            receiver,
        }
    }

    pub fn receive(&self, token: &str) -> Delivery {
        self.receiver.receive(token.as_bytes(), now())
    }

    pub fn receive_at(&self, token: &str, at: UnixMillis) -> Delivery {
        self.receiver.receive(token.as_bytes(), at)
    }

    /// Asserts that nothing was written and the Token Service was not asked.
    pub fn assert_untouched(&self) {
        assert!(self.sink.writes().is_empty(), "something was written");
        assert_eq!(
            self.resolver.calls.load(Ordering::SeqCst),
            0,
            "the resolver was asked"
        );
    }
}

/// The compact JWS of `header` and `payload` signed by `signer`, both given
/// as the exact text to encode.
pub fn sign_raw(signer: &dyn Signer, header: &str, payload: &str) -> String {
    let signing_input = format!(
        "{}.{}",
        b64url_encode(header.as_bytes()),
        b64url_encode(payload.as_bytes())
    );
    let signature = signer.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64url_encode(&signature))
}

/// The header an issuer writes: its algorithm, the type, and the `kid` when
/// it has one.
pub fn header(signer: &dyn Signer) -> Value {
    let mut header = json!({ "alg": signer.alg(), "typ": "secevent+jwt" });
    if let Some(kid) = signer.kid() {
        header["kid"] = json!(kid);
    }
    header
}

/// Signs JSON values as an issuer would.
pub fn sign(signer: &dyn Signer, header: &Value, claims: &Value) -> String {
    sign_raw(signer, &header.to_string(), &claims.to_string())
}

/// An `iss_sub` subject identifier.
pub fn iss_sub(iss: &str, sub: &str) -> Value {
    json!({ "format": "iss_sub", "iss": iss, "sub": sub })
}

/// The claims of a valid event from `iss` about `sub_id`.
pub fn claims(iss: &str, event_type: &str, sub_id: Value, jti: &str) -> Value {
    json!({
        "iss": iss,
        "aud": AUDIENCE,
        "iat": NOW_SECS,
        "jti": jti,
        "sub_id": sub_id,
        "events": { event_type: {} },
    })
}

/// A valid CAEP session-revoked event from issuer A about `sub`.
pub fn okta_session_revoked(sub: &str, jti: &str) -> String {
    sign(
        &keys().okta_current,
        &header(&keys().okta_current),
        &claims(OKTA, CAEP_SESSION_REVOKED, iss_sub(OKTA_USERS, sub), jti),
    )
}

/// A valid RISC account-disabled event from issuer B about `sub`.
pub fn entra_account_disabled(sub: &str, jti: &str) -> String {
    sign(
        &keys().entra,
        &header(&keys().entra),
        &claims(ENTRA, RISC_ACCOUNT_DISABLED, iss_sub(ENTRA, sub), jti),
    )
}
