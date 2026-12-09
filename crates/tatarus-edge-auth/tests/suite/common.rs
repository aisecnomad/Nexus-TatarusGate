//! Issuers, keys, tokens, proofs and stores for the edge's tests.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rcgen::{KeyPair, PKCS_RSA_SHA256, RsaKeySize, SigningKey as _};
use serde_json::{Value, json};
use tatarus_core::UnixMillis;
use tatarus_crypto::{RsaPublicKey, SignatureAlgorithm, SigningKey, b64url_encode};
use tatarus_edge_auth::{
    Admitted, DEFAULT_SESSION_HOLD, DpopSessions, EdgeConfig, EdgeRequest, EdgeSpec, Gate,
    IssuerKey, IssuerSpec, MemoryDpopSessions, MemoryProofReplay, PinnedKey, ProofReplayStore,
    ProofUse, Refusal, Route, SeenProof, SessionId, StoreUnavailable, token_hash,
};

/// The edge's clock in every test: 2027-01-15T08:00:00Z.
pub const NOW_SECS: i64 = 1_800_000_000;

pub fn now() -> UnixMillis {
    UnixMillis::from_secs(NOW_SECS)
}

pub fn secs(offset: i64) -> UnixMillis {
    UnixMillis::from_secs(NOW_SECS.checked_add(offset).unwrap())
}

/// The resource this edge protects, and its routes.
pub const RESOURCE: &str = "https://gate.example/mcp";
pub const TOOLS: &str = "https://gate.example/mcp/tools";
pub const PAYMENTS: &str = "https://gate.example/mcp/payments";

/// Issuer A: an Okta-like authorization server, RS256 under two keys with
/// `kid`s (a rotation in progress).
pub const OKTA: &str = "https://acme.okta.example/oauth2/default";
/// Issuer B: a Keycloak-like realm, ES256 under one key and no `kid`.
pub const KEYCLOAK: &str = "https://sso.acme.example/realms/corp";

/// A key that signs tokens the way an identity provider would.
pub trait IdpSigner: Send + Sync {
    fn alg(&self) -> &'static str;
    fn kid(&self) -> Option<&str>;
    fn sign(&self, signing_input: &[u8]) -> Vec<u8>;
    fn pinned(&self) -> PinnedKey;
}

pub struct Es256 {
    pub key: SigningKey,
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

impl IdpSigner for Es256 {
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

impl IdpSigner for Rs256 {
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

/// The issuers' keys, generated once per test run: RSA key generation is
/// slow.
pub struct Keys {
    pub okta_1: Rs256,
    pub okta_2: Rs256,
    pub keycloak: Es256,
}

pub fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| Keys {
        okta_1: Rs256::new(Some("okta-1")),
        okta_2: Rs256::new(Some("okta-2")),
        keycloak: Es256::new(None),
    })
}

/// A key no configuration pins, with the `kid` of a pinned one.
pub fn stranger() -> &'static Es256 {
    static KEY: OnceLock<Es256> = OnceLock::new();
    KEY.get_or_init(|| Es256::new(Some("okta-1")))
}

pub fn okta_spec() -> IssuerSpec {
    IssuerSpec {
        issuer: OKTA.to_owned(),
        keys: vec![keys().okta_1.pinned(), keys().okta_2.pinned()],
        max_token_lifetime: None,
    }
}

pub fn keycloak_spec() -> IssuerSpec {
    IssuerSpec {
        issuer: KEYCLOAK.to_owned(),
        keys: vec![keys().keycloak.pinned()],
        max_token_lifetime: Some(Duration::from_secs(3600)),
    }
}

pub fn spec() -> EdgeSpec {
    EdgeSpec {
        resource: RESOURCE.to_owned(),
        issuers: vec![okta_spec(), keycloak_spec()],
        leeway: None,
        exp_leeway: None,
        session_hold: None,
    }
}

pub fn config() -> EdgeConfig {
    EdgeConfig::new(spec()).unwrap()
}

/// A route at the resource that demands nothing beyond a valid token.
pub fn open_route() -> Route {
    Route::new(RESOURCE).unwrap()
}

/// A route that requires DPoP.
pub fn dpop_route() -> Route {
    Route::new(PAYMENTS).unwrap().requiring_dpop()
}

pub type MemoryGate = Gate<MemoryProofReplay, MemoryDpopSessions>;

/// A session store of `capacity` whose memory began two days before the
/// tests' clock, so that its restart guard (a day, the default session hold)
/// has lapsed and it answers from what it holds. A test of the guard itself
/// makes its own store with [`MemoryDpopSessions::new`].
pub fn lapsed_sessions(capacity: usize) -> MemoryDpopSessions {
    MemoryDpopSessions::new(capacity, secs(-2 * 24 * 60 * 60), DEFAULT_SESSION_HOLD)
}

/// A gate whose replay memory began an hour before the tests' clock, over a
/// session store whose restart guard has lapsed.
pub fn gate() -> MemoryGate {
    Gate::new(
        config(),
        MemoryProofReplay::new(1000, secs(-3600)),
        lapsed_sessions(1000),
    )
}

/// A fresh identifier for `jti`s.
pub fn fresh_id(prefix: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// A compact JWS of `header` and `claims`, signed by `signer` as given: the
/// header is written exactly as the test builds it.
pub fn sign_jwt(header: &Value, claims: &Value, signer: &dyn IdpSigner) -> String {
    sign_raw(
        header.to_string().as_bytes(),
        claims.to_string().as_bytes(),
        signer,
    )
}

/// A compact JWS of raw header and claims bytes.
pub fn sign_raw(header: &[u8], claims: &[u8], signer: &dyn IdpSigner) -> String {
    let signing_input = format!("{}.{}", b64url_encode(header), b64url_encode(claims));
    let signature = signer.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64url_encode(&signature))
}

/// The header an identity provider writes for `signer`.
pub fn header_for(signer: &dyn IdpSigner) -> Value {
    let mut header = json!({"alg": signer.alg(), "typ": "at+jwt"});
    if let Some(kid) = signer.kid() {
        header["kid"] = json!(kid);
    }
    header
}

/// The claims of a valid access token from `issuer`: issued 10 s ago, for
/// five minutes, for the resource, in session `sid-1`.
pub fn claims(issuer: &str) -> Value {
    json!({
        "iss": issuer,
        "sub": "00u1a2b3c4d5e6f7g8h9",
        "aud": RESOURCE,
        "client_id": "mcp-desktop",
        "jti": fresh_id("at"),
        "iat": NOW_SECS - 10,
        "exp": NOW_SECS + 290,
        "sid": "sid-1",
        "scope": "mcp:tools",
    })
}

/// A valid access token from issuer A, signed with its first key.
pub fn okta_token(claims: &Value) -> String {
    sign_jwt(&header_for(&keys().okta_1), claims, &keys().okta_1)
}

/// A valid access token from issuer B.
pub fn keycloak_token(claims: &Value) -> String {
    sign_jwt(&header_for(&keys().keycloak), claims, &keys().keycloak)
}

/// A client's DPoP key.
pub struct Client {
    pub key: SigningKey,
}

impl Client {
    pub fn es256() -> Self {
        Self {
            key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
        }
    }

    pub fn ed25519() -> Self {
        Self {
            key: SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
        }
    }

    /// The RFC 7638 thumbprint a token bound to this key carries as
    /// `cnf.jkt`.
    pub fn jkt(&self) -> String {
        self.key.public_key().key_id().as_str().to_owned()
    }

    pub fn alg(&self) -> &'static str {
        match self.key.algorithm() {
            SignatureAlgorithm::Es256 => "ES256",
            SignatureAlgorithm::Ed25519 => "EdDSA",
        }
    }

    /// The header of a proof made with this key.
    pub fn proof_header(&self) -> Value {
        json!({
            "typ": "dpop+jwt",
            "alg": self.alg(),
            "jwk": serde_json::to_value(self.key.public_key()).unwrap(),
        })
    }

    /// The claims of a valid proof for `method` and `uri` with `token`.
    pub fn proof_claims(&self, method: &str, uri: &str, token: &str) -> Value {
        json!({
            "jti": fresh_id("proof"),
            "htm": method,
            "htu": uri,
            "iat": NOW_SECS,
            "ath": token_hash(token),
        })
    }

    /// A proof of `header` and `claims` signed with this key.
    pub fn sign(&self, header: &Value, claims: &Value) -> String {
        let signing_input = format!(
            "{}.{}",
            b64url_encode(header.to_string().as_bytes()),
            b64url_encode(claims.to_string().as_bytes())
        );
        let signature = self.key.sign(signing_input.as_bytes()).unwrap();
        format!("{signing_input}.{}", b64url_encode(&signature))
    }

    /// A valid proof for `method` and `uri` with `token`.
    pub fn proof(&self, method: &str, uri: &str, token: &str) -> String {
        self.sign(&self.proof_header(), &self.proof_claims(method, uri, token))
    }
}

/// `claims` bound to `client`'s key.
pub fn bound(mut claims: Value, client: &Client) -> Value {
    claims["cnf"] = json!({"jkt": client.jkt()});
    claims
}

/// A request as the HTTP server hands it to the gate.
#[derive(Debug, Clone, Default)]
pub struct Req {
    pub method: String,
    pub authorization: Vec<Vec<u8>>,
    pub dpop: Vec<Vec<u8>>,
}

impl Req {
    pub fn post() -> Self {
        Self {
            method: "POST".to_owned(),
            ..Self::default()
        }
    }

    pub fn bearer(token: &str) -> Self {
        Self::post().authorization(&format!("Bearer {token}"))
    }

    pub fn dpop(token: &str, proof: &str) -> Self {
        Self::post()
            .authorization(&format!("DPoP {token}"))
            .proof(proof)
    }

    pub fn authorization(mut self, value: &str) -> Self {
        self.authorization.push(value.as_bytes().to_vec());
        self
    }

    pub fn proof(mut self, value: &str) -> Self {
        self.dpop.push(value.as_bytes().to_vec());
        self
    }

    pub fn method(mut self, method: &str) -> Self {
        method.clone_into(&mut self.method);
        self
    }

    pub fn admit<P: ProofReplayStore, S: DpopSessions>(
        &self,
        gate: &Gate<P, S>,
        route: &Route,
        at: UnixMillis,
    ) -> Result<Admitted, Refusal> {
        let authorization: Vec<&[u8]> = self.authorization.iter().map(Vec::as_slice).collect();
        let dpop: Vec<&[u8]> = self.dpop.iter().map(Vec::as_slice).collect();
        gate.admit(
            route,
            &EdgeRequest {
                method: &self.method,
                authorization: &authorization,
                dpop: &dpop,
            },
            at,
        )
    }
}

/// A store that cannot answer.
#[derive(Debug, Default)]
pub struct DownStore;

impl ProofReplayStore for DownStore {
    fn use_proof(
        &self,
        _proof: &SeenProof<'_>,
        _now: UnixMillis,
    ) -> Result<ProofUse, StoreUnavailable> {
        Err(StoreUnavailable)
    }
}

impl DpopSessions for DownStore {
    fn hold(
        &self,
        _session: &SessionId,
        _until: UnixMillis,
        _now: UnixMillis,
    ) -> Result<(), StoreUnavailable> {
        Err(StoreUnavailable)
    }

    fn is_held(&self, _session: &SessionId, _now: UnixMillis) -> Result<bool, StoreUnavailable> {
        Err(StoreUnavailable)
    }
}
