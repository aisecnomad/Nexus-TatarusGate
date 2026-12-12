//! Exercise both mTLS boundaries, the signed SET, and the actual journal on disk.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::Full;
use serde_json::{Value, json};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    KeyCustody, ManualClock, Namespace, PersonId, PodUid, SpiffeId, TrustDomain, UnixMillis,
    UserHandle,
};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, SigningKey, b64url_encode, sha256};
use tatarus_devpki::DevCa;
use tatarus_idp_events::{
    IdpSubject, ScimLookup, ScimUserResource, SubjectResolver, Unavailable,
    event_types::{CAEP_SESSION_REVOKED, RISC_ACCOUNT_DISABLED, SCIM_DEACTIVATE},
    push,
};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, ServerTlsPolicy,
    WorkloadIdentity, read_limited_within, server_config,
};
use tatarus_revocation_api::events::{
    EventPolicy, EventWriter, MAP_PATH, PolicyError, serve_event_mapper, serve_events,
};
use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, Kill, KillOrigin, Kind, Replica, Selector,
};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_trust::{
    Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard, payload_type,
    sign_statement,
};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

const NOW: UnixMillis = UnixMillis::from_secs(1_800_000_000);
const HOUR: Duration = Duration::from_secs(3600);
const ISSUER: &str = "https://idp.example/acme";
const AUDIENCE: &str = "https://events.example/v1/revocations/idp-events";

fn id(role: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://dev.example/ns/system/sa/{role}")).unwrap()
}

fn identity(ca: &DevCa, role: &str, clock: Arc<ManualClock>) -> Arc<IdentitySource> {
    let pod = PodUid::parse(&format!("{role}-pod")).unwrap();
    let leaf = ca.issue_workload(&id(role), Some(&pod), HOUR, NOW).unwrap();
    let credentials = WorkloadIdentity::from_pem(
        leaf.cert_chain_pem().as_bytes(),
        leaf.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    IdentitySource::fixed(credentials, clock)
}

struct Fixture {
    admin: SigningKey,
    issuer: SigningKey,
    roots: TrustRoots,
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let admin = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let issuer = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let root = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let doc = TrustRootsDocument::new(
            TrustDomain::parse("dev.example").unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Issuer,
                key: root.public_key(),
                not_before: NOW,
                not_after: NOW.plus(HOUR),
            }],
            vec![TrustSigner {
                subject: PersonId::parse("person:admin").unwrap(),
                key: admin.public_key(),
                roles: [Role::PlatformAdmin].into(),
                not_after: NOW.plus(HOUR),
            }],
        )
        .to_canonical_bytes()
        .unwrap();
        Self {
            admin,
            issuer,
            roots: TrustRoots::load(&doc, &sha256(&doc)).unwrap(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn document(&self) -> Value {
        json!({
            "version":2, "cluster":"local", "authority":id("revocation"),
            "mapper":id("mapper"), "relay":id("relay"),
            "expires_at":NOW.plus(Duration::from_secs(600)), "audience":AUDIENCE,
            "issuers":[{
                "name":"acme-idp", "issuer":ISSUER, "subject_issuers":[ISSUER],
                "tenant":"acme",
                "keys":[{"kid":"current","algorithm":"ES256","jwk":self.issuer.public_key()}],
                "events":[CAEP_SESSION_REVOKED, RISC_ACCOUNT_DISABLED, SCIM_DEACTIVATE],
            }]
        })
    }

    fn policy(&self, doc: &Value, signer: &SigningKey) -> Result<EventPolicy, PolicyError> {
        let envelope = sign_statement(
            payload_type::IDP_DELIVERY,
            &canonical_bytes_of(doc).unwrap(),
            &[signer],
        )
        .unwrap();
        let guard = VersionGuard::open(&self.dir.path().join("versions")).unwrap();
        EventPolicy::verify(
            &envelope,
            &self.roots,
            &guard,
            "local",
            &id("revocation"),
            NOW,
        )
    }

    fn event(&self, event: &str, issuer: &str, jti: &str) -> String {
        let header = json!({"kid":"current","typ":"secevent+jwt","alg":"ES256"});
        let sub = if event == SCIM_DEACTIVATE {
            json!({"format":"scim","uri":"/Users/enrolled"})
        } else {
            json!({"format":"iss_sub","iss":issuer,"sub":"user-42"})
        };
        let payload = json!({"aud":AUDIENCE,"iss":ISSUER,"iat":NOW.as_secs(),
            "sub_id":sub,"jti":jti,"events":{event:{}}});
        let input = format!(
            "{}.{}",
            b64url_encode(header.to_string().as_bytes()),
            b64url_encode(payload.to_string().as_bytes())
        );
        format!(
            "{input}.{}",
            b64url_encode(&self.issuer.sign(input.as_bytes()).unwrap())
        )
    }
}

#[derive(Default)]
struct Directory {
    down: AtomicBool,
    lookups: AtomicUsize,
}

impl SubjectResolver for Directory {
    fn resolve(&self, tenant: &Namespace, subject: &IdpSubject) -> Result<UserHandle, Unavailable> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst)
            || tenant.as_str() != "acme"
            || subject.issuer() != ISSUER
            || subject.subject() != "user-42"
        {
            return Err(Unavailable);
        }
        Ok(UserHandle::from_bytes([7; 8]))
    }

    fn enrolled_scim_user(
        &self,
        tenant: &Namespace,
        transmitter: &str,
        resource: &ScimUserResource,
    ) -> Result<ScimLookup, Unavailable> {
        if tenant.as_str() == "acme"
            && transmitter == ISSUER
            && resource.as_str() == "/Users/enrolled"
        {
            return Ok(ScimLookup::Enrolled(
                IdpSubject::from_enrollment(ISSUER, "user-42").unwrap(),
            ));
        }
        Ok(ScimLookup::NotEnrolled)
    }
}

async fn post(client: &Client, destination: &Destination, path: &str, body: &str) -> StatusCode {
    let content_type = if path == MAP_PATH {
        "application/json"
    } else {
        push::MEDIA_TYPE
    };
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, content_type)
        .header("x-spiffe-id", id("relay").as_str())
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .unwrap();
    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(12))
        .unwrap();
    let reply = client
        .send_until(destination, request, deadline)
        .await
        .unwrap();
    let status = reply.status();
    assert_eq!(
        reply.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    if status == StatusCode::SERVICE_UNAVAILABLE {
        assert!(reply.headers().contains_key(header::RETRY_AFTER));
    }
    let bytes = read_limited_within(reply.into_body(), 2048, deadline)
        .await
        .unwrap();
    if status == StatusCode::ACCEPTED {
        assert!(bytes.is_empty());
    }
    assert!(!String::from_utf8_lossy(&bytes).contains("user-42"));
    status
}

#[test]
fn policy_rejects_wrong_identity_keys_expiry_and_rollback_without_burning_a_version() {
    let rig = Fixture::new();
    let good = rig.document();
    let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    assert!(matches!(
        rig.policy(&good, &other),
        Err(PolicyError::Statement(_))
    ));
    for (field, value) in [
        ("cluster", json!("other")),
        ("mapper", json!(id("relay"))),
        ("authority", json!(id("another"))),
        ("expires_at", json!(NOW)),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        bad["version"] = json!(99);
        assert!(matches!(
            rig.policy(&bad, &rig.admin),
            Err(PolicyError::Scope)
        ));
    }
    let mut wrong_key = good.clone();
    wrong_key["issuers"][0]["keys"][0]["jwk"] = json!(other.public_key());
    assert!(matches!(
        rig.policy(&wrong_key, &rig.admin),
        Err(PolicyError::Key)
    ));
    rig.policy(&good, &rig.admin).unwrap();
    let mut earlier = good.clone();
    earlier["version"] = json!(1);
    assert!(matches!(
        rig.policy(&earlier, &rig.admin),
        Err(PolicyError::Version(_))
    ));
    let mut changed = good.clone();
    changed["issuers"][0]["tenant"] = json!("other");
    assert!(matches!(
        rig.policy(&changed, &rig.admin),
        Err(PolicyError::Version(_))
    ));
}

#[tokio::test]
async fn signed_push_reaches_only_its_user_and_preserves_the_operator_reserve_on_retry() {
    let rig = Fixture::new();
    let clock = Arc::new(ManualClock::new(NOW));
    let domain = TrustDomain::parse("dev.example").unwrap();
    let ca = DevCa::generate(&domain).unwrap();
    let tls = |role| {
        server_config(
            identity(&ca, role, clock.clone()),
            ServerTlsPolicy {
                allowed_trust_domains: [domain.clone()].into(),
                require_pod_uid: true,
            },
        )
        .unwrap()
    };
    let client = |role| Client::new(identity(&ca, role, clock.clone()));
    let relay = client("relay");
    let reader = client("reader");
    let directory = Arc::new(Directory::default());
    let mapper = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Destination {
        address: Address::from(mapper.local_addr().unwrap()),
        expected: ExpectedServer::Exact(id("mapper")),
    };
    let (stop_mapper, done) = oneshot::channel();
    let document = rig.document();
    let policy = || rig.policy(&document, &rig.admin).unwrap();
    let mapper_task = tokio::spawn(serve_event_mapper(
        mapper,
        tls("mapper"),
        policy(),
        directory.clone(),
        clock.clone(),
        async move {
            let _done = done.await;
        },
    ));
    let path = rig.dir.path().join("journal");
    Authority::initialize(&path).unwrap();
    let entry = || signing_key_from_seed(&[14; 32]).unwrap();
    let freshness = || signing_key_from_seed(&[15; 32]).unwrap();
    let open = || {
        Authority::open_with_checkpoint_and_capacity(
            &path,
            "local",
            entry(),
            freshness(),
            None,
            AuthorityCapacity::new(3, 1, 2).unwrap(),
        )
        .unwrap()
    };
    let mut replica =
        Replica::new("local", entry().public_key(), freshness().public_key()).unwrap();
    let session = rig.event(CAEP_SESSION_REVOKED, ISSUER, "session");
    let cutoff = u64::try_from(NOW.as_millis()).unwrap();
    let selector = |tenant: &str| Selector {
        tenant: tenant.into(),
        kind: Kind::User,
        value: UserHandle::from_bytes([7; 8]).as_str().into(),
    };

    for restart in [false, true] {
        let authority = Arc::new(Mutex::new(open()));
        let (updates, mut feed) = watch::channel(());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = Destination {
            address: Address::from(listener.local_addr().unwrap()),
            expected: ExpectedServer::Exact(id("revocation")),
        };
        let (stop, done) = oneshot::channel();
        let intake = tokio::spawn(serve_events(
            listener,
            tls("revocation"),
            policy(),
            EventWriter {
                authority: authority.clone(),
                updates,
                client: client("revocation"),
                mapper: address.address.clone(),
                clock: clock.clone(),
            },
            async move {
                let _done = done.await;
            },
        ));
        if !restart {
            let query =
                json!({"policy":sha256(&canonical_bytes_of(&document).unwrap()),"event":"invalid"})
                    .to_string();
            assert_eq!(
                post(&relay, &address, MAP_PATH, &query).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                post(&client("revocation"), &address, MAP_PATH, &query).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                post(&reader, &dest, push::PATH, &session).await,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                post(&relay, &dest, "/v1/revocations/pull", &session).await,
                StatusCode::NOT_FOUND
            );
            let wrong_policy =
                json!({"policy":sha256(b"another policy"),"event":session}).to_string();
            assert_eq!(
                post(&client("revocation"), &address, MAP_PATH, &wrong_policy).await,
                StatusCode::SERVICE_UNAVAILABLE
            );
            let unrelated = Fixture::new().event(CAEP_SESSION_REVOKED, ISSUER, "invalid-key");
            assert_eq!(
                post(&relay, &dest, push::PATH, &unrelated).await,
                StatusCode::BAD_REQUEST
            );
            let oversized = "x".repeat(push::MAX_TOKEN_LEN.saturating_add(1));
            assert_eq!(
                post(&relay, &dest, push::PATH, &oversized).await,
                StatusCode::PAYLOAD_TOO_LARGE
            );
            let foreign = rig.event(
                CAEP_SESSION_REVOKED,
                "https://idp.example/other",
                "cross-tenant",
            );
            assert_eq!(
                post(&relay, &dest, push::PATH, &foreign).await,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(directory.lookups.load(Ordering::SeqCst), 0);
            directory.down.store(true, Ordering::SeqCst);
            assert_eq!(
                post(&relay, &dest, push::PATH, &session).await,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(authority.lock().unwrap().entry_after(0).unwrap().is_none());
            assert!(!feed.has_changed().unwrap());
            directory.down.store(false, Ordering::SeqCst);
            let (first, second) = tokio::join!(
                post(&relay, &dest, push::PATH, &session),
                post(&relay, &dest, push::PATH, &session),
            );
            assert_eq!(
                (first, second),
                (StatusCode::ACCEPTED, StatusCode::ACCEPTED)
            );
            assert!(feed.has_changed().unwrap());
            feed.borrow_and_update();
            let count = directory.lookups.load(Ordering::SeqCst);
            assert_eq!(
                post(&relay, &dest, push::PATH, &session).await,
                StatusCode::ACCEPTED
            );
            assert_eq!(directory.lookups.load(Ordering::SeqCst), count);
            assert!(!feed.has_changed().unwrap());
            let journal = authority.lock().unwrap();
            let record = journal.entry_after(0).unwrap().unwrap();
            assert_eq!(record.body.payload.origin, KillOrigin::Automated);
            assert_eq!(record.body.payload.session_cutoff_unix_ms, Some(cutoff));
            assert!(journal.entry_after(1).unwrap().is_none());
            replica.apply_entry(record).unwrap();
            for (start, listed) in [
                (None, true),
                (Some(cutoff), true),
                (Some(cutoff.saturating_add(1)), false),
            ] {
                assert_eq!(
                    replica
                        .view(&[selector("acme")], start, Instant::now())
                        .unwrap()
                        .listed,
                    listed
                );
                assert!(
                    !replica
                        .view(&[selector("other")], start, Instant::now())
                        .unwrap()
                        .listed
                );
            }
        } else {
            assert_eq!(
                post(&relay, &dest, push::PATH, &session).await,
                StatusCode::ACCEPTED
            );
            assert!(authority.lock().unwrap().entry_after(1).unwrap().is_none());
            let disable = rig.event(SCIM_DEACTIVATE, ISSUER, "scim");
            assert_eq!(
                post(&relay, &dest, push::PATH, &disable).await,
                StatusCode::ACCEPTED
            );
            let later = rig.event(CAEP_SESSION_REVOKED, ISSUER, "after-disable");
            assert_eq!(
                post(&relay, &dest, push::PATH, &later).await,
                StatusCode::ACCEPTED
            );
            clock.set(NOW.plus(Duration::from_secs(600)));
            assert_eq!(
                post(&relay, &dest, push::PATH, &session).await,
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        stop.send(()).unwrap();
        intake.await.unwrap();
        drop(authority);
    }
    let mut reopened = open();
    let permanent = reopened.entry_after(1).unwrap().unwrap();
    assert!(permanent.body.payload.session_cutoff_unix_ms.is_none());
    assert_eq!(permanent.body.payload.reason_code, "idp_user_disabled");
    assert!(reopened.entry_after(2).unwrap().is_none());
    replica.apply_entry(permanent).unwrap();
    assert!(
        replica
            .view(
                &[selector("acme")],
                Some(cutoff.saturating_add(1)),
                Instant::now()
            )
            .unwrap()
            .listed
    );
    assert_eq!(reopened.remaining_operator_slots(), 1);
    let emergency = selector("other");
    assert!(
        reopened
            .kill(Kill::automated(
                emergency.clone(),
                "idp:acme-idp",
                "idp_user_disabled"
            ))
            .is_err()
    );
    assert_eq!(reopened.remaining_operator_slots(), 1);
    reopened
        .kill(Kill::operator(emergency, "oncall", "emergency"))
        .unwrap();
    assert_eq!(reopened.remaining_operator_slots(), 0);
    assert_eq!(
        reopened
            .entry_after(2)
            .unwrap()
            .unwrap()
            .body
            .payload
            .origin,
        KillOrigin::Operator
    );
    assert!(!std::fs::read_to_string(&path).unwrap().contains("user-42"));
    stop_mapper.send(()).unwrap();
    mapper_task.await.unwrap();
}
