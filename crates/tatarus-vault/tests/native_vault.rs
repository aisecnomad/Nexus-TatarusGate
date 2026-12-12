//! Acceptance tests through native enrollment and the verified egress broker.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Barrier;
use std::time::Duration;

use tatarus_core::{
    BackendName, KeyId, Namespace, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject,
    UnixMillis, UserHandle,
};
use tatarus_crypto::{Secret, aead::SealingKey, frame_fields, sha256};
use tatarus_vault::native::{
    ConsentAuthority, Error, FileGrantStore, Grant, GrantStore, KeyCustody, NativeVault,
    SealedGrant, WrappedKey,
};
use tatarus_vault::{
    CallerRole, CredentialKind, DelegationTokenProof, RawVaultReply, ReleaseOutcome, ReleaseProof,
    ReleaseProofVerifier, RouteKind, VaultBroker, VaultDenyReason, VaultError,
    VerifiedCredentialReleaseRequest, VerifiedReleaseProof, compute_call_approval_digest,
};
use tempfile::TempDir;

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
const FIXTURE_TOKEN: &str = "synthetic.fixture-token_A==";

struct Authorization(Option<Grant>);

impl ConsentAuthority for Authorization {
    fn enrollment_allowed(
        &self,
        grant: &Grant,
        digest: Sha256Digest,
        expires_at: UnixMillis,
        _: UnixMillis,
    ) -> bool {
        self.0.as_ref() == Some(grant)
            && digest == sha256(FIXTURE_TOKEN.as_bytes())
            && expires_at == NOW.plus(Duration::from_secs(120))
    }

    fn select_grant(
        &self,
        _: &VerifiedReleaseProof,
        _: &BackendName,
        _: UnixMillis,
    ) -> Option<Grant> {
        self.0.clone()
    }
}

struct ProofVerifier(ReleaseProof);

impl ReleaseProofVerifier for ProofVerifier {
    fn verify_proof(&self, raw: &str, _: UnixMillis) -> Option<ReleaseProof> {
        (raw == "verified-by-fixture").then(|| self.0.clone())
    }
}

#[derive(Clone, Default)]
struct Keys {
    offline: Rc<Cell<bool>>,
    unwrap_count: Rc<Cell<usize>>,
}

impl Keys {
    fn key(&self, tenant: &Namespace) -> Result<SealingKey, VaultError> {
        if self.offline.get() {
            return Err(VaultError::Unavailable);
        }
        let digest = sha256(&frame_fields(&[
            b"test-only wrapping seed",
            tenant.as_str().as_bytes(),
        ]));
        SealingKey::new(&Secret::new(digest.as_bytes())).map_err(|_| VaultError::Unavailable)
    }
}

impl KeyCustody for Keys {
    fn wrap(
        &self,
        tenant: &Namespace,
        grant: Sha256Digest,
        key: &Secret<32>,
    ) -> Result<WrappedKey, VaultError> {
        let bytes = self
            .key(tenant)?
            .seal(grant.as_bytes(), key.expose_secret())
            .map_err(|_| VaultError::Unavailable)?;
        Ok(WrappedKey {
            key_id: KeyId::parse("fixture-version-1").unwrap(),
            bytes,
        })
    }

    fn unwrap(
        &self,
        tenant: &Namespace,
        grant: Sha256Digest,
        wrapped: &WrappedKey,
    ) -> Result<Secret<32>, VaultError> {
        self.unwrap_count
            .set(self.unwrap_count.get().saturating_add(1));
        if wrapped.key_id.as_str() != "fixture-version-1" {
            return Err(VaultError::SecretNotFound);
        }
        let key = self
            .key(tenant)?
            .open(grant.as_bytes(), &wrapped.bytes)
            .map_err(|_| VaultError::SecretNotFound)?;
        Secret::from_slice(&key).ok_or(VaultError::Unavailable)
    }
}

fn grant(tenant: &str) -> Grant {
    Grant {
        tenant: Namespace::parse(tenant).unwrap(),
        subject: UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        client: sha256(b"test immutable registration A"),
        agent: SpiffeId::parse(&format!("spiffe://prod.example/ns/{tenant}/sa/agent-a")).unwrap(),
        backend: BackendName::parse("records-api").unwrap(),
        resource: ResourceUri::parse("https://records.example/invoices").unwrap(),
        scopes: [ScopeName::parse("invoice:read").unwrap()].into(),
    }
}

fn proof(grant: &Grant, approval: Option<Sha256Digest>) -> VerifiedReleaseProof {
    let facts = DelegationTokenProof {
        token_id: "synthetic-native-vault-jti".to_owned(),
        subject: Subject::User(grant.subject.clone()),
        tenant_id: grant.tenant.as_str().to_owned(),
        audience: grant.backend.clone(),
        expires_at: NOW.plus(Duration::from_secs(45)),
        revoked: false,
        approval_digest: approval,
    };
    VerifiedReleaseProof::verify(
        &ProofVerifier(ReleaseProof::DelegationToken(facts)),
        "verified-by-fixture",
        NOW,
    )
    .unwrap()
}

fn request<'a>(
    grant: &'a Grant,
    proof: &'a VerifiedReleaseProof,
) -> VerifiedCredentialReleaseRequest<'a> {
    VerifiedCredentialReleaseRequest {
        caller_role: CallerRole::EgressGateway,
        route_kind: RouteKind::ToolBackend,
        target_backend: &grant.backend,
        requires_brokered_credential: true,
        secret_ref: None,
        proof: Some(proof),
        required_approval_digest: None,
        action_digest: None,
    }
}

fn token(kind: CredentialKind) -> RawVaultReply {
    RawVaultReply {
        header_name: "Authorization".to_owned(),
        header_prefix: "Bearer".to_owned(),
        secret: FIXTURE_TOKEN.to_owned(),
        kind,
        expires_at: NOW.plus(Duration::from_secs(120)),
        elapsed: Duration::ZERO,
    }
}

fn setup() -> (TempDir, Keys, NativeVault<FileGrantStore, Keys>) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let keys = Keys::default();
    let vault = NativeVault::new(FileGrantStore::open(dir.path()).unwrap(), keys.clone());
    (dir, keys, vault)
}

fn enroll(vault: &mut NativeVault<FileGrantStore, Keys>, grant: &Grant) {
    let authorization = Authorization(Some(grant.clone()));
    vault
        .enroll(
            &authorization,
            grant,
            token(CredentialKind::ShortLivedAccessToken),
            NOW,
        )
        .unwrap();
}

fn records(path: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

#[test]
fn persists_only_ciphertext_and_releases_for_exact_consent_after_reopen() {
    let (dir, keys, mut vault) = setup();
    let grant = grant("tenant-a");
    enroll(&mut vault, &grant);
    let file = records(dir.path()).pop().unwrap();
    let persisted = fs::read_to_string(&file).unwrap();
    assert!(!persisted.contains(FIXTURE_TOKEN));
    assert_eq!(
        fs::metadata(file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(vault);
    let mut vault = NativeVault::new(FileGrantStore::open(dir.path()).unwrap(), keys);
    let proof = proof(&grant, None);
    let released = vault
        .release(
            &mut VaultBroker::default(),
            &Authorization(Some(grant.clone())),
            &request(&grant, &proof),
            NOW,
        )
        .unwrap();
    let ReleaseOutcome::Released {
        credential,
        served_from_model_lease: false,
    } = released
    else {
        panic!("expected a live egress credential");
    };
    assert_eq!(
        &*credential.format_zeroizing_header_value(),
        &format!("Bearer {FIXTURE_TOKEN}")
    );
    assert_eq!(credential.expires_at(), proof.as_proof().expires_at());
    assert!(!format!("{credential:?}").contains(FIXTURE_TOKEN));
}

#[test]
fn distinct_consent_fields_and_untrusted_callers_cannot_release_existing_token() {
    let (_dir, keys, mut vault) = setup();
    let approved = grant("tenant-a");
    enroll(&mut vault, &approved);
    let auth = Authorization(Some(approved.clone()));
    let proof = proof(&approved, None);
    let mut broker = VaultBroker::default();
    let exact = request(&approved, &proof);
    let supplied = approved.broker_reference().unwrap();
    for request in [
        VerifiedCredentialReleaseRequest {
            caller_role: CallerRole::AgentWorkload,
            ..exact.clone()
        },
        VerifiedCredentialReleaseRequest {
            proof: None,
            ..exact.clone()
        },
        VerifiedCredentialReleaseRequest {
            secret_ref: Some(&supplied),
            ..exact.clone()
        },
    ] {
        assert!(matches!(
            vault.release(&mut broker, &auth, &request, NOW),
            Err(Error::Consent)
        ));
    }
    assert!(matches!(
        vault.release(&mut broker, &Authorization(None), &exact, NOW),
        Err(Error::Consent)
    ));
    let other_user = Grant {
        subject: UserHandle::parse("usr_8c1f3a9e5b2d4f08").unwrap(),
        ..approved.clone()
    };
    assert!(matches!(
        vault.release(&mut broker, &Authorization(Some(other_user)), &exact, NOW),
        Err(Error::Consent)
    ));
    assert!(matches!(
        vault.release(
            &mut broker,
            &Authorization(Some(grant("tenant-b"))),
            &exact,
            NOW
        ),
        Err(Error::Consent)
    ));
    for changed in [
        Grant {
            client: sha256(b"test immutable registration B"),
            ..approved.clone()
        },
        Grant {
            agent: SpiffeId::parse("spiffe://prod.example/ns/tenant-a/sa/agent-b").unwrap(),
            ..approved.clone()
        },
        Grant {
            resource: ResourceUri::parse("https://records.example/contracts").unwrap(),
            ..approved.clone()
        },
        Grant {
            scopes: [ScopeName::parse("invoice:write").unwrap()].into(),
            ..approved.clone()
        },
    ] {
        let result = vault
            .release(&mut broker, &Authorization(Some(changed)), &exact, NOW)
            .unwrap();
        let ReleaseOutcome::Outage(outage) = result else {
            panic!("expected no enrolled credential");
        };
        assert_eq!(outage.detail, VaultError::SecretNotFound);
    }
    assert_eq!(keys.unwrap_count.get(), 0);
}

#[test]
fn replacing_a_grant_then_restoring_the_previous_ciphertext_never_releases_it() {
    struct Rotated(Grant, Sha256Digest, UnixMillis);
    impl ConsentAuthority for Rotated {
        fn enrollment_allowed(
            &self,
            grant: &Grant,
            digest: Sha256Digest,
            expiry: UnixMillis,
            _: UnixMillis,
        ) -> bool {
            grant == &self.0 && digest == self.1 && expiry == self.2
        }
        fn select_grant(
            &self,
            _: &VerifiedReleaseProof,
            _: &BackendName,
            _: UnixMillis,
        ) -> Option<Grant> {
            Some(self.0.clone())
        }
    }
    let (dir, keys, mut vault) = setup();
    let grant = grant("tenant-a");
    enroll(&mut vault, &grant);
    let file = records(dir.path()).pop().unwrap();
    let previous = fs::read(&file).unwrap();
    let mut replacement = token(CredentialKind::ShortLivedAccessToken);
    replacement.secret = FIXTURE_TOKEN.replace("_A", "_B");
    let mut authority = Rotated(
        grant.clone(),
        sha256(replacement.secret.as_bytes()),
        replacement.expires_at,
    );
    vault.enroll(&authority, &grant, replacement, NOW).unwrap();
    let current = fs::read(&file).unwrap();
    let approved = proof(&grant, Some(sha256(b"one approved release")));
    let retry = request(&grant, &approved);
    let proof = proof(&grant, None);
    let mut broker = VaultBroker::default();
    let request = request(&grant, &proof);
    assert!(matches!(
        vault.release(&mut broker, &authority, &request, NOW),
        Ok(ReleaseOutcome::Released { .. })
    ));
    drop(vault);
    // Restore intact authenticated bytes for the same principal, route and grant.
    fs::write(&file, &previous).unwrap();
    let mut vault = NativeVault::new(FileGrantStore::open(dir.path()).unwrap(), keys);
    let restored = vault.release(&mut broker, &authority, &request, NOW);
    assert!(
        !matches!(restored, Ok(ReleaseOutcome::Released { .. })),
        "released superseded token"
    );
    assert!(matches!(restored, Err(Error::Consent)));
    assert!(matches!(
        vault.release(&mut broker, &authority, &retry, NOW),
        Err(Error::Consent)
    ));
    // Consent refusal must not spend the proof. Repair the file, then release once.
    fs::write(&file, current).unwrap();
    assert!(
        matches!(
            vault.release(&mut broker, &authority, &retry, NOW),
            Ok(ReleaseOutcome::Released { .. })
        ),
        "provider binding refusal consumed a one-use proof"
    );
    assert!(matches!(
        vault.release(&mut broker, &authority, &retry, NOW),
        Ok(ReleaseOutcome::Denied {
            detail: VaultDenyReason::ConsumedDelegationToken,
            ..
        })
    ));
    fs::write(file, previous).unwrap();
    authority.1 = sha256(FIXTURE_TOKEN.as_bytes());
    authority.2 = authority.2.plus(Duration::from_secs(1));
    assert!(matches!(
        vault.release(&mut broker, &authority, &request, NOW),
        Err(Error::Consent)
    ));
}

#[test]
fn consent_is_still_required_after_key_custody_returns() {
    struct ChangingConsent<'a> {
        grant: Grant,
        keys: &'a Keys,
    }
    impl ConsentAuthority for ChangingConsent<'_> {
        fn enrollment_allowed(
            &self,
            _: &Grant,
            _: Sha256Digest,
            _: UnixMillis,
            _: UnixMillis,
        ) -> bool {
            // Token binding is still current. The independent grant lookup
            // must catch withdrawal while the key was being unwrapped.
            true
        }
        fn select_grant(
            &self,
            _: &VerifiedReleaseProof,
            _: &BackendName,
            _: UnixMillis,
        ) -> Option<Grant> {
            (self.keys.unwrap_count.get() == 0).then(|| self.grant.clone())
        }
    }
    let (_dir, keys, mut vault) = setup();
    let grant = grant("tenant-a");
    enroll(&mut vault, &grant);
    let proof = proof(&grant, None);
    let authority = ChangingConsent {
        grant: grant.clone(),
        keys: &keys,
    };
    let outcome = vault.release(
        &mut VaultBroker::default(),
        &authority,
        &request(&grant, &proof),
        NOW,
    );
    assert_eq!(keys.unwrap_count.get(), 1);
    assert!(
        !matches!(outcome, Ok(ReleaseOutcome::Released { .. })),
        "released after consent withdrawal"
    );
    assert!(matches!(outcome, Err(Error::Consent)));
}

#[test]
fn revoked_consent_and_custody_outage_deny_even_previously_released_model_route() {
    let (_dir, keys, mut vault) = setup();
    let grant = grant("tenant-a");
    enroll(&mut vault, &grant);
    let auth = Authorization(Some(grant.clone()));
    let proof = proof(&grant, None);
    let model = VerifiedCredentialReleaseRequest {
        route_kind: RouteKind::ModelProvider,
        ..request(&grant, &proof)
    };
    let mut broker = VaultBroker::default();
    assert!(matches!(
        vault.release(&mut broker, &auth, &model, NOW),
        Ok(ReleaseOutcome::Released {
            served_from_model_lease: false,
            ..
        })
    ));
    assert!(matches!(
        vault.release(&mut broker, &Authorization(None), &model, NOW),
        Err(Error::Consent)
    ));
    assert_eq!(keys.unwrap_count.get(), 1);
    keys.offline.set(true);
    let result = vault.release(&mut broker, &auth, &model, NOW).unwrap();
    let ReleaseOutcome::Outage(outage) = result else {
        panic!("expected live key custody");
    };
    assert_eq!(outage.detail, VaultError::Unavailable);
}

#[test]
fn uses_authoritative_broker_approval_bound_to_this_grant_and_action() {
    let (_dir, keys, mut vault) = setup();
    let grant = grant("tenant-a");
    enroll(&mut vault, &grant);
    let auth = Authorization(Some(grant.clone()));
    let reference = grant.broker_reference().unwrap();
    let mut broker = VaultBroker::default().with_approval_hasher(sha256);
    broker.require_approval_for_route(grant.backend.clone(), &reference);
    let action = sha256(b"approved operation");
    let approval = compute_call_approval_digest(
        grant.tenant.as_str(),
        &grant.backend,
        &reference,
        &action,
        sha256,
    );
    let proof = proof(&grant, Some(approval));
    for supplied in [None, Some(sha256(b"unapproved operation"))] {
        let denied = VerifiedCredentialReleaseRequest {
            action_digest: supplied,
            ..request(&grant, &proof)
        };
        assert!(matches!(
            vault.release(&mut broker, &auth, &denied, NOW),
            Ok(ReleaseOutcome::Denied {
                detail: VaultDenyReason::MissingOrMismatchedApprovalDigest,
                ..
            })
        ));
    }
    assert_eq!(keys.unwrap_count.get(), 0);
    let approved = VerifiedCredentialReleaseRequest {
        action_digest: Some(action),
        ..request(&grant, &proof)
    };
    assert!(matches!(
        vault.release(&mut broker, &auth, &approved, NOW),
        Ok(ReleaseOutcome::Released { .. })
    ));
    assert!(matches!(
        vault.release(&mut broker, &auth, &approved, NOW),
        Ok(ReleaseOutcome::Denied {
            detail: VaultDenyReason::ConsumedDelegationToken,
            ..
        })
    ));
    assert_eq!(keys.unwrap_count.get(), 1);
}

#[test]
fn rejects_invalid_enrollment_without_persisting_credentials() {
    let (dir, _keys, mut vault) = setup();
    let grant = grant("tenant-a");
    let auth = Authorization(Some(grant.clone()));
    assert!(matches!(
        vault.enroll(
            &Authorization(None),
            &grant,
            token(CredentialKind::ShortLivedAccessToken),
            NOW
        ),
        Err(Error::Consent)
    ));
    for kind in [
        CredentialKind::RefreshToken,
        CredentialKind::LongLivedStaticSecret,
        CredentialKind::ShortLivedApiKey,
    ] {
        assert!(matches!(
            vault.enroll(&auth, &grant, token(kind), NOW),
            Err(Error::Credential)
        ));
    }
    let mut invalid = token(CredentialKind::ShortLivedAccessToken);
    invalid.secret.push_str("\r\n");
    assert!(matches!(
        vault.enroll(&auth, &grant, invalid, NOW),
        Err(Error::Credential)
    ));
    let mut expired = token(CredentialKind::ShortLivedAccessToken);
    expired.expires_at = NOW;
    assert!(matches!(
        vault.enroll(&auth, &grant, expired, NOW),
        Err(Error::Credential)
    ));
    let mut substituted = token(CredentialKind::ShortLivedAccessToken);
    substituted.secret = "synthetic.substituted-token".to_owned();
    assert!(matches!(
        vault.enroll(&auth, &grant, substituted, NOW),
        Err(Error::Consent)
    ));
    assert!(records(dir.path()).is_empty());
}

#[test]
fn rejects_cross_tenant_rows_and_modified_ciphertext() {
    let (dir, _keys, mut vault) = setup();
    let a = grant("tenant-a");
    let b = grant("tenant-b");
    enroll(&mut vault, &a);
    let path_a = records(dir.path()).pop().unwrap();
    let record_a = fs::read(&path_a).unwrap();
    enroll(&mut vault, &b);
    let path_b = records(dir.path())
        .into_iter()
        .find(|path| *path != path_a)
        .unwrap();
    let record_b = fs::read(&path_b).unwrap();
    assert_ne!(record_a, record_b);
    let mut broker = VaultBroker::default();
    let check = |vault: &mut NativeVault<FileGrantStore, Keys>, broker: &mut VaultBroker| {
        vault
            .release(
                broker,
                &Authorization(Some(b.clone())),
                &request(&b, &proof(&b, None)),
                NOW,
            )
            .unwrap()
    };
    fs::write(&path_b, &record_a).unwrap();
    assert!(matches!(
        check(&mut vault, &mut broker),
        ReleaseOutcome::Outage(_)
    ));
    let mut tampered: serde_json::Value = serde_json::from_slice(&record_b).unwrap();
    let first_byte = tampered["ciphertext"][0].as_u64().unwrap();
    tampered["ciphertext"][0] = serde_json::json!(first_byte ^ 1);
    fs::write(path_b, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let ReleaseOutcome::Outage(outage) = check(&mut vault, &mut broker) else {
        panic!("expected ciphertext authentication failure");
    };
    assert!(matches!(
        outage.detail,
        VaultError::NonCompliantCredential(_)
    ));
}

#[test]
fn rejects_an_unsafe_directory_and_symlink_record() {
    let (dir, keys, mut vault) = setup();
    let grant = grant("tenant-a");
    enroll(&mut vault, &grant);
    let path = records(dir.path()).pop().unwrap();
    let external = dir.path().join("unrelated-file");
    fs::rename(&path, &external).unwrap();
    symlink(external, path).unwrap();
    let result = vault
        .release(
            &mut VaultBroker::default(),
            &Authorization(Some(grant.clone())),
            &request(&grant, &proof(&grant, None)),
            NOW,
        )
        .unwrap();
    assert!(matches!(result, ReleaseOutcome::Outage(_)));
    assert_eq!(keys.unwrap_count.get(), 0);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        FileGrantStore::open(dir.path()),
        Err(VaultError::Unavailable)
    ));
}

#[test]
fn concurrent_replacement_preserves_complete_records() {
    let (dir, _, _) = setup();
    let address = sha256(b"synthetic credential address");
    let first = SealedGrant {
        wrapped: WrappedKey {
            key_id: KeyId::parse("fixture-version-1").unwrap(),
            bytes: vec![1],
        },
        ciphertext: vec![1; 4096],
    };
    let second = SealedGrant {
        wrapped: WrappedKey {
            key_id: KeyId::parse("fixture-version-2").unwrap(),
            bytes: vec![2],
        },
        ciphertext: vec![2; 4096],
    };
    let mut reader = FileGrantStore::open(dir.path()).unwrap();
    reader.save(address, first.clone()).unwrap();
    let begin = Barrier::new(2);
    std::thread::scope(|scope| {
        let mut writer = FileGrantStore::open(dir.path()).unwrap();
        let begin = &begin;
        let candidate = &second;
        scope.spawn(move || {
            begin.wait();
            for _ in 0..16 {
                writer.save(address, candidate.clone()).unwrap();
            }
        });
        begin.wait();
        for _ in 0..16 {
            let stored = reader.load(address).unwrap().unwrap();
            let expected = if stored.wrapped.key_id == first.wrapped.key_id {
                &first
            } else {
                &second
            };
            assert_eq!(stored.wrapped.key_id, expected.wrapped.key_id);
            assert_eq!(stored.wrapped.bytes, expected.wrapped.bytes);
            assert_eq!(stored.ciphertext, expected.ciphertext);
        }
    });
    let stored = reader.load(address).unwrap().unwrap();
    assert_eq!(stored.ciphertext, second.ciphertext);
    assert_eq!(records(dir.path()).len(), 1);
}

#[test]
fn only_boundary_egress_can_unwrap_and_spend_a_single_use_proof() {
    use tatarus_core::EnforcementMode::{
        BoundarySidecar, CooperativeSidecar, Gateway, Middleware, ToolHook,
    };
    for boundary in [Gateway, BoundarySidecar] {
        let (_dir, keys, mut vault) = setup();
        let grant = grant("tenant-a");
        enroll(&mut vault, &grant);
        let auth = Authorization(Some(grant.clone()));
        let mut broker = VaultBroker::default();
        let proof = proof(&grant, Some(sha256(b"one approved release")));
        let mut call = request(&grant, &proof);
        for lower in [
            Some(Middleware),
            Some(ToolHook),
            Some(CooperativeSidecar),
            None,
        ] {
            call.caller_role = CallerRole::from_authenticated_egress(lower);
            assert!(matches!(
                vault.release(&mut broker, &auth, &call, NOW),
                Err(Error::Consent)
            ));
            assert_eq!(keys.unwrap_count.get(), 0);
        }
        call.caller_role = CallerRole::from_authenticated_egress(Some(boundary));
        assert!(matches!(
            vault.release(&mut broker, &auth, &call, NOW),
            Ok(ReleaseOutcome::Released {
                served_from_model_lease: false,
                ..
            })
        ));
        assert_eq!(keys.unwrap_count.get(), 1);
        call.caller_role = CallerRole::from_authenticated_egress(Some(if boundary == Gateway {
            BoundarySidecar
        } else {
            Gateway
        }));
        assert!(matches!(
            vault.release(&mut broker, &auth, &call, NOW),
            Ok(ReleaseOutcome::Denied {
                detail: VaultDenyReason::ConsumedDelegationToken,
                ..
            })
        ));
        assert_eq!(keys.unwrap_count.get(), 1);
    }
}
