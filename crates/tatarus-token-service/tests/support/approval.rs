//! The approval side of a Token Service test: a two-reviewer-signed `Registry` over the test
//! world's roots, a WebAuthn relying party, and an ES256 assertion builder, so that a ticket
//! can be registered, approved and handed to `TokenService::exchange_approved`.
//!
//! The parent module supplies `DOMAIN`, `T0`, `spiffe` and a `Phase1World`. Not every test
//! binary uses every helper.
#![allow(dead_code)]

use tatarus_approval::{ChallengeId, RelyingParty, encoded_webauthn_challenge};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{PersonId, Sha256Digest, UserHandle};
use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey, b64url_encode, sha256};
use tatarus_registry::{
    AgentEntry, ApproverEntry, BackendEntry, Credential, CredentialId, Registry, RegistryFile,
    sign_registry,
};
use tatarus_trust::VersionGuard;
use tempfile::TempDir;

use super::{DOMAIN, Phase1World, T0, spiffe};

/// The origin of the approval page.
pub(crate) const ORIGIN: &str = "https://approve.tatarus.internal";
/// The WebAuthn relying party identifier of the approval page.
pub(crate) const RP_ID: &str = "approve.tatarus.internal";
/// The authenticator flags of an assertion with user presence and verification.
pub(crate) const UP_UV: u8 = 0x01 | 0x04;

/// An approver with one ES256 credential enrolled in the Registry.
pub(crate) struct Approver {
    pub(crate) person: PersonId,
    pub(crate) key: SigningKey,
    pub(crate) credential_id: CredentialId,
}

impl Approver {
    /// `person`, with a fresh key and credential number `seed`, who is `user` when they are
    /// a user of the platform.
    pub(crate) fn new(person: &str, seed: u8) -> Self {
        Self {
            person: PersonId::parse(person).unwrap(),
            key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
        }
    }

    pub(crate) fn entry(&self, user: Option<UserHandle>) -> ApproverEntry {
        ApproverEntry {
            person: self.person.clone(),
            user,
            credentials: vec![Credential {
                credential_id: self.credential_id.clone(),
                public_key: self.key.public_key(),
                rp_id: RP_ID.to_owned(),
                enrolled_at: T0,
            }],
            revoked: false,
        }
    }
}

/// The Registry entries of the world's agents, as the approval checks read them: each with an
/// owner, whom a group hold excludes.
pub(crate) fn world_agents() -> Vec<AgentEntry> {
    let agent = |name: &str, owner: &str| {
        AgentEntry::new(
            tatarus_core::BackendName::parse(name).unwrap(),
            spiffe("finance", name),
            tatarus_core::ResourceUri::parse(&format!("https://{name}.internal/a2a")).unwrap(),
            PersonId::parse(owner).unwrap(),
        )
    };
    vec![
        agent("planner-agent", "person:owner-planner"),
        agent("specialist-agent", "person:owner-specialist"),
        agent("sub-specialist", "person:owner-sub-specialist"),
    ]
}

/// The Registry entry of the world's payments backend, with no tools: the approval checks
/// read the tool from the ticket and the dispatch intent, not from the entry.
pub(crate) fn payments_backend() -> BackendEntry {
    BackendEntry::new(
        tatarus_core::BackendName::parse("payments-mcp").unwrap(),
        tatarus_core::Namespace::parse("finance").unwrap(),
        spiffe("finance", "payments-mcp"),
        "payments-mcp.finance.svc.cluster.local:8443",
        tatarus_core::ResourceUri::parse("https://payments.internal/mcp").unwrap(),
    )
    .with_agentic(false)
}

/// A Registry signed by the world's two reviewers and loaded under its roots.
pub(crate) struct SignedRegistry {
    pub(crate) registry: Registry,
    _dir: TempDir,
}

impl SignedRegistry {
    pub(crate) fn load(
        world: &Phase1World,
        build: impl FnOnce(RegistryFile) -> RegistryFile,
    ) -> Self {
        let mut file = build(RegistryFile::new(
            1,
            tatarus_core::TrustDomain::parse(DOMAIN).unwrap(),
            T0,
        ));
        file.generated_at = T0;
        let signers: [&dyn Signer; 2] = [&world.reviewer_a_key, &world.reviewer_b_key];
        let envelope = sign_registry(&file, &signers).unwrap();
        let bytes = canonical_bytes_of(&envelope).unwrap();
        let dir = TempDir::new().unwrap();
        let guard = VersionGuard::open(&dir.path().join("versions.json")).unwrap();
        let registry = Registry::load(&bytes, &world.roots, &guard, T0).unwrap();
        Self {
            registry,
            _dir: dir,
        }
    }
}

pub(crate) fn relying_party() -> RelyingParty {
    RelyingParty::new(ORIGIN, RP_ID).unwrap()
}

/// A WebAuthn assertion as the approval page returns it.
pub(crate) struct BuiltAssertion {
    pub(crate) auth_data: Vec<u8>,
    pub(crate) client_data_json: Vec<u8>,
    pub(crate) signature_der: Vec<u8>,
}

/// A valid WebAuthn Level 2 ES256 assertion over `(challenge_id, h)` for `rp`.
pub(crate) fn build_es256_assertion(
    rp: &RelyingParty,
    signing_key: &SigningKey,
    challenge_id: &ChallengeId,
    h: &Sha256Digest,
    flags: u8,
    sign_count: u32,
) -> BuiltAssertion {
    let challenge_b64 = encoded_webauthn_challenge(challenge_id, h);
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#,
        challenge_b64,
        rp.origin()
    )
    .into_bytes();

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(rp.rp_id_hash());
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let client_hash = sha256(&client_data_json);
    let mut signed = Vec::with_capacity(auth_data.len().saturating_add(32));
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(client_hash.as_bytes());

    let fixed_sig = signing_key.sign(&signed).unwrap();
    BuiltAssertion {
        auth_data,
        client_data_json,
        signature_der: fixed_es256_to_der(&fixed_sig),
    }
}

/// A 64-byte fixed `r || s` ECDSA P-256 signature as minimal ASN.1 DER `ECDSA-Sig-Value`.
fn fixed_es256_to_der(fixed: &[u8]) -> Vec<u8> {
    assert_eq!(fixed.len(), 64);
    let r = encode_der_int(&fixed[..32]);
    let s = encode_der_int(&fixed[32..]);
    let seq_len = u8::try_from(r.len().saturating_add(s.len())).unwrap();
    let mut out = Vec::with_capacity(2_usize.saturating_add(r.len()).saturating_add(s.len()));
    out.push(0x30);
    out.push(seq_len);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    out
}

fn encode_der_int(raw_32: &[u8]) -> Vec<u8> {
    let first_non_zero = raw_32.iter().position(|&b| b != 0).unwrap_or(31);
    let trimmed = &raw_32[first_non_zero..];
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let len = u8::try_from(trimmed.len().saturating_add(usize::from(needs_pad))).unwrap();
    let mut out = Vec::with_capacity(2_usize.saturating_add(usize::from(len)));
    out.push(0x02);
    out.push(len);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}
