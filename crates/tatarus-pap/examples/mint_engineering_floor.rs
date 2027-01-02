//! Mints fresh ephemeral evaluation trust roots and a two-signer DSSE platform
//! floor bundle for `deploy/distribution/policy/engineering/` (`QL-13`).
//!
//! Ephemeral private keys exist only in memory during execution and are
//! zeroized/dropped on exit; only public verification artifacts are written.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, PersonId, TrustDomain, UnixMillis};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_pap::{TeamInventory, bundle::SignPlatformRequest, sign_platform_bundle};
use tatarus_policy::{BASE_SCHEMA, BundleVersion, PolicySchema, RELEASE_1A_FLOOR};
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner};

const TRUST_DOMAIN: &str = "floor-verification.invalid";
const DEFAULT_AS_OF_MS: i64 = 1_798_761_600_000; // 2027-01-01T00:00:00.000Z
const DEFAULT_EXPIRES_AT_MS: i64 = 1_814_400_000_000; // 2027-07-01T00:00:00.000Z

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let out_dir = args.next().map_or_else(
        || PathBuf::from("deploy/distribution/policy/engineering"),
        PathBuf::from,
    );
    let as_of_ms = match args.next() {
        Some(raw) => raw.parse::<i64>()?,
        None => DEFAULT_AS_OF_MS,
    };
    let expires_at_ms = match args.next() {
        Some(raw) => raw.parse::<i64>()?,
        None => DEFAULT_EXPIRES_AT_MS,
    };
    if args.next().is_some() || as_of_ms <= 0 || expires_at_ms <= as_of_ms {
        return Err("usage: mint_engineering_floor [out_dir] [as_of_ms] [expires_at_ms]".into());
    }

    let as_of = UnixMillis(as_of_ms);
    let expires_at = UnixMillis(expires_at_ms);
    let domain = TrustDomain::parse(TRUST_DOMAIN)?;

    let issuer = SigningKey::generate(SignatureAlgorithm::Es256)?;
    let signer_alpha = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
    let signer_bravo = SigningKey::generate(SignatureAlgorithm::Ed25519)?;

    let roles = BTreeSet::from([Role::PolicySigner]);
    let roots_doc = TrustRootsDocument::new(
        domain.clone(),
        1,
        KeyCustody::Evaluation,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: issuer.public_key(),
            not_before: as_of,
            not_after: expires_at,
        }],
        vec![
            TrustSigner {
                subject: PersonId::parse("person:fixture-alpha")?,
                key: signer_alpha.public_key(),
                roles: roles.clone(),
                not_after: expires_at,
            },
            TrustSigner {
                subject: PersonId::parse("person:fixture-bravo")?,
                key: signer_bravo.public_key(),
                roles,
                not_after: expires_at,
            },
        ],
    );
    let roots_bytes = roots_doc.to_canonical_bytes()?;
    let roots_digest = sha256(&roots_bytes);
    let roots = TrustRoots::load(&roots_bytes, &roots_digest)?;

    let schema = PolicySchema::parse(BASE_SCHEMA)?;
    let inventory = TeamInventory::default();
    let signers: [&dyn Signer; 2] = [&signer_alpha, &signer_bravo];
    let (envelope, _report, _verified) = sign_platform_bundle(SignPlatformRequest {
        trust_domain: domain,
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: RELEASE_1A_FLOOR.to_owned(),
        teams: Vec::new(),
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots: &roots,
        signers: &signers,
        as_of,
    })?;
    let bundle_bytes = canonical_bytes_of(&envelope)?;
    let bundle_digest = sha256(&bundle_bytes);
    let floor_digest = sha256(RELEASE_1A_FLOOR.as_bytes());

    #[derive(serde::Serialize)]
    struct VerificationDoc<'a> {
        schema: &'a str,
        scope: &'a str,
        roots_sha256: String,
        bundle_sha256: String,
        as_of_ms: i64,
        expires_at_ms: i64,
        floor_sha256: String,
        floor_bytes: usize,
        trust_domain: &'a str,
        custody: &'a str,
        team_bundle_count: usize,
        floor_exception_count: usize,
        signature_count: usize,
        release_authorized: bool,
    }

    let verification = VerificationDoc {
        schema: "tatarus.engineering-floor-publication.v1",
        scope: "floor-only offline engineering verification",
        roots_sha256: roots_digest.to_hex(),
        bundle_sha256: bundle_digest.to_hex(),
        as_of_ms,
        expires_at_ms,
        floor_sha256: floor_digest.to_hex(),
        floor_bytes: RELEASE_1A_FLOOR.len(),
        trust_domain: TRUST_DOMAIN,
        custody: "evaluation",
        team_bundle_count: 0,
        floor_exception_count: 0,
        signature_count: 2,
        release_authorized: false,
    };
    let mut verification_bytes = serde_json::to_vec_pretty(&verification)?;
    verification_bytes.push(b'\n');

    fs::write(out_dir.join("trust-roots.json"), &roots_bytes)?;
    fs::write(out_dir.join("policy-bundle.json"), &bundle_bytes)?;
    fs::write(out_dir.join("verification.json"), &verification_bytes)?;
    Ok(())
}
