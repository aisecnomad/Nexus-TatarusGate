//! Statements that people sign.
//!
//! Policy bundles, Registry files, emergency re-keys and approver
//! enrolments are signed by people, and the dangerous ones need two. This
//! module checks the signatures, counts people, and hands back the payload
//! only inside a [`VerifiedStatement`].
//!
//! # What counts as a signer
//!
//! A signature counts when all of these hold:
//!
//! * it verifies, under the pinned key of an entry in the trust roots, over
//!   the payload type and the payload;
//! * the entry's key is unexpired at the time of the check;
//! * the entry holds the required [`Role`].
//!
//! Signers are then counted **by person**. Two keys of one person count once,
//! because the two-person rule is about people: a person who holds a laptop
//! key and a hardware token must not be able to meet it alone.
//!
//! # Payload type and form
//!
//! The expected payload type is passed in and compared with the envelope's
//! type before anything else is read. DSSE signs the type with the payload,
//! so a signature on one kind of statement can never verify as another. See
//! [`crate::payload_type`]. [`verify_and_parse`] additionally requires the
//! payload to be RFC 8785 canonical JSON: a statement has exactly one byte
//! representation.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use tatarus_canon::Limits;
use tatarus_core::{KeyId, PersonId, Sha256Digest, UnixMillis};
use tatarus_crypto::dsse::{self, DsseError, Envelope};
use tatarus_crypto::{Signer, sha256};

use crate::payload::{PayloadError, canonical_value, parse_canonical};
use crate::role::Role;
use crate::roots::{TrustRoots, canonical_person_id};

/// The largest statement payload a verifier reads, in bytes.
pub const MAX_STATEMENT_BYTES: usize = 8 * 1024 * 1024;

const LIMITS: Limits = Limits::new(MAX_STATEMENT_BYTES, 64, 1_000_000);

/// Why a statement was not signed or not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatementError {
    /// The envelope's payload type is not the one the caller expects.
    #[error("the envelope has another payload type than expected")]
    PayloadType,
    /// A threshold of zero signers was asked for. It would accept a payload
    /// that nobody signed, so it is refused as a programming error.
    #[error("a threshold of zero signers was requested")]
    ZeroThreshold,
    /// The envelope's signatures were refused, or signing failed.
    #[error(transparent)]
    Dsse(#[from] DsseError),
    /// Fewer distinct people than required signed.
    #[error("{found} distinct signers hold the role, {required} are required")]
    InsufficientSigners {
        /// The threshold.
        required: usize,
        /// The distinct people whose signatures counted.
        found: usize,
    },
    /// The payload could not be read as a document in canonical form.
    #[error(transparent)]
    Payload(#[from] PayloadError),
}

/// A person whose signature on a statement counted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StatementSigner {
    /// The person.
    pub subject: PersonId,
    /// The key that signed. When one person signed with several keys, the
    /// one with the smallest identifier.
    pub key_id: KeyId,
}

/// A statement whose signatures were checked against the pinned roots.
///
/// A value of this type exists only as the result of
/// [`verify_signed_statement`] or [`verify_and_parse`], so code that holds
/// one cannot have skipped the check. It says who signed and in what
/// capacity; whether the document is acceptable (its version, its scope, its
/// content) is for the caller to decide.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedStatement {
    payload_type: String,
    payload: Vec<u8>,
    signers: Vec<StatementSigner>,
}

impl std::fmt::Debug for VerifiedStatement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedStatement")
            .field("payload_type", &self.payload_type)
            .field("payload_len", &self.payload.len())
            .field("payload_digest", &self.payload_digest().to_prefixed())
            .field("signers", &self.signers)
            .finish()
    }
}

impl VerifiedStatement {
    /// The payload type, which equals the type the caller expected.
    #[must_use]
    pub fn payload_type(&self) -> &str {
        &self.payload_type
    }

    /// The signed payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The signed payload, by value.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }

    /// The SHA-256 of the payload bytes. Identify a signed document by this,
    /// and give it to [`VersionGuard::accept`](crate::VersionGuard::accept).
    /// Never identify one by a signature: ECDSA signatures are malleable.
    #[must_use]
    pub fn payload_digest(&self) -> Sha256Digest {
        sha256(&self.payload)
    }

    /// The people who signed, one entry each, ordered by person. Never empty.
    #[must_use]
    pub fn signers(&self) -> &[StatementSigner] {
        &self.signers
    }
}

/// Signs a statement. For tooling: a node verifies, it does not sign.
///
/// `payload_canonical_bytes` must already be RFC 8785 canonical JSON, and a
/// payload that is not is refused here, because every verifier would refuse
/// it. Each signer adds one signature, and several people can sign the same
/// envelope by being listed together.
///
/// # Errors
/// Returns [`StatementError`] when the payload is not canonical JSON, when
/// there is no signer or more than the envelope allows, or when a signer
/// fails.
pub fn sign_statement(
    payload_type: &str,
    payload_canonical_bytes: &[u8],
    signers: &[&dyn Signer],
) -> Result<Envelope, StatementError> {
    canonical_value(payload_canonical_bytes, &LIMITS)?;
    Ok(dsse::sign(payload_type, payload_canonical_bytes, signers)?)
}

/// Verifies a statement that needs at least `min_signers` different people
/// in `role`.
///
/// The check is made as of `as_of`: a signer's key must not have expired by
/// then. Trust roots that stop listing a person remove them for every
/// statement, new or old, the next time a node loads them.
///
/// # Errors
/// Returns [`StatementError`] when the payload type is not
/// `expected_payload_type`, when `min_signers` is zero, when no signature
/// verifies, or when fewer than `min_signers` distinct people hold the role
/// and signed.
pub fn verify_signed_statement(
    envelope: &Envelope,
    roots: &TrustRoots,
    expected_payload_type: &str,
    role: Role,
    min_signers: usize,
    as_of: UnixMillis,
) -> Result<VerifiedStatement, StatementError> {
    if min_signers == 0 {
        return Err(StatementError::ZeroThreshold);
    }
    // Before anything else, and before the payload is looked at. The
    // signature check below also covers the type, so this is the cheap and
    // early form of the same rule.
    if envelope.payload_type != expected_payload_type {
        return Err(StatementError::PayloadType);
    }

    // Only keys that may count are offered to the signature check. A key of
    // an expired entry, or of an entry without the role, is unknown to it.
    let resolve = |id: &KeyId| {
        roots
            .signer_by_key(id, as_of)
            .filter(|signer| signer.has_role(role))
            .map(|signer| signer.key.clone())
    };
    let verified = dsse::verify(envelope, &resolve, MAX_STATEMENT_BYTES)?;

    // One entry per person, compared ASCII-case-insensitively (`TG-AUD-098`).
    // The key IDs come out of a sorted set, so the key kept for a person is
    // the same on every run.
    let mut people: BTreeMap<String, (PersonId, KeyId)> = BTreeMap::new();
    for key_id in verified.signers() {
        if let Some(signer) = roots.signer_by_key(key_id, as_of) {
            people
                .entry(canonical_person_id(&signer.subject))
                .or_insert_with(|| (signer.subject.clone(), key_id.clone()));
        }
    }
    if people.len() < min_signers {
        return Err(StatementError::InsufficientSigners {
            required: min_signers,
            found: people.len(),
        });
    }

    Ok(VerifiedStatement {
        payload_type: verified.payload_type().to_owned(),
        payload: verified.into_payload(),
        signers: people
            .into_iter()
            .map(|(_canonical, (subject, key_id))| StatementSigner { subject, key_id })
            .collect(),
    })
}

/// [`verify_signed_statement`], then the payload read as a `T`.
///
/// The payload must be strict JSON (no repeated member names, no integer a
/// double cannot hold) in RFC 8785 canonical form. A payload with the right
/// content in any other spelling is refused, so there is exactly one byte
/// representation of what was signed. `T` should forbid unknown members
/// (`#[serde(deny_unknown_fields)]`), so that nothing that was signed is
/// silently dropped.
///
/// The canonical form is checked on the JSON, not on `T`. A `T` that reads
/// two different canonical texts as one value (an optional member that may be
/// `null` or absent, a member with a default) leaves more than one byte
/// string for one document. Identify a signed document by
/// [`VerifiedStatement::payload_digest`], which covers the bytes that were
/// signed, and give `T` no optional members where that matters.
///
/// # Errors
/// Returns every error of [`verify_signed_statement`], and
/// [`StatementError::Payload`] when the payload is not canonical JSON of
/// type `T`.
pub fn verify_and_parse<T: DeserializeOwned>(
    envelope: &Envelope,
    roots: &TrustRoots,
    expected_payload_type: &str,
    role: Role,
    min_signers: usize,
    as_of: UnixMillis,
) -> Result<(T, VerifiedStatement), StatementError> {
    let statement = verify_signed_statement(
        envelope,
        roots,
        expected_payload_type,
        role,
        min_signers,
        as_of,
    )?;
    let document = parse_canonical(statement.payload(), &LIMITS)?;
    Ok((document, statement))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;
    use serde::Deserialize;
    use tatarus_core::KeyCustody;
    use tatarus_crypto::SigningKey;

    use super::*;
    use crate::payload_type;
    use crate::testkit::*;

    const PAYLOAD: &[u8] = br#"{"bundle":"platform","version":7}"#;

    struct World {
        roots: TrustRoots,
        alice: Person,
        alice_second: Person,
        bob: Person,
        carol: Person,
        dave: Person,
    }

    /// Alice (two keys) and Bob sign policy. Carol reviews the Registry and
    /// does not sign policy. Dave signs policy and his key expires an hour
    /// after `T0`.
    fn world() -> World {
        let store = Store::new();
        let alice = person("alice");
        let alice_second = second_key(&alice);
        let bob = person("bob");
        let carol = person("carol");
        let dave = person("dave");
        let signers = vec![
            signer(
                &alice,
                &[Role::PolicySigner, Role::KillOperator],
                T0.plus(DAY),
            ),
            signer(&alice_second, &[Role::PolicySigner], T0.plus(DAY)),
            signer(&bob, &[Role::PolicySigner], T0.plus(DAY)),
            signer(&carol, &[Role::RegistryReviewer], T0.plus(DAY)),
            signer(&dave, &[Role::PolicySigner], T0.plus(HOUR)),
        ];
        let roots = load(&document(
            KeyCustody::Evaluation,
            store.certifying_roots(),
            signers,
        ));
        World {
            roots,
            alice,
            alice_second,
            bob,
            carol,
            dave,
        }
    }

    fn sign_with(payload_type: &str, payload: &[u8], people: &[&Person]) -> Envelope {
        let keys: Vec<&dyn Signer> = people.iter().map(|p| &p.key as &dyn Signer).collect();
        dsse::sign(payload_type, payload, &keys).unwrap()
    }

    fn verify(
        world: &World,
        envelope: &Envelope,
        role: Role,
        min: usize,
        at: UnixMillis,
    ) -> Result<VerifiedStatement, StatementError> {
        verify_signed_statement(
            envelope,
            &world.roots,
            payload_type::POLICY_BUNDLE,
            role,
            min,
            at,
        )
    }

    #[test]
    fn one_signer_where_two_are_needed_is_refused() {
        let w = world();
        let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice]);
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 2, T0).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        );
        let statement = verify(&w, &envelope, Role::PolicySigner, 1, T0).unwrap();
        assert_eq!(statement.signers().len(), 1);
    }

    #[test]
    fn two_keys_of_the_same_person_count_once() {
        let w = world();
        let envelope = sign_with(
            payload_type::POLICY_BUNDLE,
            PAYLOAD,
            &[&w.alice, &w.alice_second],
        );
        assert_eq!(envelope.signatures.len(), 2);
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 2, T0).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        );
        let statement = verify(&w, &envelope, Role::PolicySigner, 1, T0).unwrap();
        assert_eq!(statement.signers().len(), 1);
        assert_eq!(statement.signers()[0].subject, w.alice.id);
    }

    #[test]
    fn two_different_people_are_accepted_and_named() {
        let w = world();
        let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.bob, &w.alice]);
        let statement = verify(&w, &envelope, Role::PolicySigner, 2, T0).unwrap();
        assert_eq!(statement.payload(), PAYLOAD);
        assert_eq!(statement.payload_type(), payload_type::POLICY_BUNDLE);
        assert_eq!(statement.payload_digest(), sha256(PAYLOAD));
        let people: Vec<&PersonId> = statement.signers().iter().map(|s| &s.subject).collect();
        assert_eq!(people, vec![&w.alice.id, &w.bob.id]);
        assert_eq!(statement.signers()[0].key_id, w.alice.key.key_id());
        assert_eq!(statement.signers()[1].key_id, w.bob.key.key_id());
        assert_eq!(statement.clone().into_payload(), PAYLOAD);
        // Asking for three is refused.
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 3, T0).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 3,
                found: 2
            }
        );
    }

    #[test]
    fn a_person_with_two_keys_and_a_second_person_make_two() {
        let w = world();
        let envelope = sign_with(
            payload_type::POLICY_BUNDLE,
            PAYLOAD,
            &[&w.alice_second, &w.alice, &w.bob],
        );
        let statement = verify(&w, &envelope, Role::PolicySigner, 2, T0).unwrap();
        assert_eq!(statement.signers().len(), 2);
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 3, T0).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 3,
                found: 2
            }
        );
    }

    #[test]
    fn a_signer_without_the_role_does_not_count() {
        let w = world();
        let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice, &w.carol]);
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 2, T0).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        );
        // Carol alone has no policy signature at all.
        let only_carol = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.carol]);
        assert!(matches!(
            verify(&w, &only_carol, Role::PolicySigner, 1, T0),
            Err(StatementError::Dsse(DsseError::NoVerifiedSignature { .. }))
        ));
        // In her own role she counts.
        assert!(verify(&w, &only_carol, Role::RegistryReviewer, 1, T0).is_ok());
        // A role a person holds with one key is not held with their other.
        let second = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice_second]);
        assert!(verify(&w, &second, Role::KillOperator, 1, T0).is_err());
        let first = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice]);
        assert!(verify(&w, &first, Role::KillOperator, 1, T0).is_ok());
    }

    #[test]
    fn an_expired_signer_does_not_count() {
        let w = world();
        let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice, &w.dave]);
        // Dave's key is good until one hour after T0, exclusive.
        let last = T0.plus(HOUR).minus(Duration::from_millis(1));
        assert!(verify(&w, &envelope, Role::PolicySigner, 2, last).is_ok());
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 2, T0.plus(HOUR)).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        );
        // An expired key alone verifies nothing.
        let only_dave = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.dave]);
        assert!(matches!(
            verify(&w, &only_dave, Role::PolicySigner, 1, T0.plus(HOUR)),
            Err(StatementError::Dsse(DsseError::NoVerifiedSignature { .. }))
        ));
        // Everyone has expired a day later.
        assert!(verify(&w, &envelope, Role::PolicySigner, 1, T0.plus(DAY)).is_err());
    }

    #[test]
    fn a_signature_from_a_key_that_is_not_listed_does_not_count() {
        let w = world();
        let stranger = person("mallory");
        let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice, &stranger]);
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 2, T0).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        );
    }

    #[test]
    fn a_signature_cannot_borrow_another_persons_key_id() {
        let w = world();
        // Mallory signs and writes Bob's key ID on the signature.
        let mallory = person("mallory");
        let mut envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice, &mallory]);
        envelope.signatures[1].keyid = w.bob.key.key_id();
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 2, T0).unwrap_err(),
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        );
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 1, T0)
                .unwrap()
                .signers()
                .len(),
            1
        );
    }

    #[test]
    fn a_threshold_of_zero_is_refused() {
        let w = world();
        let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice]);
        assert_eq!(
            verify(&w, &envelope, Role::PolicySigner, 0, T0).unwrap_err(),
            StatementError::ZeroThreshold
        );
    }

    #[test]
    fn a_statement_of_one_type_presented_as_another_is_refused() {
        let w = world();
        let receipt = sign_with(payload_type::RECEIPT, PAYLOAD, &[&w.alice, &w.bob]);
        // The verifier expects a policy bundle, and says so first.
        assert_eq!(
            verify(&w, &receipt, Role::PolicySigner, 2, T0).unwrap_err(),
            StatementError::PayloadType
        );
        for expected in payload_type::ALL {
            let result =
                verify_signed_statement(&receipt, &w.roots, expected, Role::PolicySigner, 2, T0);
            assert_eq!(
                result.is_ok(),
                expected == payload_type::RECEIPT,
                "{expected}"
            );
        }
    }

    #[test]
    fn relabelling_the_type_breaks_the_signatures() {
        let w = world();
        // Whoever relabels the envelope also controls the expectation here, so
        // this is the check that matters: the signatures themselves cover the
        // type. Nothing in the envelope's other fields changed.
        let mut envelope = sign_with(payload_type::RECEIPT, PAYLOAD, &[&w.alice, &w.bob]);
        envelope.payload_type = payload_type::POLICY_BUNDLE.to_owned();
        assert!(matches!(
            verify(&w, &envelope, Role::PolicySigner, 1, T0),
            Err(StatementError::Dsse(DsseError::NoVerifiedSignature { .. }))
        ));
    }

    #[test]
    fn a_changed_payload_is_refused() {
        let w = world();
        let mut envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice, &w.bob]);
        envelope.payload = br#"{"bundle":"platform","version":8}"#.to_vec();
        assert!(matches!(
            verify(&w, &envelope, Role::PolicySigner, 1, T0),
            Err(StatementError::Dsse(DsseError::NoVerifiedSignature { .. }))
        ));
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Bundle {
        bundle: String,
        version: u64,
    }

    fn parse_bundle(
        w: &World,
        envelope: &Envelope,
    ) -> Result<(Bundle, VerifiedStatement), StatementError> {
        verify_and_parse(
            envelope,
            &w.roots,
            payload_type::POLICY_BUNDLE,
            Role::PolicySigner,
            2,
            T0,
        )
    }

    #[test]
    fn a_canonical_payload_is_parsed_into_its_type() {
        let w = world();
        let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &[&w.alice, &w.bob]);
        let (bundle, statement) = parse_bundle(&w, &envelope).unwrap();
        assert_eq!(
            bundle,
            Bundle {
                bundle: "platform".to_owned(),
                version: 7
            }
        );
        assert_eq!(statement.signers().len(), 2);
    }

    #[test]
    fn a_payload_that_is_not_canonical_is_refused() {
        let w = world();
        for text in [
            r#"{"version":7,"bundle":"platform"}"#,
            r#"{ "bundle":"platform","version":7 }"#,
            "{\"bundle\":\"platform\",\"version\":7}\n",
            r#"{"bundle":"platform","version":7.0}"#,
        ] {
            // Signed correctly by two people, as an attacker with two
            // signers' cooperation or a buggy tool would produce it.
            let envelope = sign_with(
                payload_type::POLICY_BUNDLE,
                text.as_bytes(),
                &[&w.alice, &w.bob],
            );
            assert_eq!(
                parse_bundle(&w, &envelope).unwrap_err(),
                StatementError::Payload(PayloadError::NotCanonical),
                "{text:?}"
            );
            // The untyped check does not read the payload at all.
            assert!(verify(&w, &envelope, Role::PolicySigner, 2, T0).is_ok());
        }
    }

    #[test]
    fn a_repeated_member_name_and_an_unknown_member_are_refused() {
        let w = world();
        let repeated = sign_with(
            payload_type::POLICY_BUNDLE,
            br#"{"bundle":"a","bundle":"b","version":7}"#,
            &[&w.alice, &w.bob],
        );
        assert!(matches!(
            parse_bundle(&w, &repeated),
            Err(StatementError::Payload(PayloadError::Parse(_)))
        ));
        let unknown = sign_with(
            payload_type::POLICY_BUNDLE,
            br#"{"bundle":"a","extra":1,"version":7}"#,
            &[&w.alice, &w.bob],
        );
        assert!(matches!(
            parse_bundle(&w, &unknown),
            Err(StatementError::Payload(PayloadError::Decode(_)))
        ));
    }

    #[test]
    fn the_signature_is_checked_before_the_payload_is_read() {
        let w = world();
        // Unsigned garbage reports the signature failure, not a parse error.
        let envelope = Envelope {
            payload_type: payload_type::POLICY_BUNDLE.to_owned(),
            payload: b"not json".to_vec(),
            signatures: Vec::new(),
        };
        assert!(matches!(
            parse_bundle(&w, &envelope),
            Err(StatementError::Dsse(DsseError::NoSignatures))
        ));
    }

    #[test]
    fn sign_statement_refuses_a_payload_that_is_not_canonical() {
        let w = world();
        let key: &SigningKey = &w.alice.key;
        assert!(sign_statement(payload_type::POLICY_BUNDLE, PAYLOAD, &[key]).is_ok());
        for text in [
            &br#"{"version":7,"bundle":"platform"}"#[..],
            b"not json",
            b"",
        ] {
            assert!(matches!(
                sign_statement(payload_type::POLICY_BUNDLE, text, &[key]),
                Err(StatementError::Payload(_))
            ));
        }
        assert!(matches!(
            sign_statement(payload_type::POLICY_BUNDLE, PAYLOAD, &[]),
            Err(StatementError::Dsse(DsseError::NoSigners))
        ));
    }

    #[test]
    fn a_statement_signed_by_the_tooling_is_accepted_by_the_verifier() {
        let w = world();
        let keys: [&dyn Signer; 2] = [&w.alice.key, &w.bob.key];
        let envelope = sign_statement(payload_type::POLICY_BUNDLE, PAYLOAD, &keys).unwrap();
        assert!(parse_bundle(&w, &envelope).is_ok());
        // It survives a trip through its JSON form.
        let text = serde_json::to_vec(&envelope).unwrap();
        let back: Envelope = serde_json::from_slice(&text).unwrap();
        assert!(parse_bundle(&w, &back).is_ok());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// However the keys are chosen, the number of signers that counts is
        /// the number of distinct people among the keys that hold the role
        /// and are unexpired, and the statement is accepted exactly when that
        /// reaches the threshold.
        #[test]
        fn the_count_is_the_number_of_distinct_qualifying_people(
            picks in prop::collection::vec(0usize..5, 1..6),
            min in 1usize..4,
            late in any::<bool>(),
        ) {
            let w = world();
            let pool = [&w.alice, &w.alice_second, &w.bob, &w.carol, &w.dave];
            let chosen: Vec<&Person> = picks.iter().map(|i| pool[*i]).collect();
            let at = if late { T0.plus(HOUR) } else { T0 };
            let envelope = sign_with(payload_type::POLICY_BUNDLE, PAYLOAD, &chosen);

            let mut expected: Vec<&PersonId> = Vec::new();
            for (index, person) in picks.iter().zip(&chosen) {
                // Carol (3) lacks the role; Dave (4) is gone when `late`.
                let qualifies = *index != 3 && !(late && *index == 4);
                if qualifies && !expected.contains(&&person.id) {
                    expected.push(&person.id);
                }
            }
            let result = verify(&w, &envelope, Role::PolicySigner, min, at);
            prop_assert_eq!(result.is_ok(), expected.len() >= min);
            if let Ok(statement) = result {
                prop_assert_eq!(statement.signers().len(), expected.len());
            }
        }
    }

    #[test]
    fn verified_statement_debug_redacts_payload_bytes() {
        let w = world();
        let secret_payload = br#"{"secret":"do-not-log-this-statement-body"}"#;
        let envelope = sign_with(payload_type::POLICY_BUNDLE, secret_payload, &[&w.alice]);
        let verified = verify(&w, &envelope, Role::PolicySigner, 1, T0).unwrap();
        let shown = format!("{verified:?} {verified:#?}");
        assert!(shown.contains("payload_digest"));
        assert!(shown.contains("payload_len"));
        assert!(!shown.contains("do-not-log-this-statement-body"));
        assert!(!shown.contains("secret"));
    }

    #[test]
    fn case_variant_person_ids_count_once_in_quorum() {
        let store = Store::new();
        let mut alice_upper = person("Alice");
        alice_upper.id = PersonId::parse("person:Alice").unwrap();
        let mut alice_lower = second_key(&alice_upper);
        alice_lower.id = PersonId::parse("person:alice").unwrap();
        let mut alice_caps = second_key(&alice_upper);
        alice_caps.id = PersonId::parse("PERSON:ALICE").unwrap();
        let bob = person("bob");

        let signers = vec![
            signer(&alice_upper, &[Role::PolicySigner], T0.plus(DAY)),
            signer(&alice_lower, &[Role::PolicySigner], T0.plus(DAY)),
            signer(&alice_caps, &[Role::PolicySigner], T0.plus(DAY)),
            signer(&bob, &[Role::PolicySigner], T0.plus(DAY)),
        ];
        let roots = load(&document(
            KeyCustody::Evaluation,
            store.certifying_roots(),
            signers,
        ));

        let one_person_three_cases = sign_with(
            payload_type::POLICY_BUNDLE,
            PAYLOAD,
            &[&alice_upper, &alice_lower, &alice_caps],
        );
        assert_eq!(
            verify_signed_statement(
                &one_person_three_cases,
                &roots,
                payload_type::POLICY_BUNDLE,
                Role::PolicySigner,
                2,
                T0,
            )
            .unwrap_err(),
            StatementError::InsufficientSigners {
                required: 2,
                found: 1
            }
        );

        let one = verify_signed_statement(
            &one_person_three_cases,
            &roots,
            payload_type::POLICY_BUNDLE,
            Role::PolicySigner,
            1,
            T0,
        )
        .unwrap();
        assert_eq!(one.signers().len(), 1);

        let with_bob = sign_with(
            payload_type::POLICY_BUNDLE,
            PAYLOAD,
            &[&alice_upper, &alice_lower, &bob],
        );
        let two = verify_signed_statement(
            &with_bob,
            &roots,
            payload_type::POLICY_BUNDLE,
            Role::PolicySigner,
            2,
            T0,
        )
        .unwrap();
        assert_eq!(two.signers().len(), 2);
    }
}
