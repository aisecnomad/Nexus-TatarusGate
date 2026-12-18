//! The claims of a delegation token as JSON: the payload the Token Service
//! signs and every verifier parses.
//!
//! # One encoding
//!
//! [`DelegationClaims::to_json`] writes the members in one fixed order with no
//! whitespace, the order of the Phase 0 token corpus
//! (`conformance/vectors/token-profile.json`): `iss`, `aud`, `sub`,
//! `client_id`, `iat`, `exp`, `jti`, `txn`, `scope`, `hops_left`, `pod_uid`,
//! `act`, `cnf`, then `approval` and `operation`. Optional claims are
//! left out when absent, never written as `null`.
//!
//! # Strict decoding
//!
//! [`DelegationClaims::from_json`] accepts the members above and nothing else.
//! It refuses a member it does not know, a member written twice (also when one
//! of the two spellings uses a JSON escape), a `null`, a number where a string
//! belongs and the reverse. Each value must then pass the same parser the
//! rest of the platform uses for it, so a `sub` that is an e-mail address or a
//! name, a `jti` that is not a UUID or a `txn` without its `del-` prefix is
//! refused here. The token carries no tenant claim, so a payload that names
//! one is refused like any other unknown member.
//!
//! These checks are about form only. Whether the token is authentic, current
//! and within the platform's bounds is for [`crate::verify`].

use crate::OperationEnvelope;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use tatarus_core::Namespace;
use tatarus_core::{BackendName, Jti, PodUid, ResourceUri, Sha256Digest, SpiffeId, Subject, Txn};
use tatarus_crypto::{b64url_decode_strict, b64url_encode};

use crate::claims::MAX_ACTOR_DEPTH;
use crate::{ActorChain, Confirmation, DelegationClaims, Scope};

/// Why a payload is not the claims of a delegation token.
///
/// The variant, with the claim it names, is for the verifier's log. A caller
/// is told only that the token is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClaimsError {
    /// The payload is not one JSON object of the token's members: it has a
    /// member the token does not have, a member twice, a `null`, or a value of
    /// the wrong JSON type.
    #[error("the payload is not a JSON object of the token's claims")]
    Shape,
    /// A claim every delegation token carries is absent.
    #[error("the {0} claim is missing")]
    Missing(&'static str),
    /// A claim is present but not in the form the platform defines for it.
    #[error("the {0} claim is malformed")]
    Malformed(&'static str),
}

impl DelegationClaims {
    /// The claims as the JSON payload of a token, in the one encoding this
    /// module defines.
    ///
    /// # Errors
    /// [`ClaimsError::Shape`] if the JSON writer fails. It cannot for these
    /// values, which hold only strings and integers, but the error is passed
    /// on rather than assumed away.
    pub fn to_json(&self) -> Result<Vec<u8>, ClaimsError> {
        let scope = self.scope.to_claim();
        let act = self.act.as_ref().map(ActorOut::from_chain);
        let payload = PayloadOut {
            iss: self.iss.as_str(),
            aud: self.aud.as_str(),
            sub: self.sub.as_str(),
            client_id: self.client_id.as_str(),
            iat: self.iat,
            exp: self.exp,
            jti: self.jti.as_str(),
            txn: self.txn.as_str(),
            scope: &scope,
            hops_left: self.hops_left,
            pod_uid: self.pod_uid.as_str(),
            act,
            cnf: ConfirmationOut::from(self.cnf),
            approval: self.approval.as_ref().map(Sha256Digest::to_hex),
            operation: self.operation.as_ref(),
        };
        serde_json::to_vec(&payload).map_err(|_| ClaimsError::Shape)
    }

    /// Parses the JSON payload of a token, refusing anything that is not
    /// exactly the claims of a delegation token.
    ///
    /// The claims are checked in the order `to_json` writes them, and the
    /// first one that fails is the one the error names.
    ///
    /// # Errors
    /// [`ClaimsError::Shape`] for a payload that is not one JSON object of the
    /// token's members, [`ClaimsError::Missing`] for an absent claim and
    /// [`ClaimsError::Malformed`] for a value of the wrong form.
    pub fn from_json(payload: &[u8]) -> Result<Self, ClaimsError> {
        let mut de = serde_json::Deserializer::from_slice(payload);
        let wire: PayloadIn = object_only(&mut de).map_err(|_| ClaimsError::Shape)?;
        de.end().map_err(|_| ClaimsError::Shape)?;
        let iss = parsed("iss", wire.iss, ResourceUri::parse)?;
        let aud = parsed("aud", wire.aud, ResourceUri::parse)?;
        let sub = parsed("sub", wire.sub, Subject::parse)?;
        let client_id = parsed("client_id", wire.client_id, BackendName::parse)?;
        let iat = seconds("iat", wire.iat)?;
        let exp = seconds("exp", wire.exp)?;
        let jti = parsed("jti", wire.jti, Jti::parse)?;
        let txn = parsed("txn", wire.txn, Txn::parse)?;
        let scope = parsed("scope", wire.scope, Scope::parse)?;
        let hops_left = wire.hops_left.ok_or(ClaimsError::Missing("hops_left"))?;
        let pod_uid = parsed("pod_uid", wire.pod_uid, PodUid::parse)?;
        let act = wire.act.map(actor_chain).transpose()?;
        let cnf = confirmation(wire.cnf.ok_or(ClaimsError::Missing("cnf"))?)?;
        let approval = wire
            .approval
            .map(|text| {
                Sha256Digest::from_hex(&text).map_err(|_| ClaimsError::Malformed("approval"))
            })
            .transpose()?;
        Ok(Self {
            iss,
            sub,
            client_id,
            aud,
            iat,
            exp,
            jti,
            txn,
            scope,
            hops_left,
            pod_uid,
            cnf,
            act,
            approval,
            operation: wire.operation,
        })
    }
}

/// A required string claim, through the parser the platform uses for it.
fn parsed<T, E>(
    claim: &'static str,
    value: Option<String>,
    parse: impl FnOnce(&str) -> Result<T, E>,
) -> Result<T, ClaimsError> {
    let text = value.ok_or(ClaimsError::Missing(claim))?;
    parse(&text).map_err(|_| ClaimsError::Malformed(claim))
}

/// A required NumericDate. RFC 7519 allows fractions; the platform writes
/// whole seconds after the epoch, and the JSON reader has already refused
/// anything that is not an integer.
fn seconds(claim: &'static str, value: Option<i64>) -> Result<i64, ClaimsError> {
    let secs = value.ok_or(ClaimsError::Missing(claim))?;
    if secs <= 0 {
        return Err(ClaimsError::Malformed(claim));
    }
    Ok(secs)
}

/// Flattens the nested `act` claim into a chain, nearest actor first.
///
/// The depth is counted while walking, so a chain longer than
/// [`MAX_ACTOR_DEPTH`] is refused before more of it is parsed into identities.
fn actor_chain(outer: ActorIn) -> Result<ActorChain, ClaimsError> {
    let mut actors = Vec::new();
    let mut next = Some(outer);
    while let Some(actor) = next {
        if actors.len() >= MAX_ACTOR_DEPTH {
            return Err(ClaimsError::Malformed("act"));
        }
        let sub = actor.sub.ok_or(ClaimsError::Malformed("act"))?;
        actors.push(SpiffeId::parse(&sub).map_err(|_| ClaimsError::Malformed("act"))?);
        next = actor.act.map(|nested| *nested);
    }
    ActorChain::from_actors(actors).ok_or(ClaimsError::Malformed("act"))
}

/// The `cnf` claim: exactly one confirmation method, as the base64url of a
/// SHA-256 thumbprint.
fn confirmation(cnf: ConfirmationIn) -> Result<Confirmation, ClaimsError> {
    match (cnf.x5t_s256, cnf.jkt) {
        (Some(text), None) => thumbprint(&text).map(Confirmation::SvidThumbprint),
        (None, Some(text)) => thumbprint(&text).map(Confirmation::DpopThumbprint),
        _ => Err(ClaimsError::Malformed("cnf")),
    }
}

fn thumbprint(text: &str) -> Result<Sha256Digest, ClaimsError> {
    let bytes = b64url_decode_strict(text).map_err(|_| ClaimsError::Malformed("cnf"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ClaimsError::Malformed("cnf"))?;
    Ok(Sha256Digest::from_bytes(bytes))
}

/// Reads `T` exclusively from a JSON object, refusing positional JSON arrays
/// (`visit_seq`) that a derived `Deserialize` struct implementation would
/// otherwise accept.
pub(crate) fn object_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectOnly<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectOnly<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectOnly(std::marker::PhantomData))
}

/// Reads a member that is present. A `null` is refused, so an absent claim has
/// one spelling: absence.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn present_object<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    object_only(deserializer).map(Some)
}

fn present_boxed_actor<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Box<ActorIn>>, D::Error> {
    object_only::<D, ActorIn>(deserializer).map(|actor| Some(Box::new(actor)))
}

/// A map decoded directly into a BTreeMap would silently use the last
/// occurrence of a namespace. An envelope must name exactly one version.
pub(crate) fn bundle_versions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<Namespace, u64>, D::Error> {
    struct Versions;

    impl<'de> serde::de::Visitor<'de> for Versions {
        type Value = BTreeMap<Namespace, u64>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("one version per policy namespace")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut input: A,
        ) -> Result<Self::Value, A::Error> {
            let mut versions = BTreeMap::new();
            while let Some((name, version)) = input.next_entry()? {
                if versions.insert(name, version).is_some() {
                    return Err(serde::de::Error::custom("duplicate policy namespace"));
                }
            }
            Ok(versions)
        }
    }
    deserializer.deserialize_map(Versions)
}

/// The payload as it is read. Every member is optional here so that a missing
/// claim can be named; serde refuses unknown and repeated members.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadIn {
    #[serde(default, deserialize_with = "present")]
    iss: Option<String>,
    #[serde(default, deserialize_with = "present")]
    aud: Option<String>,
    #[serde(default, deserialize_with = "present")]
    sub: Option<String>,
    #[serde(default, deserialize_with = "present")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    iat: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    exp: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    jti: Option<String>,
    #[serde(default, deserialize_with = "present")]
    txn: Option<String>,
    #[serde(default, deserialize_with = "present")]
    scope: Option<String>,
    #[serde(default, deserialize_with = "present")]
    hops_left: Option<u8>,
    #[serde(default, deserialize_with = "present")]
    pod_uid: Option<String>,
    #[serde(default, deserialize_with = "present_object")]
    act: Option<ActorIn>,
    #[serde(default, deserialize_with = "present_object")]
    cnf: Option<ConfirmationIn>,
    #[serde(default, deserialize_with = "present")]
    approval: Option<String>,
    #[serde(default, deserialize_with = "present")]
    operation: Option<OperationEnvelope>,
}

/// One level of `act`. RFC 8693 allows other claims beside `sub`; this
/// platform writes only `sub` and the nested `act`, and reads nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorIn {
    #[serde(default, deserialize_with = "present")]
    sub: Option<String>,
    #[serde(default, deserialize_with = "present_boxed_actor")]
    act: Option<Box<ActorIn>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmationIn {
    #[serde(rename = "x5t#S256", default, deserialize_with = "present")]
    x5t_s256: Option<String>,
    #[serde(default, deserialize_with = "present")]
    jkt: Option<String>,
}

/// The payload as it is written, members in the corpus's order.
#[derive(Serialize)]
struct PayloadOut<'a> {
    iss: &'a str,
    aud: &'a str,
    sub: &'a str,
    client_id: &'a str,
    iat: i64,
    exp: i64,
    jti: &'a str,
    txn: &'a str,
    scope: &'a str,
    hops_left: u8,
    pod_uid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<ActorOut<'a>>,
    cnf: ConfirmationOut,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<&'a OperationEnvelope>,
}

#[derive(Serialize)]
struct ActorOut<'a> {
    sub: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<Box<ActorOut<'a>>>,
}

impl<'a> ActorOut<'a> {
    /// Nests the chain: the current actor outermost, the earliest innermost.
    fn from_chain(chain: &'a ActorChain) -> Self {
        let mut nested: Option<Box<ActorOut<'a>>> = None;
        for actor in chain.earlier().iter().rev() {
            nested = Some(Box::new(ActorOut {
                sub: actor.as_str(),
                act: nested,
            }));
        }
        ActorOut {
            sub: chain.current().as_str(),
            act: nested,
        }
    }
}

#[derive(Serialize)]
struct ConfirmationOut {
    #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
    x5t_s256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jkt: Option<String>,
}

impl From<Confirmation> for ConfirmationOut {
    fn from(cnf: Confirmation) -> Self {
        match cnf {
            Confirmation::SvidThumbprint(digest) => Self {
                x5t_s256: Some(b64url_encode(digest.as_bytes())),
                jkt: None,
            },
            Confirmation::DpopThumbprint(digest) => Self {
                x5t_s256: None,
                jkt: Some(b64url_encode(digest.as_bytes())),
            },
        }
    }
}
