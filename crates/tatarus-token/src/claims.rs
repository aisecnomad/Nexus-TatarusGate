//! The delegation token claim set (spec: *Delegation*, token example and
//! "No PII in token. No tenant claim").
//!
//! Allowed top-level claims, and nothing else: `iss`, `sub`, `client_id`,
//! `aud`, `iat`, `exp`, `jti`, `txn`, `scope`, `hops_left`, `pod_uid`, `cnf`,
//! `act`, `approval`. Unknown claims are refused rather than ignored: a claim
//! one verifier ignores and another honours is a policy differential. In
//! particular there is no `tenant` claim (tenant comes from the verified route
//! namespace and actor SPIFFE ID namespace) and taint is never a claim (it is
//! looked up live from the authoritative watermark).

use tatarus_canon::{Number, Object, Value};
use tatarus_crypto::Sha256Digest;

use crate::binding::Confirmation;
use crate::error::VerifyError;
use crate::scope::Scope;
use crate::txn::TxnId;

/// Maximum token lifetime, `exp` − `iat` (exchange rule 5).
pub const MAX_TOKEN_LIFETIME_SECS: u64 = 60;

/// Hop ceiling (exchange rule 6).
pub const MAX_HOPS: u8 = 3;

/// Deepest accepted `act` nesting. With a hop ceiling of three, an edge
/// actor and linked roots, eight leaves headroom while bounding work.
pub const MAX_ACT_DEPTH: usize = 8;

const ALLOWED_CLAIMS: [&str; 14] = [
    "iss",
    "sub",
    "client_id",
    "aud",
    "iat",
    "exp",
    "jti",
    "txn",
    "scope",
    "hops_left",
    "pod_uid",
    "cnf",
    "act",
    "approval",
];

const MAX_TEXT: usize = 512;

/// One link of the RFC 8693 actor chain. `sub` is the actor's SPIFFE ID; the
/// nested `act` is the previous actor. Policy decides on the current actor
/// only; the nested chain is audit evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// The actor's SPIFFE ID (`spiffe://...`).
    pub sub: String,
    /// The actor before this one.
    pub act: Option<Box<Actor>>,
}

impl Actor {
    /// Actors from the current one outwards to the first.
    pub fn chain(&self) -> impl Iterator<Item = &Actor> {
        std::iter::successors(Some(self), |a| a.act.as_deref())
    }

    /// Number of links.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.chain().count()
    }

    fn to_value(&self) -> Value {
        let mut o = Object::new();
        let _ = o.insert("sub", Value::String(self.sub.clone()));
        if let Some(prev) = &self.act {
            let _ = o.insert("act", prev.to_value());
        }
        Value::Object(o)
    }

    fn from_value(v: &Value, depth: usize) -> Result<Self, VerifyError> {
        if depth >= MAX_ACT_DEPTH {
            return Err(VerifyError::BadClaim);
        }
        let o = v.as_object().ok_or(VerifyError::BadClaim)?;
        if o.keys().any(|k| k != "sub" && k != "act") {
            return Err(VerifyError::BadClaim);
        }
        let sub = o
            .get("sub")
            .and_then(Value::as_str)
            .ok_or(VerifyError::BadClaim)?;
        if !is_spiffe_id(sub) {
            return Err(VerifyError::BadClaim);
        }
        let act = match o.get("act") {
            None => None,
            Some(inner) => Some(Box::new(Self::from_value(inner, depth.saturating_add(1))?)),
        };
        Ok(Self {
            sub: sub.to_owned(),
            act,
        })
    }
}

/// Whether `id` looks like a SPIFFE ID: `spiffe://<trust domain>/<path>`,
/// printable ASCII, no query, fragment or whitespace.
#[must_use]
pub fn is_spiffe_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("spiffe://") else {
        return false;
    };
    let Some((domain, path)) = rest.split_once('/') else {
        return false;
    };
    id.len() <= 2048
        && !domain.is_empty()
        && !path.is_empty()
        && domain.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
        && path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#'))
}

/// Whether `uri` is an absolute `https` URI with a host and no fragment,
/// userinfo or whitespace: the only acceptable audience form.
#[must_use]
pub fn is_https_audience(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    uri.len() <= 2048
        && !host.is_empty()
        && !host.contains('@')
        && !uri.contains('#')
        && uri.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn is_opaque_text(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Opaque subject: printable ASCII, no `@` (keeps e-mail addresses — PII —
/// out of tokens and the logs that carry them).
fn is_opaque_sub(s: &str) -> bool {
    is_opaque_text(s) && !s.contains('@')
}

/// The validated claim set of a delegation token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationClaims {
    /// Token Service issuer.
    pub iss: String,
    /// Opaque subject: the human user (three-legged) or the agent's owning
    /// service (two-legged).
    pub sub: String,
    /// Registry entry of the current actor.
    pub client_id: String,
    /// Exactly one canonical HTTPS audience.
    pub aud: String,
    /// Issued at (Unix seconds).
    pub iat: u64,
    /// Expiry (Unix seconds), at most 60 s after `iat`.
    pub exp: u64,
    /// Unique token id.
    pub jti: String,
    /// Delegation tree id.
    pub txn: TxnId,
    /// Granted scope, meaningful only at `aud`.
    pub scope: Scope,
    /// Remaining agent hops, 0..=3.
    pub hops_left: u8,
    /// Pod instance the token was minted for.
    pub pod_uid: String,
    /// Proof-of-possession binding.
    pub cnf: Confirmation,
    /// Actor chain; absent only on a two-legged root where `sub` is the actor.
    pub act: Option<Actor>,
    /// Approval digest `H` on approved calls only.
    pub approval: Option<Sha256Digest>,
}

fn text(o: &Object, name: &str) -> Result<String, VerifyError> {
    match o.get(name) {
        None => Err(VerifyError::MissingClaim),
        Some(v) => v.as_str().map(str::to_owned).ok_or(VerifyError::BadClaim),
    }
}

fn seconds(o: &Object, name: &str) -> Result<u64, VerifyError> {
    let v = o.get(name).ok_or(VerifyError::MissingClaim)?;
    let n = v
        .as_number()
        .and_then(Number::as_i64)
        .ok_or(VerifyError::BadClaim)?;
    u64::try_from(n).map_err(|_| VerifyError::BadClaim)
}

impl DelegationClaims {
    /// Validates a payload object against the profile. Time checks against
    /// `now` are separate ([`DelegationClaims::check_times`]).
    ///
    /// # Errors
    /// [`VerifyError`] naming the first problem.
    pub fn from_object(o: &Object) -> Result<Self, VerifyError> {
        for name in o.keys() {
            if name == "tenant" {
                return Err(VerifyError::TenantClaim);
            }
            if !ALLOWED_CLAIMS.contains(&name) {
                return Err(VerifyError::UnknownClaim);
            }
        }

        let iss = text(o, "iss")?;
        let sub = text(o, "sub")?;
        let client_id = text(o, "client_id")?;
        let jti = text(o, "jti")?;
        let pod_uid = text(o, "pod_uid")?;
        if !is_opaque_text(&iss)
            || !is_opaque_sub(&sub)
            || !is_opaque_text(&client_id)
            || !is_opaque_text(&jti)
            || !is_opaque_text(&pod_uid)
        {
            return Err(VerifyError::BadClaim);
        }

        let aud = match o.get("aud") {
            None => return Err(VerifyError::MissingClaim),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err(VerifyError::AudienceNotSingle),
        };
        if !is_https_audience(&aud) {
            return Err(VerifyError::BadClaim);
        }

        let iat = seconds(o, "iat")?;
        let exp = seconds(o, "exp")?;
        if exp <= iat || exp.saturating_sub(iat) > MAX_TOKEN_LIFETIME_SECS {
            return Err(VerifyError::LifetimeTooLong);
        }

        let txn = TxnId::parse(&text(o, "txn")?).ok_or(VerifyError::BadClaim)?;
        let scope = Scope::parse(&text(o, "scope")?).map_err(|_| VerifyError::BadClaim)?;

        let hops = o.get("hops_left").ok_or(VerifyError::MissingClaim)?;
        let hops_left = hops
            .as_number()
            .and_then(Number::as_i64)
            .and_then(|h| u8::try_from(h).ok())
            .filter(|h| *h <= MAX_HOPS)
            .ok_or(VerifyError::BadClaim)?;

        let cnf = o.get("cnf").ok_or(VerifyError::MissingClaim)?;
        let cnf = Confirmation::from_value(cnf).ok_or(VerifyError::BadClaim)?;

        let act = match o.get("act") {
            None => None,
            Some(v) => Some(Actor::from_value(v, 0)?),
        };

        let approval = match o.get("approval") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .and_then(|s| Sha256Digest::parse_prefixed(s).ok())
                    .ok_or(VerifyError::BadClaim)?,
            ),
        };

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
        })
    }

    /// Checks `iat` and `exp` against `now`, allowing `skew` seconds of
    /// clock difference in each direction.
    ///
    /// # Errors
    /// [`VerifyError::NotYetValid`] or [`VerifyError::Expired`].
    pub fn check_times(&self, now: u64, skew: u64) -> Result<(), VerifyError> {
        if self.iat > now.saturating_add(skew) {
            return Err(VerifyError::NotYetValid);
        }
        if now >= self.exp.saturating_add(skew) {
            return Err(VerifyError::Expired);
        }
        Ok(())
    }

    /// The current actor's SPIFFE ID, if the chain is present.
    #[must_use]
    pub fn current_actor(&self) -> Option<&str> {
        self.act.as_ref().map(|a| a.sub.as_str())
    }

    /// The payload object, ready for canonical serialisation.
    #[must_use]
    pub fn to_object(&self) -> Object {
        let mut o = Object::new();
        let mut put = |k: &str, v: Value| {
            let _ = o.insert(k, v);
        };
        put("iss", self.iss.as_str().into());
        put("sub", self.sub.as_str().into());
        put("client_id", self.client_id.as_str().into());
        put("aud", self.aud.as_str().into());
        put("iat", seconds_value(self.iat));
        put("exp", seconds_value(self.exp));
        put("jti", self.jti.as_str().into());
        put("txn", self.txn.as_str().into());
        put("scope", self.scope.to_claim().into());
        put("hops_left", int_value(i64::from(self.hops_left)));
        put("pod_uid", self.pod_uid.as_str().into());
        put("cnf", self.cnf.to_value());
        if let Some(act) = &self.act {
            put("act", act.to_value());
        }
        if let Some(h) = &self.approval {
            put("approval", h.prefixed().into());
        }
        o
    }
}

/// An integer claim value. Out-of-range values become `null`, which
/// verification refuses, so `mint` fails closed instead of panicking.
fn int_value(i: i64) -> Value {
    Number::from_i64(i).map_or(Value::Null, Value::Number)
}

fn seconds_value(s: u64) -> Value {
    i64::try_from(s).map_or(Value::Null, int_value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_ids() {
        assert!(is_spiffe_id("spiffe://prod.example/ns/a/sa/agent"));
        assert!(!is_spiffe_id("spiffe://prod.example"));
        assert!(!is_spiffe_id("spiffe:///x"));
        assert!(!is_spiffe_id("https://prod.example/x"));
        assert!(!is_spiffe_id("spiffe://Prod/x"));
        assert!(!is_spiffe_id("spiffe://p/x#frag"));
    }

    #[test]
    fn audiences() {
        assert!(is_https_audience("https://payments.internal/mcp"));
        assert!(!is_https_audience("http://payments.internal"));
        assert!(!is_https_audience("https://"));
        assert!(!is_https_audience("https://user@host/"));
        assert!(!is_https_audience("https://host/#x"));
        assert!(!is_https_audience("https://host/a b"));
    }

    #[test]
    fn opaque_subjects_refuse_email_shapes() {
        assert!(is_opaque_sub("usr_7f3a"));
        assert!(!is_opaque_sub("alice@example.com"));
        assert!(!is_opaque_sub("alice smith"));
        assert!(!is_opaque_sub(""));
    }
}
