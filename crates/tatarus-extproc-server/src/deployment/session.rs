//! Session identifiers of the legacy era, issued and checked by the gateway.
//!
//! The gateway answers `initialize` itself and opens no session with the tool
//! server, so an identifier routes nowhere: it says that this caller
//! initialized on this route, against this signed backend entry, and until
//! when (ADR 0013, item 8). It is a MAC over what it was issued to, under a
//! key this process draws at start and never writes down, so the gateway keeps
//! no session table. Every request that presents one passes every gate again.
//!
//! A restart, a second replica or a change to the signed route or backend entry
//! ends the sessions issued before it. The client is told 404 and initializes
//! again, as the transport specification asks of it.

use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::random::{RandomError, random_array};
use tatarus_crypto::{
    HmacKey, Secret, b64url_decode_strict, b64url_encode, hmac_sha256_fields,
    verify_hmac_sha256_fields,
};
use tatarus_mcp::SessionId;

/// Separates these MACs from every other use of HMAC in the product.
const DOMAIN: &[u8] = b"tatarusgate.mcp-session.v1";
/// The first part of an identifier, so a later format can be told apart.
const PREFIX: &str = "tgs1";
/// How long an identifier lasts.
const LIFETIME_SECS: i64 = 24 * 60 * 60;

/// What an identifier is issued to, and checked against.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionBinding<'a> {
    /// The trust domain.
    pub tenant: &'a str,
    /// The user the delegation token speaks for.
    pub subject: &'a str,
    /// The agent presenting it.
    pub actor: &'a str,
    /// The pod the agent's certificate names.
    pub pod: &'a str,
    /// The route the session was opened on.
    pub route: &'a str,
    /// The signed route and backend entries, as one digest.
    pub entry: Sha256Digest,
}

/// The key identifiers are made under.
pub(crate) struct SessionKey(HmacKey);

impl SessionKey {
    /// A key from fresh randomness.
    pub(crate) fn generate() -> Result<Self, RandomError> {
        Ok(Self(HmacKey::from_secret(&Secret::<32>::random()?)))
    }

    /// A new identifier for `binding`, valid for 24 hours from `now`, or
    /// `None` when there is no randomness for it.
    pub(crate) fn issue(&self, binding: &SessionBinding<'_>, now: UnixMillis) -> Option<SessionId> {
        let expires = seconds(now).checked_add(LIFETIME_SECS)?;
        let nonce = random_array::<16>().ok()?;
        let tag = hmac_sha256_fields(&self.0, &fields(binding, &expires.to_be_bytes(), &nonce));
        SessionId::parse(&format!(
            "{PREFIX}.{expires}.{}.{}",
            b64url_encode(&nonce),
            b64url_encode(&tag)
        ))
        .ok()
    }

    /// Whether this process issued `presented` for exactly `binding`, and it
    /// has not expired at `now`.
    pub(crate) fn holds(
        &self,
        presented: &SessionId,
        binding: &SessionBinding<'_>,
        now: UnixMillis,
    ) -> bool {
        let mut parts = presented.expose().split('.');
        let (Some(PREFIX), Some(expires_text), Some(nonce), Some(tag), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        let Ok(expires) = expires_text.parse::<i64>() else {
            return false;
        };
        // One spelling per value: the MAC covers the number, not the text.
        if expires.to_string() != expires_text || seconds(now) >= expires {
            return false;
        }
        let (Ok(nonce), Ok(tag)) = (b64url_decode_strict(nonce), b64url_decode_strict(tag)) else {
            return false;
        };
        verify_hmac_sha256_fields(
            &self.0,
            &fields(binding, &expires.to_be_bytes(), &nonce),
            &tag,
        )
    }
}

fn seconds(now: UnixMillis) -> i64 {
    now.0.div_euclid(1000)
}

fn fields<'a>(
    binding: &'a SessionBinding<'a>,
    expires: &'a [u8],
    nonce: &'a [u8],
) -> [&'a [u8]; 9] {
    [
        DOMAIN,
        binding.tenant.as_bytes(),
        binding.subject.as_bytes(),
        binding.actor.as_bytes(),
        binding.pod.as_bytes(),
        binding.route.as_bytes(),
        binding.entry.as_bytes(),
        expires,
        nonce,
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    fn binding<'a>() -> SessionBinding<'a> {
        SessionBinding {
            tenant: "example.org",
            subject: "user:alice",
            actor: "spiffe://example.org/ns/support/sa/assistant",
            pod: "0b7f1c52-7e4a-4f0e-9d0a-3a1f5b2c9e11",
            route: "records",
            entry: tatarus_crypto::sha256(b"entry"),
        }
    }

    fn after(secs: i64) -> UnixMillis {
        NOW.plus(std::time::Duration::from_secs(u64::try_from(secs).unwrap()))
    }

    #[test]
    fn an_identifier_holds_for_the_caller_it_was_issued_to() {
        let key = SessionKey::generate().unwrap();
        let id = key.issue(&binding(), NOW).unwrap();
        assert!(key.holds(&id, &binding(), NOW));
        assert!(key.holds(&id, &binding(), after(LIFETIME_SECS - 1)));
    }

    #[test]
    fn an_identifier_is_good_for_nothing_else() {
        let key = SessionKey::generate().unwrap();
        let id = key.issue(&binding(), NOW).unwrap();
        let others = [
            SessionBinding {
                tenant: "other.org",
                ..binding()
            },
            SessionBinding {
                subject: "user:mallory",
                ..binding()
            },
            SessionBinding {
                actor: "spiffe://example.org/ns/support/sa/other",
                ..binding()
            },
            SessionBinding {
                pod: "11111111-2222-4333-8444-555555555555",
                ..binding()
            },
            SessionBinding {
                route: "payments",
                ..binding()
            },
            SessionBinding {
                entry: tatarus_crypto::sha256(b"changed entry"),
                ..binding()
            },
        ];
        for other in others {
            assert!(!key.holds(&id, &other, NOW), "{other:?}");
        }
    }

    #[test]
    fn an_identifier_expires() {
        let key = SessionKey::generate().unwrap();
        let id = key.issue(&binding(), NOW).unwrap();
        assert!(!key.holds(&id, &binding(), after(LIFETIME_SECS)));
    }

    #[test]
    fn another_process_does_not_honour_it() {
        let id = SessionKey::generate()
            .unwrap()
            .issue(&binding(), NOW)
            .unwrap();
        assert!(!SessionKey::generate().unwrap().holds(&id, &binding(), NOW));
    }

    #[test]
    fn a_changed_or_made_up_identifier_is_refused() {
        let key = SessionKey::generate().unwrap();
        let id = key.issue(&binding(), NOW).unwrap();
        let text = id.expose().to_owned();
        let parts: Vec<&str> = text.split('.').collect();
        assert_eq!(parts.len(), 4, "an identifier has four parts");
        let (prefix, expires, nonce, tag) = (parts[0], parts[1], parts[2], parts[3]);
        let later = (expires.parse::<i64>().unwrap() + 1).to_string();
        let flip = |part: &str| {
            let first = if part.starts_with('A') { "B" } else { "A" };
            format!("{first}{}", &part[1..])
        };
        for changed in [
            format!("{prefix}.{later}.{nonce}.{tag}"),
            format!("{prefix}.0{expires}.{nonce}.{tag}"),
            format!("{prefix}.+{expires}.{nonce}.{tag}"),
            format!("{prefix}.{expires}.{}.{tag}", flip(nonce)),
            format!("{prefix}.{expires}.{nonce}.{}", flip(tag)),
            format!("{prefix}.{expires}.{nonce}"),
            format!("{text}.extra"),
            format!("tgs2.{expires}.{nonce}.{tag}"),
            "sess-0001".to_owned(),
        ] {
            let changed = SessionId::parse(&changed).unwrap();
            assert!(
                !key.holds(&changed, &binding(), NOW),
                "{}",
                changed.expose()
            );
        }
    }

    #[test]
    fn two_identifiers_for_one_caller_differ() {
        let key = SessionKey::generate().unwrap();
        let first = key.issue(&binding(), NOW).unwrap();
        let second = key.issue(&binding(), NOW).unwrap();
        assert_ne!(first, second);
        assert!(key.holds(&first, &binding(), NOW));
        assert!(key.holds(&second, &binding(), NOW));
    }
}
