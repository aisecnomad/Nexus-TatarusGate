//! The server's own refusals, coming back through `ext_proc`.
//!
//! # What Envoy does with a refusal
//!
//! `ext_authz` refuses a request with a local reply, and Envoy encodes a local reply through
//! every filter in the chain, `ext_proc` among them. So for a request the server has already
//! refused, Envoy opens a `Process` stream, and the first message on it is the *response*
//! headers of the refusal. No request headers come first, and no claim was issued, because
//! there is no admitted call for one to join. Stock Envoy 1.40.2 does exactly this: it is what
//! the live test in `path/tests/wire/envoy_live.rs` found.
//!
//! A server that held every stream to the claim join would refuse that one too, and Envoy,
//! configured to fail closed, would replace the refusal with the bare `503` of
//! `status_on_error`. A policy refusal (`403` and its reason), a rate limit (`429` and
//! `Retry-After`) and an outage would arrive as the same empty `503`. The caller could not tell
//! them apart and would retry what it must not, and each refusal would also show in the
//! server's log as a stream that presented no claim, which is the signal for a forged one.
//!
//! # What the server lets through
//!
//! Exactly the refusals it made itself, and nothing else.
//!
//! Each refusal the server gives a Check carries a *token* in its dynamic metadata, under the
//! key a claim travels under, and Envoy forwards that metadata to `ext_proc` as it does a claim.
//! The token is an HMAC-SHA-256, under a key drawn when the server starts, over
//!
//! - the workload that made the Check: its SPIFFE ID and its pod instance,
//! - the HTTP status and the body of the refusal, as Envoy will make its local reply from them,
//! - the moment the token stops being good: `claim_ttl` after it was made.
//!
//! A stream whose first message is response headers is passed through only when its token is
//! well formed and fresh, was made for the workload on the other end of this call, and covers
//! the status in the headers and the body that follows them. The headers and the body are
//! answered `CONTINUE` with nothing changed. A stream that fails any of that, or sends any other
//! message, ends with `PERMISSION_DENIED`, which Envoy turns into its `503`.
//!
//! What this path can carry is therefore a refusal this server wrote, for this peer, within the
//! last `claim_ttl`. It cannot carry a backend's response, however one came to be on a stream
//! with no claim: a response that is not the refusal fails the digest, and a body that is the
//! refusal is a refusal. The body is read under a small cap of its own.
//!
//! # Limits
//!
//! - A token can be shown more than once while it is fresh. What it allows is the same refusal
//!   to the same peer again, so a replay changes nothing, and no state is kept to stop it.
//! - Local replies that are not this server's are not passed: Envoy's own `413`, `408` or `504`
//!   reach the caller as the `503` of `status_on_error`. The server cannot tell such a reply
//!   from a backend's response by anything Envoy sends, and a wrong guess would let a response
//!   past Gate 8.
//! - The two calls must reach the same server process, as the claim join already requires: the
//!   key is in memory.
//! - The local reply must reach `ext_proc` as it left the filter. An operator who rewrites
//!   refusal bodies with a `local_reply_config` changes the digest, and the refusal is replaced
//!   by the `503`.

use std::fmt;
use std::time::{Duration, Instant};

use tatarus_core::SpiffeId;
use tatarus_crypto::{
    HmacKey, RandomError, Secret, hmac_sha256_fields, sha256, verify_hmac_sha256_fields,
};

use crate::claims::{Holder, from_hex, to_hex};
use crate::grpc::{Code, Status};
use crate::stream::{Event, Stream};
use crate::translate;

/// The largest message an echo stream may carry. A refusal is a few hundred bytes of JSON, so
/// this is room to spare, and a peer cannot make a stream that is not an echo hold more.
pub(crate) const MESSAGE_MAX: usize = 16 * 1024;

/// The form a token starts with, so a claim and a token cannot be taken for one another.
const PREFIX: &str = "e1.";

/// Binds a tag to this use of the key.
const DOMAIN: &[u8] = b"tatarus-envoy-grpc/echo/v1";

/// The length of an HMAC-SHA-256 tag.
const TAG_BYTES: usize = 32;

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// What a token commits to, in the order the tag covers it. Each field is framed by the MAC, so
/// bytes moved from one to its neighbour change the tag.
fn covered<R>(
    holder: &Holder,
    status: u16,
    body: &[u8],
    expires: u64,
    use_fields: impl FnOnce(&[&[u8]]) -> R,
) -> R {
    let (id, instance) = holder.parts();
    let status = status.to_be_bytes();
    let digest = sha256(body);
    let expires = expires.to_be_bytes();
    use_fields(&[
        DOMAIN,
        id.as_bytes(),
        instance.as_bytes(),
        &status,
        digest.as_bytes(),
        &expires,
    ])
}

/// A token read from the first message of a stream. It has the right form and has not expired;
/// whether it covers the refusal on the stream is [`Echoes::verify`]'s to say.
pub(crate) struct Token {
    expires: u64,
    tag: [u8; TAG_BYTES],
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// Makes and checks the tokens that let this server's refusals back through `ext_proc`.
#[derive(Debug)]
pub(crate) struct Echoes {
    key: HmacKey,
    started: Instant,
    ttl_ms: u64,
}

impl Echoes {
    /// A maker of tokens that are good for `ttl`, under a key of its own.
    ///
    /// # Errors
    /// [`RandomError`] when the random source fails. A key that is not random lets anyone
    /// make a token, so there is no fallback.
    pub(crate) fn new(ttl: Duration) -> Result<Self, RandomError> {
        Ok(Self {
            key: HmacKey::from_secret(&Secret::<32>::random()?),
            started: Instant::now(),
            ttl_ms: millis(ttl),
        })
    }

    /// Milliseconds since the key was drawn. Monotonic, so a clock that is set back cannot
    /// revive a token.
    fn now(&self) -> u64 {
        millis(self.started.elapsed())
    }

    /// The token that lets a refusal with this `status` and `body` back through for `holder`.
    pub(crate) fn mint(&self, holder: &Holder, status: u16, body: &[u8]) -> String {
        self.mint_at(self.now(), holder, status, body)
    }

    /// Reads a token from a stream's metadata. `None` for anything that is not exactly the form
    /// [`Echoes::mint`] writes, and for a token that has expired.
    pub(crate) fn open(&self, text: &str) -> Option<Token> {
        self.open_at(self.now(), text)
    }

    /// Whether `token` covers a refusal with this `status` and `body` for `holder`, and is
    /// still good.
    pub(crate) fn verify(&self, token: &Token, holder: &Holder, status: u16, body: &[u8]) -> bool {
        self.verify_at(self.now(), token, holder, status, body)
    }

    fn mint_at(&self, now: u64, holder: &Holder, status: u16, body: &[u8]) -> String {
        let expires = now.saturating_add(self.ttl_ms);
        let tag = covered(holder, status, body, expires, |fields| {
            hmac_sha256_fields(&self.key, fields)
        });
        format!(
            "{PREFIX}{}.{}",
            to_hex(&expires.to_be_bytes()),
            to_hex(&tag)
        )
    }

    fn open_at(&self, now: u64, text: &str) -> Option<Token> {
        let (expires, tag) = text.strip_prefix(PREFIX)?.split_once('.')?;
        let expires = u64::from_be_bytes(from_hex::<8>(expires)?);
        let tag = from_hex::<TAG_BYTES>(tag)?;
        self.fresh(now, expires).then_some(Token { expires, tag })
    }

    fn verify_at(
        &self,
        now: u64,
        token: &Token,
        holder: &Holder,
        status: u16,
        body: &[u8],
    ) -> bool {
        self.fresh(now, token.expires)
            && covered(holder, status, body, token.expires, |fields| {
                verify_hmac_sha256_fields(&self.key, fields, &token.tag)
            })
    }

    /// Whether a token that stops being good at `expires` is good at `now`. One that outlasts
    /// the time to live could not have been made by this server, so it is not good either.
    fn fresh(&self, now: u64, expires: u64) -> bool {
        expires > now && expires <= now.saturating_add(self.ttl_ms)
    }
}

/// Why an echo stream ended without passing the refusal on. The caller is never told more than
/// that the stream was refused.
struct Refused;

/// Passes the refusal on `stream` through, or ends the stream with a refusal of its own.
///
/// The stream's first message, response headers, has been read. What follows is the exchange of
/// a refusal the server made: the headers answered, then the body answered, then Envoy ends its
/// side. Anything else is not one.
pub(crate) async fn pass_through(
    mut stream: Stream,
    echoes: &Echoes,
    holder: &Holder,
    token: &Token,
    peer: &SpiffeId,
) {
    let status = if relay(&mut stream, echoes, holder, token).await.is_ok() {
        Status::OK
    } else {
        // For the operator: a refusal that did not come back as it left, or a stream that is
        // not one. The peer is told only that it was refused.
        tracing::warn!(%peer, "a response-first stream was not the echo of a refusal this server made");
        Status::new(Code::PermissionDenied, "permission denied")
    };
    stream.finish(status).await;
}

async fn relay(
    stream: &mut Stream,
    echoes: &Echoes,
    holder: &Holder,
    token: &Token,
) -> Result<(), Refused> {
    let Ok(Some(Event::ResponseHeaders {
        headers,
        end_of_stream,
    })) = stream.next().await
    else {
        return Err(Refused);
    };
    let status: u16 = headers
        .get(":status")
        .and_then(|status| status.parse().ok())
        .ok_or(Refused)?;

    if end_of_stream {
        // A refusal with no body: the token must cover the empty one.
        if !echoes.verify(token, holder, status, &[]) {
            return Err(Refused);
        }
        stream
            .send(translate::continue_response_headers())
            .await
            .map_err(|_| Refused)?;
    } else {
        // Envoy holds the response until the body has been answered, and sends the body only
        // after the headers have been. So the headers are answered first, and the body decides:
        // a refusal that is not ours ends the stream here, and Envoy, failing closed, replaces
        // what it held.
        stream
            .send(translate::continue_response_headers())
            .await
            .map_err(|_| Refused)?;
        let Ok(Some(Event::ResponseBody {
            body,
            end_of_stream: true,
        })) = stream.next().await
        else {
            return Err(Refused);
        };
        if !echoes.verify(token, holder, status, &body) {
            return Err(Refused);
        }
        stream
            .send(translate::continue_response_body())
            .await
            .map_err(|_| Refused)?;
    }

    // Nothing more: no trailers, no second body. Envoy ends its side when it has what it needs.
    match stream.next().await {
        Ok(None) => Ok(()),
        Ok(Some(_)) | Err(_) => Err(Refused),
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{PodUid, SpiffeId};

    use super::*;

    const TTL: Duration = Duration::from_secs(10);
    const BODY: &[u8] = br#"{"reason":"route_forbidden","stage":"authorize"}"#;

    fn holder(id: &str, pod: Option<&str>) -> Holder {
        Holder::named(
            SpiffeId::parse(&format!("spiffe://corp.example/{id}")).unwrap(),
            pod.map(|pod| PodUid::parse(pod).unwrap()),
        )
    }

    fn envoy() -> Holder {
        holder("ns/edge/sa/envoy", Some("pod-a"))
    }

    fn echoes() -> Echoes {
        Echoes::new(TTL).unwrap()
    }

    /// A token as the shell would carry it, read back at the same instant.
    fn minted(echoes: &Echoes, now: u64) -> (String, Token) {
        let text = echoes.mint_at(now, &envoy(), 403, BODY);
        let token = echoes.open_at(now, &text).unwrap();
        (text, token)
    }

    #[test]
    fn a_token_covers_the_refusal_it_was_made_for() {
        let echoes = echoes();
        let (_, token) = minted(&echoes, 1_000);
        assert!(echoes.verify_at(1_000, &token, &envoy(), 403, BODY));
        // Still good a moment later, and until the time to live is out.
        assert!(echoes.verify_at(10_999, &token, &envoy(), 403, BODY));
    }

    #[test]
    fn a_token_covers_nothing_else() {
        let echoes = echoes();
        let (_, token) = minted(&echoes, 1_000);
        let covers = |holder: &Holder, status: u16, body: &[u8]| {
            echoes.verify_at(1_000, &token, holder, status, body)
        };
        assert!(covers(&envoy(), 403, BODY));
        // Another workload, another replica of the same one, one with no instance.
        assert!(!covers(
            &holder("ns/edge/sa/other", Some("pod-a")),
            403,
            BODY
        ));
        assert!(!covers(
            &holder("ns/edge/sa/envoy", Some("pod-b")),
            403,
            BODY
        ));
        assert!(!covers(&holder("ns/edge/sa/envoy", None), 403, BODY));
        // Another status.
        assert!(!covers(&envoy(), 200, BODY));
        assert!(!covers(&envoy(), 503, BODY));
        // Another body: a byte changed, one dropped, one added, none at all.
        assert!(!covers(
            &envoy(),
            403,
            br#"{"reason":"route_forbidden","stage":"authorizE"}"#
        ));
        assert!(!covers(&envoy(), 403, &BODY[1..]));
        assert!(!covers(&envoy(), 403, &[BODY, b" "].concat()));
        assert!(!covers(&envoy(), 403, b""));
    }

    #[test]
    fn the_fields_are_framed_so_bytes_cannot_move_from_one_to_the_next() {
        // `.../sa/ab` and the instance `c` spell the same characters as `.../sa/a` and the
        // instance `bc`. Without a frame round each field the two would share a tag.
        let echoes = echoes();
        let text = echoes.mint_at(1_000, &holder("ns/edge/sa/ab", Some("c")), 403, BODY);
        let token = echoes.open_at(1_000, &text).unwrap();
        assert!(echoes.verify_at(
            1_000,
            &token,
            &holder("ns/edge/sa/ab", Some("c")),
            403,
            BODY
        ));
        assert!(!echoes.verify_at(
            1_000,
            &token,
            &holder("ns/edge/sa/a", Some("bc")),
            403,
            BODY
        ));
    }

    #[test]
    fn a_token_expires_and_one_from_the_future_is_not_read() {
        let echoes = echoes();
        let (text, token) = minted(&echoes, 1_000);
        // Good for exactly the time to live.
        assert!(echoes.verify_at(10_999, &token, &envoy(), 403, BODY));
        assert!(!echoes.verify_at(11_000, &token, &envoy(), 403, BODY));
        assert!(echoes.open_at(10_999, &text).is_some());
        assert!(echoes.open_at(11_000, &text).is_none());
        assert!(echoes.open_at(u64::MAX, &text).is_none());
        // One that outlasts the time to live was not made by this server, whatever its tag.
        assert!(echoes.open_at(0, &text).is_none());
    }

    #[test]
    fn another_servers_token_is_no_good() {
        let (text, _) = minted(&echoes(), 1_000);
        let other = echoes();
        // It has the right form, so it is read, and it covers nothing.
        let token = other.open_at(1_000, &text).unwrap();
        assert!(!other.verify_at(1_000, &token, &envoy(), 403, BODY));
    }

    #[test]
    fn a_flipped_bit_anywhere_in_the_token_spoils_it() {
        let echoes = echoes();
        let (text, _) = minted(&echoes, 1_000);
        for at in PREFIX.len()..text.len() {
            if text.as_bytes().get(at) == Some(&b'.') {
                continue;
            }
            let mut bytes = text.clone().into_bytes();
            // A lowercase hexadecimal digit stays one, and changes.
            bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
            let tampered = String::from_utf8(bytes).unwrap();
            let covers = echoes
                .open_at(1_000, &tampered)
                .is_some_and(|token| echoes.verify_at(1_000, &token, &envoy(), 403, BODY));
            assert!(!covers, "{tampered}");
        }
    }

    #[test]
    fn only_the_exact_form_is_read() {
        let echoes = echoes();
        let (text, _) = minted(&echoes, 1_000);
        assert!(echoes.open_at(1_000, &text).is_some());
        let (expires, tag) = text.strip_prefix(PREFIX).unwrap().split_once('.').unwrap();
        for bad in [
            String::new(),
            // A claim is 32 hexadecimal characters, and is not a token.
            "00112233445566778899aabbccddeeff".to_owned(),
            text.replacen("e1.", "e2.", 1),
            text.replacen("e1.", "E1.", 1),
            text.replacen("e1.", "", 1),
            format!("{PREFIX}{expires}"),
            format!("{PREFIX}{expires}."),
            format!("{PREFIX}.{tag}"),
            format!("{PREFIX}{expires}.{tag}."),
            format!("{PREFIX}{expires}.{tag}.{tag}"),
            format!("{PREFIX}{}.{tag}", &expires[1..]),
            format!("{PREFIX}0{expires}.{tag}"),
            format!("{PREFIX}{expires}.{}", &tag[2..]),
            format!("{PREFIX}{expires}.{tag}00"),
            format!("{PREFIX}{}.{tag}", expires.to_uppercase()),
            format!("{PREFIX}{expires}.{}", tag.to_uppercase()),
            format!(" {text}"),
            format!("{text} "),
            format!("{text}\n"),
            format!("{PREFIX}+{}.{tag}", &expires[1..]),
        ] {
            assert!(echoes.open_at(1_000, &bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn nothing_that_is_shown_carries_the_token() {
        let echoes = echoes();
        let (text, token) = minted(&echoes, 1_000);
        for shown in [format!("{token:?}"), format!("{echoes:?}")] {
            assert!(!shown.contains(&text), "{shown}");
            assert!(!shown.contains(&text[PREFIX.len()..]), "{shown}");
        }
    }

    #[test]
    fn two_servers_do_not_share_a_key_and_one_does_not_repeat_a_token_for_another_refusal() {
        let (first, _) = minted(&echoes(), 1_000);
        let (second, _) = minted(&echoes(), 1_000);
        assert_ne!(first, second);
        let one = echoes();
        assert_ne!(
            one.mint_at(1_000, &envoy(), 403, BODY),
            one.mint_at(1_000, &envoy(), 429, BODY)
        );
    }

    #[test]
    fn a_tag_over_the_same_fields_for_another_purpose_is_not_a_token() {
        // The key is this server's alone today. The domain is what keeps a tag made over the same
        // fields for some other use of it from passing for an echo, so a token is built here the
        // way the server builds one, once with the domain and once without.
        let echoes = echoes();
        let holder = envoy();
        let (id, instance) = holder.parts();
        let (status, digest, expires) = (403_u16.to_be_bytes(), sha256(BODY), 11_000_u64);
        let fields = |domain: &'static [u8]| {
            let expires = expires.to_be_bytes();
            let tag = hmac_sha256_fields(
                &echoes.key,
                &[
                    domain,
                    id.as_bytes(),
                    instance.as_bytes(),
                    &status,
                    digest.as_bytes(),
                    &expires,
                ],
            );
            format!("{PREFIX}{}.{}", to_hex(&expires), to_hex(&tag))
        };
        let read = |text: &str| echoes.open_at(1_000, text).unwrap();
        // The control: with the domain, it is the token the server would make.
        assert!(echoes.verify_at(1_000, &read(&fields(DOMAIN)), &holder, 403, BODY));
        // Without it, or under another, it is not.
        assert!(!echoes.verify_at(1_000, &read(&fields(b"")), &holder, 403, BODY));
        assert!(!echoes.verify_at(
            1_000,
            &read(&fields(b"tatarus-envoy-grpc/echo/v2")),
            &holder,
            403,
            BODY
        ));
    }
}
