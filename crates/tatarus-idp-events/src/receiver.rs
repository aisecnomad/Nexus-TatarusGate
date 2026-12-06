//! The receiver: from a token to a durable revocation, or a refusal.

use tatarus_core::{Namespace, Sha256Digest, UnixMillis, UserHandle};

use crate::config::{Cause, IssuerName, ReceiverConfig};
use crate::ports::{RevocationSink, SubjectResolver, UserRevocation};
use crate::rejection::Rejection;
use crate::replay::{ReplayKey, ReplayStore, ReplayStoreError, Seen};
use crate::token::verify;

/// Which dependency could not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dependency {
    /// The replay store.
    ReplayStore,
    /// The Token Service's subject mapping.
    SubjectResolver,
    /// The revocation list.
    RevocationList,
}

/// What became of one delivered token. Each variant fixes the HTTP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The user's entry is durable on the list, now or from an earlier
    /// delivery of the same token. Answered `202 Accepted`.
    Accepted(Accepted),
    /// The token was refused and nothing was written. Answered `400` with
    /// the RFC 8935 error object.
    Rejected(Rejection),
    /// A dependency could not answer. Nothing was acknowledged; the
    /// transmitter retries. Answered `503 Service Unavailable`.
    Unavailable(Dependency),
}

/// An accepted event, for the receipt and the log. It carries the opaque
/// handle and never the identity provider's subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The issuer, by its configured name.
    pub issuer: IssuerName,
    /// The tenant whose list holds the entry.
    pub tenant: Namespace,
    /// What the identity provider reported.
    pub cause: Cause,
    /// The user's handle, or `None` for a repeat delivery, which is answered
    /// from the replay store without asking the Token Service again.
    pub user: Option<UserHandle>,
    /// Whether this delivery repeated one already accepted. A repeat writes
    /// nothing: if the entry has been lifted since, it stays lifted.
    pub repeat: bool,
    /// Whether the replay store remembered the token. `false` when it was
    /// full or unavailable after the entry was written; see
    /// [`crate::replay`].
    pub replay_recorded: bool,
    /// The digest of the token's signed bytes.
    pub signed_digest: Sha256Digest,
}

/// The identity-provider event receiver.
///
/// It reads no clock: each call is given the time. It holds no key: the
/// issuers' public keys come pinned in its configuration, the subject
/// mapping is the Token Service's, and the list's keys are the Revocation
/// service's.
#[derive(Debug)]
pub struct Receiver<R, S, P> {
    config: ReceiverConfig,
    resolver: R,
    sink: S,
    replay: P,
}

impl<R: SubjectResolver, S: RevocationSink, P: ReplayStore> Receiver<R, S, P> {
    /// Builds a receiver over checked configuration and its three
    /// dependencies.
    pub fn new(config: ReceiverConfig, resolver: R, sink: S, replay: P) -> Self {
        Self {
            config,
            resolver,
            sink,
            replay,
        }
    }

    /// The configuration the receiver enforces.
    pub fn config(&self) -> &ReceiverConfig {
        &self.config
    }

    /// Handles one delivered token at time `now`.
    ///
    /// The steps, in order: check the token (any failure is
    /// [`Delivery::Rejected`] and nothing else happens); consult the replay
    /// store (a repeat is accepted at once, a reused `jti` is refused); map
    /// the person to their handle; write the entry and wait until it is
    /// durable; only then remember the token. A dependency that fails before
    /// the entry is durable makes the answer [`Delivery::Unavailable`], and
    /// nothing has been remembered, so the retry is processed in full.
    pub fn receive(&self, body: &[u8], now: UnixMillis) -> Delivery {
        let event = match verify(body, &self.config, now) {
            Ok(event) => event,
            Err(rejection) => return Delivery::Rejected(rejection),
        };
        let issuer = event.issuer();
        let key = ReplayKey::new(issuer.issuer(), event.jti());
        let signed_digest = event.signed_digest();
        let accepted = |user: Option<UserHandle>, repeat: bool, replay_recorded: bool| {
            Delivery::Accepted(Accepted {
                issuer: issuer.name().clone(),
                tenant: issuer.tenant().clone(),
                cause: event.cause(),
                user,
                repeat,
                replay_recorded,
                signed_digest,
            })
        };

        match self.replay.seen(&key, &signed_digest, now) {
            Ok(Seen::New) => {}
            Ok(Seen::Same) => return accepted(None, true, true),
            Ok(Seen::Different) => return Delivery::Rejected(Rejection::ReplayConflict),
            Err(ReplayStoreError::Full | ReplayStoreError::Unavailable) => {
                return Delivery::Unavailable(Dependency::ReplayStore);
            }
        }

        let Ok(user) = self.resolver.resolve(issuer.tenant(), event.subject()) else {
            return Delivery::Unavailable(Dependency::SubjectResolver);
        };
        let revocation = UserRevocation {
            tenant: issuer.tenant().clone(),
            user: user.clone(),
            cause: event.cause(),
            issuer: issuer.name().clone(),
        };
        if self.sink.revoke_user(&revocation).is_err() {
            return Delivery::Unavailable(Dependency::RevocationList);
        }

        // The entry is durable. Remember the token until its `iat` leaves the
        // window, after which the age check refuses it anyway.
        let until = event
            .issued_at()
            .plus(issuer.max_age())
            .plus(self.config.future_skew());
        let recorded = self.replay.remember(key, signed_digest, until, now).is_ok();
        accepted(Some(user), false, recorded)
    }
}
