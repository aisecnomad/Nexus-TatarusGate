//! Gates 1 and 2 for a user's request at the edge, in one fixed order.
//!
//! 1. Exactly one `Authorization` header of the `Bearer` or `DPoP` scheme,
//!    and at most one `DPoP` header, sent with the `DPoP` scheme only.
//! 2. The access token passes [`verify_access_token`].
//! 3. The presentation fits the token and the route. A token bound to a
//!    DPoP key (`cnf.jkt`) is presented with the `DPoP` scheme; a route that
//!    requires DPoP is reached with it; the `DPoP` scheme is used with a
//!    bound token only, with a proof that passes [`verify_proof`] for this
//!    method, endpoint and token, made with the key the token is bound to.
//! 4. A route that sets `maxAuthAge` gets a sign-in no older than that.
//! 5. State, only once everything else has passed, so that a request that
//!    fails a check never writes: a DPoP request records its proof (a proof
//!    seen before is refused) and holds its session to DPoP; a bearer
//!    request is refused if its session is held.
//!
//! The gate reads no clock and holds no key: the time is the caller's, and
//! the keys are configuration's.

use std::fmt;

use tatarus_core::limits::implementation::PROOF_MAX_AGE;

use crate::dpop::MAX_PROOF_AHEAD;
use tatarus_core::{KeyId, UnixMillis};

use crate::access::{VerifiedAccessToken, verify_access_token};
use crate::config::{EdgeConfig, Route};
use crate::credentials::{Presented, Scheme, presented, proof_text};
use crate::dpop::{ProofRefusal, ProofRequest, verify_proof};
use crate::refusal::{Reason, Refusal};
use crate::state::{
    DpopSessions, ProofReplayStore, ProofUse, SeenProof, SessionHoldError, SessionId,
};

/// The parts of a request the gate reads.
#[derive(Clone, Copy)]
pub struct EdgeRequest<'r> {
    /// The request's method, as received.
    pub method: &'r str,
    /// The value of every `Authorization` header, in order.
    pub authorization: &'r [&'r [u8]],
    /// The value of every `DPoP` header, in order.
    pub dpop: &'r [&'r [u8]],
}

impl fmt::Debug for EdgeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The header values carry the token and the proof: their lengths
        // only.
        let lengths = |values: &[&[u8]]| values.iter().map(|value| value.len()).collect::<Vec<_>>();
        f.debug_struct("EdgeRequest")
            .field("method", &self.method)
            .field("authorization_lens", &lengths(self.authorization))
            .field("dpop_lens", &lengths(self.dpop))
            .finish()
    }
}

/// How the admitted request proved it may use its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// As a bearer token: holding it was enough.
    Bearer,
    /// With a DPoP proof from the key the token is bound to.
    Dpop {
        /// The RFC 7638 thumbprint of the key.
        key: KeyId,
    },
}

/// A request that passed gates 1 and 2.
#[derive(Clone)]
pub struct Admitted {
    issuer: String,
    subject: String,
    client_id: String,
    token_id: String,
    session: SessionId,
    binding: Binding,
    expires_at: UnixMillis,
    auth_time: Option<UnixMillis>,
}

impl Admitted {
    /// The issuer of the access token.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The user, as the issuer names them (`sub`). Personal data: the
    /// Token Service maps it once to an opaque handle.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The client the token was issued to.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The access token's `jti`.
    #[must_use]
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// The session the request belongs to.
    #[must_use]
    pub fn session(&self) -> SessionId {
        self.session
    }

    /// How the request proved it may use its token.
    #[must_use]
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// When the access token expires: the bound a user's tree is not
    /// renewed past where the identity provider offers no other signal.
    #[must_use]
    pub fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// When the user signed in, if the token says.
    #[must_use]
    pub fn auth_time(&self) -> Option<UnixMillis> {
        self.auth_time
    }
}

impl fmt::Debug for Admitted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The subject names a person: its length only.
        f.debug_struct("Admitted")
            .field("issuer", &self.issuer)
            .field("subject_len", &self.subject.len())
            .field("client_id", &self.client_id)
            .field("binding", &self.binding)
            .field("expires_at", &self.expires_at)
            .field("auth_time", &self.auth_time)
            .finish_non_exhaustive()
    }
}

/// The edge's gates 1 and 2 for users, with the stores they need.
pub struct Gate<P, S> {
    config: EdgeConfig,
    proofs: P,
    sessions: S,
}

impl<P, S> fmt::Debug for Gate<P, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The stores are not printed: they can be large and are locked.
        f.debug_struct("Gate")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<P: ProofReplayStore, S: DpopSessions> Gate<P, S> {
    /// A gate over `config`, remembering proofs in `proofs` and DPoP
    /// sessions in `sessions`.
    #[must_use]
    pub fn new(config: EdgeConfig, proofs: P, sessions: S) -> Self {
        Self {
            config,
            proofs,
            sessions,
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &EdgeConfig {
        &self.config
    }

    /// Admits or refuses `request` on `route` at time `now`.
    ///
    /// # Errors
    /// The [`Refusal`] of the first check that fails.
    pub fn admit(
        &self,
        route: &Route,
        request: &EdgeRequest<'_>,
        now: UnixMillis,
    ) -> Result<Admitted, Refusal> {
        let refuse = |reason: Reason, scheme: Option<Scheme>| Refusal::new(reason, scheme, route);

        // 1. The headers.
        let (scheme, token) = match presented(request.authorization) {
            Presented::Nothing => return Err(refuse(Reason::NoCredentials, None)),
            Presented::Malformed => return Err(refuse(Reason::MalformedCredentials, None)),
            Presented::Token { scheme, token } => (scheme, token),
        };
        let proof = match (scheme, request.dpop) {
            (Scheme::Bearer, []) => None,
            (Scheme::Bearer, [_, ..]) => {
                return Err(refuse(Reason::ProofWithBearer, Some(scheme)));
            }
            (Scheme::Dpop, []) => return Err(refuse(Reason::ProofMissing, Some(scheme))),
            (Scheme::Dpop, [one]) => Some(*one),
            (Scheme::Dpop, [_, _, ..]) => {
                return Err(refuse(Reason::ProofsRepeated, Some(scheme)));
            }
        };

        // 2. The access token.
        let access = verify_access_token(token, &self.config, now)
            .map_err(|refusal| refuse(Reason::Token(refusal), Some(scheme)))?;

        // 3. The presentation against the token and the route.
        let binding = match (proof, access.bound_key()) {
            (None, Some(_)) => return Err(refuse(Reason::BoundTokenAsBearer, Some(scheme))),
            (None, None) if route.requires_dpop() => {
                return Err(refuse(Reason::DpopRequired, Some(scheme)));
            }
            (None, None) => None,
            (Some(_), None) => return Err(refuse(Reason::UnboundTokenWithDpop, Some(scheme))),
            (Some(proof), Some(bound)) => {
                let text = proof_text(proof)
                    .ok_or_else(|| refuse(Reason::Proof(ProofRefusal::NotCompact), Some(scheme)))?;
                let ask = ProofRequest {
                    method: request.method,
                    endpoint: route.endpoint(),
                    access_token: token,
                };
                let verified = verify_proof(text, &ask, now)
                    .map_err(|refusal| refuse(Reason::Proof(refusal), Some(scheme)))?;
                let thumbprint = verified.thumbprint();
                if thumbprint.as_str() != bound {
                    return Err(refuse(Reason::KeyMismatch, Some(scheme)));
                }
                Some((thumbprint, verified))
            }
        };

        // 4. A recent enough sign-in, where the route asks for one.
        if let Some(max_auth_age) = route.max_auth_age() {
            let recent = access
                .auth_time()
                .is_some_and(|auth_time| now.since(auth_time) <= max_auth_age);
            if !recent {
                return Err(refuse(Reason::SignInTooOld, Some(scheme)));
            }
        }

        // 5. State, last.
        let sessions = sessions_of(&access);
        let binding = match binding {
            None => {
                for session in &sessions {
                    let held = self
                        .sessions
                        .is_held(session, now)
                        .map_err(|_| refuse(Reason::StoreUnavailable, Some(scheme)))?;
                    if held {
                        return Err(refuse(Reason::SessionHeldToDpop, Some(scheme)));
                    }
                }
                Binding::Bearer
            }
            Some((thumbprint, verified)) => {
                let seen = SeenProof {
                    key: &thumbprint,
                    jti: verified.jti(),
                    principal: Some((access.issuer().issuer(), access.subject())),
                    accepted_from: verified.issued_at().minus(MAX_PROOF_AHEAD),
                    until: verified.issued_at().plus(PROOF_MAX_AGE),
                };
                let map_proof = |outcome: Result<ProofUse, _>| match outcome {
                    Ok(ProofUse::First) => Ok(()),
                    Ok(ProofUse::Replayed) => Err(refuse(Reason::ProofReplayed, Some(scheme))),
                    Ok(ProofUse::PredatesMemory) => {
                        Err(refuse(Reason::ProofPredatesMemory, Some(scheme)))
                    }
                    Ok(ProofUse::OverQuota) => {
                        Err(refuse(Reason::ProofQuotaExceeded, Some(scheme)))
                    }
                    Err(_) => Err(refuse(Reason::StoreUnavailable, Some(scheme))),
                };
                let map_hold = |err: SessionHoldError| match err {
                    SessionHoldError::OverQuota => {
                        refuse(Reason::SessionQuotaExceeded, Some(scheme))
                    }
                    SessionHoldError::Unavailable => refuse(Reason::StoreUnavailable, Some(scheme)),
                };
                map_proof(self.proofs.check_proof(&seen, now))?;
                self.sessions
                    .validate_sessions_hold(&thumbprint, &sessions, now)
                    .map_err(map_hold)?;
                map_proof(self.proofs.use_proof(&seen, now))?;
                let until = now.plus(self.config.session_hold());
                if let Err(err) = self
                    .sessions
                    .hold_sessions(&thumbprint, &sessions, until, now)
                {
                    self.proofs.release_proof(&seen, now);
                    return Err(map_hold(err));
                }
                Binding::Dpop { key: thumbprint }
            }
        };

        Ok(Admitted {
            issuer: access.issuer().issuer().to_owned(),
            subject: access.subject().to_owned(),
            client_id: access.client_id().to_owned(),
            token_id: access.jti().to_owned(),
            session: sessions[0],
            binding,
            expires_at: access.expires_at(),
            auth_time: access.auth_time(),
        })
    }
}

/// The sessions a token belongs to, first the one it is reported under:
/// the identity provider's session if the token names one, and always its
/// subject and client. Both are held and both are checked, so that a token
/// of the same user and client that names its session differently, or not
/// at all, cannot step around a hold.
fn sessions_of(access: &VerifiedAccessToken<'_>) -> [SessionId; 2] {
    let issuer = access.issuer().issuer();
    let by_subject = SessionId::of_subject(issuer, access.subject(), access.client_id());
    match access.session_id() {
        Some(sid) => [SessionId::of_sid(issuer, sid), by_subject],
        None => [by_subject, by_subject],
    }
}
