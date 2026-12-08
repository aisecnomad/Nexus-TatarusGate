//! What the session rules need from outside: an introspection call and a
//! revocation write.

use std::fmt;
use std::sync::Arc;

use tatarus_core::{Namespace, Txn, UserHandle};
use tatarus_idp_events::{IssuerName, Unavailable};

use crate::introspection::IntrospectionReply;
use crate::session::SessionKey;

/// The introspection call did not produce a reply: no connection, a timeout,
/// or the transport refused the reply (too long, more than one
/// `Content-Type`). The check counts as unanswered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the identity provider did not answer the introspection request")]
pub struct NoAnswer;

/// Calls an identity provider's introspection endpoint for a session.
///
/// The implementation holds what the rules never see: the session's token,
/// the endpoint, the TLS configuration, and the key that signs the client
/// assertion. It builds the body with
/// [`request_body`](crate::introspection::request_body) and
/// [`client_assertion`](crate::assertion::client_assertion), sends it, gives
/// up after the policy's check timeout, and returns what came back.
pub trait Introspector: Send + Sync {
    /// The provider's reply about the session's token.
    ///
    /// # Errors
    /// [`NoAnswer`] when there is no reply to judge.
    fn introspect(&self, session: &SessionKey) -> Result<IntrospectionReply, NoAnswer>;

    /// The provider's reply about the session's edge token at `generation`.
    ///
    /// # Errors
    /// [`NoAnswer`] when there is no reply to judge.
    fn introspect_generation(
        &self,
        session: &SessionKey,
        _generation: u64,
    ) -> Result<IntrospectionReply, NoAnswer> {
        self.introspect(session)
    }
}

/// The trees of a session the identity provider ended, to be written to the
/// revocation list as transaction entries.
///
/// Transaction entries, not a user entry: an `inactive` answer follows a
/// logout or a token's ordinary expiry as well as a revocation, and a user
/// entry would refuse the person's later sessions until two people lift it.
/// A pushed event is where the specification writes the user.
#[derive(Clone, PartialEq, Eq)]
pub struct TreeEnding {
    /// The tenant the trees run in.
    pub tenant: Namespace,
    /// Whose trees they are.
    pub user: UserHandle,
    /// The identity provider that ended the session, by configured name.
    pub issuer: IssuerName,
    /// The trees.
    pub trees: Vec<Txn>,
}

impl TreeEnding {
    /// The reason code written into each entry.
    pub const REASON_CODE: &'static str = "idp_session_inactive";
}

impl fmt::Debug for TreeEnding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeEnding")
            .field("tenant", &self.tenant.as_str())
            .field("user", &self.user.as_str())
            .field("issuer", &self.issuer.as_str())
            .field("trees", &self.trees.len())
            .finish()
    }
}

/// Writes the end of trees to the revocation list.
pub trait TreeRevocationSink: Send + Sync {
    /// Writes one transaction entry per tree and returns once all are
    /// durable. Writing a tree that already has an entry must succeed and
    /// change nothing.
    ///
    /// # Errors
    /// [`Unavailable`] when not every entry is durable.
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), Unavailable>;
}

impl<T: Introspector + ?Sized> Introspector for &T {
    fn introspect(&self, session: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
        (**self).introspect(session)
    }

    fn introspect_generation(
        &self,
        session: &SessionKey,
        generation: u64,
    ) -> Result<IntrospectionReply, NoAnswer> {
        (**self).introspect_generation(session, generation)
    }
}

impl<T: Introspector + ?Sized> Introspector for Arc<T> {
    fn introspect(&self, session: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
        (**self).introspect(session)
    }

    fn introspect_generation(
        &self,
        session: &SessionKey,
        generation: u64,
    ) -> Result<IntrospectionReply, NoAnswer> {
        (**self).introspect_generation(session, generation)
    }
}

impl<T: TreeRevocationSink + ?Sized> TreeRevocationSink for &T {
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), Unavailable> {
        (**self).end_trees(ending)
    }
}

impl<T: TreeRevocationSink + ?Sized> TreeRevocationSink for Arc<T> {
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), Unavailable> {
        (**self).end_trees(ending)
    }
}
