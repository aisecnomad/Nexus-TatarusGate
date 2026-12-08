//! One check of one session, from the call to the revocation write.

use tatarus_core::UnixMillis;

use crate::introspection::{Answer, CheckFailure, judge};
use crate::ports::{Introspector, TreeEnding, TreeRevocationSink};
use crate::session::{Effect, Session};

/// What one check did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckReport {
    /// What the provider's reply showed.
    pub answer: Answer,
    /// How many trees the check ended, when the provider ended the session.
    pub trees_ended: usize,
    /// Whether ended trees are still waiting to be written to the list
    /// because the list could not take them. [`retry_ending`] tries again;
    /// the session refuses renewal meanwhile.
    pub ending_pending: bool,
}

/// Checks `session` once at `now`: calls the provider, judges the reply,
/// records the answer, and if the provider ended the session, writes the end
/// of its live trees.
pub fn check_session<I, S>(
    session: &mut Session,
    introspector: &I,
    sink: &S,
    now: UnixMillis,
) -> CheckReport
where
    I: Introspector + ?Sized,
    S: TreeRevocationSink + ?Sized,
{
    let generation = session.token_generation();
    let answer = match introspector.introspect_generation(&session.identity().key, generation) {
        Ok(reply) => judge(&reply, &session.identity().expect, now),
        Err(_) => Answer::Failed(CheckFailure::NoAnswer),
    };
    let trees_ended = match session.record_for_generation(generation, answer, now) {
        Effect::None => 0,
        Effect::EndTrees(trees) => trees.len(),
    };
    let ending_pending = retry_ending(session, sink);
    CheckReport {
        answer,
        trees_ended,
        ending_pending,
    }
}

/// Writes the end of the trees an ended session still owes the list. Returns
/// whether some remain unwritten.
pub fn retry_ending<S: TreeRevocationSink + ?Sized>(session: &mut Session, sink: &S) -> bool {
    if session.trees_to_end().is_empty() {
        return false;
    }
    let identity = session.identity();
    let ending = TreeEnding {
        tenant: identity.tenant.clone(),
        user: identity.user.clone(),
        issuer: identity.issuer.clone(),
        trees: session.trees_to_end().to_vec(),
    };
    if sink.end_trees(&ending).is_ok() {
        session.trees_ended();
        false
    } else {
        true
    }
}
