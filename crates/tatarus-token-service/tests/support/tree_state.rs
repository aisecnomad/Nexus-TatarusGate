//! Test doubles for what the Token Service reads from outside itself: a tree-state lookup that
//! answers what a test tells it to, and a monotonic clock a test moves by hand.
//!
//! A test binary may include this file alone (`#[path]`), so it names nothing of its parent.
//! Not every test binary uses every helper.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tatarus_core::{BackendName, TaintFlags, TaintView, Txn};
use tatarus_token_service::{
    TokenService, TreeState, TreeStateLookup, TreeStateQuery, TreeStateUnavailable,
};

/// A tree whose record was read and found clean, toward a callee that is neither destructive
/// nor an external sink: what every test's service is told unless the test says otherwise.
pub(crate) fn clean_tree() -> TreeState {
    TreeState {
        taint: TaintView::Known(TaintFlags::CLEAN),
        revoked: false,
        destructive: BTreeSet::new(),
        external_sink: false,
    }
}

/// A lookup that answers what it was last told, and remembers what it was asked.
pub(crate) struct ScriptedTreeState {
    answer: Mutex<Result<TreeState, TreeStateUnavailable>>,
    asked: Mutex<Vec<(Txn, BackendName)>>,
}

impl ScriptedTreeState {
    /// A lookup that finds every tree clean.
    pub(crate) fn clean() -> Arc<Self> {
        Self::answering(Ok(clean_tree()))
    }

    /// A lookup that gives `answer` to every query until told otherwise.
    pub(crate) fn answering(answer: Result<TreeState, TreeStateUnavailable>) -> Arc<Self> {
        Arc::new(Self {
            answer: Mutex::new(answer),
            asked: Mutex::new(Vec::new()),
        })
    }

    /// Changes what every query from now on is answered with.
    pub(crate) fn set(&self, answer: Result<TreeState, TreeStateUnavailable>) {
        *self.answer.lock().unwrap() = answer;
    }

    /// The tree and callee of every query so far, in order.
    pub(crate) fn asked(&self) -> Vec<(Txn, BackendName)> {
        self.asked.lock().unwrap().clone()
    }
}

impl TreeStateLookup for ScriptedTreeState {
    fn read(&self, query: &TreeStateQuery<'_>) -> Result<TreeState, TreeStateUnavailable> {
        self.asked
            .lock()
            .unwrap()
            .push((query.txn.clone(), query.callee.clone()));
        self.answer.lock().unwrap().clone()
    }
}

/// A monotonic clock that moves only when told to, for the service's rate limits.
#[derive(Debug)]
pub(crate) struct ManualMonotonic(Mutex<Instant>);

impl ManualMonotonic {
    /// Makes `svc` count its rate limits by a clock this test moves, and returns the clock.
    pub(crate) fn drive(svc: &mut TokenService) -> Arc<Self> {
        let clock = Arc::new(Self(Mutex::new(Instant::now())));
        let read = Arc::clone(&clock);
        svc.set_monotonic_clock(move || read.now());
        clock
    }

    pub(crate) fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }

    /// Moves the clock forward.
    pub(crate) fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap();
        *now = now.checked_add(by).unwrap();
    }
}
