//! Waiting on the runtime from the synchronous request path.
//!
//! The request path of `tatarus_envoy` is synchronous and the services behind its ports are not.
//! A port starts the work on a runtime and blocks its own thread for a bounded time. The two
//! sides have to agree, without a race, on who is left holding the result when the wait ends
//! first: the request path has given up and the task is the only one that can still do anything
//! with what it produced.

use std::future::Future;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use tokio::runtime::Handle;

/// What the request path and the task agree on.
enum Handoff<T> {
    /// The request path is waiting for the task.
    Waiting,
    /// The request path gave up. The task finishes what the result started.
    Abandoned,
    /// The task finished and the request path has not collected the result.
    Done(T),
    /// The request path collected the result.
    Collected,
}

struct Shared<T> {
    state: Mutex<Handoff<T>>,
    woken: Condvar,
}

/// Runs `work` on `runtime` and blocks the calling thread for at most `wait` for its result.
///
/// Returns `None` when the wait ended first. The task then runs to its end and gives its result to
/// `abandoned`, which is where anything the result started is finished (an intent that became
/// durable after the request path stopped waiting is closed there) or dropped (a token is wiped
/// there). Whether the request path collects the result or has given up is decided under one
/// lock, so exactly one of the two sides ever holds it.
///
/// Call it on a thread that may block, such as one from [`tokio::task::spawn_blocking`]. Called on
/// a runtime worker thread that the task needs, the wait ends and the caller gets `None`: it fails
/// closed.
pub(crate) fn run_within<T, W, A, F>(
    runtime: &Handle,
    wait: Duration,
    work: W,
    abandoned: A,
) -> Option<T>
where
    T: Send + 'static,
    W: Future<Output = T> + Send + 'static,
    A: FnOnce(T) -> F + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let shared = Arc::new(Shared {
        state: Mutex::new(Handoff::Waiting),
        woken: Condvar::new(),
    });
    let task = Arc::clone(&shared);
    drop(runtime.spawn(async move {
        let result = work.await;
        let late = {
            let mut state = task.state.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(*state, Handoff::Abandoned) {
                Some(result)
            } else {
                *state = Handoff::Done(result);
                task.woken.notify_all();
                None
            }
        };
        if let Some(result) = late {
            abandoned(result).await;
        }
    }));

    let state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut state, _) = shared
        .woken
        .wait_timeout_while(state, wait, |state| matches!(state, Handoff::Waiting))
        .unwrap_or_else(PoisonError::into_inner);
    match std::mem::replace(&mut *state, Handoff::Collected) {
        Handoff::Done(result) => Some(result),
        Handoff::Waiting | Handoff::Abandoned | Handoff::Collected => {
            *state = Handoff::Abandoned;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn a_result_that_arrives_in_time_is_collected_and_abandoned_is_not_called() {
        let runtime = runtime();
        let (late, late_seen) = mpsc::channel::<u32>();
        let got = run_within(
            runtime.handle(),
            Duration::from_secs(5),
            async { 7_u32 },
            move |value| async move {
                late.send(value).ok();
            },
        );
        assert_eq!(got, Some(7));
        assert!(
            late_seen.recv_timeout(Duration::from_millis(200)).is_err(),
            "a collected result is not also handed to `abandoned`"
        );
    }

    #[test]
    fn a_result_that_arrives_late_goes_to_abandoned_exactly_once() {
        let runtime = runtime();
        let (late, late_seen) = mpsc::channel::<u32>();
        let got = run_within(
            runtime.handle(),
            Duration::from_millis(50),
            async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                9_u32
            },
            move |value| async move {
                late.send(value).ok();
            },
        );
        assert_eq!(got, None, "the wait ended first");
        assert_eq!(late_seen.recv_timeout(Duration::from_secs(5)), Ok(9));
        assert!(late_seen.recv_timeout(Duration::from_millis(200)).is_err());
    }

    #[test]
    fn a_wait_on_a_runtime_that_cannot_run_the_task_ends_with_nothing() {
        // The task is spawned on a current-thread runtime that nobody drives, which is what a
        // request path blocking the only runtime thread looks like.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let got = run_within(
            runtime.handle(),
            Duration::from_millis(100),
            async { 1_u32 },
            |_| async {},
        );
        assert_eq!(got, None);
    }
}
