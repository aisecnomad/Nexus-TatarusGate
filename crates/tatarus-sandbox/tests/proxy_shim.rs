//! The `proxy_shim` call binding: one call at a time, the handle on that
//! call's outbound connections only, and no connection shared between calls
//! (`SBX-067` to `SBX-069`, `SBX-076`, `SBX-077`, and `SBX-040` at the shim).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{T0, op, pod};
use proptest::prelude::*;
use tatarus_core::{SpiffeId, UnixMillis};
use tatarus_sandbox::handle::{CallHandle, MAX_HANDLE_LIFETIME};
use tatarus_sandbox::shim::{
    CALL_HANDLE_HEADER, EndCause, OutboundConnection, PROXY_AUTH_SCHEME, ProxyShim, ShimError,
    ShimLimits, is_shim_only_header,
};

fn gateway() -> SpiffeId {
    SpiffeId::parse("spiffe://prod.example/ns/tatarus/sa/gateway").unwrap()
}

fn shim() -> ProxyShim {
    ProxyShim::new(gateway(), ShimLimits::DEFAULT)
}

fn handle(n: u32) -> CallHandle {
    CallHandle::from_received(format!("header{n}.payload{n}.signature{n}")).unwrap()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn begin(shim: &mut ProxyShim, n: u32, now: UnixMillis) -> Result<(), ShimError> {
    shim.begin_call(&gateway(), op(n), handle(n), now.plus(secs(30)), now)
}

#[test]
fn only_the_gateway_can_open_a_call() {
    let mut shim = shim();
    for peer in [
        pod("server-a"),
        SpiffeId::parse("spiffe://prod.example/ns/tatarus/sa/gateway-2").unwrap(),
        SpiffeId::parse("spiffe://other.example/ns/tatarus/sa/gateway").unwrap(),
    ] {
        assert_eq!(
            shim.begin_call(&peer, op(1), handle(1), T0.plus(secs(30)), T0),
            Err(ShimError::NotGateway)
        );
    }
    assert!(!shim.is_busy());
    assert_eq!(begin(&mut shim, 1, T0), Ok(()));
    assert!(shim.is_busy());
}

#[test]
fn a_second_call_is_refused_while_one_is_open_and_the_first_is_untouched() {
    let mut shim = shim();
    begin(&mut shim, 1, T0).unwrap();
    let (connection, authorization) = shim.open_outbound(T0).unwrap();
    assert_eq!(begin(&mut shim, 2, T0), Err(ShimError::Busy));
    // The open call still presents its own handle, not the refused one's.
    let (_, again) = shim.open_outbound(T0).unwrap();
    assert_eq!(again, authorization);
    assert_eq!(shim.check_outbound(connection, T0), Ok(()));
    assert_eq!(
        authorization.expose(),
        format!("{PROXY_AUTH_SCHEME} {}", handle(1).expose())
    );
}

#[test]
fn outside_a_call_the_server_has_no_way_out() {
    let mut shim = shim();
    assert_eq!(shim.open_outbound(T0).unwrap_err(), ShimError::NoOpenCall);
    begin(&mut shim, 1, T0).unwrap();
    let (connection, _) = shim.open_outbound(T0).unwrap();
    let flush = shim.end_call(&op(1)).unwrap();
    assert_eq!(flush.cause, EndCause::Completed);
    assert_eq!(flush.close, vec![connection]);
    assert_eq!(shim.open_outbound(T0).unwrap_err(), ShimError::NoOpenCall);
    assert_eq!(
        shim.check_outbound(connection, T0),
        Err(ShimError::NoOpenCall)
    );
}

#[test]
fn ending_a_call_lists_every_connection_it_opened() {
    let mut shim = shim();
    begin(&mut shim, 1, T0).unwrap();
    let opened: Vec<OutboundConnection> =
        (0..5).map(|_| shim.open_outbound(T0).unwrap().0).collect();
    // One was closed by the adapter already; it is not listed again.
    shim.outbound_closed(opened[2]);
    assert_eq!(
        shim.check_outbound(opened[2], T0),
        Err(ShimError::StaleConnection)
    );
    let flush = shim.end_call(&op(1)).unwrap();
    assert_eq!(flush.op, op(1));
    let expected: BTreeSet<_> = [opened[0], opened[1], opened[3], opened[4]].into();
    assert_eq!(
        flush.close.iter().copied().collect::<BTreeSet<_>>(),
        expected
    );
    assert_eq!(flush.close.len(), 4);
}

#[test]
fn a_connection_from_one_users_call_cannot_carry_the_next_users_request() {
    // The adapter failed to close a pooled connection. The stamp on the
    // connection is the backstop.
    let mut shim = shim();
    begin(&mut shim, 1, T0).unwrap();
    let (old, old_authorization) = shim.open_outbound(T0).unwrap();
    let _unclosed = shim.end_call(&op(1)).unwrap();

    begin(&mut shim, 2, T0.plus(secs(1))).unwrap();
    assert_eq!(
        shim.check_outbound(old, T0.plus(secs(1))),
        Err(ShimError::StaleConnection)
    );
    let (new, new_authorization) = shim.open_outbound(T0.plus(secs(1))).unwrap();
    assert_ne!(new, old);
    assert_ne!(new_authorization, old_authorization);
    assert_eq!(
        new_authorization.expose(),
        format!("{PROXY_AUTH_SCHEME} {}", handle(2).expose())
    );
    assert_eq!(shim.check_outbound(new, T0.plus(secs(1))), Ok(()));
    // The second call's flush does not list the first call's connection.
    assert_eq!(shim.end_call(&op(2)).unwrap().close, vec![new]);
}

#[test]
fn the_deadline_ends_the_call() {
    let mut shim = shim();
    begin(&mut shim, 1, T0).unwrap();
    let (connection, _) = shim.open_outbound(T0).unwrap();
    let deadline = T0.plus(secs(30));
    let before = UnixMillis(deadline.as_millis() - 1);
    assert_eq!(shim.check_outbound(connection, before), Ok(()));
    assert!(shim.expire(before).is_none());
    assert_eq!(
        shim.check_outbound(connection, deadline),
        Err(ShimError::DeadlinePassed)
    );
    assert_eq!(
        shim.open_outbound(deadline).unwrap_err(),
        ShimError::DeadlinePassed
    );
    let flush = shim.expire(deadline).unwrap();
    assert_eq!(flush.cause, EndCause::DeadlinePassed);
    assert_eq!(flush.close, vec![connection]);
    assert!(shim.expire(deadline).is_none());
    // The pod is free for the next call.
    assert_eq!(begin(&mut shim, 2, deadline), Ok(()));
}

#[test]
fn a_deadline_that_has_passed_or_is_too_far_away_is_refused() {
    let mut shim = shim();
    for deadline in [
        T0,
        UnixMillis(T0.as_millis() - 1),
        T0.plus(MAX_HANDLE_LIFETIME).plus(Duration::from_millis(1)),
        UnixMillis(i64::MAX),
    ] {
        assert_eq!(
            shim.begin_call(&gateway(), op(1), handle(1), deadline, T0),
            Err(ShimError::Deadline)
        );
    }
    assert!(!shim.is_busy());
    assert_eq!(
        shim.begin_call(
            &gateway(),
            op(1),
            handle(1),
            T0.plus(MAX_HANDLE_LIFETIME),
            T0
        ),
        Ok(())
    );
}

#[test]
fn a_kill_ends_the_open_call_and_the_shim_takes_no_more() {
    let mut shim = shim();
    begin(&mut shim, 1, T0).unwrap();
    let (connection, _) = shim.open_outbound(T0).unwrap();
    let flush = shim.kill().unwrap();
    assert_eq!(
        (flush.cause, flush.close.as_slice()),
        (EndCause::Killed, &[connection][..])
    );
    assert_eq!(
        shim.check_outbound(connection, T0),
        Err(ShimError::NoOpenCall)
    );
    assert_eq!(shim.open_outbound(T0).unwrap_err(), ShimError::NoOpenCall);
    assert_eq!(begin(&mut shim, 2, T0), Err(ShimError::Terminated));
    assert_eq!(shim.end_call(&op(1)).unwrap_err(), ShimError::NoOpenCall);
    assert!(shim.kill().is_none());

    // A kill while idle terminates too.
    let mut idle = self::shim();
    assert!(idle.kill().is_none());
    assert_eq!(begin(&mut idle, 1, T0), Err(ShimError::Terminated));
}

#[test]
fn ending_a_call_that_is_not_the_open_one_changes_nothing() {
    let mut shim = shim();
    assert_eq!(shim.end_call(&op(1)).unwrap_err(), ShimError::NoOpenCall);
    begin(&mut shim, 1, T0).unwrap();
    let (connection, _) = shim.open_outbound(T0).unwrap();
    assert_eq!(shim.end_call(&op(2)).unwrap_err(), ShimError::WrongCall);
    assert!(shim.is_busy());
    assert_eq!(shim.check_outbound(connection, T0), Ok(()));
}

#[test]
fn a_call_has_a_bounded_number_of_outbound_connections() {
    let mut shim = ProxyShim::new(
        gateway(),
        ShimLimits {
            max_outbound_connections: 2,
        },
    );
    begin(&mut shim, 1, T0).unwrap();
    let (first, _) = shim.open_outbound(T0).unwrap();
    shim.open_outbound(T0).unwrap();
    assert_eq!(
        shim.open_outbound(T0).unwrap_err(),
        ShimError::TooManyConnections
    );
    shim.outbound_closed(first);
    assert!(shim.open_outbound(T0).is_ok());
}

#[test]
fn the_handle_and_the_inbound_tokens_are_withheld_from_the_server() {
    for name in [
        CALL_HANDLE_HEADER,
        "Tatarus-Call-Handle",
        "Authorization",
        "authorization",
        "PROXY-AUTHORIZATION",
    ] {
        assert!(is_shim_only_header(name), "{name}");
    }
    for name in [
        "content-type",
        "mcp-session-id",
        "x-authorization",
        "authorization2",
    ] {
        assert!(!is_shim_only_header(name), "{name}");
    }
}

#[test]
fn nothing_prints_the_handle() {
    let mut shim = shim();
    begin(&mut shim, 1, T0).unwrap();
    let (_, authorization) = shim.open_outbound(T0).unwrap();
    let secret = handle(1);
    for printed in [format!("{shim:?}"), format!("{authorization:?}")] {
        assert!(!printed.contains(secret.expose()), "{printed}");
        assert!(!printed.contains("signature1"), "{printed}");
    }
}

#[derive(Debug, Clone)]
enum Step {
    Begin,
    Open,
    CloseOne(usize),
    End,
    Advance(u64),
    Expire,
    Kill,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => Just(Step::Begin),
        5 => Just(Step::Open),
        1 => (0usize..8).prop_map(Step::CloseOne),
        2 => Just(Step::End),
        2 => (1u64..25).prop_map(Step::Advance),
        1 => Just(Step::Expire),
        1 => Just(Step::Kill),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Against a model that tracks which call each connection was opened in:
    /// after every step, the connections the shim lets carry bytes are
    /// exactly those opened in the call that is open now, not closed since,
    /// before its deadline. Calls never overlap, and a flush lists exactly
    /// the open call's live connections.
    #[test]
    fn a_connection_carries_bytes_only_inside_the_call_that_opened_it(
        steps in prop::collection::vec(step(), 1..80),
    ) {
        let mut shim = shim();
        let mut now = T0;
        let mut next_call = 0u32;
        // The model.
        let mut open: Option<(u32, UnixMillis)> = None;
        let mut killed = false;
        let mut live: BTreeSet<OutboundConnection> = BTreeSet::new();
        let mut every: Vec<OutboundConnection> = Vec::new();

        for step in steps {
            match step {
                Step::Begin => {
                    next_call += 1;
                    let result = begin(&mut shim, next_call, now);
                    let expected = if killed {
                        Err(ShimError::Terminated)
                    } else if open.is_some() {
                        Err(ShimError::Busy)
                    } else {
                        Ok(())
                    };
                    prop_assert_eq!(result, expected);
                    if result.is_ok() {
                        open = Some((next_call, now.plus(secs(30))));
                    }
                }
                Step::Open => {
                    let result = shim.open_outbound(now);
                    match open {
                        Some((call, deadline)) if now < deadline => {
                            let (connection, authorization) = result.unwrap();
                            prop_assert_eq!(
                                authorization.expose(),
                                format!("{PROXY_AUTH_SCHEME} {}", handle(call).expose())
                            );
                            prop_assert!(!every.contains(&connection), "a connection id was reused");
                            live.insert(connection);
                            every.push(connection);
                        }
                        Some(_) => prop_assert_eq!(result.unwrap_err(), ShimError::DeadlinePassed),
                        None => prop_assert_eq!(result.unwrap_err(), ShimError::NoOpenCall),
                    }
                }
                Step::CloseOne(index) => {
                    if let Some(&connection) = every.get(index) {
                        shim.outbound_closed(connection);
                        live.remove(&connection);
                    }
                }
                Step::End => {
                    let result = shim.end_call(&op(open.map_or(0, |(call, _)| call)));
                    match open.take() {
                        Some(_) => {
                            let flush = result.unwrap();
                            prop_assert_eq!(flush.close.into_iter().collect::<BTreeSet<_>>(), live.clone());
                            live.clear();
                        }
                        None => prop_assert_eq!(result.unwrap_err(), ShimError::NoOpenCall),
                    }
                }
                Step::Advance(seconds) => now = now.plus(secs(seconds)),
                Step::Expire => {
                    let flush = shim.expire(now);
                    if open.is_some_and(|(_, deadline)| now >= deadline) {
                        let flush = flush.unwrap();
                        prop_assert_eq!(flush.cause, EndCause::DeadlinePassed);
                        prop_assert_eq!(flush.close.into_iter().collect::<BTreeSet<_>>(), live.clone());
                        live.clear();
                        open = None;
                    } else {
                        prop_assert!(flush.is_none());
                    }
                }
                Step::Kill => {
                    let flush = shim.kill();
                    prop_assert_eq!(flush.is_some(), open.is_some());
                    if let Some(flush) = flush {
                        prop_assert_eq!(flush.close.into_iter().collect::<BTreeSet<_>>(), live.clone());
                    }
                    live.clear();
                    open = None;
                    killed = true;
                }
            }
            prop_assert_eq!(shim.is_busy(), open.is_some());
            let in_time = open.is_some_and(|(_, deadline)| now < deadline);
            for &connection in &every {
                let allowed = shim.check_outbound(connection, now).is_ok();
                prop_assert_eq!(allowed, in_time && live.contains(&connection));
            }
        }
    }
}
