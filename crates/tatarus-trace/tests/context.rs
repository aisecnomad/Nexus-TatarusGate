//! Gate 1's handling of the trace headers of an inbound request
//! (`LIFE-016`, `OBS-115`), and what is sent on (`PRIN-120`).

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use tatarus_trace::{Hop, Origin, SpanContext, SpanId, TraceParent, TraceState};

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const CALLER: &str = "00f067aa0ba902b7";
const GOOD: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

fn accept(traceparent: &[&str], tracestate: &[&str]) -> (SpanContext, Origin) {
    let traceparent: Vec<&[u8]> = traceparent.iter().map(|value| value.as_bytes()).collect();
    let tracestate: Vec<&[u8]> = tracestate.iter().map(|value| value.as_bytes()).collect();
    SpanContext::accept(&traceparent, &tracestate).unwrap()
}

#[test]
fn a_well_formed_context_is_continued_and_the_gateway_is_the_parent_of_the_next_hop() {
    let (context, origin) = accept(&[GOOD], &["vendor=opaque,t61rcwkgmzr@dd=00f067aa0ba902b7"]);
    assert_eq!(origin, Origin::Continued);
    assert_eq!(context.trace_id().as_str(), TRACE);
    // The gateway's span is new, and the caller's span is its parent.
    assert_eq!(context.parent(), Some(SpanId::parse(CALLER).unwrap()));
    assert_ne!(context.span_id().to_hex(), CALLER);

    // The next hop is told the same trace, with the gateway's span as the
    // parent, and gets the caller's tracestate as it was.
    let outbound = context.outbound(Hop::Internal);
    assert_eq!(
        outbound.traceparent,
        format!("00-{TRACE}-{}-01", context.span_id())
    );
    assert_eq!(
        outbound.tracestate.as_deref(),
        Some("vendor=opaque,t61rcwkgmzr@dd=00f067aa0ba902b7")
    );
    let read_back = TraceParent::parse(outbound.traceparent.as_bytes()).unwrap();
    assert_eq!(read_back.trace_id().as_str(), TRACE);
    assert_eq!(read_back.parent_id(), context.span_id());

    // A span inside the gateway's is in the same trace, under it.
    let child = context.child().unwrap();
    assert_eq!(child.trace_id(), context.trace_id());
    assert_eq!(child.parent(), Some(context.span_id()));
    assert_ne!(child.span_id(), context.span_id());
}

/// Values that are not a version 00 traceparent.
const NOT_A_TRACEPARENT: &[&str] = &[
    "",
    " ",
    "00",
    "garbage",
    // Another version, and the version that is never valid.
    "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    // A later version with a field this version does not know.
    "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-what",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-what",
    // Upper case.
    "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01",
    // An ID of all zeros.
    "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
    // Too short, too long, and not hexadecimal.
    "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e47366-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g",
    "00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902bg-01",
    // The right length with the fields in the wrong places.
    "00-4bf92f3577b34da6a3ce929d0e0e47-3600f067aa0ba902b7-01",
    "00_4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7_01",
    "0-04bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    // White space, a control character, and a second value in one line.
    " 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 ",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01,00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    // Digits that are not ASCII, and a sign a number parser would take.
    "00-４bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-+0f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-+1",
];

#[test]
fn a_traceparent_that_is_not_version_00_exactly_starts_a_new_trace_and_none_of_it_is_kept() {
    for value in NOT_A_TRACEPARENT {
        assert!(TraceParent::parse(value.as_bytes()).is_err(), "{value:?}");

        // With a tracestate that would be accepted beside a good one.
        let (context, origin) = accept(&[value], &["vendor=opaque"]);
        assert_eq!(origin, Origin::StartedInvalid, "{value:?}");
        assert_ne!(context.trace_id().as_str(), TRACE, "{value:?}");
        assert_eq!(context.parent(), None, "{value:?}");

        // Nothing of what was sent goes on: not the IDs, and not the
        // tracestate that came with them.
        for hop in [Hop::Internal, Hop::External] {
            let outbound = context.outbound(hop);
            assert!(!outbound.traceparent.contains(TRACE), "{value:?}");
            assert!(!outbound.traceparent.contains(CALLER), "{value:?}");
            assert!(
                !outbound
                    .traceparent
                    .to_ascii_lowercase()
                    .contains(&TRACE[..16]),
                "{value:?}"
            );
            assert_eq!(outbound.tracestate, None, "{value:?}");
            // What goes on is a traceparent of the gateway's own.
            let own = TraceParent::parse(outbound.traceparent.as_bytes()).unwrap();
            assert_eq!(own.trace_id(), context.trace_id());
        }
    }

    // Bytes that are not text.
    let (context, origin) =
        SpanContext::accept(&[&[0x30, 0x30, 0x2d, 0xff, 0xfe][..]], &[]).unwrap();
    assert_eq!(origin, Origin::StartedInvalid);
    assert_eq!(context.parent(), None);
}

#[test]
fn two_traceparents_start_a_new_trace_even_when_each_is_well_formed() {
    let other = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    for pair in [[GOOD, GOOD], [GOOD, other], [other, GOOD]] {
        let (context, origin) = accept(&pair, &["vendor=opaque"]);
        assert_eq!(origin, Origin::StartedInvalid);
        assert_ne!(context.trace_id().as_str(), TRACE);
        assert_ne!(
            context.trace_id().as_str(),
            "0af7651916cd43dd8448eb211c80319c"
        );
        assert_eq!(context.parent(), None);
        assert_eq!(context.outbound(Hop::Internal).tracestate, None);
    }
}

#[test]
fn no_traceparent_starts_a_new_trace_and_a_tracestate_alone_is_discarded() {
    let (context, origin) = accept(&[], &["vendor=opaque"]);
    assert_eq!(origin, Origin::StartedWithout);
    assert_eq!(context.parent(), None);
    assert_eq!(context.outbound(Hop::Internal).tracestate, None);

    // Each request without a context gets a trace of its own.
    let ids: BTreeSet<String> = (0..64)
        .map(|_| accept(&[], &[]).0.trace_id().as_str().to_owned())
        .collect();
    assert_eq!(ids.len(), 64);
    assert!(
        ids.iter()
            .all(|id| id.len() == 32 && id.bytes().any(|b| b != b'0'))
    );
}

#[test]
fn a_tracestate_that_is_not_accepted_is_discarded_and_the_trace_continues() {
    let long_value = format!("vendor={}", "x".repeat(257));
    let oversized = (0..40)
        .map(|n| format!("key{n}={}", "v".repeat(8)))
        .collect::<Vec<_>>()
        .join(",");
    assert!(oversized.len() > 512);
    let too_many = (0..33)
        .map(|n| format!("k{n}=v"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(too_many.len() <= 512);
    let refused: Vec<Vec<&str>> = vec![
        vec![&oversized],
        vec![&too_many],
        vec![&long_value],
        // A key that appears twice, in one line and across two.
        vec!["vendor=a,vendor=b"],
        vec!["vendor=a", "other=1", "vendor=b"],
        // Members that are not `key=value`.
        vec!["vendor"],
        vec!["=value"],
        vec!["vendor="],
        vec!["vendor=a,,other=b"],
        vec!["vendor=a,"],
        vec![""],
        // Keys and values outside the grammar.
        vec!["Vendor=a"],
        vec!["1vendor=a"],
        vec!["ven dor=a"],
        vec!["vendor=a=b"],
        vec!["vendor=caf\u{e9}"],
        vec!["vendor=a\u{7f}"],
        vec!["tenant@=a"],
        vec!["tenant@1system=a"],
        // One good line and one that is not.
        vec!["vendor=a", "Not Good"],
    ];
    for lines in refused {
        let (context, origin) = accept(&[GOOD], &lines);
        assert_eq!(origin, Origin::Continued, "{lines:?}");
        assert_eq!(context.trace_id().as_str(), TRACE, "{lines:?}");
        assert_eq!(
            context.outbound(Hop::Internal).tracestate,
            None,
            "{lines:?}"
        );
    }

    // At the limits it is kept: 32 members, and 512 bytes.
    let most = (0..32)
        .map(|n| format!("k{n}=v"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(TraceState::parse(&[most.as_bytes()]).is_some());
    let widest = format!("a={},b={}", "x".repeat(256), "y".repeat(251));
    assert_eq!(widest.len(), 512);
    assert!(TraceState::parse(&[widest.as_bytes()]).is_some());
    assert!(TraceState::parse(&[format!("{widest}z").as_bytes()]).is_none());

    // Several lines are one list, and white space around a comma is not
    // part of a member.
    let (context, _) = accept(&[GOOD], &["vendor=a , other=b", "\tt61rcwkgmzr@dd=1"]);
    assert_eq!(
        context.outbound(Hop::Internal).tracestate.as_deref(),
        Some("vendor=a,other=b,t61rcwkgmzr@dd=1")
    );
}

#[test]
fn the_callers_sampled_flag_does_not_switch_the_trace_off() {
    for flags in ["00", "01", "02", "ff"] {
        let value = format!("00-{TRACE}-{CALLER}-{flags}");
        let parsed = TraceParent::parse(value.as_bytes()).unwrap();
        assert_eq!(parsed.sampled(), flags == "01" || flags == "ff");
        let (context, origin) = accept(&[&value], &[]);
        assert_eq!(origin, Origin::Continued);
        // The gateway records the trace and says so. The seven bits that
        // mean nothing in version 00 are not carried on.
        assert!(context.outbound(Hop::Internal).traceparent.ends_with("-01"));
    }
}

#[test]
fn the_callers_tracestate_is_not_sent_outside_the_boundary() {
    let (context, _) = accept(&[GOOD], &["vendor=tenant-4711"]);
    let inside = context.outbound(Hop::Internal);
    let outside = context.outbound(Hop::External);
    assert_eq!(inside.tracestate.as_deref(), Some("vendor=tenant-4711"));
    assert_eq!(outside.tracestate, None);
    // The trace itself is: the destination can join its spans to it.
    assert_eq!(outside.traceparent, inside.traceparent);
}

#[test]
fn span_ids_are_sixteen_digits_never_zero_and_differ() {
    let ids: BTreeSet<String> = (0..256)
        .map(|_| SpanId::generate().unwrap().to_hex())
        .collect();
    assert_eq!(ids.len(), 256);
    for id in &ids {
        assert_eq!(id.len(), 16);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(SpanId::parse(id).unwrap().to_hex(), *id);
    }
    for text in [
        "",
        "0000000000000000",
        "00F067AA0BA902B7",
        "00f067aa0ba902b",
        "00f067aa0ba902b7a",
    ] {
        assert_eq!(SpanId::parse(text), None, "{text:?}");
    }
}

#[test]
fn split_and_coalesced_empty_members_have_the_same_result() {
    assert!(TraceState::parse(&[b",a=x"]).is_none());
    assert!(TraceState::parse(&[b"", b"a=x"]).is_none());
    assert!(TraceState::parse(&[b"a=x", b""]).is_none());
    assert!(TraceState::parse(&[b"a=x", b"b=y"]).is_some());
}
