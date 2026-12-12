//! Baggage held to an allowlist (`OBS-116`) and kept inside the boundary
//! (`OBS-126`).

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tatarus_trace::{BaggagePolicy, Hop, InvalidBaggageKey};

fn policy() -> BaggagePolicy {
    BaggagePolicy::allow(["txn", "tenant.tier"]).unwrap()
}

fn accept(policy: &BaggagePolicy, lines: &[&str]) -> Option<String> {
    let lines: Vec<&[u8]> = lines.iter().map(|line| line.as_bytes()).collect();
    policy.accept(&lines).outbound(Hop::Internal)
}

#[test]
fn only_the_allowed_keys_are_kept_and_their_properties_are_not() {
    let kept = accept(
        &policy(),
        &["userId=alice@example.com, txn=txn_01HZX;ttl=30;sensitive , sessionId=9f2c,tenant.tier=gold"],
    )
    .unwrap();
    assert_eq!(kept, "tenant.tier=gold,txn=txn_01HZX");
    for gone in [
        "userId",
        "alice",
        "sessionId",
        "9f2c",
        "ttl",
        "sensitive",
        ";",
    ] {
        assert!(!kept.contains(gone), "{gone}");
    }

    // Several header lines are one list.
    assert_eq!(
        accept(&policy(), &["userId=alice", "txn=a", "other=1"]).as_deref(),
        Some("txn=a")
    );
    // A value may hold `=`, and is carried as it was written.
    assert_eq!(
        accept(&policy(), &["txn=a%20b=c"]).as_deref(),
        Some("txn=a%20b=c")
    );
    // Nothing allowed, nothing kept.
    assert_eq!(accept(&policy(), &["userId=alice,sessionId=9f2c"]), None);
    assert_eq!(accept(&policy(), &[]), None);
    assert_eq!(accept(&BaggagePolicy::none(), &["txn=a"]), None);

    let baggage = policy().accept(&[b"txn=a,userId=alice"]);
    assert_eq!(baggage.get("txn"), Some("a"));
    assert_eq!(baggage.get("userId"), None);
    assert!(!baggage.is_empty());
}

#[test]
fn keys_are_matched_exactly() {
    for line in ["Txn=a", "TXN=a", "txn2=a", "tx=a", "txn.=a", "xtxn=a"] {
        assert_eq!(accept(&policy(), &[line]), None, "{line}");
    }
}

#[test]
fn a_list_that_does_not_follow_the_format_is_dropped_whole() {
    // Each has an allowed member that would be kept from a list in the
    // format.
    for line in [
        "txn=a,",
        ",txn=a",
        "txn=a,,other=b",
        "txn=a,other",
        "txn=a,=b",
        "txn=a,oth er=b",
        "txn=a,other=b c",
        "txn=a,other=\"b\"",
        "txn=a,other=b\\c",
        "txn=a,other=caf\u{e9}",
        "txn=a,other=b\u{7f}",
        "txn=a;",
        "txn=a;pro perty",
        "txn=a;p=v w",
        "txn=a;=v",
        "txn=a\r\nx-injected: 1",
        "txn",
        "txn a",
    ] {
        assert_eq!(accept(&policy(), &[line]), None, "{line:?}");
    }
    // Bytes that are not text.
    assert!(
        policy()
            .accept(&[&[b't', b'x', b'n', b'=', 0xff][..]])
            .is_empty()
    );
    // One good line and one that is not.
    assert_eq!(accept(&policy(), &["txn=a", "not baggage"]), None);
}

#[test]
fn an_allowed_key_named_twice_keeps_nothing() {
    assert_eq!(accept(&policy(), &["txn=a,txn=b"]), None);
    assert_eq!(accept(&policy(), &["txn=a,tenant.tier=gold,txn=a"]), None);
    assert_eq!(accept(&policy(), &["txn=a", "other=1", "txn=b"]), None);
    // A key that is not kept may repeat: it is dropped either way.
    assert_eq!(
        accept(&policy(), &["other=1,txn=a,other=2"]).as_deref(),
        Some("txn=a")
    );
}

#[test]
fn a_list_over_a_limit_is_dropped_whole() {
    // 180 members are read, 181 are not.
    let members = |count: usize| {
        let mut list = vec!["txn=a".to_owned()];
        list.extend((1..count).map(|n| format!("k{n}=v")));
        list.join(",")
    };
    assert_eq!(
        accept(&policy(), &[&members(180)]).as_deref(),
        Some("txn=a")
    );
    assert_eq!(accept(&policy(), &[&members(181)]), None);

    // 8192 bytes are read, 8193 are not.
    let filler = |bytes: usize| format!("txn=a,pad={}", "x".repeat(bytes - "txn=a,pad=".len()));
    let at_limit = format!(
        "{},p2={}",
        filler(4096),
        "y".repeat(8192 - 4096 - ",p2=".len())
    );
    assert_eq!(at_limit.len(), 8192);
    assert_eq!(accept(&policy(), &[&at_limit]).as_deref(), Some("txn=a"));
    assert_eq!(accept(&policy(), &[&format!("{at_limit}z")]), None);

    // One member may take all the list allows: the W3C text of 30 May 2024
    // sets no limit of its own for a member.
    let member = |bytes: usize| format!("pad={}", "x".repeat(bytes - "pad=".len()));
    let widest = format!("txn=a,{}", member(8192 - "txn=a,".len()));
    assert_eq!(widest.len(), 8192);
    assert_eq!(accept(&policy(), &[&widest]).as_deref(), Some("txn=a"));
}

#[test]
fn baggage_is_never_sent_outside_the_boundary() {
    let baggage = policy().accept(&[b"txn=a,tenant.tier=gold"]);
    assert_eq!(
        baggage.outbound(Hop::Internal).as_deref(),
        Some("tenant.tier=gold,txn=a")
    );
    assert_eq!(baggage.outbound(Hop::External), None);
}

#[test]
fn a_key_that_cannot_be_a_baggage_key_is_refused_by_the_policy() {
    for key in [
        "",
        "has space",
        "comma,key",
        "semi;key",
        "eq=key",
        "caf\u{e9}",
        "quo\"te",
    ] {
        assert_eq!(
            BaggagePolicy::allow([key]),
            Err(InvalidBaggageKey),
            "{key:?}"
        );
    }
    assert!(BaggagePolicy::allow(["a".repeat(64).as_str()]).is_ok());
    assert_eq!(
        BaggagePolicy::allow(["a".repeat(65).as_str()]),
        Err(InvalidBaggageKey)
    );
}

#[test]
fn split_and_coalesced_empty_members_have_the_same_result() {
    // Unlike `tracestate`, the grammar of baggage has no empty member, and
    // an empty header line adds one: the list is refused however the lines
    // are split.
    let policy = policy();
    assert_eq!(accept(&policy, &[",txn=a"]), None);
    assert_eq!(accept(&policy, &["", "txn=a"]), None);
    assert_eq!(accept(&policy, &["txn=a", ""]), None);
    assert_eq!(
        accept(&policy, &["txn=a", "tenant.tier=gold"]),
        Some("tenant.tier=gold,txn=a".to_owned())
    );
}
