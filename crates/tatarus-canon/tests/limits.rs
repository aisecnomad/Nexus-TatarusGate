//! The limits are checked while reading, at and one past each boundary.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use tatarus_canon::{Limits, ParseError, parse};

fn limits(max_bytes: usize, max_depth: usize, max_nodes: usize) -> Limits {
    Limits::new(max_bytes, max_depth, max_nodes)
}

fn nested(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

#[test]
fn size_at_the_limit_is_read_and_one_over_is_refused_before_reading() {
    let at = "[1,2,3]";
    assert!(parse(at.as_bytes(), &limits(at.len(), 8, 100)).is_ok());
    assert_eq!(
        parse(at.as_bytes(), &limits(at.len() - 1, 8, 100)),
        Err(ParseError::TooLarge {
            len: at.len(),
            max: at.len() - 1
        })
    );
    // Refused for its size even though it is not JSON at all.
    assert!(matches!(
        parse(&[0xFF; 10], &limits(9, 8, 100)),
        Err(ParseError::TooLarge { .. })
    ));
    assert!(matches!(
        parse(b"", &limits(0, 8, 100)),
        Err(ParseError::Syntax { .. })
    ));
}

#[test]
fn depth_at_the_limit_is_read_and_one_over_is_refused() {
    for max in [0usize, 1, 2, 5, 64, 126] {
        let big = Limits::new(1 << 20, max, 1 << 20);
        if max > 0 {
            assert!(parse(nested(max).as_bytes(), &big).is_ok(), "depth {max}");
        }
        assert_eq!(
            parse(nested(max + 1).as_bytes(), &big),
            Err(ParseError::TooDeep { max }),
            "depth {}",
            max + 1
        );
    }
    // A scalar is at depth 0 and is read even when no nesting is allowed.
    assert!(parse(b"1", &limits(10, 0, 10)).is_ok());
    // Objects count as levels as well, and so do mixed ones.
    assert!(parse(br#"{"a":[{"b":1}]}"#, &limits(100, 3, 100)).is_ok());
    assert_eq!(
        parse(br#"{"a":[{"b":1}]}"#, &limits(100, 2, 100)),
        Err(ParseError::TooDeep { max: 2 })
    );
}

#[test]
fn the_default_depth_is_64() {
    assert!(parse(nested(64).as_bytes(), &Limits::DEFAULT).is_ok());
    assert!(matches!(
        parse(nested(65).as_bytes(), &Limits::DEFAULT),
        Err(ParseError::TooDeep { max: 64 })
    ));
}

#[test]
fn a_depth_above_the_tokenizers_own_limit_is_still_this_crates_error() {
    // The tokenizer refuses at 128 levels. A limit above that is lowered to
    // 126, so the error is always this crate's `TooDeep`, and the recursion
    // never reaches the tokenizer's limit.
    let wide = Limits {
        max_bytes: 1 << 20,
        max_depth: usize::MAX,
        max_nodes: 1 << 20,
    };
    assert!(parse(nested(126).as_bytes(), &wide).is_ok());
    for depth in [127, 128, 129, 5_000] {
        assert_eq!(
            parse(nested(depth).as_bytes(), &wide),
            Err(ParseError::TooDeep { max: 126 }),
            "{depth}"
        );
    }
}

#[test]
fn node_count_counts_every_scalar_container_and_member() {
    // [1,2,3] is the array and three numbers: 4.
    assert!(parse(b"[1,2,3]", &limits(100, 4, 4)).is_ok());
    assert_eq!(
        parse(b"[1,2,3]", &limits(100, 4, 3)),
        Err(ParseError::TooManyNodes { max: 3 })
    );
    // {"a":1} is the object, the member and its value: 3.
    assert!(parse(br#"{"a":1}"#, &limits(100, 4, 3)).is_ok());
    assert_eq!(
        parse(br#"{"a":1}"#, &limits(100, 4, 2)),
        Err(ParseError::TooManyNodes { max: 2 })
    );
    // Scalars on their own are one node each.
    for scalar in ["null", "true", "1", "\"s\""] {
        assert!(parse(scalar.as_bytes(), &limits(100, 4, 1)).is_ok());
        assert!(matches!(
            parse(scalar.as_bytes(), &limits(100, 4, 0)),
            Err(ParseError::TooManyNodes { .. })
        ));
    }
    // Empty containers still count.
    assert!(parse(b"[[],{}]", &limits(100, 4, 3)).is_ok());
    assert!(matches!(
        parse(b"[[],{}]", &limits(100, 4, 2)),
        Err(ParseError::TooManyNodes { .. })
    ));
}

#[test]
fn many_small_members_cannot_stay_under_the_limit() {
    let mut text = String::from("{");
    for index in 0..1_000 {
        if index > 0 {
            text.push(',');
        }
        text.push_str(&format!("\"k{index}\":0"));
    }
    text.push('}');
    // 1 object + 1,000 members + 1,000 values.
    assert!(parse(text.as_bytes(), &limits(1 << 20, 4, 2_001)).is_ok());
    assert!(matches!(
        parse(text.as_bytes(), &limits(1 << 20, 4, 2_000)),
        Err(ParseError::TooManyNodes { .. })
    ));
}

#[test]
fn a_megabyte_of_opening_brackets_fails_fast_without_deep_recursion() {
    // If the depth were checked after the fact, this would recurse a million
    // levels and overflow the stack of the test thread.
    let hostile = vec![b'['; 1024 * 1024];
    assert_eq!(
        parse(&hostile, &Limits::DEFAULT),
        Err(ParseError::TooDeep { max: 64 })
    );
    // The same in objects, and with the largest depth a caller can ask for.
    let objects = br#"{"a":"#.repeat(200_000);
    assert!(matches!(
        parse(&objects, &Limits::DEFAULT),
        Err(ParseError::TooDeep { .. })
    ));
    let widest = Limits::new(1 << 21, usize::MAX, 1 << 21);
    assert!(matches!(
        parse(&hostile, &widest),
        Err(ParseError::TooDeep { max: 126 })
    ));
}

#[test]
fn a_megabyte_of_values_stops_at_the_node_limit() {
    let hostile = format!("[{}]", "0,".repeat(500_000));
    assert!(matches!(
        parse(hostile.as_bytes(), &Limits::DEFAULT),
        Err(ParseError::TooManyNodes { max: 200_000 })
    ));
}

#[test]
fn an_empty_or_blank_input_is_a_syntax_error_not_a_value() {
    for text in ["", " ", "\n\t\r "] {
        assert!(
            matches!(
                parse(text.as_bytes(), &Limits::DEFAULT),
                Err(ParseError::Syntax { .. })
            ),
            "{text:?}"
        );
    }
}
