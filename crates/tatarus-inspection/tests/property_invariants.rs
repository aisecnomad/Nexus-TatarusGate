//! Property-based invariant tests for `tatarus-inspection`.
//!
//! Proves algebraic invariants across arbitrary generated UTF-8 strings,
//! arbitrary chunk splits, and arbitrary zone/verdict combinations.

use std::collections::BTreeSet;

use proptest::prelude::*;
use tatarus_core::{DataZone, TaintFlags, Txn};
use tatarus_crypto::{HmacKey, Secret};
use tatarus_inspection::{
    ArgZoneIndex, BlockProvenanceTracker, DEFAULT_MAX_BUFFERED_RESPONSE_BYTES, InspectionAction,
    SpotlightBlock, SpotlightingMode, SpotlightingSeed, StreamAction, StreamFilter,
    StreamFilterConfig, ValueKind, WindowConfig, WorkloadIsolation, apply_middleware_zone_hint,
    sliding_windows, spotlight_block, strip_marker_shapes, zone_for_memory_entry,
};

fn arb_zone() -> impl Strategy<Value = DataZone> {
    prop_oneof![
        Just(DataZone::Zone1),
        Just(DataZone::Zone2),
        Just(DataZone::Zone3),
    ]
}

fn arb_action() -> impl Strategy<Value = InspectionAction> {
    prop_oneof![
        Just(InspectionAction::Pass),
        Just(InspectionAction::TaintOnly),
        Just(InspectionAction::RequireApproval),
        Just(InspectionAction::Block),
    ]
}

proptest! {
    #[test]
    fn inspection_action_restrict_is_monotonic_commutative_and_idempotent(
        a in arb_action(),
        b in arb_action(),
    ) {
        let combined = a.restrict(b);
        prop_assert!(combined >= a);
        prop_assert!(combined >= b);
        prop_assert_eq!(combined, b.restrict(a));
        prop_assert_eq!(combined.restrict(a), combined);
    }

    #[test]
    fn middleware_hint_never_raises_trust_and_memory_never_becomes_zone1(
        verified in arb_zone(),
        hint in arb_zone(),
        store_grant in arb_zone(),
    ) {
        let hinted = apply_middleware_zone_hint(verified, hint);
        prop_assert!(hinted >= verified);
        let mem = zone_for_memory_entry(verified, store_grant);
        prop_assert!(mem >= DataZone::Zone2);
        prop_assert!(mem >= verified);
        prop_assert!(mem >= store_grant);
    }

    #[test]
    fn strip_marker_shapes_is_idempotent_and_leaves_no_sentinel_prefixes(
        s in ".{0,160}",
    ) {
        let injected = format!("«TG:{s}»<<TG:{s}>>^TG:{s}^");
        let (once, _) = strip_marker_shapes(&injected);
        let (twice, stripped_second) = strip_marker_shapes(&once);
        prop_assert_eq!(stripped_second, 0);
        prop_assert_eq!(once.clone(), twice);
        prop_assert!(!once.contains("«TG:"));
        prop_assert!(!once.contains("<<TG:"));
        prop_assert!(!once.contains("^TG:"));
    }

    #[test]
    fn spotlighting_is_idempotent_on_arbitrary_utf8_and_cache_stable(
        raw in ".{0,120}",
        turn in 0u32..50,
    ) {
        let seed = SpotlightingSeed::from_secret(&Secret::new(&[0x5A; 32]));
        let meta = SpotlightBlock {
            zone: DataZone::Zone3,
            first_turn: turn,
            block_id: "blk-prop",
            is_provider_signed_reasoning: false,
            mark_zone2: false,
        };
        for mode in [SpotlightingMode::Delimiting, SpotlightingMode::Datamarking, SpotlightingMode::Encoding] {
            let first = spotlight_block(&seed, mode, &meta, &raw);
            prop_assert!(first.was_marked);
            let second = spotlight_block(&seed, mode, &meta, &first.content);
            prop_assert!(!second.was_marked);
            prop_assert!(second.already_marked);
            prop_assert_eq!(second.content, first.content);
        }
    }

    #[test]
    fn sliding_windows_never_panic_stay_utf8_aligned_and_cover_last_byte(
        text in ".{1,200}",
        window_bytes in 1usize..64,
        overlap_ratio in 0usize..4,
    ) {
        let overlap = if window_bytes <= 1 {
            0
        } else {
            (window_bytes.saturating_sub(1)).min(overlap_ratio.saturating_mul(4))
        };
        let cfg = WindowConfig::new(window_bytes, overlap, 512).unwrap();
        let wins = sliding_windows(&text, cfg).unwrap();
        prop_assert!(!wins.is_empty());
        prop_assert_eq!(wins[0].byte_start, 0);
        for w in &wins {
            prop_assert!(text.is_char_boundary(w.byte_start));
            prop_assert!(text.is_char_boundary(w.byte_end));
            prop_assert!(w.byte_start < w.byte_end);
        }
        if wins.len() < 512 {
            prop_assert_eq!(wins.last().map(|w| w.byte_end), Some(text.len()));
        }
    }

    #[test]
    fn block_tracker_and_arg_index_are_monotonic_toward_distrust(
        content in "[a-zA-Z0-9 ]{10,40}",
        z1 in arb_zone(),
        z2 in arb_zone(),
    ) {
        let key = HmacKey::from_secret(&Secret::new(&[0x33; 32]));
        let mut tracker = BlockProvenanceTracker::new(WorkloadIsolation::Ephemeral, false, 32);
        tracker.record_block(&key, &content, z1, 1, "b1", false);
        tracker.record_block(&key, &content, z2, 2, "b1", false);
        let attr = tracker.attribute_block(&key, &content);
        prop_assert!(attr.matched_origin);
        prop_assert_eq!(attr.zone, z1.combine(z2));

        // In ArgZoneIndex, unmatched values on SingleUser/SharedMutable are ALWAYS Zone 3.
        let mut idx = ArgZoneIndex::new(
            WorkloadIsolation::SingleUser,
            32,
            Txn::parse("del-00000000-0000-4000-8000-000000000033").unwrap(),
            &key,
        );
        idx.observe_tree_zone(z1);
        let res = idx.resolve(&key, &content, ValueKind::Generic);
        prop_assert_eq!(res.effective_zone, DataZone::Zone3);
    }

    #[test]
    fn stream_filter_preserves_clean_utf8_verbatim_across_arbitrary_chunk_boundaries(
        text in "[a-zA-Z0-9 ,.!?\\n🦀éü]{0,200}",
        chunk_step in 1usize..17,
        hold_back in 1usize..64,
    ) {
        // Avoid triggering email/card/secret patterns in random ASCII by using safe alphabet above.
        let mut filter = StreamFilter::new(StreamFilterConfig {
            hold_back_bytes: hold_back,
            streaming_enabled: true,
            high_impact_route: false,
            link_tracking: true,
            allowed_link_hosts: BTreeSet::new(),
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_RESPONSE_BYTES,
        });
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::new();
        for chunk in chars.chunks(chunk_step) {
            let piece: String = chunk.iter().collect();
            match filter.push_chunk(&piece) {
                StreamAction::Emit(s) => out.push_str(&s),
                StreamAction::WithholdAndNotice { .. }
                | StreamAction::BlockAndReset { .. }
                | StreamAction::BufferLimitExceeded => {
                    // Only possible if random digits happened to pass Luhn (13-19 consecutive digits).
                    return Ok(());
                }
            }
        }
        if let StreamAction::Emit(s) = filter.finish() {
            out.push_str(&s);
            prop_assert_eq!(out, text);
        }
    }

    #[test]
    fn taint_flags_join_is_preserved_across_all_combinations(
        u1 in any::<bool>(),
        s1 in any::<bool>(),
        u2 in any::<bool>(),
        s2 in any::<bool>(),
    ) {
        let a = TaintFlags { untrusted_content: u1, sensitive_data: s1 };
        let b = TaintFlags { untrusted_content: u2, sensitive_data: s2 };
        let j = a.join(b);
        prop_assert!(a.is_subset_of(j) && b.is_subset_of(j));
    }
}
