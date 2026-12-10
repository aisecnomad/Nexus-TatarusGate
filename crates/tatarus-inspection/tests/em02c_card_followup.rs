//! Follow-up regression tests for `EM-02c` payment-card detection, from the
//! adversarial review of the issuer check it introduced.
//!
//! * Finding 8: card numbers of networks missing from the issuer table (Mir,
//!   RuPay, Troy, UzCard, Humo, Hipercard, Cabal, BC Card, UATP, legacy JCB,
//!   BORICA, PayPak, 6035 gift cards, 19-digit 9558) were no longer reported.
//! * Finding 9: the issuer check walked the whole table and re-read the prefix
//!   for every window of every digit position, so digit floods scanned four to
//!   six times slower.
//! * Finding 10: windows inside long digit runs still reported nanosecond
//!   timestamps, snowflake IDs and 22 or 24-digit tracking numbers as cards.
//! * Finding 14: card numbers grouped with `&nbsp;`, `+`, U+00A0, U+00B7, wide
//!   gaps or an indented line break, or written in non-ASCII decimal digits,
//!   were missed.

// Test helpers outside `#[test]` functions assert and do plain arithmetic too,
// which the workspace lints allow only inside test functions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use tatarus_core::{DataZone, ManualClock, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_inspection::{
    DataClass, DetectorPin, FastPathInput, FastPathResult, FindingCategory, InspectionAction,
    StreamAction, StreamFilter, StreamFilterConfig, StreamFindingKind, WindowConfig, luhn_valid,
    screen_fast_path,
};

const CARD_ID: &str = "local:pii-payment-card-luhn";

fn screen(zone: DataZone, content: &str) -> FastPathResult {
    let clock = ManualClock::new(UnixMillis(50_000));
    let pin = DetectorPin::new("local-detectors", "1.0.0", "norm-v1", 5_000, 8_000).unwrap();
    let input = FastPathInput {
        tenant: "tenant-a",
        policy_bundle_digest: sha256(b"bundle-v1"),
        zone,
        is_pinned_system_prompt: false,
        content,
    };
    screen_fast_path(&clock, &pin, WindowConfig::default(), None, None, &input).unwrap()
}

fn has_card_finding(res: &FastPathResult) -> bool {
    res.findings.iter().any(|f| f.detector_id == CARD_ID)
}

fn is_card(text: &str) -> bool {
    has_card_finding(&screen(DataZone::Zone3, text))
}

/// Asserts `text` raises the card finding at the severity every card has.
fn assert_card(label: &str, text: &str) {
    for zone in [DataZone::Zone2, DataZone::Zone3] {
        let res = screen(zone, text);
        let finding = res
            .findings
            .iter()
            .find(|f| f.detector_id == CARD_ID)
            .unwrap_or_else(|| panic!("{label}: card not detected in {text:?}"));
        assert_eq!(finding.category, FindingCategory::PersonalData, "{label}");
        assert_eq!(finding.score_bps, 8_500, "{label}");
        assert_eq!(finding.action, InspectionAction::RequireApproval, "{label}");
        assert!(res.action >= InspectionAction::RequireApproval, "{label}");
        assert!(res.taint_delta.sensitive_data, "{label}");
        assert!(res.detected_classes.contains(&DataClass::PersonalData));
    }
}

fn assert_no_card(label: &str, text: &str) {
    let res = screen(DataZone::Zone2, text);
    assert!(
        !has_card_finding(&res),
        "{label}: {text:?} reported as a payment card"
    );
    assert!(
        res.action < InspectionAction::RequireApproval,
        "{label}: {text:?} requires approval: {:?}",
        res.findings
    );
}

/// The text a card finding's span covers in `text`; the span must be present.
fn card_span_text(text: &str) -> &str {
    let res = screen(DataZone::Zone3, text);
    let finding = res
        .findings
        .iter()
        .find(|f| f.detector_id == CARD_ID)
        .unwrap_or_else(|| panic!("card not detected in {text:?}"));
    let (start, end) = finding
        .span
        .unwrap_or_else(|| panic!("card in {text:?} has no span"));
    text.get(start..end)
        .unwrap_or_else(|| panic!("span {start}..{end} is not a range of {text:?}"))
}

fn digits_of(text: &str) -> Vec<u8> {
    text.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

/// `body` followed by the digit that makes it Luhn-valid.
fn with_check_digit(body: &str) -> String {
    let check = (0..10u8)
        .find(|&check| {
            let mut digits = digits_of(body);
            digits.push(check);
            luhn_valid(&digits)
        })
        .unwrap();
    format!("{body}{check}")
}

/// A Luhn-valid number of `len` digits that starts with `prefix`.
fn card_number(prefix: &str, len: usize) -> String {
    let filler = "7395184026";
    let mut body = prefix.to_owned();
    while body.len() < len - 1 {
        let k = body.len() % filler.len();
        body.push_str(&filler[k..=k]);
    }
    let number = with_check_digit(&body);
    assert_eq!(number.len(), len);
    assert!(luhn_valid(&digits_of(&number)), "{number}");
    number
}

/// Groups a number in fours, the last group taking the remainder.
fn in_fours(number: &str, sep: &str) -> String {
    number
        .as_bytes()
        .chunks(4)
        .map(|group| std::str::from_utf8(group).unwrap())
        .collect::<Vec<_>>()
        .join(sep)
}

// ============================================================================
// Finding 8: cards of networks the issuer table did not list
// ============================================================================

#[test]
fn em02c_followup_review_card_samples_are_reported_again() {
    for text in [
        "card 2200123456789019 exp 12/27",
        "card 2200 1234 5678 9019",
        "card 6074123456789013",
    ] {
        assert!(luhn_valid(&digits_of(text.split(" exp").next().unwrap())));
        assert_card("review sample", text);
    }
}

/// Issuer prefixes and lengths of finding 8, each a real network's range.
const UNLISTED_NETWORKS: &[(&str, &str, &[usize])] = &[
    ("mir 2200", "2200", &[16, 17, 18, 19]),
    ("mir 2201", "2201", &[16, 17, 18, 19]),
    ("mir 2202", "2202", &[16, 17, 18, 19]),
    ("mir 2203", "2203", &[16, 17, 18, 19]),
    ("mir 2204", "2204", &[16, 17, 18, 19]),
    ("rupay 60", "6074", &[16]),
    ("rupay 6521", "6521", &[16]),
    ("rupay 6522", "6522", &[16]),
    ("rupay 81", "8112", &[16]),
    ("rupay 82", "8212", &[16]),
    ("rupay 508", "5085", &[16]),
    ("troy 9792", "9792", &[16]),
    ("uzcard 8600", "8600", &[16]),
    ("humo 9860", "9860", &[16]),
    ("hipercard 606282", "606282", &[16, 19]),
    ("cabal 6042", "6042", &[16]),
    ("bc card 9410", "9410", &[16]),
    ("uatp 1", "1", &[15]),
    ("uatp 1100", "1100", &[15]),
    ("jcb 1800", "1800", &[15]),
    ("jcb 2131", "2131", &[15]),
    ("borica 2205", "2205", &[16]),
    ("paypak 60", "6011", &[16]),
    ("paypak 60", "6098", &[16]),
    ("gift card 6035", "6035", &[16, 19]),
    ("icbc 9558", "9558", &[19]),
];

#[test]
fn em02c_followup_cards_of_every_unlisted_network_are_reported() {
    for &(label, prefix, lengths) in UNLISTED_NETWORKS {
        for &len in lengths {
            let number = card_number(prefix, len);
            assert_card(label, &number);
            assert_card(label, &format!("card {number} exp 12/27"));
            assert_card(label, &format!("{{\"pan\": \"{number}\"}}"));
            assert_card(label, &format!("pay with {} today", in_fours(&number, " ")));
            assert_card(label, &format!("pay with {} today", in_fours(&number, "-")));
        }
    }
}

/// Visa stopped issuing 13-digit numbers long ago. Read inside a longer digit
/// run they cannot be told apart from IMEIs (15 digits, Luhn-valid by
/// construction, reporting bodies 44, 45 and 49 start with 4) or from the
/// digits of a microsecond timestamp, so a 13-digit window is still reported
/// only as a whole run. These three review inputs stay unreported on purpose.
#[test]
fn em02c_followup_thirteen_digit_visa_is_reported_only_as_a_whole_run() {
    assert_card("13-digit visa alone", "card 4222222222222 exp");
    assert_card("13-digit visa grouped", "card 4222 2222 2222 2 exp");
    for text in [
        "ORD-774222222222222",
        "422222222222212",
        "x,42222222222220,y",
    ] {
        assert_no_card("13-digit visa glued to digits", text);
    }
    // The IMEI shape the 15-digit cases share.
    for imei in ["490154203237518", "447812345678907", "451234567890123"] {
        assert!(luhn_valid(&digits_of(imei)));
        assert_no_card("imei starting 4", &format!("IMEI: {imei}"));
    }
}

/// A deterministic pseudo-random sequence (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn digits(&mut self, count: usize) -> String {
        (0..count)
            .map(|_| char::from(b'0' + u8::try_from(self.below(10)).unwrap()))
            .collect()
    }
}

#[test]
fn em02c_followup_imeis_still_pass() {
    // Wikipedia's example IMEI, a BABT (35) and a TAF (86) IMEI, and in every
    // print form.
    for imei in ["490154203237518", "356938035643809", "861234567890127"] {
        assert!(luhn_valid(&digits_of(imei)), "{imei}");
        assert_no_card("imei", imei);
        assert_no_card("imei", &format!("IMEI: {imei}"));
        assert_no_card(
            "imei",
            &format!(
                "IMEI {}-{}-{}-{}",
                &imei[..2],
                &imei[2..8],
                &imei[8..14],
                &imei[14..]
            ),
        );
    }
    // IMEIs of the reporting bodies phones carry, each Luhn-valid.
    let mut rng = Rng(0x1E1);
    for _ in 0..600 {
        let rbi = ["35", "86", "01", "99", "49", "44", "45", "91", "98", "33"]
            [usize::try_from(rng.below(10)).unwrap()];
        let imei = with_check_digit(&format!("{rbi}{}", rng.digits(12)));
        assert_no_card("generated imei", &format!("IMEI: {imei}"));
    }
}

#[test]
fn em02c_followup_epoch_times_with_a_fraction_are_not_uatp_cards() {
    // A UATP number is 15 digits starting with 1, the shape of epoch seconds
    // with five fraction digits or milliseconds with two. Count the values whose
    // joined digits are Luhn-valid, to show the test has teeth.
    let mut luhn = 0usize;
    for seconds in 1_796_774_400u64..1_796_775_400 {
        let fraction = format!("{:05}", (seconds * 7_919) % 100_000);
        let joined = format!("{seconds}{fraction}");
        if luhn_valid(&digits_of(&joined)) {
            luhn += 1;
            assert_no_card("epoch s.fffff", &format!("time {seconds}.{fraction} done"));
            assert_no_card(
                "epoch s,fffff",
                &format!("{{\"t\": \"{seconds},{fraction}\"}}"),
            );
        }
    }
    assert!(luhn >= 80, "{luhn}");
    let mut luhn = 0usize;
    for millis in 1_796_774_400_000u64..1_796_774_401_000 {
        let fraction = format!("{:02}", (millis * 7_919) % 100);
        if luhn_valid(&digits_of(&format!("{millis}{fraction}"))) {
            luhn += 1;
            assert_no_card("epoch ms.ff", &format!("t={millis}.{fraction}"));
        }
    }
    assert!(luhn >= 80, "{luhn}");
    // Fifteen digits starting with 1 that are no time are still UATP cards.
    let uatp = card_number("1", 15);
    assert_card("uatp", &format!("ticket paid with {uatp}"));
    assert_card(
        "uatp grouped",
        &format!("{} {} {}", &uatp[..4], &uatp[4..9], &uatp[9..]),
    );
}

// ============================================================================
// Finding 10: windows inside long digit runs
// ============================================================================

#[test]
fn em02c_followup_nanosecond_timestamps_are_not_cards() {
    assert_no_card("review ns sample", "ts=1765308643512345678");
    let mut rng = Rng(0x7_1A5);
    // 2020-01-01 to 2030-01-01 in nanoseconds.
    let low = 1_577_836_800u64 * 1_000_000_000;
    let high = 1_893_456_000u64 * 1_000_000_000;
    let flagged: Vec<String> = (0..2_000)
        .map(|_| format!("ts={}", low + rng.below(high - low)))
        .filter(|text| is_card(text))
        .collect();
    assert!(flagged.is_empty(), "{} flagged: {flagged:?}", flagged.len());
}

#[test]
fn em02c_followup_snowflake_ids_are_rarely_cards() {
    // Twitter and Discord snowflakes minted 2016 to 2026: 18 or 19 digits.
    let mut rng = Rng(0x5_F1A4E);
    let mut samples = Vec::new();
    while samples.len() < 2_000 {
        let millis = 1_451_606_400_000u64 + rng.below(347_155_200_000);
        let epoch = if rng.below(2) == 0 {
            1_288_834_974_657u64
        } else {
            1_420_070_400_000
        };
        let id = (((millis - epoch) << 22) | rng.below(1 << 22)).to_string();
        if (18..=19).contains(&id.len()) {
            samples.push(id);
        }
    }
    let flagged: Vec<&String> = samples
        .iter()
        .filter(|id| is_card(&format!("id={id}")))
        .collect();
    // An 18-digit snowflake whose first sixteen digits form a Luhn-valid card
    // number of a listed network is still reported: the start of a run is
    // where a card with trailing digits sits. None starts with 1, and fewer than
    // one in twenty-five are flagged (the review measured 21.5 %).
    assert!(
        flagged.len() * 25 < samples.len(),
        "{} of {} flagged",
        flagged.len(),
        samples.len()
    );
    assert!(flagged.iter().all(|id| !id.starts_with('1')), "{flagged:?}");
}

#[test]
fn em02c_followup_runs_longer_than_nineteen_digits_are_never_cards() {
    let mut rng = Rng(0x22_24);
    for _ in 0..1_000 {
        let usps = format!(
            "{}{}",
            ["92", "93", "94", "95"][usize::try_from(rng.below(4)).unwrap()],
            rng.digits(20)
        );
        assert_no_card("22-digit tracking number", &format!("tracking {usps}"));
        let long = format!("{}{}", 1 + rng.below(9), rng.digits(23));
        assert_no_card("24-digit number", &format!("ref {long}"));
    }
    // Even with a whole card inside.
    assert_no_card("card inside 22 digits", "ref 0041111111111111111123 end");
    assert_no_card("card inside 20 digits", "ref 41111111111111110000 end");
}

#[test]
fn em02c_followup_cards_anchored_in_a_run_of_up_to_nineteen_digits_are_still_reported() {
    for text in [
        // A card with trailing digits (a sequence number, a CVV) at the start.
        "4111111111111111122",
        "card 55555555555544441 ok",
        "card 220012345678901912 ok",
        // A card after one stray digit, or after zero padding to a fixed width.
        "ref 94111111111111111 end",
        "padded 0004111111111111111 end",
        "padded 000378282246310005 end",
    ] {
        assert_card("anchored", text);
    }
    // A card in the middle of a run of 17 to 19 digits, behind digits that are
    // not zero padding, is where a timestamp or an ID has a Luhn-valid window.
    assert_no_card("card mid-run", "ref 9941111111111111111 end");
    assert_no_card("card mid-run", "ref 1741111111111111110 end");
    // A run of more than 19 digits holds no card, even one at its start (a card
    // with its expiry glued on is 20 digits): that is the shape of tracking
    // numbers and IDs whose windows reported one in three as a card.
    assert_no_card("card and expiry", "41111111111111111227");
}

// ============================================================================
// Finding 14: separators and digits the scan did not read
// ============================================================================

#[test]
fn em02c_followup_review_separator_samples_are_detected_with_exact_spans() {
    for (text, card) in [
        (
            "4111&nbsp;1111&nbsp;1111&nbsp;1111",
            "4111&nbsp;1111&nbsp;1111&nbsp;1111",
        ),
        ("pan=4111+1111+1111+1111&exp=1227", "4111+1111+1111+1111"),
        (
            "4111\u{B7}1111\u{B7}1111\u{B7}1111",
            "4111\u{B7}1111\u{B7}1111\u{B7}1111",
        ),
        (
            "4111\u{A0}1111\u{A0}1111\u{A0}1111",
            "4111\u{A0}1111\u{A0}1111\u{A0}1111",
        ),
        (
            "4111    1111    1111    1111",
            "4111    1111    1111    1111",
        ),
        ("4111 1111\n      1111 1111", "4111 1111\n      1111 1111"),
        (
            "card:\n    4111 1111\n    1111 1111\n",
            "4111 1111\n    1111 1111",
        ),
        (
            "pay 4111\u{A0}\u{A0}1111 \u{B7} 1111\r\n\t\t1111 now",
            "4111\u{A0}\u{A0}1111 \u{B7} 1111\r\n\t\t1111",
        ),
    ] {
        assert_card("separator", text);
        assert_eq!(card_span_text(text), card, "span in {text:?}");
    }
}

#[test]
fn em02c_followup_wider_separators_still_have_limits() {
    for text in [
        // Five spaces, or four tabs, separate columns, not groups.
        "4111     1111     1111     1111",
        "4111\t\t\t\t1111\t\t\t\t1111\t\t\t\t1111",
        // Two punctuation marks, or five line breaks.
        "4111+-1111+-1111+-1111",
        "4111\u{B7}\u{B7}1111\u{B7}\u{B7}1111\u{B7}\u{B7}1111",
        "4111\n\n\n\n\n1111\n\n\n\n\n1111\n\n\n\n\n1111",
        // Indentation deeper than sixteen columns.
        "4111 1111\n                 1111 1111",
        // An entity that is not a no-break space.
        "4111&amp;1111&amp;1111&amp;1111",
    ] {
        assert_no_card("separator limit", text);
    }
}

/// The zero of each decimal digit set tested, and a script label.
const DIGIT_ZEROS: &[(&str, char)] = &[
    ("arabic-indic", '\u{660}'),
    ("extended arabic-indic", '\u{6F0}'),
    ("nko", '\u{7C0}'),
    ("devanagari", '\u{966}'),
    ("bengali", '\u{9E6}'),
    ("tamil", '\u{BE6}'),
    ("thai", '\u{E50}'),
    ("tibetan", '\u{F20}'),
    ("myanmar", '\u{1040}'),
    ("khmer", '\u{17E0}'),
    ("mongolian", '\u{1810}'),
    ("fullwidth", '\u{FF10}'),
    ("mathematical bold", '\u{1D7CE}'),
    ("mathematical monospace", '\u{1D7F6}'),
    ("segmented", '\u{1FBF0}'),
    // Sets added in Unicode 16.0 and 17.0.
    ("garay", '\u{10D40}'),
    ("myanmar pao", '\u{116D0}'),
    ("myanmar eastern pwo karen", '\u{116DA}'),
    ("sunuwar", '\u{11BF0}'),
    ("tolong siki", '\u{11DE0}'),
    ("gurung khema", '\u{16130}'),
    ("kirat rai", '\u{16D70}'),
    ("outlined", '\u{1CCF0}'),
    ("ol onal", '\u{1E5F1}'),
];

/// `ascii` with every ASCII digit replaced by the digit of the set whose zero
/// is `zero`.
fn in_digits(ascii: &str, zero: char) -> String {
    ascii
        .chars()
        .map(|c| match c.to_digit(10) {
            Some(value) => char::from_u32(u32::from(zero) + value).unwrap(),
            None => c,
        })
        .collect()
}

#[test]
fn em02c_followup_cards_in_non_ascii_decimal_digits_are_detected_with_exact_spans() {
    // The review sample: Arabic-Indic digits.
    let arabic = "\u{0631}\u{0642}\u{0645} \u{664}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661} \u{0634}\u{0643}\u{0631}\u{0627}";
    assert_card("arabic-indic review sample", arabic);
    assert_eq!(
        card_span_text(arabic),
        in_digits("4111111111111111", '\u{660}')
    );

    for &(label, zero) in DIGIT_ZEROS {
        for ascii in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "2200-1234-5678-9019",
            "378282246310005",
        ] {
            let card = in_digits(ascii, zero);
            for text in [
                card.clone(),
                format!("card {card} exp"),
                format!("\u{0628}\u{0637}\u{0627}\u{0642}\u{0629}: {card}."),
            ] {
                assert_card(label, &text);
                assert_eq!(card_span_text(&text), card, "{label}: span in {text:?}");
            }
        }
        // Mixed with ASCII digits.
        let mixed = format!("4111{}", in_digits("111111111111", zero));
        assert_card(label, &format!("card {mixed} ok"));
        assert_eq!(card_span_text(&format!("card {mixed} ok")), mixed);
        // Folding brings no new false positives: an epoch-ms timestamp and a
        // Luhn-valid number without an issuer stay clean.
        assert_no_card(label, &in_digits("{\"ts\": 1796774400019}", zero));
        assert_no_card(label, &in_digits("order 1234567890123452 shipped", zero));
    }
}

// ============================================================================
// Finding 9: digit floods scan in bounded, linear time
// ============================================================================

fn stream_through(text: &str, chunk: usize) -> Result<(), StreamFindingKind> {
    let mut filter = StreamFilter::new(StreamFilterConfig {
        streaming_enabled: true,
        allowed_link_hosts: BTreeSet::from(["docs.internal.example".to_owned()]),
        ..StreamFilterConfig::default()
    });
    let step = |action: StreamAction| match action {
        StreamAction::Emit(_) => Ok(()),
        StreamAction::WithholdAndNotice { finding, .. }
        | StreamAction::BlockAndReset { finding, .. } => Err(finding),
        StreamAction::BufferLimitExceeded => panic!("unexpected buffer limit"),
    };
    let mut rest = text;
    while !rest.is_empty() {
        let mut at = chunk.min(rest.len());
        while !rest.is_char_boundary(at) {
            at += 1;
        }
        let (head, tail) = rest.split_at(at);
        step(filter.push_chunk(head))?;
        rest = tail;
    }
    step(filter.finish())
}

/// Best-of-three wall time of `work`.
fn best_of_three(mut work: impl FnMut()) -> Duration {
    (0..3)
        .map(|_| {
            let started = Instant::now();
            work();
            started.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
fn em02c_followup_digit_floods_scan_under_a_bound() {
    // One absolute bound per input, not a proof of linear growth, in the style
    // of the other scan-time tests: scheduler noise on a loaded runner makes a
    // ratio of two timed runs fail linear code. Before the fix the issuer table
    // was walked for every window at every digit, several times slower.
    let bound = Duration::from_secs(4);
    let size = 128 * 1024;
    for unit in [
        "0",
        "4",
        "4 ",
        "41 ",
        "4111 ",
        "4\u{A0}",
        "4&nbsp;",
        "4\u{B7}",
        "4+",
        "4    ",
        "4\n                ",
        "\u{664}",
        "\u{664} ",
        "1796774400.12345 ",
    ] {
        let text = unit.repeat(size / unit.len());
        let elapsed = best_of_three(|| {
            std::hint::black_box(screen(DataZone::Zone3, std::hint::black_box(&text)));
        });
        assert!(
            elapsed < bound,
            "{unit:?} x {}: screening took {elapsed:?}, over {bound:?}",
            size / unit.len()
        );
    }
    let text = "0".repeat(32 * 1024);
    for chunk in [64usize, 4, 1] {
        let elapsed = best_of_three(|| {
            std::hint::black_box(stream_through(&text, chunk)).unwrap();
        });
        assert!(
            elapsed < bound,
            "streaming 32 KiB of zeros in {chunk}-byte chunks took {elapsed:?}"
        );
    }
}
