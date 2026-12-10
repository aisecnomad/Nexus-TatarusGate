//! `DEP-133`: 250 ms in each direction.

use std::time::Duration;

use tatarus_inspection_service::deadline::{
    DeadlineError, Deadlines, Direction, MAX_DEADLINE, SPECIFIED_DEADLINE, Timeliness,
};

use crate::common::ms;

const BOTH: [Direction; 2] = [Direction::Request, Direction::Response];

#[test]
fn the_specified_deadline_is_250_ms_in_each_direction() {
    assert_eq!(SPECIFIED_DEADLINE, ms(250));
    for direction in BOTH {
        assert_eq!(Deadlines::SPECIFIED.of(direction), ms(250));
        assert_eq!(Deadlines::default().of(direction), ms(250));
    }
}

#[test]
fn an_answer_at_240_ms_is_in_time_and_one_at_260_ms_is_late_in_each_direction() {
    for direction in BOTH {
        assert_eq!(
            Deadlines::SPECIFIED.timeliness(direction, ms(240)),
            Timeliness::InTime,
            "{direction:?}"
        );
        assert_eq!(
            Deadlines::SPECIFIED.timeliness(direction, ms(260)),
            Timeliness::Late,
            "{direction:?}"
        );
    }
}

#[test]
fn the_deadline_itself_is_late() {
    for direction in BOTH {
        let deadlines = Deadlines::SPECIFIED;
        assert_eq!(deadlines.timeliness(direction, ms(249)), Timeliness::InTime);
        assert_eq!(
            deadlines.timeliness(direction, Duration::from_micros(249_999)),
            Timeliness::InTime
        );
        assert_eq!(deadlines.timeliness(direction, ms(250)), Timeliness::Late);
        assert_eq!(deadlines.timeliness(direction, ms(251)), Timeliness::Late);
    }
}

#[test]
fn an_answer_with_no_delay_is_in_time() {
    for direction in BOTH {
        assert_eq!(
            Deadlines::SPECIFIED.timeliness(direction, Duration::ZERO),
            Timeliness::InTime
        );
    }
}

#[test]
fn each_direction_keeps_its_own_deadline() {
    let deadlines = Deadlines::new(ms(100), ms(400)).unwrap();
    assert_eq!(deadlines.of(Direction::Request), ms(100));
    assert_eq!(deadlines.of(Direction::Response), ms(400));
    assert_eq!(
        deadlines.timeliness(Direction::Request, ms(200)),
        Timeliness::Late
    );
    assert_eq!(
        deadlines.timeliness(Direction::Response, ms(200)),
        Timeliness::InTime
    );
    assert_eq!(
        deadlines.timeliness(Direction::Request, ms(99)),
        Timeliness::InTime
    );
    assert_eq!(
        deadlines.timeliness(Direction::Response, ms(400)),
        Timeliness::Late
    );
}

#[test]
fn a_deadline_of_no_length_is_refused_in_either_direction() {
    assert_eq!(
        Deadlines::new(Duration::ZERO, ms(250)).unwrap_err(),
        DeadlineError::Zero
    );
    assert_eq!(
        Deadlines::new(ms(250), Duration::ZERO).unwrap_err(),
        DeadlineError::Zero
    );
    assert!(Deadlines::new(Duration::from_nanos(1), Duration::from_nanos(1)).is_ok());
}

#[test]
fn a_deadline_with_no_practical_end_is_refused_in_either_direction() {
    // A deadline of `Duration::MAX` was accepted, and "late" meant nothing.
    assert_eq!(MAX_DEADLINE, Duration::from_secs(10));
    assert!(Deadlines::new(MAX_DEADLINE, MAX_DEADLINE).is_ok());
    let over = MAX_DEADLINE + Duration::from_nanos(1);
    assert_eq!(
        Deadlines::new(over, ms(250)).unwrap_err(),
        DeadlineError::TooLong
    );
    assert_eq!(
        Deadlines::new(ms(250), over).unwrap_err(),
        DeadlineError::TooLong
    );
    assert_eq!(
        Deadlines::new(Duration::MAX, Duration::MAX).unwrap_err(),
        DeadlineError::TooLong
    );
    // Zero is still the first thing refused.
    assert_eq!(
        Deadlines::new(Duration::ZERO, Duration::MAX).unwrap_err(),
        DeadlineError::Zero
    );
}

#[test]
fn directions_have_stable_names_on_the_wire() {
    assert_eq!(Direction::Request.as_str(), "request");
    assert_eq!(Direction::Response.as_str(), "response");
    assert_eq!(
        serde_json::to_string(&Direction::Request).unwrap(),
        "\"request\""
    );
    assert_eq!(
        serde_json::to_string(&Direction::Response).unwrap(),
        "\"response\""
    );
    assert!(serde_json::from_str::<Direction>("\"Request\"").is_err());
}
