//! Type-state failures pinned to the compiler error, not to "any error"
//! (`TG-AUD-082`).

#[test]
fn type_state_failures_are_the_expected_errors() {
    let tests = trybuild::TestCases::new();
    tests.compile_fail("tests/ui/*.rs");
}
