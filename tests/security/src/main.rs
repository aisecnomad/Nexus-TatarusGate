use security_tests::{all_security_tests, framework};

fn main() {
    let tests = all_security_tests();
    let results = framework::run_all(&tests);
    let all_passed = framework::report(&results);

    if !all_passed {
        std::process::exit(1);
    }
}
