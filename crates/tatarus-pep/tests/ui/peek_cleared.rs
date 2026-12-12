#![allow(dead_code)]

fn peek<'a>(seen: &'a tatarus_pep::Cleared<'a, String>) -> &'a String {
    seen.payload()
}

fn main() {}
