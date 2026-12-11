#![allow(dead_code)]

fn peek(seen: &tatarus_pep::Forward<String>) -> &String {
    seen.payload()
}

fn main() {}
