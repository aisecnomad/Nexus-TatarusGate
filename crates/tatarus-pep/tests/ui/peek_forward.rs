#![allow(dead_code)]

fn peek(seen: &tatarus_pep::Forward) -> &String {
    seen.payload()
}

fn main() {}
