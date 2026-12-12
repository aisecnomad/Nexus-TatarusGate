#![allow(dead_code)]

fn twice(seen: &tatarus_pep::Forward<()>) -> tatarus_pep::Forward<()> {
    Clone::clone(seen)
}

fn main() {}
