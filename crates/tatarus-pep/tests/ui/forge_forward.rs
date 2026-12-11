#![allow(dead_code)]

fn forge(seen: tatarus_pep::Forward<()>) -> tatarus_pep::Forward<()> {
    tatarus_pep::Forward { ..seen }
}

fn main() {}
