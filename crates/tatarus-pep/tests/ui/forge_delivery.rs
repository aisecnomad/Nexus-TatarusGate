#![allow(dead_code)]

fn forge(response: String, seen: tatarus_pep::Delivery<String>) -> tatarus_pep::Delivery<String> {
    tatarus_pep::Delivery { response, ..seen }
}

fn main() {}
