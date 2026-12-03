use std::fs;
use tatarus_canon::{parse, Limits};
#[test]
fn explore() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/jsontestsuite/test_parsing");
    let mut names: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    for n in names {
        let bytes = fs::read(format!("{dir}/{n}")).unwrap();
        let r = parse(&bytes, &Limits::DEFAULT);
        let c = &n[..1];
        let bad = (c == "y" && r.is_err()) || (c == "n" && r.is_ok());
        if bad || c == "i" { println!("{} {n}: {:?}", if bad {"BAD"} else {"i  "}, r.as_ref().map(|_| ()).map_err(|e| e.to_string())); }
    }
}
