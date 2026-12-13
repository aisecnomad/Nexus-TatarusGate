// An adapter cannot repoint an authorized operation with a struct update.
fn forge(seen: tatarus_pep::AuthorizedDispatch, audience: tatarus_core::ResourceUri) {
    let _ = tatarus_pep::AuthorizedDispatch { audience, ..seen };
}
fn main() {}
