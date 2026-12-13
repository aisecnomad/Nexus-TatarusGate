// One dispatch cannot be cloned for a second send.
fn twice(seen: tatarus_pep::AuthorizedDispatch) -> tatarus_pep::AuthorizedDispatch {
    Clone::clone(&seen)
}
fn main() {}
