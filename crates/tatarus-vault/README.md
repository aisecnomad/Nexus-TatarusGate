# Native token release

Keep the consent authority and the wrapped record store in separate recovery
domains. A valid ciphertext proves integrity. Only the authority knows which
credential the provider still permits.

Before enabling native release, make `ConsentAuthority::enrollment_allowed`
a repeatable read of the current authenticated grant, token digest and original
provider expiry. It runs at enrollment and after decryption on each release,
inside the release deadline. A spent authorization code or an append-only list
of prior consents is insufficient. Return false on unavailable or ambiguous
state. Never log the token, its digest or the formatted header.

A provider binding refusal leaves a single-use approval unspent. After
repairing the record, retry with the same proof only if it is still valid.
A successful release consumes the proof, including when delivery is lost.

Publish the new provider binding as the authority when rotating a grant.
Until the matching ciphertext is available, release fails closed. After an
interrupted write or restore, fetch the current provider binding independently
and re-enroll that exact credential, or obtain new consent. Do not roll back
the consent authority to match a restored file. Monitor consent denials after
rotation and timeouts at the egress broker. Disable the affected native route
during rollback until fresh release checks are available.

Run `cargo test --locked -p tatarus-vault --test native_vault` to check
release, rotation, restore, custody failure and per-call approval.
