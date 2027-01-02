//! Vault's replies, read by hand from the parsed document.
//!
//! Only the members the adapter needs are read, and each is checked for its
//! type: a reply is never mapped onto a structure by a derived
//! deserializer, which would also accept an array in place of an object.
//!
//! Every string of a reply that parses, member names included, is cleared
//! from memory when the reply is dropped, whatever the outcome of reading
//! it, and what the adapter keeps is moved out of it, not copied (see
//! `Scrubbed`). A body that does not parse is not: the strings the parser
//! had built from it before it stopped are freed without being cleared
//! (`VH8` in the known limits).

use std::ops::{Deref, DerefMut};
use std::time::Duration;

use tatarus_canon::{Limits, Value, parse};
use tatarus_vault::{CredentialError, VaultError};
use zeroize::Zeroizing;

/// The largest reply the adapter reads.
pub(crate) const MAX_REPLY_BYTES: usize = 64 * 1024;
/// The longest Vault token the adapter keeps.
const MAX_TOKEN_BYTES: usize = 4 * 1024;
/// The longest credential the adapter hands to the broker.
pub(crate) const MAX_SECRET_BYTES: usize = 8 * 1024;
/// The longest lease ID the adapter accepts.
const MAX_LEASE_ID_BYTES: usize = 1024;

/// A credential and how long Vault leased it for.
pub(crate) struct Lease {
    pub(crate) value: Zeroizing<String>,
    pub(crate) duration: Duration,
    /// Vault's `lease_id`, kept so a credential that is not delivered can be revoked.
    pub(crate) id: Zeroizing<String>,
}

/// Whether `id` can be placed in a revoke body without escaping.
/// Visible ASCII, except quotation marks and backslashes.
pub(crate) fn lease_id_is_revocable(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_LEASE_ID_BYTES
        && id
            .bytes()
            .all(|byte| matches!(byte, 0x21..=0x7e) && byte != b'"' && byte != b'\\')
}

/// A Vault token and how long it lives. A duration of zero is a token with
/// no expiry.
pub(crate) struct Login {
    pub(crate) token: Zeroizing<String>,
    pub(crate) duration: Duration,
}

/// What Vault says is mounted at a path: the type of the secrets engine and
/// the path it is mounted at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mount {
    pub(crate) engine: String,
    pub(crate) path: String,
}

impl Mount {
    /// Whether this is an engine of type `engine` mounted at `vault_path`
    /// or above it.
    pub(crate) fn serves(&self, vault_path: &str, engine: &str) -> bool {
        let mount = self.path.strip_suffix('/').unwrap_or(&self.path);
        self.engine == engine
            && !mount.is_empty()
            && vault_path
                .strip_prefix(mount)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

/// A parsed reply whose strings are cleared from memory when it is dropped.
struct Scrubbed(Value);

impl Deref for Scrubbed {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for Scrubbed {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl Drop for Scrubbed {
    fn drop(&mut self) {
        drain_strings(std::mem::take(&mut self.0), |text| {
            drop(Zeroizing::new(text));
        });
    }
}

/// Hands every string of `value`, member names included, to `each`, at any
/// depth. A stack and not recursion, so that no nesting the parser accepts
/// can exhaust the thread's stack.
fn drain_strings(value: Value, mut each: impl FnMut(String)) {
    let mut left = vec![value];
    while let Some(value) = left.pop() {
        match value {
            Value::String(text) => each(text),
            Value::Array(items) => left.extend(items),
            Value::Object(members) => {
                for (name, member) in members {
                    each(name);
                    left.push(member);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// What a reply that cannot be used is.
const fn unusable() -> VaultError {
    VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue)
}

/// What a reply that holds something other than a leased credential is.
pub(crate) const fn forbidden() -> VaultError {
    VaultError::NonCompliantCredential(CredentialError::ForbiddenCredentialKind)
}

/// The reply, if it is an object with an object at `data`.
fn document(body: &[u8]) -> Option<Scrubbed> {
    let limits = Limits {
        max_bytes: MAX_REPLY_BYTES,
        ..Limits::DEFAULT
    };
    let reply = Scrubbed(parse(body, &limits).ok()?);
    reply.as_object().is_some().then_some(reply)
}

/// Whether `reply` has an object at `data`.
fn has_data(reply: &Value) -> bool {
    reply.get("data").and_then(Value::as_object).is_some()
}

/// A member that is missing or `null`.
fn absent(member: Option<&Value>) -> bool {
    member.is_none_or(Value::is_null)
}

/// Move the string out of a named member without copying it. Both levels
/// are objects, including when the field name is a string of digits.
fn take_string(document: &mut Value, group: &str, field: &str) -> Option<String> {
    match document.get_mut(group)?.get_mut(field) {
        Some(Value::String(value)) => Some(std::mem::take(value)),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        )
        | None => None,
    }
}

/// Reads the reply to a read of a secret from an engine of type `engine`.
///
/// The credential is the string at `data.<field>`. It is released only
/// with a lease: a non-empty `lease_id` and a `lease_duration` above zero.
/// Without one the value is what Vault stores and does not expire: the key
/// value engine answers a read with no lease ID, with a lease duration of
/// zero (version 2) or with a cache hint that is not a lease (version 1).
///
/// A lease alone does not show that the value was issued: a key value
/// mount with `leased_passthrough` answers with one. Vault names the type of
/// engine that answered in `mount_type`, and a reply from any other type
/// than `engine` is refused. OpenBao does not send `mount_type`: the type of
/// the mount is checked before the read as well (see the module `vault`).
///
/// # Errors
/// [`CredentialError::ForbiddenCredentialKind`] for a reply without a
/// lease, one from another type of engine, and one that carries a Vault
/// token (`auth`) or a response-wrapping token (`wrap_info`);
/// [`CredentialError::InvalidSecretValue`] for any other reply that is not
/// an object of the expected types, and for a credential that is missing,
/// empty or longer than 8 KiB.
/// A reply that could not be accepted as a [`Lease`], together with any
/// revocable `lease_id` Vault had already issued in that reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RejectedLease {
    pub(crate) error: VaultError,
    pub(crate) lease_id: Option<Zeroizing<String>>,
}

fn extract_revocable_lease_id(reply: &Value) -> Option<Zeroizing<String>> {
    let seconds = reply.get("lease_duration").and_then(Value::as_u64)?;
    if seconds == 0 {
        return None;
    }
    let lease_id = reply.get("lease_id").and_then(Value::as_str)?;
    if lease_id.is_empty()
        || lease_id.len() > MAX_LEASE_ID_BYTES
        || !lease_id_is_revocable(lease_id)
    {
        return None;
    }
    Some(Zeroizing::new(lease_id.to_owned()))
}

/// Reads the reply to a read of a secret from an engine of type `engine`,
/// preserving any revocable `lease_id` when subsequent credential validation
/// rejects the reply.
pub(crate) fn read_lease_or_reject(
    body: &[u8],
    field: &str,
    engine: &str,
) -> Result<Lease, RejectedLease> {
    let mut reply = document(body).ok_or_else(|| RejectedLease {
        error: unusable(),
        lease_id: None,
    })?;
    let revocable_id = extract_revocable_lease_id(&reply);
    let reject = |error: VaultError, id: Option<Zeroizing<String>>| RejectedLease {
        error,
        lease_id: id,
    };
    if !absent(reply.get("auth")) || !absent(reply.get("wrap_info")) {
        return Err(reject(forbidden(), revocable_id));
    }
    match reply.get("mount_type") {
        None | Some(Value::Null) => {}
        Some(Value::String(answered)) if answered.is_empty() || answered == engine => {}
        Some(Value::String(_)) => return Err(reject(forbidden(), revocable_id)),
        Some(Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
            return Err(reject(unusable(), revocable_id));
        }
    }
    let Some(lease_id_str) = reply.get("lease_id").and_then(Value::as_str) else {
        return Err(reject(unusable(), revocable_id));
    };
    let Some(seconds) = reply.get("lease_duration").and_then(Value::as_u64) else {
        return Err(reject(unusable(), revocable_id));
    };
    if lease_id_str.is_empty() || seconds == 0 {
        return Err(reject(forbidden(), None));
    }
    let Some(lease_id) = revocable_id else {
        return Err(reject(unusable(), None));
    };
    if !has_data(&reply) {
        return Err(reject(unusable(), Some(lease_id)));
    }
    let Some(value) = take_string(&mut reply, "data", field) else {
        return Err(reject(unusable(), Some(lease_id)));
    };
    let value = Zeroizing::new(value);
    if value.is_empty() || value.len() > MAX_SECRET_BYTES {
        return Err(reject(unusable(), Some(lease_id)));
    }
    Ok(Lease {
        value,
        duration: Duration::from_secs(seconds),
        id: lease_id,
    })
}

#[cfg(test)]
pub(crate) fn read_lease(body: &[u8], field: &str, engine: &str) -> Result<Lease, VaultError> {
    read_lease_or_reject(body, field, engine).map_err(|rejected| rejected.error)
}

/// Reads the reply to a login.
///
/// The token is `auth.client_token`: visible ASCII only, so that it is a
/// valid header value, and at most 4 KiB. Its life is
/// `auth.lease_duration`, in seconds. A token limited to a number of uses
/// (`auth.num_uses` above zero) is refused: the adapter uses a token for
/// every read of its life, and would find it gone part way.
///
/// # Errors
/// `None` for any reply that is not that, and for a reply that is
/// response-wrapped.
pub(crate) fn read_login(body: &[u8]) -> Option<Login> {
    let mut reply = document(body)?;
    if !absent(reply.get("wrap_info")) {
        return None;
    }
    let seconds = reply
        .pointer("/auth/lease_duration")
        .and_then(Value::as_u64)?;
    match reply.pointer("/auth/num_uses") {
        None | Some(Value::Null) => {}
        Some(uses) if uses.as_u64() == Some(0) => {}
        Some(_) => return None,
    }
    let token = Zeroizing::new(take_string(&mut reply, "auth", "client_token")?);
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    Some(Login {
        token,
        duration: Duration::from_secs(seconds),
    })
}

/// Reads the reply to `GET /v1/sys/internal/ui/mounts/<path>`: the type of
/// the engine mounted at the path (`data.type`) and where it is mounted
/// (`data.path`).
///
/// # Errors
/// `None` for any reply that is not that.
pub(crate) fn read_mount(body: &[u8]) -> Option<Mount> {
    let mut reply = document(body)?;
    if !has_data(&reply) {
        return None;
    }
    let engine = take_string(&mut reply, "data", "type")?;
    let path = take_string(&mut reply, "data", "path")?;
    (!engine.is_empty() && !path.is_empty()).then_some(Mount { engine, path })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    fn lease_of(body: &str, field: &str) -> Result<(String, u64), VaultError> {
        read_lease(body.as_bytes(), field, "database")
            .map(|lease| (lease.value.as_str().to_owned(), lease.duration.as_secs()))
    }

    fn lease(body: &str) -> Result<(String, u64), VaultError> {
        lease_of(body, "password")
    }

    #[test]
    fn a_leased_value_is_read() {
        for body in [
            // Vault, which names the engine that answered.
            r#"{"request_id":"r","lease_id":"database/creds/billing/abc","renewable":true,"lease_duration":240,"data":{"password":"A1a-secret-value","username":"v-cert-billing"},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"database"}"#,
            // OpenBao, which does not.
            r#"{"request_id":"r","lease_id":"database/creds/billing/abc","renewable":true,"lease_duration":240,"data":{"password":"A1a-secret-value","username":"v-cert-billing"},"wrap_info":null,"warnings":null,"auth":null}"#,
            r#"{"lease_id":"x","lease_duration":240,"data":{"password":"A1a-secret-value"},"mount_type":""}"#,
            r#"{"lease_id":"x","lease_duration":240,"data":{"password":"A1a-secret-value"},"mount_type":null}"#,
        ] {
            assert_eq!(
                lease(body),
                Ok(("A1a-secret-value".to_owned(), 240)),
                "{body}"
            );
        }
    }

    #[test]
    fn a_value_without_a_lease_is_a_stored_secret() {
        for body in [
            // Key value version 1: a cache hint, no lease.
            r#"{"lease_id":"","lease_duration":2764800,"data":{"password":"A1a-secret-value"},"wrap_info":null,"auth":null}"#,
            // Key value version 2.
            r#"{"lease_id":"","lease_duration":0,"data":{"data":{"password":"A1a-secret-value"},"metadata":{}},"wrap_info":null,"auth":null}"#,
            r#"{"lease_id":"x","lease_duration":0,"data":{"password":"A1a-secret-value"}}"#,
            // A reply that carries a Vault token, or a wrapping token.
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"auth":{"client_token":"hvs.x"}}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"wrap_info":{"token":"hvs.x"}}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"auth":false}"#,
            // A key value version 1 mount with `leased_passthrough`, as
            // Vault 1.18.5 answers: a lease, from the key value engine.
            r#"{"request_id":"r","lease_id":"lkv/finance/api/Wq3b","renewable":true,"lease_duration":120,"data":{"password":"A1a-secret-value","ttl":"2m"},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"kv"}"#,
            // A lease from any other engine than the configured one.
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"mount_type":"aws"}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"mount_type":"Database"}"#,
        ] {
            assert_eq!(
                lease(body),
                Err(VaultError::NonCompliantCredential(
                    CredentialError::ForbiddenCredentialKind
                )),
                "{body}"
            );
        }
    }

    #[test]
    fn anything_else_is_unusable() {
        let long_secret = format!(
            r#"{{"lease_id":"x","lease_duration":60,"data":{{"password":"{}"}}}}"#,
            "a".repeat(MAX_SECRET_BYTES + 1)
        );
        let long_lease = format!(
            r#"{{"lease_id":"{}","lease_duration":60,"data":{{"password":"A1a-secret-value"}}}}"#,
            "a".repeat(MAX_LEASE_ID_BYTES + 1)
        );
        let large = format!(
            r#"{{"lease_id":"x","lease_duration":60,"data":{{"password":"A1a-secret-value","pad":"{}"}}}}"#,
            "a".repeat(MAX_REPLY_BYTES)
        );
        for body in [
            "",
            "null",
            "[]",
            r#"["x",60,{"password":"A1a-secret-value"}]"#,
            "{",
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"lease_id":"y"}"#,
            r#"{"lease_id":7,"lease_duration":60,"data":{"password":"A1a-secret-value"}}"#,
            r#"{"lease_id":"x","lease_duration":"60","data":{"password":"A1a-secret-value"}}"#,
            r#"{"lease_id":"x","lease_duration":-60,"data":{"password":"A1a-secret-value"}}"#,
            r#"{"lease_id":"x","lease_duration":60.5,"data":{"password":"A1a-secret-value"}}"#,
            r#"{"lease_id":"x","lease_duration":60}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":null}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":["A1a-secret-value"]}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"username":"A1a-secret-value"}}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":12345678901}}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":["A1a-secret-value"]}}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":""}}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"mount_type":7}"#,
            r#"{"lease_id":"x","lease_duration":60,"data":{"password":"A1a-secret-value"},"mount_type":["database"]}"#,
            long_secret.as_str(),
            long_lease.as_str(),
            large.as_str(),
        ] {
            assert_eq!(
                lease(body),
                Err(VaultError::NonCompliantCredential(
                    CredentialError::InvalidSecretValue
                )),
                "{}",
                body.chars().take(120).collect::<String>()
            );
        }
    }

    #[test]
    fn a_field_named_by_a_number_does_not_index_an_array() {
        assert_eq!(
            lease_of(
                r#"{"lease_id":"x","lease_duration":60,"data":["A1a-secret-value"]}"#,
                "0"
            ),
            Err(VaultError::NonCompliantCredential(
                CredentialError::InvalidSecretValue
            ))
        );
        assert_eq!(
            lease_of(
                r#"{"lease_id":"x","lease_duration":60,"data":{"0":"A1a-secret-value"}}"#,
                "0"
            ),
            Ok(("A1a-secret-value".to_owned(), 60))
        );
    }

    #[test]
    fn every_string_of_a_reply_is_handed_over_to_be_cleared() {
        let reply = parse(
            br#"{"lease_id":"lease-1","data":{"password":"pw-1","nested":[["deep-1",{"key-1":"deep-2"}],7,null,true]},"auth":null}"#,
            &Limits::DEFAULT,
        )
        .unwrap();
        let mut seen = Vec::new();
        drain_strings(reply, |text| seen.push(text));
        seen.sort();
        assert_eq!(
            seen,
            [
                "auth", "data", "deep-1", "deep-2", "key-1", "lease-1", "lease_id", "nested",
                "password", "pw-1"
            ]
        );
        // As deep as the parser allows, without recursion.
        let deep = format!("{}\"x\"{}", "[".repeat(63), "]".repeat(63));
        let mut count = 0_usize;
        drain_strings(parse(deep.as_bytes(), &Limits::DEFAULT).unwrap(), |_| {
            count = count.saturating_add(1);
        });
        assert_eq!(count, 1);
    }

    #[test]
    fn a_login_is_read() {
        for body in [
            r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.CAESIabc","accessor":"a","policies":["default","egress"],"lease_duration":300,"renewable":true,"token_type":"service","num_uses":0},"mount_type":""}"#,
            r#"{"auth":{"client_token":"hvs.CAESIabc","lease_duration":300}}"#,
        ] {
            let login = read_login(body.as_bytes()).unwrap();
            assert_eq!(login.token.as_str(), "hvs.CAESIabc");
            assert_eq!(login.duration, Duration::from_secs(300));
        }
    }

    #[test]
    fn a_login_that_is_not_one_is_refused() {
        let long = format!(
            r#"{{"auth":{{"client_token":"{}","lease_duration":300}}}}"#,
            "a".repeat(MAX_TOKEN_BYTES + 1)
        );
        for body in [
            "[]",
            r#"{"auth":null}"#,
            r#"{"auth":{"lease_duration":300}}"#,
            r#"{"auth":{"client_token":"hvs.x"}}"#,
            r#"{"auth":{"client_token":"","lease_duration":300}}"#,
            r#"{"auth":{"client_token":"hvs.x y","lease_duration":300}}"#,
            "{\"auth\":{\"client_token\":\"hvs.x\\r\\nX-Other: 1\",\"lease_duration\":300}}",
            r#"{"auth":{"client_token":"hvs.é","lease_duration":300}}"#,
            r#"{"auth":{"client_token":7,"lease_duration":300}}"#,
            r#"{"auth":{"client_token":"hvs.x","lease_duration":-1}}"#,
            r#"{"auth":{"client_token":"hvs.x","lease_duration":300},"wrap_info":{"token":"t"}}"#,
            r#"{"auth":[{"client_token":"hvs.x","lease_duration":300}]}"#,
            // A token that runs out after a number of uses.
            r#"{"auth":{"client_token":"hvs.x","lease_duration":300,"num_uses":5}}"#,
            r#"{"auth":{"client_token":"hvs.x","lease_duration":300,"num_uses":"0"}}"#,
            r#"{"auth":{"client_token":"hvs.x","lease_duration":300,"num_uses":-1}}"#,
            long.as_str(),
        ] {
            assert!(
                read_login(body.as_bytes()).is_none(),
                "{}",
                body.chars().take(120).collect::<String>()
            );
        }
    }

    #[test]
    fn a_mount_is_read_and_says_what_it_serves() {
        // As Vault 1.18.5 and OpenBao 2.7.3 answer, trimmed.
        let mount = read_mount(
            br#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":{"accessor":"database_1","config":{"default_lease_ttl":0},"description":"","options":null,"path":"database/","type":"database","uuid":"u"},"wrap_info":null,"warnings":null,"auth":null}"#,
        )
        .unwrap();
        assert_eq!(mount.engine, "database");
        assert!(mount.serves("database/creds/billing", "database"));
        assert!(mount.serves("database", "database"));
        assert!(!mount.serves("database/creds/billing", "kv"));
        assert!(!mount.serves("databases/creds/billing", "database"));
        assert!(!mount.serves("other/database/creds/billing", "database"));
        let nested = Mount {
            engine: "database".to_owned(),
            path: "team/database/".to_owned(),
        };
        assert!(nested.serves("team/database/creds/billing", "database"));
        assert!(!nested.serves("database/creds/billing", "database"));
        let empty = Mount {
            engine: "database".to_owned(),
            path: "/".to_owned(),
        };
        assert!(!empty.serves("database/creds/billing", "database"));
        for body in [
            "[]",
            r#"{"data":null}"#,
            r#"{"data":["database","database/"]}"#,
            r#"{"data":{"type":"database"}}"#,
            r#"{"data":{"path":"database/"}}"#,
            r#"{"data":{"type":7,"path":"database/"}}"#,
            r#"{"data":{"type":"","path":"database/"}}"#,
            r#"{"data":{"type":"database","path":""}}"#,
        ] {
            assert!(read_mount(body.as_bytes()).is_none(), "{body}");
        }
    }

    #[test]
    fn a_rejected_leased_reply_keeps_its_revocable_lease_id() {
        let Err(missing_field) = read_lease_or_reject(
            br#"{"lease_id":"database/creds/billing/abc123","lease_duration":120,"data":{"username":"v-cert"}}"#,
            "password",
            "database",
        ) else {
            panic!("expected missing field rejection");
        };
        assert_eq!(
            missing_field.error,
            VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue)
        );
        assert_eq!(
            missing_field.lease_id.as_deref().map(String::as_str),
            Some("database/creds/billing/abc123")
        );

        let Err(wrong_mount) = read_lease_or_reject(
            br#"{"lease_id":"lkv/finance/api/Wq3b","lease_duration":120,"data":{"password":"A1a-secret-value"},"mount_type":"kv"}"#,
            "password",
            "database",
        ) else {
            panic!("expected wrong mount rejection");
        };
        assert_eq!(
            wrong_mount.error,
            VaultError::NonCompliantCredential(CredentialError::ForbiddenCredentialKind)
        );
        assert_eq!(
            wrong_mount.lease_id.as_deref().map(String::as_str),
            Some("lkv/finance/api/Wq3b")
        );

        let Err(unleased) = read_lease_or_reject(
            br#"{"lease_id":"","lease_duration":0,"data":{"username":"v-cert"}}"#,
            "password",
            "database",
        ) else {
            panic!("expected unleased rejection");
        };
        assert!(unleased.lease_id.is_none());

        let Err(unsafe_id) = read_lease_or_reject(
            br#"{"lease_id":"bad\"id","lease_duration":120,"data":{"username":"v-cert"}}"#,
            "password",
            "database",
        ) else {
            panic!("expected unsafe lease_id rejection");
        };
        assert!(unsafe_id.lease_id.is_none());
    }
}
