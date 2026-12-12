//! Vault's replies, read by hand from the parsed document.
//!
//! Only the members the adapter needs are read, and each is checked for its
//! type: a reply is never mapped onto a structure by a derived
//! deserializer, which would also accept an array in place of an object.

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
}

/// A Vault token and how long it lives. A duration of zero is a token with
/// no expiry.
pub(crate) struct Login {
    pub(crate) token: Zeroizing<String>,
    pub(crate) duration: Duration,
}

/// What a reply that cannot be used is.
const fn unusable() -> VaultError {
    VaultError::NonCompliantCredential(CredentialError::InvalidSecretValue)
}

/// What a reply that holds something other than a leased credential is.
const fn forbidden() -> VaultError {
    VaultError::NonCompliantCredential(CredentialError::ForbiddenCredentialKind)
}

fn document(body: &[u8]) -> Option<Value> {
    let limits = Limits {
        max_bytes: MAX_REPLY_BYTES,
        ..Limits::DEFAULT
    };
    parse(body, &limits)
        .ok()
        .filter(|value| value.as_object().is_some())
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

/// Reads the reply to a read of a secret.
///
/// The credential is the string at `data.<field>`. It is released only
/// with a lease: a non-empty `lease_id` and a `lease_duration` above zero.
/// Without one the value is what Vault stores and does not expire: the key
/// value engine answers a read with no lease ID, with a lease duration of
/// zero (version 2) or with a cache hint that is not a lease (version 1).
///
/// # Errors
/// [`CredentialError::ForbiddenCredentialKind`] for a reply without a
/// lease, or one that carries a Vault token (`auth`) or a response-wrapping
/// token (`wrap_info`); [`CredentialError::InvalidSecretValue`] for any
/// other reply that is not an object of the expected types, and for a
/// credential that is missing, empty or longer than 8 KiB.
pub(crate) fn read_lease(body: &[u8], field: &str) -> Result<Lease, VaultError> {
    let mut reply = document(body).ok_or_else(unusable)?;
    if !absent(reply.get("auth")) || !absent(reply.get("wrap_info")) {
        return Err(forbidden());
    }
    let lease_id = reply
        .get("lease_id")
        .and_then(Value::as_str)
        .ok_or_else(unusable)?;
    let seconds = reply
        .get("lease_duration")
        .and_then(Value::as_u64)
        .ok_or_else(unusable)?;
    if lease_id.is_empty() || seconds == 0 {
        return Err(forbidden());
    }
    if lease_id.len() > MAX_LEASE_ID_BYTES {
        return Err(unusable());
    }
    let value = take_string(&mut reply, "data", field).ok_or_else(unusable)?;
    let value = Zeroizing::new(value);
    if value.is_empty() || value.len() > MAX_SECRET_BYTES {
        return Err(unusable());
    }
    Ok(Lease {
        value,
        duration: Duration::from_secs(seconds),
    })
}

/// Reads the reply to a login.
///
/// The token is `auth.client_token`: visible ASCII only, so that it is a
/// valid header value, and at most 4 KiB. Its life is
/// `auth.lease_duration`, in seconds.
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    fn lease(body: &str) -> Result<(String, u64), VaultError> {
        read_lease(body.as_bytes(), "password")
            .map(|lease| (lease.value.as_str().to_owned(), lease.duration.as_secs()))
    }

    #[test]
    fn numeric_fields_are_object_members_not_array_offsets() {
        let object = br#"{"lease_id":"x","lease_duration":60,"data":{"0":"example"}}"#;
        let array = br#"{"lease_id":"x","lease_duration":60,"data":["example"]}"#;
        assert!(read_lease(object, "0").is_ok());
        assert!(matches!(
            read_lease(array, "0"),
            Err(VaultError::NonCompliantCredential(
                CredentialError::InvalidSecretValue
            ))
        ));
    }

    #[test]
    fn a_leased_value_is_read() {
        assert_eq!(
            lease(
                r#"{"request_id":"r","lease_id":"database/creds/billing/abc","renewable":true,"lease_duration":240,"data":{"password":"A1a-secret-value","username":"v-cert-billing"},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"database"}"#
            ),
            Ok(("A1a-secret-value".to_owned(), 240))
        );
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
    fn a_login_is_read() {
        let login = read_login(
            br#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.CAESIabc","accessor":"a","policies":["default","egress"],"lease_duration":300,"renewable":true,"token_type":"service"},"mount_type":""}"#,
        )
        .unwrap();
        assert_eq!(login.token.as_str(), "hvs.CAESIabc");
        assert_eq!(login.duration, Duration::from_secs(300));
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
            long.as_str(),
        ] {
            assert!(
                read_login(body.as_bytes()).is_none(),
                "{}",
                body.chars().take(120).collect::<String>()
            );
        }
    }
}
