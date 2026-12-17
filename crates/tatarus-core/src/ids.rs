//! Identifiers.
//!
//! Each identifier is a distinct type, so a transaction ID cannot be passed
//! where an operation ID is expected, and each is checked when it is built.
//! Identifiers arrive from tokens, headers, configuration and other services,
//! which are all trust boundaries. The checks here are deliberately narrow:
//! a fixed alphabet and a fixed length, so that an identifier is always safe to
//! put in a log line, a file name, a metric label or a SQL parameter.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::spiffe::SpiffeId;

/// Why a string is not a valid identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The value is empty or longer than the type allows.
    #[error("{kind}: length {len} is outside {min}..={max}")]
    Length {
        /// The identifier type that was being parsed.
        kind: &'static str,
        /// The length that was found, in bytes.
        len: usize,
        /// The shortest accepted length.
        min: usize,
        /// The longest accepted length.
        max: usize,
    },
    /// The value contains a character outside the type's alphabet, or does not
    /// have the type's shape.
    #[error("{kind}: {detail}")]
    Shape {
        /// The identifier type that was being parsed.
        kind: &'static str,
        /// What was wrong. Never echoes the input.
        detail: &'static str,
    },
}

fn check_len(kind: &'static str, s: &str, min: usize, max: usize) -> Result<(), IdError> {
    let len = s.len();
    if len < min || len > max {
        return Err(IdError::Length {
            kind,
            len,
            min,
            max,
        });
    }
    Ok(())
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

/// Checks the canonical textual form of a UUID: 8-4-4-4-12 lowercase hex.
fn is_canonical_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, &b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => is_lower_hex(b),
    })
}

/// Formats 16 random bytes as a version 4 UUID in canonical lowercase form.
fn uuid_v4_from(mut bytes: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // RFC 9562 section 5.4: version 4 in the high nibble of octet 6, variant
    // 0b10 in the two high bits of octet 8.
    if let Some(b) = bytes.get_mut(6) {
        *b = (*b & 0x0f) | 0x40;
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    let mut out = String::with_capacity(36);
    for (i, byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        out.push(char::from(HEX.get(hi).copied().unwrap_or(b'0')));
        out.push(char::from(HEX.get(lo).copied().unwrap_or(b'0')));
    }
    out
}

/// Implements the parts every string identifier shares: borrowing as `&str`,
/// `Display`, `FromStr`, and serde through the validating constructor.
macro_rules! string_id_common {
    ($name:ident) => {
        impl $name {
            /// The identifier as text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                Self::parse(&s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

/// An identifier made of a fixed prefix and a canonical UUID.
macro_rules! prefixed_uuid_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal, $kind:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// The fixed prefix of this identifier type.
            pub const PREFIX: &'static str = $prefix;

            /// Parses the textual form.
            ///
            /// # Errors
            /// Returns [`IdError`] when the prefix is missing or the rest is
            /// not a canonical lowercase UUID.
            pub fn parse(s: &str) -> Result<Self, IdError> {
                let rest = s.strip_prefix($prefix).ok_or(IdError::Shape {
                    kind: $kind,
                    detail: concat!("must start with \"", $prefix, "\""),
                })?;
                if !is_canonical_uuid(rest) {
                    return Err(IdError::Shape {
                        kind: $kind,
                        detail: "must end with a canonical lowercase UUID",
                    });
                }
                Ok(Self(s.to_owned()))
            }

            /// Builds a new identifier from 16 bytes the caller drew from a
            /// cryptographically secure random source.
            #[must_use]
            pub fn from_random(bytes: [u8; 16]) -> Self {
                let mut s = String::with_capacity($prefix.len().saturating_add(36));
                s.push_str($prefix);
                s.push_str(&uuid_v4_from(bytes));
                Self(s)
            }
        }

        string_id_common!($name);
    };
}

prefixed_uuid_id!(
    /// The root delegation ID of a delegation tree.
    ///
    /// It is minted once when a request enters, copied unchanged into every
    /// token that descends from that request, and is the key under which taint,
    /// budgets and revocation are kept. Textual form: `del-` and a UUID.
    Txn,
    "del-",
    "txn"
);

prefixed_uuid_id!(
    /// Identifies one dispatched call across the three records that describe
    /// it: the dispatch intent, the Token Service's mint log and the receipt.
    /// Textual form: `op-` and a UUID.
    OperationId,
    "op-",
    "operation id"
);

prefixed_uuid_id!(
    /// Identifies an approval ticket held by the Token Service. Textual form:
    /// `apr-` and a UUID.
    TicketId,
    "apr-",
    "approval ticket id"
);

prefixed_uuid_id!(
    /// The `jti` claim of a delegation token. Textual form: a UUID with no
    /// prefix.
    Jti,
    "",
    "jti"
);

/// An identifier with a fixed alphabet and length range.
macro_rules! charset_id {
    (
        $(#[$meta:meta])*
        $name:ident, $kind:literal, $min:literal..=$max:literal,
        |$b:ident, $i:ident, $len:ident| $ok:expr, $detail:literal
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parses the textual form.
            ///
            /// # Errors
            /// Returns [`IdError`] when the length or the alphabet is wrong.
            pub fn parse(s: &str) -> Result<Self, IdError> {
                check_len($kind, s, $min, $max)?;
                let $len = s.len();
                let ok = s.bytes().enumerate().all(|($i, $b)| {
                    let _ = ($i, $len);
                    $ok
                });
                if !ok {
                    return Err(IdError::Shape { kind: $kind, detail: $detail });
                }
                Ok(Self(s.to_owned()))
            }
        }

        string_id_common!($name);
    };
}

charset_id!(
    /// A tenant. A tenant is a namespace, and an enforcement point takes it
    /// only from what it has verified: the namespace of the route a call
    /// arrived on and the namespace in the caller's SPIFFE ID. Nothing in a
    /// header or a body can name one.
    ///
    /// The form is an RFC 1123 DNS label: 1 to 63 characters of lowercase
    /// letters, digits and hyphens, starting and ending with a letter or digit.
    Namespace,
    "namespace",
    1..=63,
    |b, i, len| b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || (b == b'-' && i != 0 && i.saturating_add(1) != len),
    "must be an RFC 1123 label: lowercase letters, digits and inner hyphens"
);

charset_id!(
    /// The name of a Registry entry: an agent, a tool server or another
    /// backend. Same form as [`Namespace`].
    BackendName,
    "backend name",
    1..=63,
    |b, i, len| b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || (b == b'-' && i != 0 && i.saturating_add(1) != len),
    "must be an RFC 1123 label: lowercase letters, digits and inner hyphens"
);

charset_id!(
    /// The name of a route on an enforcement point. Same form as
    /// [`Namespace`].
    RouteId,
    "route id",
    1..=63,
    |b, i, len| b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || (b == b'-' && i != 0 && i.saturating_add(1) != len),
    "must be an RFC 1123 label: lowercase letters, digits and inner hyphens"
);

charset_id!(
    /// The name of a tool as its server declares it and the Registry pins it.
    /// 1 to 128 characters of ASCII letters, digits, `_`, `-` and `.`.
    ///
    /// The alphabet is narrower than some servers use. A tool whose name falls
    /// outside it cannot be registered, which is the intended result: the name
    /// is shown to approvers and written into receipts, and must not be able to
    /// carry markup, whitespace or look-alike characters.
    ToolName,
    "tool name",
    1..=128,
    |b, i, len| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.',
    "must be ASCII letters, digits, '_', '-' or '.'"
);

charset_id!(
    /// A key identifier, as it appears in a JOSE `kid` header and in a DSSE
    /// `keyid`. 1 to 128 characters of ASCII letters, digits, `_`, `-`, `.`
    /// and `:`.
    KeyId,
    "key id",
    1..=128,
    |b, i, len| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b':',
    "must be ASCII letters, digits, '_', '-', '.' or ':'"
);

charset_id!(
    /// The instance of a workload: the pod UID that workload attestation bound
    /// into the workload's certificate.
    ///
    /// The form is an RFC 1123 DNS label (a Kubernetes UID is a lowercase
    /// UUID, which is one), because the instance travels in the certificate as
    /// a DNS name: see [`PodUid::to_dns_san`].
    PodUid,
    "pod uid",
    1..=63,
    |b, i, len| b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || (b == b'-' && i != 0 && i.saturating_add(1) != len),
    "must be an RFC 1123 label: lowercase letters, digits and inner hyphens"
);

impl PodUid {
    /// The DNS suffix under which a workload certificate names its pod
    /// instance.
    ///
    /// An X.509-SVID carries exactly one URI name, the SPIFFE ID, so the
    /// instance cannot be a second URI. It is carried as a DNS subject
    /// alternative name `<pod-uid>.pod.tatarusgate.internal`, which the
    /// identity issuer adds from the pod UID it attested. `.internal` is
    /// reserved for private use and never resolves publicly. The architecture
    /// specification says tokens are bound to the pod instance "as SPIRE
    /// attested it" and does not fix the encoding; this is the encoding this
    /// implementation chose.
    pub const SAN_SUFFIX: &'static str = ".pod.tatarusgate.internal";

    /// The DNS subject alternative name that carries this instance.
    #[must_use]
    pub fn to_dns_san(&self) -> String {
        format!("{}{}", self.0, Self::SAN_SUFFIX)
    }

    /// Reads the instance from a DNS subject alternative name. Returns `None`
    /// for a name that does not have the suffix or whose first label is not a
    /// valid pod UID.
    #[must_use]
    pub fn from_dns_san(san: &str) -> Option<Self> {
        Self::parse(san.strip_suffix(Self::SAN_SUFFIX)?).ok()
    }
}

charset_id!(
    /// A W3C trace ID: 32 lowercase hexadecimal characters, not all zero.
    TraceId,
    "trace id",
    32..=32,
    |b, i, len| is_lower_hex(b),
    "must be 32 lowercase hexadecimal characters"
);

charset_id!(
    /// The name of a scope at one backend, such as `ledger:read`. 1 to 64
    /// characters of lowercase letters, digits, `:`, `.`, `_` and `-`,
    /// starting with a letter or digit.
    ///
    /// A scope means something only at its audience. The Registry maps each
    /// scope of a backend to the tools it covers, and the Token Service
    /// narrows authority on typed grants (backend and scope together), never
    /// by comparing scope strings across audiences.
    ScopeName,
    "scope name",
    1..=64,
    |b, i, len| b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || (i != 0 && (b == b':' || b == b'.' || b == b'_' || b == b'-')),
    "must be lowercase letters, digits, ':', '.', '_' or '-', starting with a letter or digit"
);

charset_id!(
    /// An opaque identifier of a person in an administrative or approving
    /// role, such as `person:7f3a9c`. 1 to 128 characters of ASCII letters,
    /// digits, `:`, `.`, `_` and `-`.
    ///
    /// It is never an e-mail address or a name. Two-person rules count
    /// distinct values of this type, so one person with two keys counts once.
    PersonId,
    "person id",
    1..=128,
    |b, i, len| b.is_ascii_alphanumeric() || b == b':' || b == b'.' || b == b'_' || b == b'-',
    "must be ASCII letters, digits, ':', '.', '_' or '-'"
);

charset_id!(
    /// The name of an approver group or of a rota. Same form as
    /// [`Namespace`].
    GroupName,
    "group name",
    1..=63,
    |b, i, len| b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || (b == b'-' && i != 0 && i.saturating_add(1) != len),
    "must be an RFC 1123 label: lowercase letters, digits and inner hyphens"
);

impl Namespace {
    /// Whether the name is reserved by the platform and can never be a
    /// tenant. `platform` is the owner segment of every platform-floor rule
    /// (see [`RuleId::PLATFORM`]), so a tenant of that name could write rules
    /// that pass for the floor's.
    #[must_use]
    pub fn is_reserved(&self) -> bool {
        self.0 == RuleId::PLATFORM
    }
}

impl TraceId {
    /// A trace ID of all zeros is invalid in W3C Trace Context and must be
    /// replaced, never propagated.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        self.0.bytes().all(|b| b == b'0')
    }
}

/// The opaque handle of a human user.
///
/// The Token Service maps the identity provider's issuer and subject to this
/// value once. It is never an e-mail address or a name, and it is what tokens,
/// receipts and telemetry carry. Textual form: `usr_` and 16 lowercase
/// hexadecimal characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UserHandle(String);

impl UserHandle {
    /// The fixed prefix of a user handle.
    pub const PREFIX: &'static str = "usr_";

    /// Parses the textual form.
    ///
    /// # Errors
    /// Returns [`IdError`] when the prefix or the 16 hexadecimal characters
    /// are missing.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let rest = s.strip_prefix(Self::PREFIX).ok_or(IdError::Shape {
            kind: "user handle",
            detail: "must start with \"usr_\"",
        })?;
        if rest.len() != 16 || !rest.bytes().all(is_lower_hex) {
            return Err(IdError::Shape {
                kind: "user handle",
                detail: "must end with 16 lowercase hexadecimal characters",
            });
        }
        Ok(Self(s.to_owned()))
    }

    /// Builds a handle from 8 bytes. The Token Service derives them with a
    /// keyed function from the identity provider's issuer and subject, so the
    /// handle is stable for a person and reveals nothing about them.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 8]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(20);
        s.push_str(Self::PREFIX);
        for byte in bytes {
            s.push(char::from(
                HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'),
            ));
            s.push(char::from(
                HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'),
            ));
        }
        Self(s)
    }
}

string_id_common!(UserHandle);

/// The originating principal of a delegation tree: the `sub` claim.
///
/// It never changes down the tree. For work a person started it is that
/// person's opaque [`UserHandle`]. For a scheduled run it is the service
/// identity that owns the schedule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Subject {
    /// A human user, by opaque handle.
    User(UserHandle),
    /// A service that owns scheduled work, by SPIFFE ID.
    Service(SpiffeId),
}

impl Subject {
    /// Parses a `sub` claim.
    ///
    /// # Errors
    /// Returns [`IdError`] when the value is neither a user handle nor a
    /// SPIFFE ID.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        if s.starts_with(UserHandle::PREFIX) {
            return UserHandle::parse(s).map(Self::User);
        }
        if s.starts_with("spiffe://") {
            return SpiffeId::parse(s)
                .map(Self::Service)
                .map_err(|_| IdError::Shape {
                    kind: "subject",
                    detail: "service subject is not a valid SPIFFE ID",
                });
        }
        Err(IdError::Shape {
            kind: "subject",
            detail: "must be a user handle or a SPIFFE ID",
        })
    }

    /// The user handle, when the subject is a person.
    #[must_use]
    pub fn as_user(&self) -> Option<&UserHandle> {
        match self {
            Self::User(u) => Some(u),
            Self::Service(_) => None,
        }
    }

    /// The subject as text, as it appears in a token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::User(u) => u.as_str(),
            Self::Service(s) => s.as_str(),
        }
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Subject {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Subject {
    type Error = IdError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<Subject> for String {
    fn from(v: Subject) -> String {
        v.as_str().to_owned()
    }
}

/// The identifier of a policy rule, qualified by the namespace that owns it.
///
/// Textual form: `<owner>::<name>`. The owner is a tenant namespace, or the
/// reserved word `platform` for the platform floor. Qualifying every rule means
/// two teams cannot collide with or shadow each other, and an approval given
/// for one rule can never satisfy another.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuleId(String);

impl RuleId {
    /// The owner segment of every platform-floor rule.
    pub const PLATFORM: &'static str = "platform";
    const SEPARATOR: &'static str = "::";

    /// Parses the qualified form `<owner>::<name>`.
    ///
    /// # Errors
    /// Returns [`IdError`] when the separator is missing, the owner is not a
    /// valid namespace, or the name is empty, too long or outside
    /// `[a-z0-9][a-z0-9._-]*`.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        check_len("rule id", s, 4, 192)?;
        let (owner, name) = s.split_once(Self::SEPARATOR).ok_or(IdError::Shape {
            kind: "rule id",
            detail: "must have the form <owner>::<name>",
        })?;
        Namespace::parse(owner).map_err(|_| IdError::Shape {
            kind: "rule id",
            detail: "owner must be a namespace or \"platform\"",
        })?;
        Self::check_name(name)?;
        Ok(Self(s.to_owned()))
    }

    /// Qualifies a rule name with its owner.
    ///
    /// # Errors
    /// Returns [`IdError`] when the name is not a valid rule name.
    pub fn qualify(owner: &Namespace, name: &str) -> Result<Self, IdError> {
        Self::check_name(name)?;
        Ok(Self(format!("{owner}{}{name}", Self::SEPARATOR)))
    }

    fn check_name(name: &str) -> Result<(), IdError> {
        check_len("rule name", name, 1, 127)?;
        let ok = name.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || (i != 0 && (b == b'.' || b == b'_' || b == b'-'))
        });
        if !ok {
            return Err(IdError::Shape {
                kind: "rule name",
                detail: "must match [a-z0-9][a-z0-9._-]*",
            });
        }
        Ok(())
    }

    /// The owner segment: a namespace, or `platform`.
    #[must_use]
    pub fn owner(&self) -> &str {
        self.0
            .split_once(Self::SEPARATOR)
            .map_or("", |(owner, _)| owner)
    }

    /// The name segment.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0
            .split_once(Self::SEPARATOR)
            .map_or("", |(_, name)| name)
    }

    /// Whether the rule belongs to the platform floor.
    #[must_use]
    pub fn is_platform(&self) -> bool {
        self.owner() == Self::PLATFORM
    }
}

string_id_common!(RuleId);

/// The canonical HTTPS resource URI of one backend: the value of a token's
/// `aud` claim and of the RFC 8707 `resource` parameter.
///
/// Audiences are compared as exact strings, so only one spelling of each URI
/// may exist. This type accepts only that spelling and rejects everything
/// else, instead of normalising: scheme `https`, a lowercase DNS host, an
/// optional non-default port, and a path of unreserved characters with no dot
/// segments, no empty segments, no trailing slash, no query and no fragment.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourceUri(String);

/// Whether a DNS label is a number as the resolver library reads one inside an IPv4 literal:
/// decimal digits only (an octal part is a run of digits with a leading zero, so it is
/// covered), or `0x` and hexadecimal digits. `0x` alone counts, because it reads as zero. The
/// label is already known to be lowercase.
fn is_resolver_number(label: &[u8]) -> bool {
    match label.strip_prefix(b"0x") {
        Some(digits) => digits.iter().all(u8::is_ascii_hexdigit),
        None => label.iter().all(u8::is_ascii_digit),
    }
}

impl ResourceUri {
    const KIND: &'static str = "resource uri";

    /// Parses a canonical resource URI.
    ///
    /// # Errors
    /// Returns [`IdError`] when the value is not in the single canonical form
    /// described on the type.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        check_len(Self::KIND, s, 12, 2048)?;
        let shape = |detail| IdError::Shape {
            kind: Self::KIND,
            detail,
        };
        let rest = s
            .strip_prefix("https://")
            .ok_or_else(|| shape("scheme must be https"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        Self::check_host(host)?;
        if let Some(port) = port {
            let ok = !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit())
                && !port.starts_with('0')
                && port.parse::<u16>().is_ok()
                && port != "443";
            if !ok {
                return Err(shape(
                    "port must be a non-default decimal port with no leading zero",
                ));
            }
        }
        if !path.is_empty() {
            if path.ends_with('/') {
                return Err(shape("path must not end with '/'"));
            }
            for segment in path.split('/').skip(1) {
                let ok = !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
                    });
                if !ok {
                    return Err(shape(
                        "path segments must be non-empty, not '.' or '..', and unreserved characters only",
                    ));
                }
            }
        }
        Ok(Self(s.to_owned()))
    }

    fn check_host(host: &str) -> Result<(), IdError> {
        let shape = |detail| IdError::Shape {
            kind: Self::KIND,
            detail,
        };
        if host.is_empty() || host.len() > 253 {
            return Err(shape("host must be 1 to 253 characters"));
        }
        let mut last_label_numeric = false;
        for label in host.split('.') {
            let bytes = label.as_bytes();
            let edges_ok = bytes
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && bytes
                    .last()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            let ok = !bytes.is_empty()
                && bytes.len() <= 63
                && edges_ok
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
            if !ok {
                return Err(shape("host must be a lowercase DNS name"));
            }
            last_label_numeric = is_resolver_number(bytes);
        }
        // A host whose last label is a number is an IPv4 literal, or would be read as one by
        // the resolver. `inet_aton` and the `getaddrinfo` built on it read every part in
        // decimal, octal or hexadecimal, so `127.0.0.0x1` and `0xa9fea9fe` are 127.0.0.1 and
        // the cloud metadata address. Audiences are names, never addresses.
        if last_label_numeric {
            return Err(shape("host must be a DNS name, not an IP address"));
        }
        Ok(())
    }

    /// The host name, without the port.
    #[must_use]
    pub fn host(&self) -> &str {
        let rest = self.0.strip_prefix("https://").unwrap_or(&self.0);
        let authority = rest.split('/').next().unwrap_or(rest);
        authority.split(':').next().unwrap_or(authority)
    }

    /// The path, as a request to the resource carries it: `/` when the URI
    /// has none. The type admits one spelling of a path, so a request path
    /// can be compared with this one byte for byte.
    #[must_use]
    pub fn path(&self) -> &str {
        let rest = self.0.strip_prefix("https://").unwrap_or(&self.0);
        match rest.find('/') {
            Some(i) => rest.get(i..).unwrap_or("/"),
            None => "/",
        }
    }
}

string_id_common!(ResourceUri);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resource_uri_gives_its_path_as_a_request_carries_it() {
        for (uri, path) in [
            ("https://tools.example", "/"),
            ("https://tools.example:8443", "/"),
            ("https://tools.example/mcp", "/mcp"),
            ("https://tools.example:8443/a/b.c", "/a/b.c"),
        ] {
            assert_eq!(ResourceUri::parse(uri).unwrap().path(), path, "{uri}");
        }
    }

    #[test]
    fn txn_round_trips_and_rejects_other_shapes() {
        let txn = Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap();
        assert_eq!(txn.as_str(), "del-99481a0c-3e12-4b77-88c1-0029a8f71c44");
        for bad in [
            "",
            "99481a0c-3e12-4b77-88c1-0029a8f71c44",
            "del-99481A0C-3e12-4b77-88c1-0029a8f71c44",
            "del-99481a0c3e124b7788c10029a8f71c44",
            "del-99481a0c-3e12-4b77-88c1-0029a8f71c44 ",
            "op-99481a0c-3e12-4b77-88c1-0029a8f71c44",
        ] {
            assert!(Txn::parse(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn generated_ids_parse_and_are_version_4() {
        let txn = Txn::from_random([0xff; 16]);
        assert_eq!(txn.as_str(), "del-ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(Txn::parse(txn.as_str()).unwrap(), txn);
        let op = OperationId::from_random([0; 16]);
        assert_eq!(op.as_str(), "op-00000000-0000-4000-8000-000000000000");
        let jti = Jti::from_random([0x12; 16]);
        assert_eq!(Jti::parse(jti.as_str()).unwrap(), jti);
    }

    #[test]
    fn namespace_is_an_rfc1123_label() {
        for ok in ["a", "agents", "team-1", "0a"] {
            assert!(Namespace::parse(ok).is_ok(), "{ok:?}");
        }
        let too_long = "a".repeat(64);
        for bad in [
            "",
            "-a",
            "a-",
            "A",
            "a_b",
            "a.b",
            "a b",
            too_long.as_str(),
            "ns/../x",
        ] {
            assert!(Namespace::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tool_name_alphabet_is_narrow() {
        assert!(ToolName::parse("issue_refund").is_ok());
        assert!(ToolName::parse("billing.issue-refund.v2").is_ok());
        for bad in [
            "",
            "issue refund",
            "issue\nrefund",
            "issue/refund",
            "ìssue",
            "a<b>",
        ] {
            assert!(ToolName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ToolName::parse(&"a".repeat(129)).is_err());
    }

    #[test]
    fn subject_is_a_user_handle_or_a_service() {
        let user = Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap();
        assert!(user.as_user().is_some());
        let svc = Subject::parse("spiffe://prod.corp.example/ns/batch/sa/nightly").unwrap();
        assert!(svc.as_user().is_none());
        for bad in [
            "alice@example.com",
            "usr_7C1F3A9E5B2D4F08",
            "usr_7c1f",
            "spiffe://",
            "",
        ] {
            assert!(Subject::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            UserHandle::from_bytes([0x7c, 0x1f, 0x3a, 0x9e, 0x5b, 0x2d, 0x4f, 0x08]),
            { UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap() }
        );
    }

    #[test]
    fn rule_id_is_always_qualified() {
        let ns = Namespace::parse("finance").unwrap();
        let id = RuleId::qualify(&ns, "refunds-over-500-need-approval").unwrap();
        assert_eq!(id.as_str(), "finance::refunds-over-500-need-approval");
        assert_eq!(id.owner(), "finance");
        assert_eq!(id.name(), "refunds-over-500-need-approval");
        assert!(!id.is_platform());
        assert!(
            RuleId::parse("platform::destructive-needs-approval")
                .unwrap()
                .is_platform()
        );
        for bad in [
            "refunds",
            "::x",
            "finance::",
            "Finance::x",
            "finance::X",
            "a::b::c d",
        ] {
            assert!(RuleId::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resource_uri_accepts_one_spelling_only() {
        for ok in [
            "https://erp-billing.tools.corp.example/mcp",
            "https://tokens.tatarusgate.example",
            "https://a.example:8443/v1/mcp",
        ] {
            assert!(ResourceUri::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "http://erp-billing.tools.corp.example/mcp",
            "https://ERP.example/mcp",
            "https://erp.example/mcp/",
            "https://erp.example/",
            "https://erp.example/a/../b",
            "https://erp.example/a//b",
            "https://erp.example/mcp?x=1",
            "https://erp.example/mcp#frag",
            "https://user@erp.example/mcp",
            "https://erp.example:443/mcp",
            "https://erp.example:08443/mcp",
            "https://10.0.0.1/mcp",
            "https://[::1]/mcp",
            "https://erp.example/a%2fb",
            "https:///mcp",
            // Spellings that the resolver library reads as an IPv4 address: a hexadecimal
            // part, a part with a leading zero, and the whole address as one integer.
            "https://127.0.0.0x1/mcp",
            "https://0x7f.0x0.0x0.0x1/mcp",
            "https://0xa9fea9fe/mcp",
            "https://2130706433/mcp",
            "https://127.1/mcp",
            "https://127.0.0.01/mcp",
            "https://a.0x/mcp",
        ] {
            assert!(ResourceUri::parse(bad).is_err(), "{bad:?}");
        }
        // A last label that only looks numeric is still a name.
        for ok in [
            "https://a.0xg/mcp",
            "https://a.0x1g/mcp",
            "https://a.x0/mcp",
        ] {
            assert!(ResourceUri::parse(ok).is_ok(), "{ok:?}");
        }
        assert_eq!(
            ResourceUri::parse("https://a.example:8443/v1")
                .unwrap()
                .host(),
            "a.example"
        );
    }

    #[test]
    fn pod_uid_travels_as_a_dns_name() {
        let uid = PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33").unwrap();
        let san = uid.to_dns_san();
        assert_eq!(
            san,
            "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33.pod.tatarusgate.internal"
        );
        assert_eq!(PodUid::from_dns_san(&san).unwrap(), uid);
        for bad in [
            "8f2c9a10.pod.example.com",
            ".pod.tatarusgate.internal",
            "a.b.pod.tatarusgate.internal",
            "-a.pod.tatarusgate.internal",
            "A.pod.tatarusgate.internal",
        ] {
            assert!(PodUid::from_dns_san(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn trace_id_shape() {
        let id = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
        assert!(!id.is_all_zero());
        assert!(
            TraceId::parse("00000000000000000000000000000000")
                .unwrap()
                .is_all_zero()
        );
        assert!(TraceId::parse("4BF92F3577B34DA6A3CE929D0E0E4736").is_err());
        assert!(TraceId::parse("4bf92f35").is_err());
    }
    #[test]
    fn scope_person_and_group_names_are_validated() {
        for ok in ["ledger:read", "a", "mcp:tools.call_v2", "0x-1"] {
            assert!(ScopeName::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ":read",
            "Ledger:read",
            "ledger read",
            "ledger/read",
            "ledger:read*",
        ] {
            assert!(ScopeName::parse(bad).is_err(), "{bad}");
        }
        assert!(ScopeName::parse(&"a".repeat(65)).is_err());

        assert!(PersonId::parse("person:7f3a9c").is_ok());
        for bad in ["", "alice@example.com", "a b", "a/b"] {
            assert!(PersonId::parse(bad).is_err(), "{bad}");
        }

        assert!(GroupName::parse("finance-leads").is_ok());
        for bad in ["", "-leads", "leads-", "Finance", "finance_leads"] {
            assert!(GroupName::parse(bad).is_err(), "{bad}");
        }
    }
}
