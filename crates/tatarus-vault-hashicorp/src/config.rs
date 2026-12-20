//! What the adapter is told: where Vault is, how to log in, and the closed
//! table of secrets it may read.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::UnixMillis;
use tatarus_net::{Destination, ExpectedServer};
use tatarus_vault::{
    CredentialError, CredentialKind, EgressCredential, ExternalVaultKind, MIN_SECRET_LEN,
    SecretRefError, VaultSecretRef,
};

/// The longest Vault path the adapter reads, without `/v1/`.
pub const MAX_VAULT_PATH_LEN: usize = 512;
/// The longest name of a member of a secret's `data`.
pub const MAX_FIELD_LEN: usize = 128;
/// The longest auth method mount path, and the longest role name.
pub const MAX_LOGIN_NAME_LEN: usize = 128;
/// The longest name of a secrets engine type.
pub const MAX_ENGINE_LEN: usize = 64;

/// Engine types the adapter never reads from, however they are written:
/// what they hold is stored, not issued. A key value mount with
/// `leased_passthrough` answers a read with a lease, and revoking that
/// lease leaves the value as it was. `generic` is the key value engine's
/// old name, and `kv-v1` and `kv-v2` are the names Vault's command line
/// accepts for it.
const STORED_ENGINES: [&str; 5] = ["kv", "kv-v1", "kv-v2", "generic", "cubbyhole"];

/// Path segments the adapter never reads, wherever they appear: Vault's own
/// configuration (`sys`), its auth methods, whose replies can hold a Vault
/// token (`auth/token/lookup-self` answers with the caller's own token), its
/// identity store, and a token's private cubbyhole. Anywhere, and not only
/// first, because a namespace is written in front of a path
/// (`team/sys/...`).
const RESERVED_SEGMENTS: [&str; 4] = ["sys", "auth", "identity", "cubbyhole"];

/// How the adapter logs in: Vault's TLS certificate auth method, with the
/// workload's SVID as the client certificate. Nothing in the configuration
/// is a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertLogin {
    /// Where the method is mounted, without `auth/`: `cert` unless it was
    /// enabled at another path.
    pub mount: String,
    /// The method's role that admits the workload's SPIFFE ID.
    pub role: String,
}

impl CertLogin {
    /// The method at its default mount, with `role`.
    #[must_use]
    pub fn cert(role: &str) -> Self {
        Self {
            mount: "cert".to_owned(),
            role: role.to_owned(),
        }
    }
}

/// One secret the adapter may read, and the reference that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSpec {
    /// The tenant of the reference.
    pub tenant_id: String,
    /// The reference's path, as [`VaultSecretRef::secret_path`]: what a
    /// route names, and not a Vault path.
    pub reference: String,
    /// Where Vault serves the secret, without `/v1/`: for example
    /// `database/creds/billing`. It is read with `GET`, and only a reply
    /// that holds a lease is released.
    pub vault_path: String,
    /// The type of the secrets engine mounted at `vault_path`, as Vault
    /// names it: `database`, `aws`, `azure`, `gcp`, or the name of a
    /// plugin. With each new token, before the first read of the path, the
    /// adapter asks Vault what is mounted there, and reads nothing from a
    /// mount of another type. The key value engine (`kv`, `generic`) and
    /// `cubbyhole` are refused.
    pub engine: String,
    /// The member of the reply's `data` that holds the credential.
    pub field: String,
    /// The header the egress proxy sends the credential in.
    pub header_name: String,
    /// What goes before the credential in that header (`Bearer`), or
    /// nothing.
    pub header_prefix: String,
    /// What the credential is. Only the short-lived kinds are accepted.
    pub kind: CredentialKind,
}

/// The adapter's configuration.
#[derive(Debug, Clone)]
pub struct HashiCorpConfig {
    /// Vault's listener, and the SPIFFE ID it must prove.
    pub server: Destination,
    /// How the adapter logs in.
    pub login: CertLogin,
    /// Every secret the adapter may read. A reference that is not here is
    /// not asked about.
    pub secrets: Vec<SecretSpec>,
}

/// Why a configuration was refused. Nothing is started with one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The set of identities Vault's listener may prove is empty, so no
    /// server could ever be asked.
    #[error("the set of identities Vault's listener may prove is empty")]
    Server,
    /// The auth mount or the role is not a name Vault would accept.
    #[error("the login mount or role is not valid")]
    Login,
    /// A secret's tenant or reference is not a valid vault reference.
    #[error("secret {index}: the tenant or reference is not a valid vault reference")]
    Reference {
        /// The secret's position in the configuration.
        index: usize,
        /// Why the reference was refused.
        #[source]
        source: SecretRefError,
    },
    /// A secret's Vault path is malformed, too long, or names a reserved
    /// segment (`sys`, `auth`, `identity`, `cubbyhole`).
    #[error("secret {index}: the Vault path is not one this adapter reads")]
    VaultPath {
        /// The secret's position in the configuration.
        index: usize,
    },
    /// A secret's field name is empty, too long or has a character other
    /// than a letter, a digit, `-`, `_` or `.`.
    #[error("secret {index}: the field name is not valid")]
    Field {
        /// The secret's position in the configuration.
        index: usize,
    },
    /// A secret's engine type is not a name, or is one whose values are
    /// stored and not issued (`kv`, `generic`, `cubbyhole`).
    #[error("secret {index}: the engine type is not one this adapter reads from")]
    Engine {
        /// The secret's position in the configuration.
        index: usize,
    },
    /// The broker would refuse every credential of this secret: its header
    /// name or prefix is not one it sends, or its kind is never released.
    #[error("secret {index}: the broker would refuse the header, the prefix or the kind")]
    Credential {
        /// The secret's position in the configuration.
        index: usize,
        /// What the broker would say.
        #[source]
        source: CredentialError,
    },
    /// Two secrets have the same tenant and reference.
    #[error("secret {index}: another secret has the same tenant and reference")]
    Duplicate {
        /// The position of the second one.
        index: usize,
    },
    /// A secret's Vault path (or its normalized `creds`/`sts` role alias) is
    /// another tenant's: what Vault issues there would be released to both.
    /// Two references of one tenant may name the same path.
    #[error("secret {index}: its Vault path is configured for another tenant")]
    SharedPath {
        /// The position of the second one.
        index: usize,
    },
}

/// A secret the configuration allows, as the worker reads it.
#[derive(Debug)]
pub(crate) struct Secret {
    /// The Vault path, without `/v1/`.
    pub(crate) vault_path: String,
    /// `/v1/` and the Vault path.
    pub(crate) request_path: String,
    /// Where Vault says what is mounted at the path.
    pub(crate) mount_path: String,
    pub(crate) engine: String,
    pub(crate) field: String,
    pub(crate) header_name: String,
    pub(crate) header_prefix: String,
    pub(crate) kind: CredentialKind,
}

/// The configured secrets, by tenant and then by reference.
#[derive(Debug, Default)]
pub(crate) struct Table(BTreeMap<String, BTreeMap<String, Arc<Secret>>>);

impl Table {
    /// The secret `secret_ref` names, if it is a HashiCorp Vault reference
    /// in the table.
    pub(crate) fn get(&self, secret_ref: &VaultSecretRef) -> Option<&Arc<Secret>> {
        if secret_ref.vault_kind() != ExternalVaultKind::HashiCorpVault {
            return None;
        }
        self.0
            .get(secret_ref.tenant_id())
            .and_then(|references| references.get(secret_ref.secret_path()))
    }

    pub(crate) fn len(&self) -> usize {
        self.0.values().map(BTreeMap::len).sum()
    }

    /// Configured wire paths; different references may name the same path.
    pub(crate) fn paths(&self) -> impl Iterator<Item = &str> {
        self.0
            .values()
            .flat_map(|references| references.values())
            .map(|secret| secret.request_path.as_str())
    }
}

/// The login request: its path and its body.
#[derive(Debug, Clone)]
pub(crate) struct LoginRequest {
    pub(crate) path: String,
    pub(crate) body: String,
}

/// Checks `config` and builds what the worker uses.
pub(crate) fn validate(config: &HashiCorpConfig) -> Result<(LoginRequest, Table), ConfigError> {
    if matches!(&config.server.expected, ExpectedServer::AnyOf(expected) if expected.is_empty()) {
        return Err(ConfigError::Server);
    }
    let login = &config.login;
    if !is_path(&login.mount, MAX_LOGIN_NAME_LEN) || !is_name(&login.role, MAX_LOGIN_NAME_LEN) {
        return Err(ConfigError::Login);
    }
    let login = LoginRequest {
        path: format!("/v1/auth/{}/login", login.mount),
        // The role has only letters, digits, `-`, `_` and `.`: nothing in it
        // needs escaping in a JSON string.
        body: format!("{{\"name\":\"{}\"}}", login.role),
    };
    let mut table = Table::default();
    let mut tenant_of_path: BTreeMap<PathKey<'_>, &str> = BTreeMap::new();
    for (index, spec) in config.secrets.iter().enumerate() {
        VaultSecretRef::new(
            ExternalVaultKind::HashiCorpVault,
            &spec.tenant_id,
            &spec.reference,
        )
        .map_err(|source| ConfigError::Reference { index, source })?;
        if !is_readable(&spec.vault_path) {
            return Err(ConfigError::VaultPath { index });
        }
        if !is_name(&spec.field, MAX_FIELD_LEN) {
            return Err(ConfigError::Field { index });
        }
        if !is_engine(&spec.engine) {
            return Err(ConfigError::Engine { index });
        }
        // The broker's own check, on a credential that passes every other
        // part of it, so that a secret it would always refuse is refused
        // here, before anything is read.
        EgressCredential::new(
            &spec.header_name,
            &spec.header_prefix,
            "x".repeat(MIN_SECRET_LEN),
            spec.kind,
            UnixMillis(1_000),
            UnixMillis(0),
            Duration::from_secs(1),
        )
        .map_err(|source| ConfigError::Credential { index, source })?;
        // Always reserve the literal path. A mismatched engine declaration
        // must not put the same path into a different tenant's namespace.
        let exact = PathKey::Exact(&spec.vault_path);
        let alias = canonical_role_key(&spec.engine, &spec.vault_path);
        for key in std::iter::once(exact).chain((alias != exact).then_some(alias)) {
            let tenant = tenant_of_path.entry(key).or_insert(spec.tenant_id.as_str());
            if *tenant != spec.tenant_id.as_str() {
                return Err(ConfigError::SharedPath { index });
            }
        }
        let references = table.0.entry(spec.tenant_id.clone()).or_default();
        match references.entry(spec.reference.clone()) {
            Entry::Occupied(_) => return Err(ConfigError::Duplicate { index }),
            Entry::Vacant(slot) => {
                slot.insert(Arc::new(Secret {
                    vault_path: spec.vault_path.clone(),
                    request_path: format!("/v1/{}", spec.vault_path),
                    mount_path: format!("/v1/sys/internal/ui/mounts/{}", spec.vault_path),
                    engine: spec.engine.clone(),
                    field: spec.field.clone(),
                    header_name: spec.header_name.clone(),
                    header_prefix: spec.header_prefix.clone(),
                    kind: spec.kind,
                }));
            }
        }
    }
    Ok((login, table))
}

/// A name of letters, digits, `-`, `_` and `.`, not `.` or `..`.
fn is_name(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// A type of secrets engine the adapter may read from: a name, and not one
/// of [`STORED_ENGINES`].
fn is_engine(engine: &str) -> bool {
    is_name(engine, MAX_ENGINE_LEN)
        && !STORED_ENGINES
            .iter()
            .any(|stored| engine.eq_ignore_ascii_case(stored))
}

/// Names joined by `/`, with no empty segment.
fn is_path(path: &str, max: usize) -> bool {
    !path.is_empty() && path.len() <= max && path.split('/').all(|s| is_name(s, max))
}

/// A path the adapter may read: [`is_path`], and no reserved segment.
fn is_readable(path: &str) -> bool {
    is_path(path, MAX_VAULT_PATH_LEN)
        && path.split('/').all(|segment| {
            !RESERVED_SEGMENTS
                .iter()
                .any(|reserved| segment.eq_ignore_ascii_case(reserved))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PathKey<'a> {
    Exact(&'a str),
    RoleAlias { mount: &'a str, role: &'a str },
}

/// Normalizes `<mount>/creds/<role>` and `<mount>/sts/<role>` to a single key
/// for cross-tenant collision detection so Vault role aliases cannot be split
/// across two tenants, without colliding with any literal Vault path segment.
///
/// Only the `aws` and `database` engines serve those aliases. A key-value path
/// whose second-to-last segment happens to be `creds` or `sts` stays exact.
fn canonical_role_key<'a>(engine: &str, vault_path: &'a str) -> PathKey<'a> {
    if !engine.eq_ignore_ascii_case("aws") && !engine.eq_ignore_ascii_case("database") {
        return PathKey::Exact(vault_path);
    }
    let mut parts = vault_path.rsplitn(3, '/');
    let (Some(role), Some(verb), Some(mount)) = (parts.next(), parts.next(), parts.next()) else {
        return PathKey::Exact(vault_path);
    };
    if verb == "creds" || verb == "sts" {
        PathKey::RoleAlias { mount, role }
    } else {
        PathKey::Exact(vault_path)
    }
}

#[cfg(test)]
mod tests {
    use super::{PathKey, is_engine, is_name, is_readable};

    #[test]
    fn an_engine_whose_values_are_stored_is_refused() {
        for engine in [
            "kv",
            "KV",
            "Kv",
            "kv-v1",
            "kv-v2",
            "KV-V2",
            "generic",
            "cubbyhole",
            "",
            "a/b",
            "..",
        ] {
            assert!(!is_engine(engine), "{engine:?}");
        }
        for engine in [
            "database",
            "aws",
            "azure",
            "gcp",
            "kvx",
            "vault-plugin-secrets-x",
        ] {
            assert!(is_engine(engine), "{engine}");
        }
        assert!(!is_engine(&"a".repeat(65)));
    }

    #[test]
    fn reserved_segments_are_refused_wherever_they_are_and_however_they_are_written() {
        for path in [
            "sys/mounts",
            "SYS/mounts",
            "auth/token/lookup-self",
            "Auth/token/lookup-self",
            "identity/oidc/token/billing",
            "cubbyhole/notes",
            "team/sys/mounts",
            "team/auth/token/lookup-self",
            "database/creds/sys",
        ] {
            assert!(!is_readable(path), "{path}");
        }
        for path in [
            "database/creds/billing",
            "team/database/creds/billing",
            "aws/creds/deploy",
            "systems/creds/x",
            "authors/creds/x",
        ] {
            assert!(is_readable(path), "{path}");
        }
    }

    #[test]
    fn a_path_is_names_joined_by_slashes() {
        for path in [
            "",
            "/database/creds/billing",
            "database/creds/billing/",
            "database//creds",
            "database/./creds",
            "database/../sys/mounts",
            "database/creds/bill ing",
            "database/creds/billing?version=1",
            "database/creds/billing#x",
            "database/creds/b%2e%2e",
            "database\\creds",
        ] {
            assert!(!is_readable(path), "{path:?}");
        }
        let longest = format!("{}a", "a/".repeat(255));
        assert_eq!(longest.len(), 511);
        assert!(is_readable(&longest));
        assert!(is_readable(&format!("{longest}b")));
        assert!(!is_readable(&format!("{longest}/b")));
        assert!(!is_name(".", 8));
        assert!(!is_name("..", 8));
        assert!(!is_name("123456789", 8));
    }

    #[test]
    fn canonical_role_key_maps_creds_and_sts_aliases_together() {
        use super::canonical_role_key;
        assert_eq!(
            canonical_role_key("aws", "aws/creds/deploy"),
            canonical_role_key("aws", "aws/sts/deploy")
        );
        assert_eq!(
            canonical_role_key("database", "team/aws/creds/deploy"),
            canonical_role_key("database", "team/aws/sts/deploy")
        );
        assert_ne!(
            canonical_role_key("aws", "aws/creds/deploy"),
            canonical_role_key("aws", "aws/creds/other")
        );
        assert_ne!(
            canonical_role_key("aws", "aws/creds/deploy"),
            canonical_role_key("aws", "aws/creds-or-sts/deploy")
        );
        assert_eq!(
            canonical_role_key("kv", "kv/data/app"),
            PathKey::Exact("kv/data/app")
        );
        assert_eq!(
            canonical_role_key("kv", "kv/creds/foo"),
            PathKey::Exact("kv/creds/foo")
        );
        assert_ne!(
            canonical_role_key("kv", "kv/creds/foo"),
            canonical_role_key("kv", "kv/sts/foo")
        );
    }
}
