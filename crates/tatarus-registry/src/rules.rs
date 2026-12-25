//! The rules of the Registry, and the indexes that are built while checking them.
//!
//! A file is checked as a whole and refused as a whole. The loader asks for validation
//! before it asks the version guard to record the version, so that a file that breaks a
//! rule can never advance the version and lock out the file that replaces it.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::limits::delegation::{HOPS_CEILING, TAINT_WINDOW};
use tatarus_core::{
    ActionClass, BackendName, DataZone, Effect, GroupName, PersonId, ResourceUri, RouteId,
    ScopeName, SpiffeId, ToolName,
};
use tatarus_crypto::SignatureAlgorithm;

use crate::approval::{CredentialId, RotaSchedule};
use crate::backend::{
    BackendEntry, ROUTE_MAX_CALLS_PER_WINDOW, ROUTE_MAX_CONCURRENT_CALLS,
    ROUTE_MAX_CONSECUTIVE_SAME_TOOL, ROUTE_MAX_IDENTICAL_CALLS, RouteBehaviour, ToolEntry,
};
use crate::error::{EntryKind, Helper, TextField, ValidationError};
use crate::file::{RegistryFile, SCHEMA};
use crate::pin::pin_and_members;
use crate::remote::RemoteSaasMcpEntry;

/// The longest `issuer`, in bytes. An OIDC issuer is a URL, and 2 KiB is the limit the
/// platform uses for URLs.
const MAX_ISSUER_BYTES: usize = 2048;

/// The longest identity-provider client ID or argument name, in bytes.
const MAX_NAME_BYTES: usize = 256;

/// The longest DNS name, in bytes (RFC 1035).
const MAX_DNS_NAME_BYTES: usize = 253;

/// The longest DNS label, in bytes (RFC 1035).
const MAX_DNS_LABEL_BYTES: usize = 63;

/// The entry that owns a token audience.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Callee {
    /// The agent at this position of the file's `agents`.
    Agent(usize),
    /// The backend at this position of the file's `backends`.
    Backend(usize),
    /// The third-party-hosted MCP server at this position of `remote_saas_mcp`.
    RemoteSaasMcp(usize),
}

/// Positions of entries in a validated file, by the keys they are looked up with.
///
/// Every map is a `BTreeMap`, so that no lookup depends on a random hasher and the
/// iteration order is the same on every node.
#[derive(Debug, Default)]
pub(crate) struct Index {
    pub(crate) agents_by_name: BTreeMap<BackendName, usize>,
    pub(crate) agents_by_spiffe_id: BTreeMap<SpiffeId, usize>,
    pub(crate) edges_by_spiffe_id: BTreeMap<SpiffeId, usize>,
    pub(crate) backends_by_name: BTreeMap<BackendName, usize>,
    pub(crate) remote_by_name: BTreeMap<BackendName, usize>,
    pub(crate) callees: BTreeMap<ResourceUri, Callee>,
    /// For each backend, in the file's order: the position of each tool by name.
    pub(crate) tools: Vec<BTreeMap<ToolName, usize>>,
    /// For each `remote_saas_mcp` entry, in the file's order: the position of each tool by name.
    pub(crate) remote_tools: Vec<BTreeMap<ToolName, usize>>,
    /// For each backend, in the file's order: the positions of the tools of each scope.
    pub(crate) scopes: Vec<BTreeMap<ScopeName, Vec<usize>>>,
    /// For each `remote_saas_mcp` entry, in the file's order: the positions of the tools of each scope.
    pub(crate) remote_scopes: Vec<BTreeMap<ScopeName, Vec<usize>>>,
    pub(crate) routes: BTreeMap<RouteId, usize>,
    pub(crate) approvers_by_person: BTreeMap<String, usize>,
    /// The position of the approver and of the credential within the approver.
    pub(crate) credentials: BTreeMap<CredentialId, (usize, usize)>,
    pub(crate) groups: BTreeMap<GroupName, usize>,
    pub(crate) rotas: BTreeMap<GroupName, usize>,
}

pub(crate) fn canonical_person_key(person: &PersonId) -> String {
    person.as_str().to_ascii_lowercase()
}

/// Checks a file against every rule of the Registry.
///
/// The loader runs the same checks. Tooling calls this before it asks reviewers to sign.
///
/// # Errors
/// Returns the first [`ValidationError`] found. The order of the checks is fixed, so the
/// same file always gives the same error.
pub fn validate(file: &RegistryFile) -> Result<(), ValidationError> {
    build(file).map(|_| ())
}

/// Previews the next release's mandatory assurance rule after the one-cycle
/// migration. It uses the same signed route/tool preflight as the current
/// runtime gate and lint. The current [`validate`] and [`crate::Registry::load`]
/// still accept the file during the first cycle so read traffic can migrate.
///
/// # Errors
/// Returns the ordinary validation error first, or the first denied grant with
/// its path and reason. The next release must call this in the loader's build
/// path; this preparatory API does not activate stage two by itself.
pub fn validate_assurance_migration(
    file: &RegistryFile,
    now: tatarus_core::UnixMillis,
) -> Result<(), ValidationError> {
    validate(file)?;
    for finding in crate::lint::lint(file, now) {
        if let crate::lint::FindingCode::AssuranceGap(reason) = finding.code {
            return Err(ValidationError::AssuranceGrant {
                subject: finding.subject,
                reason,
            });
        }
    }
    Ok(())
}

fn review_window_rules(
    kind: EntryKind,
    name: &str,
    review: Option<&crate::review::ReviewPolicy>,
    generated_at: tatarus_core::UnixMillis,
) -> Result<(), ValidationError> {
    if let Some(policy) = review {
        let max_due = generated_at.plus(std::time::Duration::from_secs(
            crate::review::MAX_REVIEW_WINDOW_DAYS.saturating_mul(crate::review::SECS_PER_DAY),
        ));
        if policy.review_due_at > max_due {
            return Err(ValidationError::ReviewWindowTooLong {
                kind,
                name: name.to_owned(),
                max_days: crate::review::MAX_REVIEW_WINDOW_DAYS,
            });
        }
    }
    Ok(())
}

/// Checks a file and indexes it.
pub(crate) fn build(file: &RegistryFile) -> Result<Index, ValidationError> {
    if file.schema != SCHEMA {
        return Err(ValidationError::Schema);
    }
    let mut index = Index::default();
    names(file, &mut index)?;
    identities(file, &mut index)?;
    for backend in &file.backends {
        review_window_rules(
            EntryKind::Backend,
            backend.name.as_str(),
            backend.review.as_ref(),
            file.generated_at,
        )?;
        backend_rules(backend, &mut index)?;
    }
    for remote in &file.remote_saas_mcp {
        review_window_rules(
            EntryKind::RemoteSaasMcp,
            remote.name.as_str(),
            remote.review.as_ref(),
            file.generated_at,
        )?;
        remote_saas_mcp_rules(remote, &mut index)?;
    }
    for agent in &file.agents {
        review_window_rules(
            EntryKind::Agent,
            agent.name.as_str(),
            agent.review.as_ref(),
            file.generated_at,
        )?;
    }
    agents(file, &index)?;
    edges(file, &index)?;
    routes(file, &index)?;
    approvers(file, &mut index)?;
    crate::workflow::validate_workflows(file)?;
    groups_and_rotas(file, &index)?;
    Ok(index)
}

/// Inserts a key and says whether it was new.
fn first_use<K: Ord>(map: &mut BTreeMap<K, usize>, key: K, position: usize) -> bool {
    map.insert(key, position).is_none()
}

/// Names are unique within a kind, and an agent, an edge, a backend and a remote_saas_mcp
/// server never share one.
///
/// A name is what a token and a receipt call an entry by, so two entries with one name
/// would let a decision about one be read as a decision about the other.
fn names(file: &RegistryFile, index: &mut Index) -> Result<(), ValidationError> {
    let duplicate = |kind: EntryKind, name: &str| ValidationError::DuplicateName {
        kind,
        name: name.to_owned(),
    };
    for (position, agent) in file.agents.iter().enumerate() {
        if !first_use(&mut index.agents_by_name, agent.name.clone(), position) {
            return Err(duplicate(EntryKind::Agent, agent.name.as_str()));
        }
    }
    let mut edges = BTreeMap::new();
    for (position, edge) in file.edges.iter().enumerate() {
        if !first_use(&mut edges, edge.name.clone(), position) {
            return Err(duplicate(EntryKind::Edge, edge.name.as_str()));
        }
    }
    for (position, backend) in file.backends.iter().enumerate() {
        if !first_use(&mut index.backends_by_name, backend.name.clone(), position) {
            return Err(duplicate(EntryKind::Backend, backend.name.as_str()));
        }
    }
    for (position, remote) in file.remote_saas_mcp.iter().enumerate() {
        if !first_use(&mut index.remote_by_name, remote.name.clone(), position) {
            return Err(duplicate(EntryKind::RemoteSaasMcp, remote.name.as_str()));
        }
    }
    for (position, route) in file.routes.iter().enumerate() {
        if !first_use(&mut index.routes, route.id.clone(), position) {
            return Err(duplicate(EntryKind::Route, route.id.as_str()));
        }
    }
    for (position, approver) in file.approvers.iter().enumerate() {
        if !first_use(
            &mut index.approvers_by_person,
            canonical_person_key(&approver.person),
            position,
        ) {
            return Err(duplicate(EntryKind::Approver, approver.person.as_str()));
        }
    }
    for (position, group) in file.groups.iter().enumerate() {
        if !first_use(&mut index.groups, group.name.clone(), position) {
            return Err(duplicate(EntryKind::Group, group.name.as_str()));
        }
    }
    for (position, rota) in file.rotas.iter().enumerate() {
        if !first_use(&mut index.rotas, rota.name.clone(), position) {
            return Err(duplicate(EntryKind::Rota, rota.name.as_str()));
        }
    }

    let shared = |name: &BackendName| ValidationError::NameShared {
        name: name.as_str().to_owned(),
    };
    for name in index.agents_by_name.keys() {
        if index.backends_by_name.contains_key(name)
            || edges.contains_key(name)
            || index.remote_by_name.contains_key(name)
        {
            return Err(shared(name));
        }
    }
    for name in edges.keys() {
        if index.backends_by_name.contains_key(name) || index.remote_by_name.contains_key(name) {
            return Err(shared(name));
        }
    }
    for name in index.backends_by_name.keys() {
        if index.remote_by_name.contains_key(name) {
            return Err(shared(name));
        }
    }
    Ok(())
}

/// Checks one SPIFFE ID: in the file's trust domain, in a named and unreserved namespace.
fn spiffe_rules(
    kind: EntryKind,
    name: &str,
    spiffe_id: &SpiffeId,
    file: &RegistryFile,
) -> Result<(), ValidationError> {
    let entry = || name.to_owned();
    if spiffe_id.trust_domain() != file.trust_domain.as_str() {
        return Err(ValidationError::SpiffeIdOutsideTrustDomain {
            kind,
            name: entry(),
        });
    }
    // A tenant is a namespace, and an identity that has none cannot be placed in one.
    // Architecture specification, "Delegation": a tenant is never guessed.
    let Some(namespace) = spiffe_id.namespace() else {
        return Err(ValidationError::SpiffeIdWithoutNamespace {
            kind,
            name: entry(),
        });
    };
    if namespace.is_reserved() {
        return Err(ValidationError::ReservedNamespace {
            kind,
            name: entry(),
        });
    }
    Ok(())
}

/// SPIFFE IDs and token audiences each name exactly one entry.
///
/// The Token Service resolves "the registered identity of the token's aud" and an
/// enforcement point resolves the caller from its certificate. If two entries answered to
/// one identity or one audience, a token meant for one could be exchanged by the other.
fn identities(file: &RegistryFile, index: &mut Index) -> Result<(), ValidationError> {
    fn shared(spiffe_id: &SpiffeId) -> ValidationError {
        ValidationError::SpiffeIdShared {
            id: spiffe_id.as_str().to_owned(),
        }
    }
    let mut seen: BTreeSet<&SpiffeId> = BTreeSet::new();

    for (position, agent) in file.agents.iter().enumerate() {
        spiffe_rules(
            EntryKind::Agent,
            agent.name.as_str(),
            &agent.spiffe_id,
            file,
        )?;
        if !seen.insert(&agent.spiffe_id) {
            return Err(shared(&agent.spiffe_id));
        }
        index
            .agents_by_spiffe_id
            .insert(agent.spiffe_id.clone(), position);
    }
    for (position, edge) in file.edges.iter().enumerate() {
        spiffe_rules(EntryKind::Edge, edge.name.as_str(), &edge.spiffe_id, file)?;
        if !seen.insert(&edge.spiffe_id) {
            return Err(shared(&edge.spiffe_id));
        }
        index
            .edges_by_spiffe_id
            .insert(edge.spiffe_id.clone(), position);
    }
    for backend in &file.backends {
        spiffe_rules(
            EntryKind::Backend,
            backend.name.as_str(),
            &backend.spiffe_id,
            file,
        )?;
        if !seen.insert(&backend.spiffe_id) {
            return Err(shared(&backend.spiffe_id));
        }
    }

    for workflow in &file.workflows {
        if workflow.spiffe_id.trust_domain() != file.trust_domain.as_str() {
            return Err(ValidationError::InvalidWorkflow);
        }
        if !seen.insert(&workflow.spiffe_id) {
            return Err(shared(&workflow.spiffe_id));
        }
    }

    let resource_shared = |resource: &ResourceUri| ValidationError::ResourceShared {
        resource: resource.as_str().to_owned(),
    };
    for (position, agent) in file.agents.iter().enumerate() {
        if index
            .callees
            .insert(agent.resource.clone(), Callee::Agent(position))
            .is_some()
        {
            return Err(resource_shared(&agent.resource));
        }
    }
    for (position, backend) in file.backends.iter().enumerate() {
        if index
            .callees
            .insert(backend.resource.clone(), Callee::Backend(position))
            .is_some()
        {
            return Err(resource_shared(&backend.resource));
        }
    }
    for (position, remote) in file.remote_saas_mcp.iter().enumerate() {
        if index
            .callees
            .insert(remote.resource.clone(), Callee::RemoteSaasMcp(position))
            .is_some()
        {
            return Err(resource_shared(&remote.resource));
        }
    }
    Ok(())
}

/// Whether a text is non-empty, at most `max` bytes and made of printable ASCII only.
///
/// These texts are shown to approvers and written into logs and receipts. A control
/// character, a space or a look-alike letter has no place in an argument name or a client
/// ID, and a signed file that carries one is a mistake or an attack on whoever reads it.
fn acceptable_text(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether a label is a number as the resolver library reads one inside an IPv4 literal:
/// decimal digits only (an octal part is a run of digits with a leading zero, so it is
/// covered), or `0x` and hexadecimal digits. `0x` with no digit counts, because it is read
/// as zero.
///
/// The label is already known to be lowercase, so the prefix and the digits need no case
/// folding.
fn is_numeric_label(label: &[u8]) -> bool {
    match label.strip_prefix(b"0x") {
        Some(digits) => digits.iter().all(u8::is_ascii_hexdigit),
        None => label.iter().all(u8::is_ascii_digit),
    }
}

/// Whether a text is a lowercase DNS name that is not an address.
///
/// The last label is never a number: such a name is an IPv4 address, or is read as one by
/// the resolver, in one of several spellings. `inet_aton` and the `getaddrinfo` built on it
/// take every part in decimal, octal or hexadecimal, so `0x7f.0x0.0x0.0x1` and
/// `0xa9fea9fe` are 127.0.0.1 and the cloud metadata address, and `127.0.0.1`, `127.1` and
/// `2130706433` are the same address in the decimal spellings. Registry entries name hosts,
/// never addresses, so that a signed file cannot point a backend at a metadata endpoint
/// under a spelling that a reviewer would not recognise.
fn is_dns_name(text: &str) -> bool {
    if text.is_empty() || text.len() > MAX_DNS_NAME_BYTES {
        return false;
    }
    let mut last_label_numeric = false;
    for label in text.split('.') {
        let bytes = label.as_bytes();
        let edge_ok =
            |byte: Option<&u8>| byte.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let ok = bytes.len() <= MAX_DNS_LABEL_BYTES
            && edge_ok(bytes.first())
            && edge_ok(bytes.last())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if !ok {
            return false;
        }
        last_label_numeric = is_numeric_label(bytes);
    }
    !last_label_numeric
}

/// Whether a text is `host:port` with a DNS name for the host and a decimal port from 1
/// to 65535 with no leading zero.
fn is_address(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    is_dns_name(host)
        && !port.is_empty()
        && !port.starts_with('0')
        && port.len() <= 5
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn invalid_text(field: TextField, entry: &str) -> ValidationError {
    ValidationError::InvalidText {
        field,
        entry: entry.to_owned(),
    }
}

/// The rules of one backend and its tools. Fills the tool and scope indexes.
fn backend_rules(backend: &BackendEntry, index: &mut Index) -> Result<(), ValidationError> {
    let name = backend.name.as_str();
    if backend.namespace.is_reserved() {
        return Err(ValidationError::ReservedNamespace {
            kind: EntryKind::Backend,
            name: name.to_owned(),
        });
    }
    // The tenant of a backend is the namespace of its identity. A mismatch would let a
    // route in one tenant reach a workload that another tenant runs.
    if backend.spiffe_id.namespace().as_ref() != Some(&backend.namespace) {
        return Err(ValidationError::NamespaceMismatch {
            name: name.to_owned(),
        });
    }
    if !is_address(&backend.address) {
        return Err(invalid_text(TextField::Address, name));
    }
    if let Some(pin) = &backend.instructions_pin
        && !pin.has_current_scheme()
    {
        return Err(ValidationError::InstructionsPinScheme {
            backend: name.to_owned(),
        });
    }

    let mut by_name: BTreeMap<ToolName, usize> = BTreeMap::new();
    let mut by_scope: BTreeMap<ScopeName, Vec<usize>> = BTreeMap::new();
    for (tool_position, tool) in backend.tools.iter().enumerate() {
        if !first_use(&mut by_name, tool.name.clone(), tool_position) {
            return Err(ValidationError::DuplicateTool {
                backend: name.to_owned(),
                tool: tool.name.as_str().to_owned(),
            });
        }
        tool_pin_rules(name, tool)?;
        by_scope
            .entry(tool.scope.clone())
            .or_default()
            .push(tool_position);
    }

    // Architecture specification, "Delegation", exchange rule 11: a destructive tool has a
    // scope of its own, because only a token that carries approval gets that scope. A tool
    // whose effect is not recorded is destructive, so it needs a scope of its own too.
    for (scope, members) in &by_scope {
        let destructive = members.iter().any(|member| {
            backend
                .tools
                .get(*member)
                .is_some_and(|tool| tool.effect() == Effect::Destructive)
        });
        if members.len() > 1 && destructive {
            return Err(ValidationError::DestructiveToolSharesScope {
                backend: name.to_owned(),
                scope: scope.as_str().to_owned(),
            });
        }
    }

    for tool in &backend.tools {
        let internal = !backend.agentic() && backend.trust_tier().is_internal();
        batched_read_rules(name, tool, internal)?;
        helper_rules(name, &backend.tools, tool, &by_name)?;
        preview_rules(name, tool)?;
        limit_rules(name, tool)?;
    }

    // Pushed in the file's order, so that the position of a backend indexes both vectors.
    index.tools.push(by_name);
    index.scopes.push(by_scope);
    Ok(())
}

/// Whether `host` is a multi-label public DNS name that does not target single-label
/// names (`localhost`, `kubernetes`) or internal/mDNS suffixes (`.local`, `.internal`,
/// `.localhost`, `.home.arpa`) (`TG-AUD-100`).
fn is_public_dns_name(host: &str) -> bool {
    if !is_dns_name(host) || !host.contains('.') {
        return false;
    }
    ![".local", ".internal", ".localhost", ".home.arpa"]
        .iter()
        .any(|reserved| host.ends_with(reserved))
}

fn is_public_address(authority: &str) -> bool {
    let Some((host, _port)) = authority.rsplit_once(':') else {
        return false;
    };
    is_address(authority) && is_public_dns_name(host)
}

/// Whether `text` is a pinned HTTPS origin `https://<dns-name>[:<port>]` with no path,
/// query, fragment, userinfo, IP literal, or internal/single-label DNS name
/// (`SUP-046`, `TG-AUD-100`).
fn is_https_origin(text: &str) -> bool {
    let Some(authority) = text.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return false;
    }
    if authority.contains(':') {
        is_public_address(authority)
    } else {
        is_public_dns_name(authority)
    }
}

/// Whether `url` is an HTTPS URL whose authority is a valid public DNS name (or `dns:port`)
/// with no userinfo, query, fragment, IP literal, or internal/single-label DNS name
/// (`SUP-046` pinned OAuth issuer, `TG-AUD-100`, `NTG-SWARM-041`).
fn is_https_issuer(url: &str) -> bool {
    if !acceptable_text(url, MAX_ISSUER_BYTES) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    if authority.contains(':') {
        is_public_address(authority)
    } else {
        is_public_dns_name(authority)
    }
}

/// Whether `resource` belongs to `origin` without prefix confusion (`origin` or `origin/...`).
fn resource_matches_origin(resource: &str, origin: &str) -> bool {
    resource == origin
        || resource
            .strip_prefix(origin)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Admission rules for a third-party-hosted MCP server on the `remote_saas_mcp` track
/// (`SUP-046`, `SUP-050`, `SUP-051`, `RMP-051`).
fn remote_saas_mcp_rules(
    remote: &RemoteSaasMcpEntry,
    index: &mut Index,
) -> Result<(), ValidationError> {
    let name = remote.name.as_str();
    if remote.namespace.is_reserved() {
        return Err(ValidationError::ReservedNamespace {
            kind: EntryKind::RemoteSaasMcp,
            name: name.to_owned(),
        });
    }
    if !is_https_origin(&remote.origin) {
        return Err(ValidationError::RemoteOriginInvalid {
            name: name.to_owned(),
        });
    }
    if !resource_matches_origin(remote.resource.as_str(), &remote.origin) {
        return Err(ValidationError::RemoteResourceOriginMismatch {
            name: name.to_owned(),
        });
    }
    if remote.pinned_tls_spki_sha256.is_none() && remote.pinned_oauth_issuer.is_none() {
        return Err(ValidationError::RemotePinMissing {
            name: name.to_owned(),
        });
    }
    if let Some(issuer) = &remote.pinned_oauth_issuer
        && !is_https_issuer(issuer.as_str())
    {
        return Err(ValidationError::RemoteOAuthIssuerInvalid {
            name: name.to_owned(),
        });
    }
    if let Some(tier) = remote.recorded_trust_tier()
        && tier.is_internal()
    {
        return Err(ValidationError::RemoteTrustTierTooHigh {
            name: name.to_owned(),
            tier: tier.get(),
        });
    }
    if let Some(pin) = &remote.instructions_pin
        && !pin.has_current_scheme()
    {
        return Err(ValidationError::InstructionsPinScheme {
            backend: name.to_owned(),
        });
    }

    let mut by_name: BTreeMap<ToolName, usize> = BTreeMap::new();
    let mut by_scope: BTreeMap<ScopeName, Vec<usize>> = BTreeMap::new();
    for (tool_position, tool) in remote.tools.iter().enumerate() {
        if !first_use(&mut by_name, tool.name.clone(), tool_position) {
            return Err(ValidationError::DuplicateTool {
                backend: name.to_owned(),
                tool: tool.name.as_str().to_owned(),
            });
        }
        tool_pin_rules(name, tool)?;
        if tool.output_zone() != DataZone::Zone3 {
            return Err(ValidationError::RemoteOutputZoneNotZone3 {
                name: name.to_owned(),
                tool: tool.name.as_str().to_owned(),
            });
        }
        by_scope
            .entry(tool.scope.clone())
            .or_default()
            .push(tool_position);
    }

    for (scope, members) in &by_scope {
        let destructive = members.iter().any(|member| {
            remote
                .tools
                .get(*member)
                .is_some_and(|tool| tool.effect() == Effect::Destructive)
        });
        if members.len() > 1 && destructive {
            return Err(ValidationError::DestructiveToolSharesScope {
                backend: name.to_owned(),
                scope: scope.as_str().to_owned(),
            });
        }
    }

    for tool in &remote.tools {
        batched_read_rules(name, tool, false)?;
        helper_rules(name, &remote.tools, tool, &by_name)?;
        preview_rules(name, tool)?;
        limit_rules(name, tool)?;
    }

    index.remote_tools.push(by_name);
    index.remote_scopes.push(by_scope);
    Ok(())
}

/// A tool's stored definition, its name and its pin agree.
fn tool_pin_rules(backend: &str, tool: &ToolEntry) -> Result<(), ValidationError> {
    let at = || (backend.to_owned(), tool.name.as_str().to_owned());
    let (computed, _) = pin_and_members(&tool.definition).map_err(|source| {
        ValidationError::DefinitionNotPinnable {
            backend: backend.to_owned(),
            tool: tool.name.as_str().to_owned(),
            source,
        }
    })?;
    // Names are compared as the entry's identifier and the definition's own text, so that
    // a definition cannot be filed under the name of another tool.
    if tool.definition.get("name").and_then(|name| name.as_str()) != Some(tool.name.as_str()) {
        let (backend, tool) = at();
        return Err(ValidationError::DefinitionNameMismatch { backend, tool });
    }
    if !tool.pin.has_current_scheme() {
        let (backend, tool) = at();
        return Err(ValidationError::ToolPinScheme { backend, tool });
    }
    if tool.pin.digest != computed.digest {
        let (backend, tool) = at();
        return Err(ValidationError::PinMismatch { backend, tool });
    }
    Ok(())
}

/// The preview tool and the status tool of a tool are read-only tools of the same backend.
fn helper_rules(
    backend_name: &str,
    tools: &[ToolEntry],
    tool: &ToolEntry,
    by_name: &BTreeMap<ToolName, usize>,
) -> Result<(), ValidationError> {
    if tool.undo_evidence.is_some() && tool.undo_tool.is_none() {
        return Err(ValidationError::InvalidUndoTool {
            backend: backend_name.to_owned(),
            tool: tool.name.as_str().to_owned(),
        });
    }
    if let Some(undo) = &tool.undo_tool {
        let valid = undo != &tool.name
            && by_name
                .get(undo)
                .and_then(|position| tools.get(*position))
                .is_some_and(|target| target.effect().is_write());
        if !valid {
            return Err(ValidationError::InvalidUndoTool {
                backend: backend_name.to_owned(),
                tool: tool.name.as_str().to_owned(),
            });
        }
    }
    for (helper_kind, named) in [
        (Helper::Preview, &tool.preview_tool),
        (Helper::Status, &tool.status_tool),
    ] {
        let Some(named) = named else {
            continue;
        };
        let at = || (backend_name.to_owned(), tool.name.as_str().to_owned());
        if *named == tool.name {
            let (backend, tool) = at();
            return Err(ValidationError::HelperToolIsSelf {
                backend,
                tool,
                helper_kind,
            });
        }
        let helper = by_name
            .get(named)
            .and_then(|helper_position| tools.get(*helper_position));
        let Some(helper) = helper else {
            let (backend, tool) = at();
            return Err(ValidationError::HelperToolMissing {
                backend,
                tool,
                helper_kind,
            });
        };
        // Previewing or asking for a status must never change anything. A helper that
        // records no effect is destructive and is refused here.
        if helper.effect() != Effect::ReadOnly {
            let (backend, tool) = at();
            return Err(ValidationError::HelperToolNotReadOnly {
                backend,
                tool,
                helper_kind,
            });
        }
    }
    Ok(())
}

/// A tool whose class needs a preview states one: Architecture specification, "Preview and
/// change control". The entry names a preview tool, or says that the server implements the
/// `x-tatarus-preview` capability, or says that no preview exists.
fn preview_rules(backend: &str, tool: &ToolEntry) -> Result<(), ValidationError> {
    let at = || (backend.to_owned(), tool.name.as_str().to_owned());
    if tool.preview_tool.is_some() && tool.preview_supported == Some(false) {
        let (backend, tool) = at();
        return Err(ValidationError::PreviewContradiction { backend, tool });
    }
    let classes = tool.action_classes();
    let needs_preview = [
        ActionClass::ProductionDatabase,
        ActionClass::ProductionFilesystem,
        ActionClass::FinancialTransaction,
    ]
    .into_iter()
    .any(|class| classes.contains(class));
    if needs_preview && tool.preview_tool.is_none() && tool.preview_supported.is_none() {
        let (backend, tool) = at();
        return Err(ValidationError::PreviewNotStated { backend, tool });
    }
    Ok(())
}

// Only explicit low-risk classifications qualify. Missing declarations
// retain their restrictive Registry defaults, including both source labels.
fn batched_read_rules(
    backend: &str,
    tool: &ToolEntry,
    internal: bool,
) -> Result<(), ValidationError> {
    if tool.batched_reads()
        && (!internal
            || tool.effect() != Effect::ReadOnly
            || tool.action_classes().is_high_impact()
            || !tool.idempotent()
            || tool.output_zone() != DataZone::Zone2
            || tool.source_labels().untrusted_content
            || tool.source_labels().sensitive_data)
    {
        return Err(ValidationError::InvalidBatchedReads {
            backend: backend.to_owned(),
            tool: tool.name.as_str().to_owned(),
        });
    }
    Ok(())
}

/// The argument names a tool records are acceptable text, and a limit has a window.
fn limit_rules(backend: &str, tool: &ToolEntry) -> Result<(), ValidationError> {
    let entry = format!("{backend}/{}", tool.name.as_str());
    if let Some(argument) = &tool.record_argument
        && !acceptable_text(argument, MAX_NAME_BYTES)
    {
        return Err(invalid_text(TextField::RecordArgument, &entry));
    }
    if let Some(argument) = &tool.idempotency_key_argument
        && !acceptable_text(argument, MAX_NAME_BYTES)
    {
        return Err(invalid_text(TextField::IdempotencyKeyArgument, &entry));
    }
    if let Some(limit) = &tool.cumulative_limit {
        if !acceptable_text(&limit.argument, MAX_NAME_BYTES) {
            return Err(invalid_text(TextField::LimitArgument, &entry));
        }
        if limit.window_secs == 0 {
            return Err(ValidationError::LimitWindowEmpty {
                backend: backend.to_owned(),
                tool: tool.name.as_str().to_owned(),
            });
        }
    }
    Ok(())
}

/// Agents: budgets, grants and delegation targets.
fn agents(file: &RegistryFile, index: &Index) -> Result<(), ValidationError> {
    for agent in &file.agents {
        let name = agent.name.as_str();
        if agent.recorded_hop_budget() > HOPS_CEILING {
            return Err(ValidationError::HopBudgetAboveCeiling {
                agent: name.to_owned(),
                recorded: agent.recorded_hop_budget(),
            });
        }
        // An entry can lengthen a taint window and never shorten it (Architecture
        // specification, "Roots and state isolation").
        if agent.recorded_taint_window_secs() < TAINT_WINDOW.as_secs() {
            return Err(ValidationError::TaintWindowBelowBaseline {
                agent: name.to_owned(),
                recorded_secs: agent.recorded_taint_window_secs(),
            });
        }
        for grant in &agent.grants {
            let scopes = index
                .backends_by_name
                .get(&grant.backend)
                .and_then(|position| index.scopes.get(*position))
                .or_else(|| {
                    index
                        .remote_by_name
                        .get(&grant.backend)
                        .and_then(|position| index.remote_scopes.get(*position))
                });
            let Some(scopes) = scopes else {
                return Err(ValidationError::GrantUnknownBackend {
                    agent: name.to_owned(),
                    backend: grant.backend.as_str().to_owned(),
                });
            };
            for scope in &grant.scopes {
                if !scopes.contains_key(scope) {
                    return Err(ValidationError::GrantUnknownScope {
                        agent: name.to_owned(),
                        backend: grant.backend.as_str().to_owned(),
                        scope: scope.as_str().to_owned(),
                    });
                }
            }
        }
        for target in &agent.may_delegate_to {
            if !index.agents_by_name.contains_key(target) {
                return Err(ValidationError::UnknownDelegate {
                    agent: name.to_owned(),
                    target: target.as_str().to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Edges: the agents they may start a root toward, and the texts that name their clients.
fn edges(file: &RegistryFile, index: &Index) -> Result<(), ValidationError> {
    for edge in &file.edges {
        let name = edge.name.as_str();
        if !is_https_issuer(&edge.issuer) {
            return Err(invalid_text(TextField::Issuer, name));
        }
        if edge
            .client_ids
            .iter()
            .any(|client_id| !acceptable_text(client_id, MAX_NAME_BYTES))
        {
            return Err(invalid_text(TextField::ClientId, name));
        }
        for target in &edge.may_start {
            if !index.agents_by_name.contains_key(target) {
                return Err(ValidationError::UnknownStartTarget {
                    edge: name.to_owned(),
                    target: target.as_str().to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Routes reach an existing backend or `remote_saas_mcp` server of their own namespace.
fn routes(file: &RegistryFile, index: &Index) -> Result<(), ValidationError> {
    for route in &file.routes {
        let name = route.id.as_str();
        if route.namespace.is_reserved() {
            return Err(ValidationError::ReservedNamespace {
                kind: EntryKind::Route,
                name: name.to_owned(),
            });
        }
        let target_namespace = index
            .backends_by_name
            .get(&route.backend)
            .and_then(|position| file.backends.get(*position))
            .map(|backend| &backend.namespace)
            .or_else(|| {
                index
                    .remote_by_name
                    .get(&route.backend)
                    .and_then(|position| file.remote_saas_mcp.get(*position))
                    .map(|remote| &remote.namespace)
            });
        let Some(target_namespace) = target_namespace else {
            return Err(ValidationError::RouteBackendMissing {
                route: name.to_owned(),
                backend: route.backend.as_str().to_owned(),
            });
        };
        // The tenant of a call is the namespace of the route it arrived on. A route that
        // reaches another tenant's backend would carry one tenant's calls into another.
        if target_namespace != &route.namespace {
            return Err(ValidationError::RouteNamespaceMismatch {
                route: name.to_owned(),
                backend: route.backend.as_str().to_owned(),
            });
        }
        if let Some(behaviour) = route.behaviour() {
            behaviour_rules(name, behaviour)?;
        }
    }
    Ok(())
}

/// A signed route moves a behaviour threshold within a fixed range, so no
/// entry can switch the detector off. An empty declaration says nothing and is
/// refused.
fn behaviour_rules(route: &str, behaviour: RouteBehaviour) -> Result<(), ValidationError> {
    let invalid = |member| ValidationError::InvalidRouteBehaviour {
        route: route.to_owned(),
        member,
    };
    if behaviour == RouteBehaviour::default() {
        return Err(invalid("behaviour"));
    }
    for (member, value, ceiling) in [
        (
            "max_calls_per_window",
            behaviour.max_calls_per_window,
            ROUTE_MAX_CALLS_PER_WINDOW,
        ),
        (
            "max_consecutive_same_tool",
            behaviour.max_consecutive_same_tool,
            ROUTE_MAX_CONSECUTIVE_SAME_TOOL,
        ),
        (
            "max_identical_calls",
            behaviour.max_identical_calls,
            ROUTE_MAX_IDENTICAL_CALLS,
        ),
        (
            "max_concurrent_calls",
            behaviour.max_concurrent_calls,
            ROUTE_MAX_CONCURRENT_CALLS,
        ),
    ] {
        if value.is_some_and(|value| value == 0 || value > ceiling) {
            return Err(invalid(member));
        }
    }
    Ok(())
}

/// Approvers: at least one ES256 credential each, and no credential held twice.
fn approvers(file: &RegistryFile, index: &mut Index) -> Result<(), ValidationError> {
    let mut keys = BTreeSet::new();
    let mut users = BTreeSet::new();
    for (position, approver) in file.approvers.iter().enumerate() {
        let person = approver.person.as_str();
        if approver.credentials.is_empty() {
            return Err(ValidationError::ApproverWithoutCredential {
                person: person.to_owned(),
            });
        }
        // Two-person rules count distinct people, and "the approver is the user in sub" is
        // decided on this handle. One handle under two person identifiers would be one
        // human counted twice, and the only place that can see it is this file.
        if let Some(user) = &approver.user
            && !users.insert(user)
        {
            return Err(ValidationError::ApproverUserShared {
                person: person.to_owned(),
            });
        }
        for (credential_position, credential) in approver.credentials.iter().enumerate() {
            // The Approval Verifier verifies ES256 assertions and nothing else. A key of
            // another algorithm could never verify, and one that is listed anyway would
            // make the approver look enrolled.
            if credential.public_key.algorithm() != SignatureAlgorithm::Es256 {
                return Err(ValidationError::CredentialNotEs256 {
                    person: person.to_owned(),
                });
            }
            if !is_dns_name(&credential.rp_id) {
                return Err(invalid_text(TextField::RpId, person));
            }
            if index
                .credentials
                .insert(
                    credential.credential_id.clone(),
                    (position, credential_position),
                )
                .is_some()
            {
                return Err(ValidationError::CredentialIdShared {
                    person: person.to_owned(),
                });
            }
            // Two people holding one key would count as two approvers and be one.
            if !keys.insert(credential.public_key.key_id()) {
                return Err(ValidationError::CredentialKeyShared {
                    person: person.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Groups and rotas name only approvers, and a shift has a length.
fn groups_and_rotas(file: &RegistryFile, index: &Index) -> Result<(), ValidationError> {
    for group in &file.groups {
        let mut seen = BTreeSet::new();
        for person in &group.members {
            let key = canonical_person_key(person);
            if !index.approvers_by_person.contains_key(&key) {
                return Err(ValidationError::GroupUnknownPerson {
                    group: group.name.as_str().to_owned(),
                    person: person.as_str().to_owned(),
                });
            }
            if !seen.insert(key) {
                return Err(ValidationError::GroupDuplicateMember {
                    group: group.name.as_str().to_owned(),
                    person: person.as_str().to_owned(),
                });
            }
        }
    }
    for rota in &file.rotas {
        let unknown = |person: &PersonId| ValidationError::RotaUnknownPerson {
            rota: rota.name.as_str().to_owned(),
            person: person.as_str().to_owned(),
        };
        match &rota.schedule {
            RotaSchedule::AlwaysOn(people) => {
                if let Some(person) = people.iter().find(|person| {
                    !index
                        .approvers_by_person
                        .contains_key(&canonical_person_key(person))
                }) {
                    return Err(unknown(person));
                }
            }
            RotaSchedule::Shifts(shifts) => {
                for shift in shifts {
                    if !index
                        .approvers_by_person
                        .contains_key(&canonical_person_key(&shift.person))
                    {
                        return Err(unknown(&shift.person));
                    }
                    if shift.from >= shift.until {
                        return Err(ValidationError::ShiftEmpty {
                            rota: rota.name.as_str().to_owned(),
                            person: shift.person.as_str().to_owned(),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}
