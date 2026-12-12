//! Serial, templated HTTPS dispatch for approved calls (SBX-055..060).
//!
//! Run this at the egress enforcement point, outside the sandbox. Only the
//! authenticated peer and its proposed request cross the pod boundary.
//! Credentials, Registry policy and consumption records stay at egress.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::num::NonZeroU8;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tatarus_core::{
    BackendName, Clock, Jti, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, ToolName, Txn, UnixMillis, limits::size::MCP_REQUEST_MAX,
};
use tatarus_sandbox_model::{
    EgressRuleSet, EgressVerdict, HttpMethod, PropagationMode, TemplateSet, TemplateVerdict,
};

use crate::{ShimConfig, ShimVerdict, check_admission};

/// Identity derived from the authenticated channel and the verified route.
#[derive(Clone, PartialEq, Eq)]
pub struct Peer {
    /// Tenant owning the server.
    pub tenant: Namespace,
    /// Workload identity from the client certificate.
    pub workload: SpiffeId,
    /// Instance from the same attestation.
    pub instance: PodUid,
}

/// One tool's reserved operations from the signed Registry.
pub struct Reservation {
    /// Tool owning the templates.
    pub tool: ToolName,
    /// Scope necessary for these operations.
    pub scope: ScopeName,
    /// Operations reserved for this tool and scope.
    pub templates: TemplateSet,
    /// Number of approved uses. An absent Registry field means one.
    pub max_uses: Option<NonZeroU8>,
}

/// Reviewed, immutable deployment inputs. Supplied by the Registry loader.
pub struct Policy {
    /// Identity of the specific pod this gate serves.
    pub peer: Peer,
    /// Registry entry for findings and vault binding.
    pub server: BackendName,
    /// Digest of the signed Registry snapshot.
    pub registry: Sha256Digest,
    /// Registry-owned origin allowlist.
    pub egress: EgressRuleSet,
    /// All reserved operations for this entry.
    pub reservations: Vec<Reservation>,
}

/// Exact outbound operation. No caller-controlled headers or redirects.
/// Body bytes are never formatted for logging.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// Approved HTTP method.
    pub method: HttpMethod,
    /// Canonical HTTPS target including path.
    pub destination: ResourceUri,
    /// Exact bytes after rendering approved arguments into the operation.
    pub body: Vec<u8>,
}

/// Claims the Token Service and the independent approval lookup must agree on.
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    /// Pinned pod.
    pub peer: Peer,
    /// Registry entry.
    pub server: BackendName,
    /// Registry snapshot digest.
    pub registry: Sha256Digest,
    /// Delegation tree.
    pub txn: Txn,
    /// User or workload whose grant is requested.
    pub subject: Subject,
    /// Tool in the original decision.
    pub tool: ToolName,
    /// Scope of the requested credential.
    pub scope: ScopeName,
    /// Stable operation identifier across retries.
    pub operation: OperationId,
    /// Independently verified approval digest H.
    pub approval: Sha256Digest,
}

/// Output of the trusted live handle verifier. No deserialization path.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedHandle {
    /// Signed identity and authority.
    pub binding: Binding,
    /// Signed, pathless HTTPS origin bound by the issuer.
    pub origin: ResourceUri,
    /// Public replay identifier from the verified handle.
    pub id: Jti,
    /// Token Service issue time.
    pub issued: UnixMillis,
    /// Exclusive expiry no later than the call deadline.
    pub expires: UnixMillis,
}

/// Evidence read from the trusted decision and approval store.
#[derive(Clone, PartialEq, Eq)]
pub struct Approval {
    /// Recomputed from the approved action and signed Registry.
    pub binding: Binding,
    /// Rendered independently of the proposal, including the approved values.
    pub request: Request,
}

/// No ambiguous result permits a new use of the same reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The egress adapter received an acknowledgement.
    Acknowledged,
    /// Reconcile against backend and WAL before authorizing further work.
    OutcomeUnknown,
}

/// Single-use release input. Only a successful reservation and final
/// authority check can construct it. Adapters cannot retain it for a retry.
pub struct Dispatch<'a> {
    handle: &'a VerifiedHandle,
    request: &'a Request,
    usage: NonZeroU8,
}

impl Dispatch<'_> {
    /// The authenticated caller, approval and expiry for credential release.
    #[must_use]
    pub fn handle(&self) -> &VerifiedHandle {
        self.handle
    }

    /// The request bytes fixed by the approval record.
    #[must_use]
    pub fn request(&self) -> &Request {
        self.request
    }

    /// The reserved ordinal to include in the operation receipt.
    #[must_use]
    pub fn usage(&self) -> NonZeroU8 {
        self.usage
    }
}

/// Correlate a refused operation with its signed Registry entry and receipt.
/// The indices refer to the original order in that snapshot.
#[derive(PartialEq, Eq)]
pub struct ReservedOperationFinding {
    /// Server entry against which to record the finding.
    pub server: BackendName,
    /// Digest of the signed Registry snapshot.
    pub registry: Sha256Digest,
    /// Zero-based index in the entry's reservations.
    pub reservation_index: usize,
    /// Zero-based index within the matched reservation's templates.
    pub template_index: usize,
    /// Public ID of the verified handle, without the handle itself.
    pub handle_id: Jti,
    /// Operation on the presented handle.
    pub operation: OperationId,
    /// Proposed use number within that operation.
    pub usage: NonZeroU8,
}

/// Trusted ports installed once by the operator, never selected by the pod.
pub trait Authority {
    /// Verify the Token Service signature and pin the issuer. Return nothing on
    /// revocation, stale state, closed call, missing intent or any uncertainty.
    fn verify_live(&mut self, signed_handle: &[u8]) -> Option<VerifiedHandle>;

    /// Retrieve the exact committed decision, validate the approval and
    /// recompute H and the rendered request. Reject withdrawn Registry views.
    fn approval(&mut self, operation: &OperationId) -> Option<Approval>;

    /// Record one finding for this attempt using only the supplied metadata.
    fn reserved_operation(&mut self, finding: ReservedOperationFinding);

    /// Inject this subject's credential at the pinned origin and send the
    /// supplied approved bytes once, without redirects or retries. Enforce
    /// the deadline through release and close the per-call connection.
    fn send_once(&mut self, dispatch: Dispatch<'_>) -> Delivery;
}

/// Failures before the credential boundary. No bearer or body is included.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Invalid runtime or Registry input.
    #[error("invalid sandbox policy")]
    Policy,
    /// Missing or mismatched live identity, approval or decision.
    #[error("sandbox authority unavailable or refused")]
    Authority,
    /// The server proposed an unapproved request.
    #[error("sandbox operation refused")]
    Operation,
    /// A use was already reserved or exceeds the signed limit.
    #[error("sandbox reservation exhausted")]
    Spent,
    /// Persistent state could not be established.
    #[error("sandbox replay storage unavailable")]
    Storage,
}

// Each component has a validated DNS-label alphabet, with no separators.
fn anchor(path: &Path, peer: &Peer, server: &BackendName) -> PathBuf {
    path.join(format!("v1.{}.{}.{}", peer.tenant, server, peer.instance))
}

/// Provision once before issuing any grants for a new pod. The location must
/// be a new child of a trusted persistent directory. Never call on recovery.
pub fn provision(path: &Path, peer: &Peer, server: &BackendName) -> Result<(), Refusal> {
    if !path.is_absolute() || peer.workload.namespace().as_ref() != Some(&peer.tenant) {
        return Err(Refusal::Policy);
    }
    let parent =
        File::open(path.parent().ok_or(Refusal::Storage)?).map_err(|_| Refusal::Storage)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| Refusal::Storage)?;
    let home = File::open(path).map_err(|_| Refusal::Storage)?;
    home.try_lock().map_err(|_| Refusal::Storage)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(anchor(path, peer, server))
        .and_then(|file| file.sync_all())
        .and_then(|()| home.sync_all())
        .and_then(|()| parent.sync_all())
        .map_err(|_| Refusal::Storage)
}

/// One fenced writer per stable pod partition. A mutable borrow spans the
/// dispatch, and the directory lock excludes another worker on the same disk.
pub struct ApprovedEgress<A> {
    config: ShimConfig,
    policy: Policy,
    authority: A,
    directory: File,
    path: PathBuf,
}

impl<A: Authority> ApprovedEgress<A> {
    /// Open the existing, private consumption directory. Never bootstrap
    /// missing storage during recovery. The parent hierarchy must be trusted.
    pub fn open(
        config: ShimConfig,
        policy: Policy,
        authority: A,
        path: &Path,
    ) -> Result<Self, Refusal> {
        if config.propagation_mode() != PropagationMode::ProxyShim
            || config.max_concurrent_calls() != 1
            || config.max_pool_connections() == 0
            || config.deadline_ms() < 1000
            || config.pod_identity() != &policy.peer.workload
            || config.pod_identity().namespace().as_ref() != Some(&policy.peer.tenant)
            || policy.egress.validate().is_err()
            || policy.reservations.is_empty()
            || policy
                .reservations
                .iter()
                .any(|r| r.templates.templates.is_empty() || r.templates.validate().is_err())
        {
            return Err(Refusal::Policy);
        }
        if !path.is_absolute() || !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
            return Err(Refusal::Storage);
        }
        let directory = File::open(path).map_err(|_| Refusal::Storage)?;
        directory.try_lock().map_err(|_| Refusal::Storage)?;
        let gate = Self {
            config,
            policy,
            authority,
            directory,
            path: path.to_owned(),
        };
        gate.check_directory()?;
        Ok(gate)
    }

    fn check_directory(&self) -> Result<(), Refusal> {
        let pinned = self.directory.metadata().map_err(|_| Refusal::Storage)?;
        let actual = fs::symlink_metadata(&self.path).map_err(|_| Refusal::Storage)?;
        if !actual.is_dir()
            || actual.mode() & 0o077 != 0
            || actual.dev() != pinned.dev()
            || actual.ino() != pinned.ino()
            || !fs::symlink_metadata(anchor(&self.path, &self.policy.peer, &self.policy.server))
                .is_ok_and(|m| m.is_file() && m.mode() & 0o077 == 0 && m.len() == 0)
        {
            return Err(Refusal::Storage);
        }
        Ok(())
    }

    fn reserve(&self, grant: &VerifiedHandle, usage: NonZeroU8) -> Result<(), Refusal> {
        self.check_directory()?;
        // Both IDs use canonical UUID grammars. An interrupted pair can
        // conservatively burn a use, but cannot cause an unrecorded send.
        for id in [grant.binding.operation.as_str(), grant.id.as_str()] {
            let marker = self.path.join(format!("{id}.{usage}"));
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(marker)
                .map_err(|err| {
                    if err.kind() == ErrorKind::AlreadyExists {
                        Refusal::Spent
                    } else {
                        Refusal::Storage
                    }
                })?;
            file.sync_all().map_err(|_| Refusal::Storage)?;
        }
        self.directory.sync_all().map_err(|_| Refusal::Storage)?;
        self.check_directory()
    }

    fn check_template(
        &mut self,
        handle: &VerifiedHandle,
        request: &Request,
        usage: NonZeroU8,
    ) -> Result<(), Refusal> {
        let host = request.destination.host();
        let path = request
            .destination
            .as_str()
            .strip_prefix("https://")
            .and_then(|url| url.strip_prefix(host))
            .ok_or(Refusal::Operation)?;
        // This profile supports HTTPS on its default port. An explicit
        // other port cannot pass as a path.
        if handle.origin.as_str() != format!("https://{host}")
            || !path.starts_with('/')
            || self.policy.egress.check(host, 443, true) == EgressVerdict::Deny
        {
            return Err(Refusal::Operation);
        }
        let mut other = None;
        let mut own_template = false;
        let mut limit = None;
        for (index, rule) in self.policy.reservations.iter().enumerate() {
            let TemplateVerdict::Match(template) =
                rule.templates.check(&request.method, host, path)
            else {
                continue;
            };
            if rule.tool != handle.binding.tool {
                other.get_or_insert((index, template));
                continue;
            }
            own_template = true;
            if rule.scope == handle.binding.scope {
                // Overlapping rules may only reduce the permitted count.
                let count = rule.max_uses.unwrap_or(NonZeroU8::MIN);
                limit = Some(count.min(limit.unwrap_or(count)));
            }
        }
        if let Some(count) = limit {
            return if usage <= count {
                Ok(())
            } else {
                Err(Refusal::Spent)
            };
        }
        // A scope mismatch on this tool remains a refusal, even if another
        // tool shares the path. Report only a genuine cross-tool attempt.
        if !own_template && let Some((reservation_index, template_index)) = other {
            self.authority.reserved_operation(ReservedOperationFinding {
                server: self.policy.server.clone(),
                registry: self.policy.registry,
                reservation_index,
                template_index,
                handle_id: handle.id.clone(),
                operation: handle.binding.operation.clone(),
                usage,
            });
        }
        Err(Refusal::Operation)
    }

    /// Dispatch one numbered use. Use one for the default single-use profile.
    /// A retry must preserve the usage number. Only the credential adapter
    /// ever receives a dispatch, and its arguments come from trusted records.
    pub fn dispatch(
        &mut self,
        clock: &dyn Clock,
        peer: &Peer,
        signed_handle: &[u8],
        request: &Request,
        usage: NonZeroU8,
    ) -> Result<Delivery, Refusal> {
        if peer != &self.policy.peer
            || signed_handle.is_empty()
            || signed_handle.len() > MCP_REQUEST_MAX
            || request.body.len() > MCP_REQUEST_MAX
        {
            return Err(Refusal::Operation);
        }
        let live = self
            .authority
            .verify_live(signed_handle)
            .ok_or(Refusal::Authority)?;
        let binding = &live.binding;
        if binding.peer != *peer
            || binding.server != self.policy.server
            || binding.registry != self.policy.registry
        {
            return Err(Refusal::Authority);
        }
        let now = clock.now();
        let remaining = live.expires.as_millis().saturating_sub(now.as_millis());
        if now < live.issued
            || live.expires
                > live
                    .issued
                    .plus(Duration::from_millis(self.config.deadline_ms()))
            || check_admission(0, 1, remaining.try_into().unwrap_or(0), false, false)
                != ShimVerdict::Admit
        {
            return Err(Refusal::Authority);
        }
        self.check_template(&live, request, usage)?;
        let approved = self
            .authority
            .approval(&binding.operation)
            .ok_or(Refusal::Authority)?;
        if approved.binding != *binding || approved.request != *request {
            return Err(Refusal::Operation);
        }
        self.reserve(&live, usage)?;
        // Disk synchronization may have crossed a revocation or a deadline.
        // A stale or changed decision burns the reservation and never sends.
        if self.authority.approval(&binding.operation).as_ref() != Some(&approved)
            || self.authority.verify_live(signed_handle).as_ref() != Some(&live)
        {
            return Err(Refusal::Authority);
        }
        let release = clock.now();
        if release < now || release >= live.expires {
            return Err(Refusal::Authority);
        }
        Ok(self.authority.send_once(Dispatch {
            handle: &live,
            request: &approved.request,
            usage,
        }))
    }
}
