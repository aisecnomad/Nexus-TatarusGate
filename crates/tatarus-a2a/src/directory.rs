//! Who owns which task, and what the agent calls it.
//!
//! The directory is the gateway's answer to three requirements:
//!
//! * The gateway issues its own task ID and keeps the mapping from it to the
//!   tenant, the owner and the agent instance that holds the task (MED-112).
//! * Reading, listing, cancelling and subscribing to a task are authorised
//!   against the user and the delegation tree that created it (MED-111).
//! * A task ID that was guessed or learned elsewhere opens nothing (MED-113).
//!
//! Every identifier a client names in a request (the task, the context, the
//! tasks a message refers to) must be a key the directory issued, owned by
//! the caller, on the backend the request is routed to. [`Directory::authorise`]
//! checks that and returns the request with the agent's own identifiers in
//! it. In what a client sends, it never uses the agent's identifiers (this crate
//! has no response side), and an identifier the
//! agent would have accepted but the gateway did not issue is refused before
//! it can be sent. This is the request side only: identifiers in what an
//! agent sends back are not rewritten here.
//!
//! # One answer for "no such task" and "not yours"
//!
//! [`Denied`] tells a caller one thing whatever went wrong: the target is not
//! one it may reach ([`Reason::InvalidTarget`]). That a task exists but
//! belongs to someone else is a fact about someone else, and the reply must
//! not give it away. [`Denied::kind`] says which it was, for the audit log
//! and the receipt, and is not for the caller.
//!
//! # The exception
//!
//! A kill is the one exception to ownership (MED-114): it cancels every task
//! of a delegation tree whoever is calling. [`Directory::tasks_of_tree`]
//! lists what a kill has to cancel. The authorisation of those cancellations
//! is the kill itself, and each is made with a token that is good for
//! `CancelTask` alone; that is the revocation component's to arrange, and is
//! not something this directory decides.
//!
//! # Bounds
//!
//! The directory is bounded in total, per tree and in the length of what it
//! stores, and it refuses to register when it is full instead of dropping an
//! entry that someone owns. Ended tasks are kept for a while, so that a late
//! read gets the answer a caller expects, and then swept.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use tatarus_core::{
    BackendName, PodUid, Reason, Refusal, Stage, Subject, TraceId, Txn, UnixMillis,
};
use tatarus_crypto::RandomError;
use tatarus_mcp::{HttpReply, RequestId, refusal_reply};

use crate::keys::{ContextKey, KeySource, SystemKeys, TaskKey};
use crate::operation::TaskAccess;
use crate::request::Request;
use crate::rewrite::Identifiers;

/// Longest identifier of an agent that the directory stores, in bytes.
pub const MAX_BACKEND_ID_BYTES: usize = 256;

/// How many times a new key is drawn when it collides with one that exists.
/// A random source that repeats itself is broken, and a few draws are enough
/// to see that it is.
const KEY_DRAWS: usize = 4;

/// Who made a call, as far as ownership goes: the three things that decide it.
///
/// The caller builds an owner from claims it has already verified. This crate
/// reads no token.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Owner {
    tenant: tatarus_core::Namespace,
    subject: Subject,
    tree: Txn,
}

impl Owner {
    /// The owner a verified call stands for: the tenant it runs in, the user
    /// (or service) it acts for, and the delegation tree it belongs to.
    #[must_use]
    pub const fn new(tenant: tatarus_core::Namespace, subject: Subject, tree: Txn) -> Self {
        Self {
            tenant,
            subject,
            tree,
        }
    }

    /// The tenant.
    #[must_use]
    pub const fn tenant(&self) -> &tatarus_core::Namespace {
        &self.tenant
    }

    /// The user or service the call acts for.
    #[must_use]
    pub const fn subject(&self) -> &Subject {
        &self.subject
    }

    /// The delegation tree.
    #[must_use]
    pub const fn tree(&self) -> &Txn {
        &self.tree
    }
}

/// Where an agent holds a task or a context.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Placement {
    backend: BackendName,
    instance: Option<PodUid>,
}

impl Placement {
    /// A placement on a backend, and on one instance of it when the agent
    /// keeps the state in one.
    #[must_use]
    pub const fn new(backend: BackendName, instance: Option<PodUid>) -> Self {
        Self { backend, instance }
    }

    /// The backend.
    #[must_use]
    pub const fn backend(&self) -> &BackendName {
        &self.backend
    }

    /// The instance that holds the state, when there is one.
    #[must_use]
    pub const fn instance(&self) -> Option<&PodUid> {
        self.instance.as_ref()
    }
}

/// What the directory knows about a task or a context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    owner: Owner,
    placement: Placement,
    backend_id: String,
    context: Option<ContextKey>,
    created: UnixMillis,
    ended: Option<UnixMillis>,
}

impl Entry {
    /// Who owns it.
    #[must_use]
    pub const fn owner(&self) -> &Owner {
        &self.owner
    }

    /// Where the agent holds it.
    #[must_use]
    pub const fn placement(&self) -> &Placement {
        &self.placement
    }

    /// The agent's own identifier for it. It is never sent to a client.
    #[must_use]
    pub fn backend_id(&self) -> &str {
        &self.backend_id
    }

    /// For a task, the context it was made in.
    #[must_use]
    pub const fn context(&self) -> Option<&ContextKey> {
        self.context.as_ref()
    }

    /// When it was registered.
    #[must_use]
    pub const fn created(&self) -> UnixMillis {
        self.created
    }

    /// When it ended, if it has.
    #[must_use]
    pub const fn ended(&self) -> Option<UnixMillis> {
        self.ended
    }
}

/// The sizes the directory keeps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryLimits {
    /// Most tasks, ended ones included until they are swept.
    pub max_tasks: usize,
    /// Most contexts, ended ones included until they are swept.
    pub max_contexts: usize,
    /// Most tasks one delegation tree may have.
    pub max_tasks_per_tree: usize,
    /// Most contexts one delegation tree may have. Without it one caller, or
    /// an agent answering one caller, could use up the whole table.
    pub max_contexts_per_tree: usize,
    /// How long an ended task or context stays before a sweep removes it.
    pub ended_retention: Duration,
}

impl Default for DirectoryLimits {
    fn default() -> Self {
        Self {
            max_tasks: 1_000_000,
            max_contexts: 1_000_000,
            max_tasks_per_tree: 10_000,
            max_contexts_per_tree: 10_000,
            ended_retention: Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// Why a request was not authorised, for the audit log and not for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenialKind {
    /// The text is not a key this gateway issues.
    Malformed,
    /// The key is well formed and the directory has no such entry.
    Unknown,
    /// The entry belongs to another tenant.
    OtherTenant,
    /// The entry belongs to another user or service.
    OtherSubject,
    /// The entry belongs to another delegation tree.
    OtherTree,
    /// The entry is on another backend than the one the request is routed to.
    WrongBackend,
    /// The request names a task and a context that are not each other's.
    ContextMismatch,
    /// The request needs a task and names none.
    MissingTask,
}

/// A request that the caller may not make. To the caller it is always the
/// same refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the target is not one the caller may reach")]
pub struct Denied {
    kind: DenialKind,
}

impl Denied {
    const fn new(kind: DenialKind) -> Self {
        Self { kind }
    }

    /// Which check failed. For the audit log; never for the caller.
    #[must_use]
    pub const fn kind(&self) -> DenialKind {
        self.kind
    }

    /// The reason the caller is told: the same for every kind.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        Reason::InvalidTarget
    }

    /// The gate that refuses.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        Stage::Authorize
    }

    /// The refusal to hand to the caller.
    #[must_use]
    pub fn refusal(&self, trace_id: Option<TraceId>) -> Refusal {
        let refusal = Refusal::new(self.reason(), self.stage());
        match trace_id {
            Some(trace_id) => refusal.with_trace(trace_id),
            None => refusal,
        }
    }

    /// The HTTP reply for this refusal. It does not depend on the kind.
    #[must_use]
    pub fn reply(&self, id: Option<&RequestId>, trace_id: Option<TraceId>) -> HttpReply {
        refusal_reply(id, &self.refusal(trace_id))
    }
}

/// Why something could not be registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// The agent's identifier is empty, too long or has a control character.
    #[error("the agent's identifier is not one the directory can keep")]
    BackendId,
    /// The agent already has this identifier under another owner. The
    /// identifier is not rebound: that would hand one owner's task to another.
    #[error("the agent's identifier belongs to another owner")]
    Conflict,
    /// The context the task is said to belong to is not the owner's, or is on
    /// another backend, or is not there.
    #[error("the context is not one this owner has on this backend")]
    Context,
    /// The directory is full.
    #[error("the directory is full")]
    Full,
    /// The delegation tree has as many tasks or contexts as it may have.
    #[error("the delegation tree has too many tasks or contexts")]
    TreeFull,
    /// The random source failed, or repeated itself.
    #[error("no unpredictable key could be made")]
    Entropy,
}

impl From<RandomError> for RegisterError {
    fn from(_: RandomError) -> Self {
        Self::Entropy
    }
}

/// A task of a delegation tree that a kill has to cancel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillTarget {
    key: TaskKey,
    placement: Placement,
    backend_id: String,
}

impl KillTarget {
    /// The key the client knows the task by.
    #[must_use]
    pub const fn key(&self) -> &TaskKey {
        &self.key
    }

    /// Where the agent holds the task.
    #[must_use]
    pub const fn placement(&self) -> &Placement {
        &self.placement
    }

    /// The agent's own identifier, which a cancellation names.
    #[must_use]
    pub fn backend_id(&self) -> &str {
        &self.backend_id
    }
}

/// A request that has been authorised, with the agent's own identifiers in
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorised {
    request: Request,
    task: Option<TaskKey>,
    context: Option<ContextKey>,
    references: Vec<TaskKey>,
    instance: Option<PodUid>,
}

impl Authorised {
    /// The request to forward. It names the agent's tasks and contexts, not
    /// the gateway's.
    #[must_use]
    pub const fn request(&self) -> &Request {
        &self.request
    }

    /// The task the request is about, by its key.
    #[must_use]
    pub const fn task(&self) -> Option<&TaskKey> {
        self.task.as_ref()
    }

    /// The context the request is about, by its key.
    #[must_use]
    pub const fn context(&self) -> Option<&ContextKey> {
        self.context.as_ref()
    }

    /// The tasks a message refers to, by their keys.
    #[must_use]
    pub fn references(&self) -> &[TaskKey] {
        &self.references
    }

    /// The instance that holds the task, when the request names one and the
    /// agent keeps state in an instance. The request goes there.
    #[must_use]
    pub const fn instance(&self) -> Option<&PodUid> {
        self.instance.as_ref()
    }
}

/// The directory.
///
/// It is a plain value: the caller keeps it behind whatever lock or actor it
/// uses. It is held in memory and keeps no copy anywhere, so a gateway that is
/// restarted, or a second replica, has an empty one until the caller fills it
/// from [`Directory::task_entries`] and [`Directory::context_entries`] as they
/// were stored. Until then every key is unknown and every call is refused,
/// which is the safe way to be wrong.
pub struct Directory<S = SystemKeys> {
    source: S,
    limits: DirectoryLimits,
    tasks: HashMap<TaskKey, Entry>,
    contexts: HashMap<ContextKey, Entry>,
    task_ids: HashMap<(BackendName, String), TaskKey>,
    context_ids: HashMap<(BackendName, String), ContextKey>,
    by_tree: HashMap<Txn, BTreeSet<TaskKey>>,
    contexts_by_tree: HashMap<Txn, BTreeSet<ContextKey>>,
}

impl<S> std::fmt::Debug for Directory<S> {
    // The table holds who owns what and the agent's own identifiers. A line
    // in a log that says how many there are is enough, and a dump of the
    // table is not something to leave in one.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Directory")
            .field("tasks", &self.tasks.len())
            .field("contexts", &self.contexts.len())
            .finish_non_exhaustive()
    }
}

impl Directory<SystemKeys> {
    /// An empty directory that draws its keys from the product's random
    /// source.
    #[must_use]
    pub fn new(limits: DirectoryLimits) -> Self {
        Self::with_source(SystemKeys, limits)
    }
}

impl<S: KeySource> Directory<S> {
    /// An empty directory with a source of key entropy of the caller's
    /// choosing.
    #[must_use]
    pub fn with_source(source: S, limits: DirectoryLimits) -> Self {
        Self {
            source,
            limits,
            tasks: HashMap::new(),
            contexts: HashMap::new(),
            task_ids: HashMap::new(),
            context_ids: HashMap::new(),
            by_tree: HashMap::new(),
            contexts_by_tree: HashMap::new(),
        }
    }

    /// How many tasks the directory holds.
    #[must_use]
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// How many contexts the directory holds.
    #[must_use]
    pub fn context_count(&self) -> usize {
        self.contexts.len()
    }

    /// Registers a context the agent has made for `owner` and returns the key
    /// the client is to use for it. A context the agent has already
    /// registered under the same owner gets the key it had.
    ///
    /// # Errors
    /// [`RegisterError`] when the identifier is unusable, belongs to another
    /// owner, the directory is full or no key could be made.
    pub fn register_context(
        &mut self,
        owner: &Owner,
        placement: &Placement,
        backend_id: &str,
        now: UnixMillis,
    ) -> Result<ContextKey, RegisterError> {
        check_backend_id(backend_id)?;
        let index = (placement.backend.clone(), backend_id.to_owned());
        if let Some(existing) = self.context_ids.get(&index) {
            return match self.contexts.get(existing) {
                Some(entry) if entry.owner == *owner => Ok(existing.clone()),
                Some(_) | None => Err(RegisterError::Conflict),
            };
        }
        if self.contexts.len() >= self.limits.max_contexts {
            return Err(RegisterError::Full);
        }
        let in_tree = self
            .contexts_by_tree
            .get(&owner.tree)
            .map_or(0, BTreeSet::len);
        if in_tree >= self.limits.max_contexts_per_tree {
            return Err(RegisterError::TreeFull);
        }
        let key = self.fresh(ContextKey::from_entropy, |key, this| {
            this.contexts.contains_key(key)
        })?;
        self.contexts.insert(
            key.clone(),
            Entry {
                owner: owner.clone(),
                placement: placement.clone(),
                backend_id: backend_id.to_owned(),
                context: None,
                created: now,
                ended: None,
            },
        );
        self.context_ids.insert(index, key.clone());
        self.contexts_by_tree
            .entry(owner.tree.clone())
            .or_default()
            .insert(key.clone());
        Ok(key)
    }

    /// Registers a task the agent has made for `owner` and returns the key the
    /// client is to use for it. A task the agent has already registered under
    /// the same owner gets the key it had.
    ///
    /// `context` is the context the task belongs to, when it has one. It must
    /// be a context of the same owner on the same backend.
    ///
    /// # Errors
    /// [`RegisterError`] when the identifier is unusable, belongs to another
    /// owner, the context is not the owner's, the directory or the tree is
    /// full, or no key could be made.
    pub fn register_task(
        &mut self,
        owner: &Owner,
        placement: &Placement,
        backend_id: &str,
        context: Option<&ContextKey>,
        now: UnixMillis,
    ) -> Result<TaskKey, RegisterError> {
        check_backend_id(backend_id)?;
        if let Some(context) = context {
            match self.contexts.get(context) {
                Some(entry)
                    if entry.owner == *owner && entry.placement.backend == placement.backend => {}
                Some(_) | None => return Err(RegisterError::Context),
            }
        }
        let index = (placement.backend.clone(), backend_id.to_owned());
        if let Some(existing) = self.task_ids.get(&index).cloned() {
            let Some(entry) = self.tasks.get_mut(&existing) else {
                return Err(RegisterError::Conflict);
            };
            if entry.owner != *owner || entry.context.as_ref() != context {
                return Err(RegisterError::Conflict);
            }
            // The agent may have moved the task to another instance of
            // itself. Everything else about it is fixed.
            entry.placement.instance.clone_from(&placement.instance);
            // An agent that reports a task again says it is live, so it is
            // not left ended: a kill must still find it and a sweep must not
            // delete it from under its owner.
            entry.ended = None;
            return Ok(existing);
        }
        if self.tasks.len() >= self.limits.max_tasks {
            return Err(RegisterError::Full);
        }
        let in_tree = self.by_tree.get(&owner.tree).map_or(0, BTreeSet::len);
        if in_tree >= self.limits.max_tasks_per_tree {
            return Err(RegisterError::TreeFull);
        }
        let key = self.fresh(TaskKey::from_entropy, |key, this| {
            this.tasks.contains_key(key)
        })?;
        self.tasks.insert(
            key.clone(),
            Entry {
                owner: owner.clone(),
                placement: placement.clone(),
                backend_id: backend_id.to_owned(),
                context: context.cloned(),
                created: now,
                ended: None,
            },
        );
        self.task_ids.insert(index, key.clone());
        self.by_tree
            .entry(owner.tree.clone())
            .or_default()
            .insert(key.clone());
        Ok(key)
    }

    /// Draws keys until one is not in use. A source that gives a key in use
    /// more than a few times in a row is broken, and nothing is registered.
    fn fresh<K>(
        &mut self,
        make: fn([u8; 16]) -> K,
        in_use: fn(&K, &Self) -> bool,
    ) -> Result<K, RegisterError> {
        for _ in 0..KEY_DRAWS {
            let key = make(self.source.next_entropy()?);
            if !in_use(&key, self) {
                return Ok(key);
            }
        }
        Err(RegisterError::Entropy)
    }

    /// Records that a task has ended. It is kept for the retention period and
    /// then swept.
    pub fn end_task(&mut self, key: &TaskKey, now: UnixMillis) {
        if let Some(entry) = self.tasks.get_mut(key) {
            entry.ended.get_or_insert(now);
        }
    }

    /// Records that a context has ended.
    pub fn end_context(&mut self, key: &ContextKey, now: UnixMillis) {
        if let Some(entry) = self.contexts.get_mut(key) {
            entry.ended.get_or_insert(now);
        }
    }

    /// Records that a whole delegation tree has ended, and with it every task
    /// and context its owner made.
    pub fn end_tree(&mut self, tree: &Txn, now: UnixMillis) {
        if let Some(keys) = self.by_tree.get(tree) {
            for key in keys {
                if let Some(entry) = self.tasks.get_mut(key) {
                    entry.ended.get_or_insert(now);
                }
            }
        }
        if let Some(keys) = self.contexts_by_tree.get(tree) {
            for key in keys {
                if let Some(entry) = self.contexts.get_mut(key) {
                    entry.ended.get_or_insert(now);
                }
            }
        }
    }

    /// Removes what ended long enough ago and returns how many entries went.
    pub fn sweep(&mut self, now: UnixMillis) -> usize {
        let retention = self.limits.ended_retention;
        let expired = |entry: &Entry| {
            entry
                .ended
                .is_some_and(|ended| now.since(ended) >= retention)
        };
        let dead_tasks: Vec<TaskKey> = self
            .tasks
            .iter()
            .filter(|(_, entry)| expired(entry))
            .map(|(key, _)| key.clone())
            .collect();
        for key in &dead_tasks {
            if let Some(entry) = self.tasks.remove(key) {
                self.task_ids
                    .remove(&(entry.placement.backend, entry.backend_id));
                if let Some(keys) = self.by_tree.get_mut(&entry.owner.tree) {
                    keys.remove(key);
                    if keys.is_empty() {
                        self.by_tree.remove(&entry.owner.tree);
                    }
                }
            }
        }
        // A context that a surviving task still names is kept, so that task
        // can still be authorised with it.
        let named: BTreeSet<&ContextKey> = self
            .tasks
            .values()
            .filter_map(|entry| entry.context.as_ref())
            .collect();
        let dead_contexts: Vec<ContextKey> = self
            .contexts
            .iter()
            .filter(|(key, entry)| expired(entry) && !named.contains(key))
            .map(|(key, _)| key.clone())
            .collect();
        for key in &dead_contexts {
            if let Some(entry) = self.contexts.remove(key) {
                self.context_ids
                    .remove(&(entry.placement.backend, entry.backend_id));
                if let Some(keys) = self.contexts_by_tree.get_mut(&entry.owner.tree) {
                    keys.remove(key);
                    if keys.is_empty() {
                        self.contexts_by_tree.remove(&entry.owner.tree);
                    }
                }
            }
        }
        dead_tasks.len().saturating_add(dead_contexts.len())
    }

    /// Decides whether `caller` may make `request` on `route`, and returns the
    /// request with the agent's own identifiers in it.
    ///
    /// Every identifier the request names must be a key this directory
    /// issued, and its entry must belong to the caller (tenant, user and
    /// delegation tree) and to the backend of the route. A request that names
    /// no task, context or reference, such as a message that starts a task or
    /// a request for the extended card, has nothing to check and is returned
    /// as it is.
    ///
    /// # Errors
    /// [`Denied`] when any identifier fails any check. The caller is told the
    /// same thing in every case.
    pub fn authorise(
        &self,
        request: &Request,
        caller: &Owner,
        route: &BackendName,
    ) -> Result<Authorised, Denied> {
        // The tenant a request names on the wire is forwarded as it is, and an
        // agent may scope its store by it. It must be the caller's own.
        if request
            .tenant()
            .is_some_and(|tenant| tenant != caller.tenant.as_str())
        {
            return Err(Denied::new(DenialKind::OtherTenant));
        }
        let access = request.operation().task_access();
        let task_text = request.task_id();
        if matches!(access, TaskAccess::Reads | TaskAccess::Changes) && task_text.is_none() {
            return Err(Denied::new(DenialKind::MissingTask));
        }

        let task = match task_text {
            Some(text) => {
                let key = TaskKey::parse(text).map_err(|_| Denied::new(DenialKind::Malformed))?;
                let entry = self
                    .tasks
                    .get(&key)
                    .ok_or(Denied::new(DenialKind::Unknown))?;
                check(entry, caller, route)?;
                Some((key, entry))
            }
            None => None,
        };
        let context = match request.context_id() {
            Some(text) => {
                let key =
                    ContextKey::parse(text).map_err(|_| Denied::new(DenialKind::Malformed))?;
                let entry = self
                    .contexts
                    .get(&key)
                    .ok_or(Denied::new(DenialKind::Unknown))?;
                check(entry, caller, route)?;
                Some((key, entry))
            }
            None => None,
        };
        // A task belongs to the context it was made in. A request that names
        // both must name them as the pair they are.
        if let (Some((_, task)), Some((context, _))) = (&task, &context)
            && task.context.as_ref() != Some(context)
        {
            return Err(Denied::new(DenialKind::ContextMismatch));
        }
        let mut references = Vec::with_capacity(request.reference_task_ids().len());
        let mut reference_ids = Vec::with_capacity(request.reference_task_ids().len());
        for text in request.reference_task_ids() {
            let key = TaskKey::parse(text).map_err(|_| Denied::new(DenialKind::Malformed))?;
            let entry = self
                .tasks
                .get(&key)
                .ok_or(Denied::new(DenialKind::Unknown))?;
            check(entry, caller, route)?;
            reference_ids.push(entry.backend_id.clone());
            references.push(key);
        }

        let identifiers = Identifiers {
            task: task.as_ref().map(|(_, entry)| entry.backend_id.as_str()),
            context: context.as_ref().map(|(_, entry)| entry.backend_id.as_str()),
            references: (!reference_ids.is_empty()).then_some(reference_ids.as_slice()),
        };
        let forwarded = request
            .with_identifiers(&identifiers)
            // The request was read by the same code that says where its
            // identifiers are, so this cannot fail. If it does, nothing is
            // forwarded.
            .map_err(|_| Denied::new(DenialKind::Malformed))?;
        Ok(Authorised {
            instance: task
                .as_ref()
                .and_then(|(_, entry)| entry.placement.instance.clone()),
            task: task.map(|(key, _)| key),
            context: context.map(|(key, _)| key),
            references,
            request: forwarded,
        })
    }

    /// The tasks `caller` owns on `route` among the agent's own identifiers
    /// `backend_ids`, with the keys the caller knows them by.
    ///
    /// This is how the answer to `ListTasks` is cut down to what the caller
    /// may see: the agent lists every task it has, and a task that is not in
    /// the result is not the caller's, or is not one the gateway issued.
    pub fn owned_among<'a, I>(
        &self,
        caller: &Owner,
        route: &BackendName,
        backend_ids: I,
    ) -> Vec<(&'a str, TaskKey)>
    where
        I: IntoIterator<Item = &'a str>,
    {
        backend_ids
            .into_iter()
            .filter_map(|backend_id| {
                let key = self.task_ids.get(&(route.clone(), backend_id.to_owned()))?;
                let entry = self.tasks.get(key)?;
                check(entry, caller, route).ok()?;
                Some((backend_id, key.clone()))
            })
            .collect()
    }

    /// The tasks of a delegation tree, for a kill to cancel.
    ///
    /// This is the one place where ownership is not asked: a kill acts for no
    /// caller (MED-114). Who may kill is decided where kills are decided, and
    /// the cancellations are authorised there, each with a token that is good
    /// for `CancelTask` alone.
    #[must_use]
    pub fn tasks_of_tree(&self, tree: &Txn) -> Vec<KillTarget> {
        let Some(keys) = self.by_tree.get(tree) else {
            return Vec::new();
        };
        keys.iter()
            .filter_map(|key| {
                let entry = self.tasks.get(key)?;
                (entry.ended.is_none()).then(|| KillTarget {
                    key: key.clone(),
                    placement: entry.placement.clone(),
                    backend_id: entry.backend_id.clone(),
                })
            })
            .collect()
    }

    /// Every task the directory holds, in no particular order.
    pub fn task_entries(&self) -> impl Iterator<Item = (&TaskKey, &Entry)> {
        self.tasks.iter()
    }

    /// Every context the directory holds, in no particular order.
    pub fn context_entries(&self) -> impl Iterator<Item = (&ContextKey, &Entry)> {
        self.contexts.iter()
    }
}

/// Whether `entry` is the caller's and on the route's backend.
fn check(entry: &Entry, caller: &Owner, route: &BackendName) -> Result<(), Denied> {
    let kind = if entry.owner.tenant != caller.tenant {
        DenialKind::OtherTenant
    } else if entry.owner.subject != caller.subject {
        DenialKind::OtherSubject
    } else if entry.owner.tree != caller.tree {
        DenialKind::OtherTree
    } else if entry.placement.backend != *route {
        DenialKind::WrongBackend
    } else {
        return Ok(());
    };
    Err(Denied::new(kind))
}

fn check_backend_id(backend_id: &str) -> Result<(), RegisterError> {
    if backend_id.is_empty()
        || backend_id.len() > MAX_BACKEND_ID_BYTES
        || backend_id.chars().any(char::is_control)
    {
        Err(RegisterError::BackendId)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;
    use crate::{VERSION_HEADER, classify};

    fn read(method: &str, params: &str) -> Request {
        let mut headers = HeaderMap::new();
        headers.insert(VERSION_HEADER, HeaderValue::from_static("1.0"));
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        classify(&headers, body.as_bytes()).unwrap()
    }

    fn caller() -> Owner {
        Owner::new(
            tatarus_core::Namespace::parse("acme").unwrap(),
            Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
            Txn::from_random([1; 16]),
        )
    }

    #[test]
    fn an_operation_that_reads_or_changes_a_task_and_names_none_is_refused() {
        // `classify` never lets such a request through, so the request is
        // made one by hand: this is the directory not relying on that.
        let dir = Directory::new(DirectoryLimits::default());
        let route = BackendName::parse("agent-a").unwrap();
        for (method, params) in [
            ("GetTask", r#"{"id":"x"}"#),
            ("CancelTask", r#"{"id":"x"}"#),
            ("SubscribeToTask", r#"{"id":"x"}"#),
            ("ListTaskPushNotificationConfigs", r#"{"taskId":"x"}"#),
        ] {
            let mut request = read(method, params);
            request.task_id = None;
            assert_eq!(
                dir.authorise(&request, &caller(), &route)
                    .unwrap_err()
                    .kind(),
                DenialKind::MissingTask,
                "{method}"
            );
        }
        // The two that may name none are not refused for it.
        for (method, params) in [
            ("ListTasks", "{}"),
            (
                "SendMessage",
                r#"{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"}]}}"#,
            ),
            ("GetExtendedAgentCard", "{}"),
        ] {
            let request = read(method, params);
            assert!(
                dir.authorise(&request, &caller(), &route).is_ok(),
                "{method}"
            );
        }
    }
}
