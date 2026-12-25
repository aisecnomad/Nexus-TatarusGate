//! The signed Registry of Nexus TatarusGate: agents, backends, tools, typed grants, pins and drift verdicts.
//!
//! The Registry is the inventory of what may be called and what each thing is allowed to be:
//! which workloads are agents, which servers offer which tools, what each tool's pinned
//! definition is, and the grants that security reviewers signed for it. In this release it is
//! one signed file that every enforcement point and the Token Service load and verify for
//! themselves (Architecture specification, "Roadmap": a minimal signed entry file stands in
//! for the Registry until Phase 2). Nothing in it is trusted because of where it came from.
//! It is trusted because two reviewers signed it.
//!
//! # From bytes to a [`Registry`]
//!
//! [`Registry::load`] is the only way to get one. It reads a DSSE envelope, verifies that
//! two different people in the role `registry_reviewer` signed [`PAYLOAD_TYPE`], reads the
//! payload as a [`RegistryFile`], checks the trust domain and every rule in
//! [`validate`], and only then asks the caller's [`VersionGuard`](tatarus_trust::VersionGuard) to record the version.
//! The order matters, and each step is documented where it is made. A value of type
//! [`Registry`] has private fields, so code that holds one cannot have skipped a step.
//!
//! ```text
//! envelope bytes ──► strict JSON ──► signatures (two people) ──► canonical payload ──► typed file
//!      ──► the file reads back to the signed bytes ──► trust domain ──► rules ──► version guard
//! ```
//!
//! # Unknown means dangerous
//!
//! A grant that the file does not record is read as the most dangerous value, through an
//! accessor of the entry that applies the default of `tatarus-core`. The raw members are
//! private, so no caller can read a grant without its default:
//!
//! | Not recorded | Read as |
//! |---|---|
//! | `action_classes` of a tool | every high-impact class |
//! | `effect` | destructive |
//! | `idempotent` | not idempotent |
//! | `source_labels` | a source of untrusted content and of sensitive data |
//! | `output_zone` | Zone 3 |
//! | `trust_tier` of an agent or a backend | tier 3, untrusted |
//! | `autonomy_level` | L1, which may use read-only tools only |
//! | `state_isolation` | `shared_mutable` |
//! | `agentic` of a backend | agentic, so calling it spends a hop |
//! | `assurance_profile` of a route | highest, requiring independent backend commit checks for irreversible effects |
//! | `behaviour` of a route | the behaviour detector's own thresholds |
//! | `post_kill_execution` of a tool | unacceptable, so a write requires an ordered backend revocation check |
//! | `revocation_check` of a backend | not ordered with its commit |
//! | `undo_evidence` of a tool | no reviewed, release-bound proof of practical reversibility |
//!
//! A tool that records nothing is therefore destructive, so it needs a scope of its own, and
//! it is in every high-impact class, so it needs a stated preview. A file that leaves these
//! out is refused by [`validate`] until a reviewer states what they approved.
//!
//! # Pins and drift
//!
//! Every tool carries the definition the reviewers approved and its [`pin`]. A loaded
//! registry has checked that the pin is the digest of the definition. The gateway serves the
//! approved definition and never the server's live text, and [`Registry::check_tools_list_at`]
//! decides, for each definition a server serves, whether it is still the approved one. The
//! check takes the time of the question, because a backend whose review has lapsed is
//! quarantined and nothing it serves is the approved definition any more.
//!
//! # Security considerations
//!
//! * The file is read from untrusted bytes: the size is limited before parsing, and the
//!   parser refuses duplicate members, lone surrogates and integers a double cannot hold.
//! * A reviewer's tool should call [`validate`] and [`lint`] before it asks for signatures.
//!   `lint` reports combinations that are allowed and usually wrong.
//! * The crate reads no clock, no environment variable and no network. The one file it
//!   touches is the version state of the [`VersionGuard`](tatarus_trust::VersionGuard) that the caller passes in.
//! * `Registry::load` needs a [`VersionGuard`](tatarus_trust::VersionGuard), which exists on Unix only.

mod agent;
mod approval;
mod assurance;
mod backend;
mod drift;
mod error;
mod file;
mod isolation;
mod lint;
pub mod pin;
mod registry;
mod remote;
mod review;
mod rules;
mod sign;
mod spire;
mod workflow;

pub use workflow::{GrantWarning, WorkflowEntry, WorkflowInput, lint_task_grant};

pub use agent::{AgentEntry, EdgeEntry, Grant};
pub use approval::{
    ApproverEntry, Credential, CredentialId, CredentialIdError, GroupEntry, RotaEntry,
    RotaSchedule, Shift,
};
pub use assurance::AssuranceDeny;
pub use backend::{
    AssuranceProfile, BackendEntry, CommitAuthorization, CumulativeLimit,
    ROUTE_MAX_CALLS_PER_WINDOW, ROUTE_MAX_CONCURRENT_CALLS, ROUTE_MAX_CONSECUTIVE_SAME_TOOL,
    ROUTE_MAX_IDENTICAL_CALLS, RouteBehaviour, RouteEntry, SourceLabels, ToolEntry, UndoEvidence,
};
pub use drift::{InvalidReason, ServedTool, ToolVerdict, ToolsListVerdict};
pub use error::{EntryKind, Helper, RegistryError, TextField, ValidationError};
pub use file::{RegistryFile, SCHEMA};
pub use isolation::StateIsolation;
pub use lint::{Finding, FindingCode, ROTA_LOOKAHEAD, lint};
pub use registry::{
    Audience, MAX_ENVELOPE_BYTES, PAYLOAD_TYPE, REQUIRED_SIGNERS, Registry, VERSION_KIND,
    VERSION_SCOPE,
};
pub use remote::RemoteSaasMcpEntry;
pub use review::{
    ALERT_MARKS_DAYS, MAX_REVIEW_WINDOW_DAYS, REVIEW_RENEWAL_PAYLOAD_TYPE, ReviewAlert,
    ReviewPolicy, ReviewRenewalError, ReviewRenewalPayload, ReviewStatus,
    WRITE_APPROVAL_AFTER_DAYS, verify_review_renewal,
};
pub use rules::{validate, validate_assurance_migration};
pub use sign::{SignRegistryError, sign_registry};
pub use spire::{
    CONTAINER_IMAGE_SELECTOR_PREFIX, ImageRepository, ImageRepositoryError,
    MAX_IMAGE_REPOSITORY_LEN, SERVICE_ACCOUNT_SELECTOR_PREFIX, SpireRegistration,
    SpireRegistrationError,
};
