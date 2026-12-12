//! The Approval Verifier: the one signing page on the WebAuthn relying-party
//! origin, and the ceremony that signs a ticket's digest `H`.
//!
//! The specification splits human approval over three parties so that none can
//! produce an approval alone (`APR-011`, `APR-012`, `APR-015`): the Token
//! Service holds each ticket, mints its challenges and verifies its assertions;
//! the Approval Verifier serves the signing page and runs the ceremony on its
//! own origin; the Approval Broker only delivers a link. This crate is the
//! Verifier, built around one port:
//!
//! * [`TicketDesk`] is what the page needs from whoever holds the tickets:
//!   read a ticket as a [`PageModel`], ask for a challenge for one rule, and
//!   hand over an assertion with a decision. It cannot write a ticket, choose a
//!   request or mint a challenge of its own (`APR-012`).
//! * [`RemoteDesk`] is the desk over mutual TLS: the deployment the
//!   specification describes, where the Token Service hosts the desk and the
//!   Verifier is the page and nothing else.
//! * [`LocalDesk`] is the desk itself: the ticket store, the challenge issuer
//!   and the assertion verifier, built on `tatarus-approval`. The Token Service
//!   embeds it, or the `tatarus-approval-verifier desk` command runs it behind
//!   the same API ([`DeskApi`]). The `serve` command can also run it in the
//!   Verifier process for a single-process deployment; that co-location is a
//!   recorded deviation from `APR-007` and `APR-009`, because the challenge is
//!   then minted and the assertion verified in the Verifier's process, with the
//!   same code the Token Service would run.
//!
//! What the page can and cannot see is fixed by types. The desk gives the page
//! a [`PageModel`] built from [`tatarus_approval::SigningPageView`], which has
//! no variant able to hold an entry code (`APR-067`). The entry code and the
//! independent notice exist only inside the desk, which returns them to the
//! authenticated intake caller and to the [`Notifier`]; the page handler is in
//! another module and has no access to the key.
//!
//! The browser listener ([`origin`]) speaks server-only TLS, because a browser
//! holds no workload certificate: the approver is identified by the WebAuthn
//! assertion the Registry's public key verifies, never by the transport. Every
//! other connection this crate makes or accepts is mutual TLS pinned by SPIFFE
//! ID through `tatarus-net`.
//!
//! The reference desk uses a single process. Authenticator counters are shared
//! across its tickets and retained for enrolled credentials on Registry reload.
//! They do not survive process restarts. The desk trusts its pinned notification
//! service to confirm a complete batch, and it authenticates approvers through
//! WebAuthn alone. Deployments requiring IdP session binding, durable shared
//! counters or individually confirmed notices need those controls in the
//! Token Service before exposing a signing page.
//!
//! Nothing here is an approval until `tatarus_approval` says so: every refusal
//! from the library is passed through as a refusal, every transport failure is
//! `503`, and no error path ever reports a ticket as approved.

pub mod desk;
pub mod desk_api;
pub mod local;
pub mod notify;
pub mod origin;
pub mod page;
pub mod remote;
pub mod wire;

pub use desk::{BoxFuture, DeskError, TicketDesk};
pub use desk_api::DeskApi;
pub use local::{DeskLimits, IntakeError, LocalDesk};
pub use notify::{Notice, Notifier, NotifyError, RedactedLogNotifier, WebhookNotifier};
pub use origin::{OriginApp, OriginLimits, OriginReport, OriginTls, OriginTlsError, serve_origin};
pub use remote::RemoteDesk;
pub use wire::{
    AssertionOutcome, AssertionSubmission, Decision, IntakeReceipt, IssuedChallenge, OutcomeKind,
    PageModel, StateWire, TicketIntake, TicketStatus,
};
