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
//! The reference desk uses a single process. Without a shared counter store,
//! authenticator counters live only in process memory and do not survive
//! process restarts. Pass [`PostgresAuthenticatorCounter`] (or
//! `--authenticator-counter-postgres` on the CLI) to enforce monotonic
//! WebAuthn `signCount` values durably across restarts and replicas through
//! `tatarus_proof.advance_authenticator_counter` under synchronous replication.
//! The desk trusts its pinned notification service to confirm a complete batch,
//! and it authenticates approvers through WebAuthn alone. Deployments requiring
//! IdP session binding or individually confirmed notices need those controls in
//! the Token Service before exposing a signing page.
//!
//! Nothing here is an approval until `tatarus_approval` says so: every refusal
//! from the library is passed through as a refusal, every transport failure is
//! `503`, and no error path ever reports a ticket as approved.
//!
//! # Enrolment
//!
//! Authenticators are enrolled at this origin, after a phishing-resistant
//! sign-in at the identity provider (`APR-017`). The sign-in is outside this
//! crate: the deployment's IdP bridge attests it by signing an
//! [`EnrolmentGrant`] (person, origin, a short validity, a nonce) with the one
//! key the Verifier pins (`--idp-bridge-key`), and an allowlisted enrolment
//! caller presents the grant over the desk API. The [`EnrolmentDesk`] opens a
//! bounded, single-use session, serves the enrolment page under
//! `/enrol/{session}`, issues the registration challenge and verifies the
//! attestation: `webauthn.create` at this exact origin, this relying party's
//! ID hash, user presence and verification, a device-bound (not
//! backup-eligible) credential of 16 to 1023 bytes with an ES256 key, and an
//! attestation format of `none` or packed self-attestation. The result is an
//! [`ApproverEnrolment`]: the approver record exactly as the Registry file
//! carries it, with the credentials the person already holds that a
//! re-enrolment replaces (`KEY-086`), and its SHA-256. The Verifier never
//! writes the Registry: two administrators sign the record into the next
//! Registry file out of band (`APR-018`, `KEY-085`), and until they do the
//! new key approves nothing. The Verifier holds no private key (`KEY-084`).
//!
//! # Payments
//!
//! A payment ticket ([`PaymentTicketIntake`], `POST /v1/payment-tickets`) is
//! registered through [`tatarus_approval::Ticket::register_payment`], which
//! binds the browser's own confirmation into the ticket. Its signing page
//! carries the payee, the amount and the instrument ([`PaymentWire`]), and
//! its script asks the browser for Secure Payment Confirmation through the
//! Payment Request API, so the payee and the amount are shown by the browser
//! and signed into the client data (`APR-069`, `APR-077`, `THR-088`); the
//! desk verifies the assertion with the library's payment verifier, which
//! demands client data of type `payment.get` carrying exactly the ticket's
//! payment fields, and reports `spc_used` from the ticket's mode, not from
//! anything the page sends. If the browser cannot offer confirmation, the
//! page stops. A plain assertion sent to the desk for a payment ticket still
//! receives `403 payment_confirmation_required`.
//! The intake caller selects a payment route per ticket and must supply
//! previously provisioned payment credentials. The ordinary enrolment page
//! does not request the WebAuthn payment extension.
//!
//! # Out of scope
//!
//! The IdP sign-in and the bridge that signs grants after it; the second
//! administrator's signing of the Registry, and the tooling that drops a
//! replaced credential from the file; evaluation of authenticator attestation
//! certificate chains; and a per-browser fallback from the browser's payment
//! confirmation to the plain ceremony on one ticket, which the library's
//! no-downgrade rule forbids.

pub mod counter;
pub mod desk;
pub mod desk_api;
pub mod enrol;
pub mod enrol_api;
pub mod local;
pub mod notify;
pub mod origin;
pub mod page;
pub mod remote;
pub mod wire;

pub use counter::{
    AuthenticatorCounterStore, CounterError, PostgresAuthenticatorCounter,
    PostgresAuthenticatorCounterConfig,
};
pub use desk::{BoxFuture, DeskError, TicketDesk};
pub use desk_api::{ApprovalHandoff, DeskApi, HandoffRefused, HandoffTicketState};
pub use enrol::{
    ApproverEnrolment, AttestationError, AttestationOutcome, AttestationSubmission,
    ENROLMENT_GRANT_PAYLOAD_TYPE, EnrolError, EnrolmentDesk, EnrolmentGrant, EnrolmentLimits,
    EnrolmentOpened, EnrolmentState, EnrolmentStatus, RegistrationChallenge,
};
pub use enrol_api::EnrolmentApi;
pub use local::{DeskLimits, IntakeError, LocalDesk, SPC_INSTRUMENT_ICON_PATH, VoidTicketError};
pub use notify::{Notice, Notifier, NotifyError, RedactedLogNotifier, WebhookNotifier};
pub use origin::{OriginApp, OriginLimits, OriginReport, OriginTls, OriginTlsError, serve_origin};
pub use remote::RemoteDesk;
pub use wire::{
    AssertionOutcome, AssertionSubmission, Decision, IntakeReceipt, IssuedChallenge, OutcomeKind,
    PageModel, PaymentIntake, PaymentTicketIntake, PaymentWire, StateWire, TicketIntake,
    TicketStatus,
};
