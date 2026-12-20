//! Phase 2 egress enforcement point (`egress` component):
//!
//! - **SSRF-hardened canonical HTTPS origins** ([`PinnedOrigin`],
//!   [`is_globally_routable_ip`], [`validate_resolved_ips`]) blocking RFC 1918,
//!   loopback, CGNAT, link-local / cloud metadata (`169.254.169.254`,
//!   `fd00:ec2::254`), IPv4-mapped IPv6 and NAT64 bypasses. Internal routes
//!   ([`validate_internal_resolved_ips`]) allow private addresses but still
//!   refuse an empty set and any loopback, link-local, multicast or
//!   cloud-metadata address, however it is spelled.
//! - **Partner-route cryptographic message signatures** (`RMP-055`):
//!   RFC 9421 Ed25519/ES256 outbound signing ([`sign_partner_message`])
//!   and replay-safe inbound verification ([`PartnerMessageVerifier`]).
//! - **Pinned-origin credential injection & break-glass immutability**
//!   (`SUP-056`, `OPS-030`, `IDN-139`, `IDN-140`, `IDN-142`, `OBS-008`):
//!   credentials are attached solely to their pinned origin—even under
//!   break-glass bypass—and emit exactly one [`CredentialInjectionReceipt`].
//! - **Egress isolation & hygiene** (`OBS-126`, `DEL-080`, `REV-032`, `DEP-035`):
//!   strips `baggage` headers toward external destinations, refuses routes the
//!   Registry records as a model or an agent to non-agentic callers, blocks killed
//!   workloads at egress without a token, and isolates a gateway built for the
//!   untrusted-tier pool from internal backends.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

pub mod gateway;
pub mod origin;
pub mod partner;

pub use gateway::{
    ApprovedEgressRequest, CredentialInjectionReceipt, DestinationClass, DialPermit,
    EgressDenyReason, EgressDialError, EgressGateway, EgressOutcome, EgressPool, EgressRequest,
    EgressRoutePolicy, EgressTrafficKind, MAX_IN_MEMORY_RECEIPTS, PinnedCredentialError,
    PinnedEgressCredential, RouteRegistrationError,
};
pub use origin::{
    OriginError, PinnedOrigin, is_globally_routable_ip, validate_internal_resolved_ips,
    validate_resolved_ips,
};
pub use partner::{
    DEFAULT_MAX_CLOCK_SKEW, DEFAULT_MAX_SIGNATURE_TTL, DEFAULT_REPLAY_CACHE_CAPACITY,
    PartnerKeyRing, PartnerMessage, PartnerMessageSignature, PartnerMessageVerifier,
    PartnerSignatureError, VerifiedPartnerMessage, sign_partner_message,
};
