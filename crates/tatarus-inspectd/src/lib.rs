//! `tatarus-inspectd`: the inspection service of Nexus TatarusGate, the process
//! behind the two clients in `tatarus-inference`.
//!
//! The clients define the contracts; this crate serves them exactly:
//!
//! | Route | Client | What answers |
//! |---|---|---|
//! | `POST /v1/classify` | `ClassifierClient` | [`fast_path`]: the deterministic scanners of `tatarus-inspection`, run per window under the served [`DetectorPin`], optionally combined with a pinned upstream classifier and cached for 15 minutes |
//! | `POST /v1/audit` | `AuditorClient` | [`deep_path`]: the admission queue of `tatarus-inspection` with per-tenant shares, then the pinned upstream auditor model when one is configured, or an honest `unsure` when none is |
//!
//! Both routes are reached over mutual TLS through `tatarus-net`. The caller is
//! whoever the handshake proved, checked against a per-route allowlist of
//! SPIFFE IDs; nothing in a header or a body names the caller, and a fixed
//! list of forwarding and client-identity headers is dropped on arrival. A
//! caller on neither list is refused with `403` whatever method and path it
//! asks for.
//!
//! # Fail closed, bounded, deterministic where possible
//!
//! Every answer that is not a verdict is a refusal with a fixed status, and
//! the clients read each of them as an outage, which the inspection crate maps
//! to the restrict-only fallback for the route (taint on the fast path, the
//! deep-path outage rules on the deep path). Nothing here can widen a
//! decision: the service never answers `aligned` on its own, never answers
//! `clean` for a window the scanners restrict, and never echoes a pin it does
//! not serve.
//!
//! | Refusal | Status |
//! |---|---|
//! | Caller not on the route's allowlist | `403` |
//! | Pin in the request is not the served pin | `409` |
//! | Body not the schema, not read in time, repeated window index, zero or over-long deadline | `400` |
//! | Body, window count or window length over the bound | `413` |
//! | A classification batch has a known block and no complete answer | `424` |
//! | Admission shed, lane full, or the queue refused | `503` |
//! | No answer before the deadline, or the upstream call ran into its ceiling | `504` |
//! | Upstream auditor or classifier gave no usable answer | `502` |
//!
//! A request's deadline is bounded, and so is one exchange with the upstream,
//! whatever deadline the caller asks for: the queue never preempts, so these
//! bounds are what keep one tenant's slow audits from holding every worker.
//! See [`deep_path`].
//!
//! The fast path is deterministic without an upstream classifier. The deep
//! path is model-backed when an upstream auditor is configured and returns
//! `unsure` when none is.
//!
//! # What is not built
//!
//! No model runs in this process: there is no in-process inference, no
//! tokenizer and no GPU. A deployment that wants a model-backed fast path or
//! deep path runs the classifier or auditor model as a service of its own
//! answering `/v1/classify` or `/v1/audit` over mutual TLS, and names it in
//! the configuration with its SPIFFE ID and pin (`DetectorPin` / [`ModelPin`]).
//! Without an upstream classifier, `/v1/classify` is served by the
//! deterministic scanners alone; with one configured, local and upstream
//! verdicts combine strictly restrict-only (`local ⊔ upstream`).
//!
//! # What is logged
//!
//! Reasons, status codes, counts, tenants, caller identities and durations.
//! Never a window's text, the view's values or a model's answer body. The
//! types that carry those implement no `Debug`.
//!
//! A refusal is something a caller inside the trust domain can cause at will,
//! so refusals are counted by route and code and a kind is written in full at
//! most once per interval, with the count of the ones that were not. The
//! counts that wait are written every interval and when the service stops.
//!
//! [`DetectorPin`]: tatarus_inspection::DetectorPin
//! [`ModelPin`]: tatarus_inference::ModelPin

pub mod config;
pub mod deep_path;
pub mod fast_path;
pub mod log;
mod refusals;
pub mod server;
pub mod wire;

pub use config::{Checked, Config, ConfigError, UpstreamTarget};
pub use deep_path::{
    AdmissionShares, AuditRefusal, DeepPath, DeepPathConfig, DeepPathError, TenantShare,
    UpstreamAuditor, WorkerPool,
};
pub use fast_path::{
    ClassifyRefusal, DEFAULT_CLASSIFIER_UPSTREAM_MARGIN, DEFAULT_MAX_CLASSIFIER_UPSTREAM_CALL,
    FastPath, FastPathLimits, NO_POLICY_BUNDLE, UpstreamClassifier, verdict_for,
};
pub use server::{BodyLimits, InspectionApi, serve_inspection};
