//! What a deployment supplies: the ports behind every gate, for one call.
//!
//! The server knows Envoy's protocol and the shape of the library's
//! pipeline. It does not know which Engine decides, which Registry names
//! the routes, which Token Service exchanges credentials or which WAL
//! records intents; those are the deployment's, and they reach the server
//! through [`Gateway`]. The server asks the gateway once per call, at the
//! start of `ext_authz`, for everything that call will need, and gives the
//! gateway back what the call leaves behind: a reservation to release or an
//! outcome record that was not made durable.
//!
//! The split keeps the two testable apart. The server's tests drive it with
//! a scripted gateway and check the protocol; a gateway's tests check its
//! decisions without a gRPC client.

use std::time::Duration;

use tatarus_core::{OperationId, Refusal, RouteId, TrustDomain, UnixMillis};
use tatarus_envoy::{ExchangeBinding, RouteAudiencePort, StreamSettings, TokenExchangePort};
use tatarus_extproc::{BackendResult, OutcomeRecord, WalIntentPort};
use tatarus_mcp::HttpReply;
use tatarus_pep::{
    Admitted, Call, CallTag, Orphan, Port, Ports, Reservation, ResponseReply, Target,
};

use crate::peer::PresentedPeer;

/// How a route is configured on Envoy, as far as the server cannot observe
/// it on the stream.
///
/// The stream tells the server the body modes, whether observability mode
/// is on and whether the caller's `authorization` header is gone. The
/// header and trailer modes, the message timeout, `failure_mode_allow` and
/// `allow_mode_override` are filter configuration the stream does not
/// carry; a deployment states them here from the same Envoy configuration
/// it audited with [`tatarus_envoy::audit_envoy_config`], and the server
/// audits the result on every stream with
/// [`tatarus_envoy::audit_stream_settings`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSettings {
    /// The configured settings. The server replaces the body modes,
    /// `observability_mode` and `inbound_authorization_stripped` with what
    /// it observes before auditing.
    pub configured: StreamSettings,
}

impl RouteSettings {
    /// The settings a conformant governed route has: everything sent and
    /// buffered, no fail-open, no override, and the timeout Envoy needs for
    /// a fast-path route.
    #[must_use]
    pub fn conformant(message_timeout: Duration) -> Self {
        Self {
            configured: StreamSettings {
                processing_mode: tatarus_envoy::config::ProcessingMode::buffered(),
                observability_mode: false,
                allow_mode_override: false,
                failure_mode_allow: false,
                message_timeout: Some(message_timeout),
                route_uses_inline_deep_path: false,
                route_uses_hold_mode: false,
                inbound_authorization_stripped: true,
                route_bypass_detected: false,
            },
        }
    }
}

/// What the backend's response looks like to the pipeline's last gates.
///
/// The server has the HTTP status, headers and body Envoy buffered. The
/// deployment reads them: what the backend says it did, for the outcome
/// record, and whether the response may be released to the caller.
pub trait ResponseHooks: Send + Sync {
    /// Return a definitive backend result only when the resource confirmed
    /// it. None takes the same path as a lost reply, preserving the operation
    /// for reconciliation before a retry.
    fn backend_result(&mut self, response: &BackendResponse) -> Option<BackendResult>;

    /// Gate 8: the response path's ruling on the response. `tag` is the
    /// call's own; a ruling that echoes it has passed through a path that
    /// knew which call it was ruling on. The ruling's body is what Envoy
    /// returns to the caller when it is released.
    fn response_reply(
        &mut self,
        tag: CallTag,
        operation: &OperationId,
        response: BackendResponse,
    ) -> Port<ResponseReply<Vec<u8>>>;

    /// Called once after recording an answered operation, even if the caller
    /// disconnects. Only a durable quorum permits a deferred write to close.
    /// Return a blocking task for a pending write. Its result is false
    /// when accounting is incomplete and the caller must be notified.
    fn write_settlement(&mut self, _durable: bool) -> Option<Box<dyn FnOnce() -> bool + Send>> {
        None
    }

    /// The response was released, and its receipt could not be spooled.
    ///
    /// The caller still receives the response. The server marks it unrecorded
    /// so a retry is not invited for an effect that may already have committed.
    fn receipt_unrecorded(&self) -> bool {
        false
    }
}

/// The backend's response as Envoy buffered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendResponse {
    /// The HTTP status, from the `:status` header; `0` when absent.
    pub status: u16,
    /// Every header, lowercase names, in Envoy's order.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body, complete.
    pub body: Vec<u8>,
}

/// Where the ports see the request itself, and name the headers the
/// forwarded request carries with the body they release.
///
/// The pipeline's gates take the call's facts, not its body; the Engine
/// port a gateway supplies reads the body to classify the MCP request and
/// build the Engine's input. The server gives the ports the body here,
/// after the stream delivered it and before gate 4 runs. A port that reads
/// the body from anywhere else has read something the server did not
/// check.
///
/// `Check` has Envoy strip every `mcp-*` header from the caller's request
/// before the stream opens (`NTG-SWARM-006`), so that the backend receives
/// only MCP headers the gateway wrote from the verified call. Gate 4
/// verifies the call as the caller sent it, headers and body together, so
/// the server hands the ports the caller's own MCP headers as `Check` read
/// them, and the ports hand back the MCP headers the backend must receive.
pub trait RequestSink {
    /// The request as the caller sent it: every header the stream
    /// delivered, with the caller's own `mcp-*` headers as `Check` read
    /// them, lowercase names, and the complete body.
    fn request_arrived(&mut self, headers: &[(String, Vec<u8>)], body: &[u8]);

    /// The headers the backend must receive with the body the ports
    /// released, other than the credential: the MCP transport headers,
    /// written from the verified call. Taken once, when the call is
    /// forwarded, and each set on the upstream request over any value it
    /// carries. A header the server does not write, `authorization` or a
    /// name or value Envoy cannot carry, stops the call unsent.
    fn upstream_headers(&mut self) -> Vec<(String, String)>;

    /// What the gateway answers itself, without the Engine and without the
    /// tool server, or `None` for a request that goes through gates 4 to 8
    /// (ADR 0033). Called at most once, after [`request_arrived`], and only on
    /// a stream whose settings pass the conformance audit.
    ///
    /// The default answers nothing, so every request takes the full path.
    ///
    /// [`request_arrived`]: RequestSink::request_arrived
    fn local_answer(&mut self, _call: &Call<'_>, _admitted: &Admitted<'_>) -> Option<LocalAnswer> {
        None
    }

    /// Called when a [`LocalAnswer::Served`] reply has passed the last
    /// revocation check and is about to leave. An error withholds it. A
    /// gateway that keeps receipts records the decision here, after the last
    /// check of its own that can withhold the reply. A receipt does not say
    /// that the caller was still there to read it.
    ///
    /// # Errors
    /// The refusal the caller is given instead of the reply.
    fn answer_leaving(&mut self, _call: &Call<'_>) -> Result<(), Refusal> {
        Ok(())
    }
}

/// A reply the gateway writes itself instead of forwarding the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalAnswer {
    /// The request is answered. The server judges the call once more against
    /// the revocation copy before the reply leaves. Its rate slot stays taken
    /// unless the ports have given it back, and ports that do must bound how
    /// often a caller is answered themselves.
    Served(HttpReply),
    /// The request is refused. Its rate slot is released, as for every refusal
    /// before the Engine.
    Refused(HttpReply),
}

/// Everything one call needs, made at its start.
#[must_use]
pub struct CallParts<G: Gateway + ?Sized> {
    /// The ports behind gates 1 to 7.
    pub ports: G::Ports,
    /// The Token Service client for gate 7.
    pub exchange: G::Exchange,
    /// The Receipt WAL port for the dispatch intent.
    pub intent: WalIntentPort,
    /// The response half.
    pub response: G::Response,
    /// What the route's backend is, as the Registry has it, or
    /// [`Target::unknown`] when the route is not registered; the ports then
    /// refuse the call at the route-rules gate.
    pub target: Target,
    /// The audience and sender binding for the token exchange, or `None`
    /// when the route has no registered backend. `None` stops the call
    /// before the Engine with `policy_error`.
    pub binding: Option<ExchangeBinding>,
    /// How Envoy is configured for the route.
    pub route: RouteSettings,
}

/// The deployment behind the server.
///
/// One gateway serves every call; it is shared between the server's
/// threads, so it holds its state behind its own synchronisation and hands
/// each call its own [`CallParts`].
pub trait Gateway: Send + Sync + 'static {
    /// The ports behind gates 1 to 7 for one call.
    type Ports: Ports<Vec<u8>> + RouteAudiencePort + RequestSink + Send + 'static;
    /// The Token Service client for one call.
    type Exchange: TokenExchangePort + Send + 'static;
    /// The response half for one call.
    type Response: ResponseHooks + 'static;

    /// The trust domain callers' certificates must be issued in.
    fn trust_domain(&self) -> &TrustDomain;

    /// The time, for certificate validity and the ports.
    fn now(&self) -> UnixMillis;

    /// Makes the parts for a call on `route` from `peer`, the workload whose
    /// certificate Envoy forwarded, or `None` when it forwarded none. Called
    /// on the call's own thread, before gate 1; it may block briefly, for
    /// instance on a Registry read lock. The parts see the peer here and
    /// not through [`tatarus_pep::Call`], which carries the caller's
    /// identity but not the certificate thumbprint a token is bound to.
    fn begin(&self, route: &RouteId, peer: Option<&PresentedPeer>) -> CallParts<Self>;

    /// Takes the reservation of a call whose response was released to the
    /// caller. Settle the route slot only. The response hooks may retain
    /// an open accounting reservation for reconciliation. Must not block.
    fn delivered(&self, operation: &OperationId, settled: Reservation);

    /// Takes a reservation the pipeline could not settle itself: a call
    /// abandoned because Envoy never opened its stream, or a refusal's
    /// debt. The gateway releases it on its ledger. Must not block.
    fn settle(&self, orphan: Orphan);

    /// Settle a refusal whose reply can still tell the caller about missing
    /// receipt evidence. Return false when the receipt could not be recorded.
    /// Gateways without a receipt spool have no extra recording duty.
    fn settle_with_receipt(&self, orphan: Orphan) -> bool {
        self.settle(orphan);
        true
    }

    /// Takes the outcome record of a sent call. A record that is
    /// [`OutcomeRecord::Unrecorded`] needs operator visibility even if a
    /// durable journal is also retrying the signed outcome.
    fn outcome_recorded(&self, record: OutcomeRecord);
}
