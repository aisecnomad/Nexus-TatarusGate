//! Gate 8 for a route: what the backend answered, and what the caller gets.

use std::sync::{Arc, Mutex};

use tatarus_core::{OperationId, Outcome};
use tatarus_dispatch_record::{BackendOutcome, BackendResult};
use tatarus_mcp::{
    Era, JsonRpcResponse, RequestId, ResponseLimits, ToolCallOutcome, classify_tool_call_result,
    parse_response, tool_result_reply,
};
use tatarus_pep::{CallTag, EchoedTag, Port, PortFailure, ResponseAnswer, ResponseReply};

use super::Shared;
use crate::gateway::{BackendResponse, ResponseHooks};

/// What the request half tells the response half about the call it
/// forwarded.
#[derive(Debug, Clone)]
pub(crate) struct ResponseContext {
    pub(crate) request_id: RequestId,
    pub(crate) era: Era,
    pub(crate) operation: OperationId,
    pub(crate) write: bool,
}

/// The shared cell the request half fills when the Engine allows the call.
pub(crate) type ContextCell = Arc<Mutex<Option<ResponseContext>>>;

/// The response hooks of one call.
pub struct RouteResponse {
    shared: Arc<Shared>,
    context: ContextCell,
    /// Set when a receipt could not be written after the backend had answered.
    unrecorded: bool,
    /// The committed or rejected result, pending receipt and WAL confirmation.
    pending_write: Option<(OperationId, Outcome)>,
    receipt_ack: Option<Mutex<std::sync::mpsc::Receiver<()>>>,
}

impl std::fmt::Debug for RouteResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteResponse").finish_non_exhaustive()
    }
}

/// What the backend's answer was read as.
enum Read {
    /// One JSON-RPC result the caller may see: a completed call, or the
    /// tool's own report of failure (`isError`), which the caller also sees.
    Result {
        value: tatarus_canon::Value,
        completed: bool,
    },
    /// A JSON-RPC error from the backend. There is no builder that would
    /// re-encode one without its free text, so the caller is refused.
    RpcError,
    /// Not one well-formed JSON-RPC response to this call.
    Unreadable,
}

impl RouteResponse {
    pub(crate) fn new(shared: Arc<Shared>, context: ContextCell) -> Self {
        Self {
            shared,
            context,
            unrecorded: false,
            pending_write: None,
            receipt_ack: None,
        }
    }

    fn context(&self) -> Option<ResponseContext> {
        match self.context.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn read(context: &ResponseContext, response: &BackendResponse) -> Read {
        if response
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        {
            return Read::Unreadable;
        }
        let mut content_types = response
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        let Some((_, first_type)) = content_types.next() else {
            return Read::Unreadable;
        };
        if content_types.next().is_some() {
            return Read::Unreadable;
        }
        let Ok(content_type) = std::str::from_utf8(first_type) else {
            return Read::Unreadable;
        };
        let parsed = match parse_response(
            Some(content_type),
            &response.body,
            &context.request_id,
            &ResponseLimits::DEFAULT,
        ) {
            Ok(parsed) => parsed,
            Err(_) => return Read::Unreadable,
        };
        let (reply, _dropped) = parsed.into_parts();
        let value = match reply {
            JsonRpcResponse::Result(value) => value,
            JsonRpcResponse::Error(_) => return Read::RpcError,
        };
        match classify_tool_call_result(JsonRpcResponse::Result(value.clone()), context.era) {
            Ok(ToolCallOutcome::Completed(_)) => Read::Result {
                value,
                completed: true,
            },
            Ok(ToolCallOutcome::ToolFailed(_)) => Read::Result {
                value,
                completed: false,
            },
            Ok(ToolCallOutcome::RpcError(_)) => Read::RpcError,
            Err(_) => Read::Unreadable,
        }
    }

    /// An unreadable response or an error from the intermediary cannot
    /// establish whether the write committed. In particular a JSON-RPC
    /// outcome_unknown must not be recorded as a rejected operation.
    fn outcome(read: &Read, status: u16, write: bool) -> Option<BackendOutcome> {
        if write && !(200..300).contains(&status) {
            return None;
        }
        match read {
            Read::Result {
                completed: true, ..
            } => Some(BackendOutcome::Committed),
            Read::Result {
                completed: false, ..
            } => Some(BackendOutcome::Rejected),
            Read::RpcError if !write => Some(BackendOutcome::Rejected),
            Read::RpcError | Read::Unreadable => None,
        }
    }
}

impl ResponseHooks for RouteResponse {
    fn backend_result(&mut self, response: &BackendResponse) -> Option<BackendResult> {
        let context = self.context()?;
        let outcome = Self::outcome(
            &Self::read(&context, response),
            response.status,
            context.write,
        )?;
        Some(BackendResult {
            outcome,
            reference: None,
        })
    }

    fn response_reply(
        &mut self,
        tag: CallTag,
        operation: &OperationId,
        response: BackendResponse,
    ) -> Port<ResponseReply<Vec<u8>>> {
        let context = self.context().ok_or(PortFailure::Malformed)?;
        if context.operation != *operation {
            return Err(PortFailure::Malformed);
        }
        let read = Self::read(&context, &response);
        let outcome: Outcome = Self::outcome(&read, response.status, context.write)
            .ok_or(PortFailure::Malformed)?
            .into();
        if context.write {
            // Retain the existing open operation through both recording
            // steps. A crash or dropped future must leave the fence in place.
            self.pending_write = Some((operation.clone(), outcome));
        } else {
            let _closed = self
                .shared
                .with_engine(|engine| engine.close_operation(operation, outcome, None))
                .map_err(|_| PortFailure::Unavailable)?;
        }
        // The backend effect is already committed. A receipt that cannot be
        // written must not become a retryable 503: the response is released
        // and marked unrecorded, the same signal the WAL path uses.
        let recorded = match self.shared.receipt_spool() {
            Ok(Some(spool)) => {
                let now = self.shared.now();
                match spool.record_tracked(operation, outcome, now, context.write) {
                    Ok(Some(ack)) => {
                        self.receipt_ack = Some(Mutex::new(ack));
                        true
                    }
                    Ok(None) => !context.write,
                    Err(_) => false,
                }
            }
            Ok(None) => true,
            Err(_) => false,
        };
        if !recorded {
            self.unrecorded = true;
            tracing::error!(
                %operation,
                "receipt spool did not record the settled outcome; releasing the response as unrecorded"
            );
        }
        // Only a response that read as one well-formed result is released,
        // re-encoded from the parsed value so that nothing the parser dropped
        // or skipped reaches the caller.
        let answer = match read {
            Read::Result { value, .. } => {
                let (_status, _headers, body) =
                    tool_result_reply(&context.request_id, context.era, value).into_parts();
                match body {
                    Some(body) => ResponseAnswer::Release(body),
                    None => ResponseAnswer::Withhold,
                }
            }
            Read::RpcError | Read::Unreadable => ResponseAnswer::Withhold,
        };
        Ok(ResponseReply {
            tag: EchoedTag::from_wire(tag.wire()),
            operation: operation.clone(),
            answer,
        })
    }

    fn write_settlement(&mut self, durable: bool) -> Option<Box<dyn FnOnce() -> bool + Send>> {
        let (operation, outcome) = self.pending_write.take()?;
        let shared = Arc::clone(&self.shared);
        let recorded = !self.unrecorded;
        let ack = self.receipt_ack.take();
        Some(Box::new(move || {
            // No engine lock while waiting for the writer. Only embedded
            // deployments without a receipt spool have no confirmation.
            let wait = shared.config().intent_wait;
            let synced = ack.is_none_or(|ack| {
                ack.into_inner()
                    .is_ok_and(|rx| rx.recv_timeout(wait).is_ok())
            });
            if durable && recorded && synced {
                let tenant = shared.tenant();
                let closed = shared.with_engine(|engine| {
                    engine.close_tenant_operation(tenant, &operation, outcome, None)
                });
                if matches!(closed, Ok(true)) {
                    return true;
                }
            }
            shared.report_unresolved(&operation);
            false
        }))
    }

    fn receipt_unrecorded(&self) -> bool {
        self.unrecorded
    }
}
