//! Gate 8 for a route: what the backend answered, and what the caller gets.

use std::sync::{Arc, Mutex};

use tatarus_audit_ledger::ReceiptDecision;
use tatarus_core::{
    BackendName, OperationId, Outcome, Sha256Digest, SpiffeId, Subject, ToolName, TraceId, Txn,
};
use tatarus_dispatch_record::{BackendOutcome, BackendResult};
use tatarus_mcp::{
    Era, JsonRpcResponse, RequestId, ResponseLimits, ToolCallOutcome, classify_tool_call_result,
    parse_response, result_reply,
};
use tatarus_pep::{CallTag, EchoedTag, Port, PortFailure, ResponseAnswer, ResponseReply};

use super::Shared;
use super::spool::SpoolRecordInput;
use crate::gateway::{BackendResponse, ResponseHooks};

/// Decision metadata retained for Gate 8 receipt-spool recording when a spool is attached.
#[derive(Debug, Clone)]
pub(crate) struct SpoolReceiptContext {
    pub(crate) trace_id: TraceId,
    pub(crate) txn: Txn,
    pub(crate) sub: Subject,
    pub(crate) actor: SpiffeId,
    pub(crate) backend: BackendName,
    pub(crate) tool: ToolName,
    pub(crate) tool_pin: Sha256Digest,
    pub(crate) raw_arguments: Vec<u8>,
    pub(crate) policy_bundle_version: u64,
}

/// What the request half tells the response half about the call it
/// forwarded.
#[derive(Debug, Clone)]
pub(crate) struct ResponseContext {
    pub(crate) request_id: RequestId,
    pub(crate) era: Era,
    pub(crate) operation: OperationId,
    pub(crate) write: bool,
    pub(crate) receipt: Option<SpoolReceiptContext>,
}

/// The shared cell the request half fills when the Engine allows the call.
pub(crate) type ContextCell = Arc<Mutex<Option<ResponseContext>>>;

/// The response hooks of one call.
pub struct RouteResponse {
    shared: Arc<Shared>,
    context: ContextCell,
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
        Self { shared, context }
    }

    fn context(&self) -> Option<ResponseContext> {
        match self.context.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn read(context: &ResponseContext, response: &BackendResponse) -> Read {
        let content_type = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .and_then(|(_, value)| std::str::from_utf8(value).ok());
        let parsed = match parse_response(
            content_type,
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
        let _closed = self
            .shared
            .with_engine(|engine| engine.close_operation(operation, outcome, None))
            .map_err(|_| PortFailure::Unavailable)?;
        if let (Ok(Some(spool)), Some(receipt)) = (self.shared.receipt_spool(), &context.receipt) {
            spool.record(&SpoolRecordInput {
                timestamp: self.shared.now(),
                trace_id: &receipt.trace_id,
                txn: &receipt.txn,
                sub: &receipt.sub,
                actor: &receipt.actor,
                backend: Some(&receipt.backend),
                tool: Some(&receipt.tool),
                tool_pin: Some(receipt.tool_pin),
                raw_arguments: &receipt.raw_arguments,
                policy_bundle_version: receipt.policy_bundle_version,
                decision: ReceiptDecision::Allow,
                refusal_reason: None,
                operation_id: Some(operation.clone()),
                dispatch_outcome: Some(outcome),
            });
        }
        // Only a response that read as one well-formed result is released,
        // re-encoded from the parsed value so that nothing the parser dropped
        // or skipped reaches the caller.
        let answer = match read {
            Read::Result { value, .. } => {
                let (_status, _headers, body) =
                    result_reply(&context.request_id, value).into_parts();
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
}
