//! Gate 8 for a route: what the backend answered, and what the caller gets.

use std::sync::{Arc, Mutex};

use tatarus_core::{OperationId, Outcome};
use tatarus_dispatch_record::{BackendOutcome, BackendResult};
use tatarus_mcp::{
    Era, JsonRpcResponse, RequestId, ResponseLimits, ToolCallOutcome, classify_tool_call_result,
    parse_response, result_reply,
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

    /// What the record says the backend did. A tool that completed
    /// committed; a tool that reported failure, or a JSON-RPC error,
    /// rejected. An answer this gateway cannot read is recorded as
    /// committed when the status was a success and as rejected otherwise:
    /// a write the backend may have made must not be logged as one it
    /// refused, because nothing would then compensate it. The caller never
    /// sees such an answer (see [`ResponseHooks::response_reply`]).
    fn outcome(read: &Read, status: u16) -> BackendOutcome {
        match read {
            Read::Result {
                completed: true, ..
            } => BackendOutcome::Committed,
            Read::Result {
                completed: false, ..
            }
            | Read::RpcError => BackendOutcome::Rejected,
            Read::Unreadable if (200..300).contains(&status) => BackendOutcome::Committed,
            Read::Unreadable => BackendOutcome::Rejected,
        }
    }
}

impl ResponseHooks for RouteResponse {
    fn backend_result(&mut self, response: &BackendResponse) -> BackendResult {
        let outcome = match self.context() {
            Some(context) => Self::outcome(&Self::read(&context, response), response.status),
            // No context: the request half never allowed this call. The
            // server does not ask for a response in that case; if it did,
            // the safe record is the one that makes someone look.
            None => BackendOutcome::Committed,
        };
        BackendResult {
            outcome,
            reference: None,
        }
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
        let outcome: Outcome = Self::outcome(&read, response.status).into();
        let _closed = self
            .shared
            .with_engine(|engine| engine.close_operation(operation, outcome, None))
            .map_err(|_| PortFailure::Unavailable)?;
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
