//! A per-call, sessionless inventory probe for the read pilot.
//!
//! No delegated authority, caller headers, cursor or call arguments go to
//! the backend. Only a complete response from the signed destination can
//! establish that a pin is current. All policy remains in the Registry.

use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Request, StatusCode};
use http_body_util::Full;
use tatarus_canon::Value;
use tatarus_core::limits::size::MCP_RESPONSE_MAX;
use tatarus_crypto::random::random_array;
use tatarus_mcp::{JsonRpcResponse, RequestId, ResponseLimits, parse_response};
use tatarus_net::{Address, Client, Destination, ExpectedServer, read_limited_within};
use tatarus_registry::BackendEntry;
use tokio::runtime::Handle;
use tokio::time::Instant;

/// A complete authenticated list could not be obtained.
#[derive(Debug, thiserror::Error)]
#[error("MCP inventory unavailable")]
pub struct InventoryUnavailable;

/// Supplies live definitions, never a visibility decision. Called on the
/// request's blocking worker, without holding any shared state lock.
pub trait ToolInventory: Send + Sync + 'static {
    /// List all tools at this registered backend within the configured deadline.
    fn list(&self, backend: &BackendEntry) -> Result<Vec<Value>, InventoryUnavailable>;
}

/// The outbound workload identity and connection pool of the gateway.
pub struct MtlsInventory {
    client: Client,
    runtime: Handle,
    timeout: Duration,
}

impl MtlsInventory {
    /// The timeout covers connection setup, headers and the entire response.
    #[must_use]
    pub fn new(client: Client, runtime: Handle, timeout: Duration) -> Self {
        Self {
            client,
            runtime,
            timeout,
        }
    }

    async fn fetch(&self, backend: &BackendEntry) -> Option<Vec<Value>> {
        let deadline = Instant::now().checked_add(self.timeout)?;
        let (host, port) = backend.address.rsplit_once(':')?;
        let destination = Destination {
            address: Address::new(host, port.parse().ok()?).ok()?,
            expected: ExpectedServer::Exact(backend.spiffe_id.clone()),
        };
        let nonce = u128::from_be_bytes(random_array().ok()?).to_string();
        let request = list_request(&nonce)?;
        let response = self
            .client
            .send_until(&destination, request, deadline)
            .await
            .ok()?;
        let headers = response.headers();
        let mut types = headers.get_all(CONTENT_TYPE).iter();
        if response.status() != StatusCode::OK
            || !types
                .next()?
                .as_bytes()
                .eq_ignore_ascii_case(b"application/json")
            || types.next().is_some()
            || headers.contains_key(CONTENT_ENCODING)
        {
            return None;
        }
        let body = read_limited_within(response.into_body(), MCP_RESPONSE_MAX, deadline)
            .await
            .ok()?;
        let tools = definitions(&body, &nonce)?;
        (Instant::now() < deadline).then_some(tools)
    }
}

impl ToolInventory for MtlsInventory {
    fn list(&self, backend: &BackendEntry) -> Result<Vec<Value>, InventoryUnavailable> {
        self.runtime
            .block_on(self.fetch(backend))
            .ok_or(InventoryUnavailable)
    }
}

const REVISION: &str = "2026-07-28";

fn list_request(nonce: &str) -> Option<Request<Full<Bytes>>> {
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": nonce, "method": "tools/list",
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": REVISION,
            "io.modelcontextprotocol/clientCapabilities": {}
        }}
    });
    Request::post("/mcp")
        .header(CONTENT_TYPE, "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", REVISION)
        .header("mcp-method", "tools/list")
        .body(Full::new(Bytes::from(serde_json::to_vec(&body).ok()?)))
        .ok()
}

fn definitions(body: &[u8], nonce: &str) -> Option<Vec<Value>> {
    // Use the same strict envelope, nonce and resource limits as calls.
    let id = RequestId::text(nonce).ok()?;
    let response = parse_response(
        Some("application/json"),
        body,
        &id,
        &ResponseLimits::DEFAULT,
    )
    .ok()?;
    let (JsonRpcResponse::Result(mut result), _) = response.into_parts() else {
        return None;
    };
    // A later page must not be able to shadow a name on the first one.
    let object = result.as_object_mut()?;
    if object.len() != 1 {
        return None;
    }
    let Value::Array(tools) = object.remove("tools")? else {
        return None;
    };
    Some(tools)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_unique_correlated_result_is_an_inventory()
    -> Result<(), tatarus_crypto::random::RandomError> {
        // Keep the digits in range for both the text ID and its JSON number lookalike.
        let id = u32::from_be_bytes(random_array()?).to_string();
        let valid = r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[]}}"#.replace("$id", &id);
        assert_eq!(definitions(valid.as_bytes(), &id), Some(vec![]));
        for invalid in [
            r#"{"jsonrpc":"2.0","id":"different","result":{"tools":[]}}"#,
            r#"{"jsonrpc":"2.0","id":$id,"result":{"tools":[]}}"#,
            r#"{"jsonrpc":"1.0","id":"$id","result":{"tools":[]}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","error":{},"result":{"tools":[]}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[],"tools":[]}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[],"nextCursor":"more"}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":{}}}"#,
        ] {
            assert!(definitions(invalid.replace("$id", &id).as_bytes(), &id).is_none());
        }
        Ok(())
    }
}
