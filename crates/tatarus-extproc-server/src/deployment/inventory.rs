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
use tatarus_core::ResourceUri;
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
        let request = list_request(&nonce, &backend.resource)?;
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

/// The `tools/list` probe for `resource`, posted to the path its calls take.
///
/// The processing server admits a call only when `:path` is byte for byte
/// [`ResourceUri::path`] of the backend, so the probe is sent there too:
/// a fixed path would list some other endpoint, or none, for any backend
/// whose signed resource is not served at `/mcp`. [`ResourceUri`] admits one
/// spelling of a path, with no query or fragment; the built request is still
/// refused unless its URI is exactly that path, so nothing reaches the
/// backend at a location the Registry did not sign.
fn list_request(nonce: &str, resource: &ResourceUri) -> Option<Request<Full<Bytes>>> {
    let path = resource.path();
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": nonce, "method": "tools/list",
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": REVISION,
            "io.modelcontextprotocol/clientCapabilities": {}
        }}
    });
    let request = Request::post(path)
        .header(CONTENT_TYPE, "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", REVISION)
        .header("mcp-method", "tools/list")
        .body(Full::new(Bytes::from(serde_json::to_vec(&body).ok()?)))
        .ok()?;
    let uri = request.uri();
    (uri.scheme().is_none()
        && uri.authority().is_none()
        && uri.query().is_none()
        && uri.path() == path)
        .then_some(request)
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
    let object = result.as_object_mut()?;
    let Value::Array(tools) = object.remove("tools")? else {
        return None;
    };
    // What may stand beside the list is what the 2026-07-28 revision puts
    // there. A cursor is not in it: a later page must not be able to shadow a
    // name on this one. Neither is any member this reader does not know.
    object
        .iter()
        .all(|(name, value)| match name {
            "resultType" => value.as_str() == Some("complete"),
            "ttlMs" => value.as_u64().is_some(),
            "cacheScope" => matches!(value.as_str(), Some("public" | "private")),
            "_meta" => value.as_object().is_some(),
            _ => false,
        })
        .then_some(tools)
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
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[],"resultType":"input_required"}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[],"ttlMs":-1}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[],"cacheScope":"shared"}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[],"_meta":1}}"#,
            r#"{"jsonrpc":"2.0","id":"$id","result":{"tools":[],"more":true}}"#,
        ] {
            assert!(definitions(invalid.replace("$id", &id).as_bytes(), &id).is_none());
        }
        Ok(())
    }

    /// The official MCP Python SDK (2.4.0) answers the probe with this: the
    /// members the revision requires stand beside the list, and a gateway
    /// that refuses them serves nothing in front of a standard server.
    #[test]
    fn a_list_from_the_official_sdk_server_is_an_inventory()
    -> Result<(), tatarus_crypto::random::RandomError> {
        let id = u32::from_be_bytes(random_array()?).to_string();
        let body = concat!(
            r#"{"jsonrpc":"2.0","id":"$id","result":{"cacheScope":"private","#,
            r#""resultType":"complete","tools":[{"description":"Read one record.","#,
            r#""inputSchema":{"type":"object","properties":{"record_id":{"type":"string"}},"#,
            r#""required":["record_id"]},"name":"get_record","outputSchema":{"#,
            r#""properties":{"result":{"type":"string"}},"required":["result"],"#,
            r#""type":"object"}}],"ttlMs":0,"_meta":{"#,
            r#""io.modelcontextprotocol/serverInfo":{"name":"probe","version":""}}}}"#
        )
        .replace("$id", &id);
        let tools = definitions(body.as_bytes(), &id);
        assert_eq!(
            tools
                .as_deref()
                .and_then(<[Value]>::first)
                .and_then(|tool| tool.get("name"))
                .and_then(Value::as_str),
            Some("get_record")
        );
        Ok(())
    }

    /// `CA-M9.3`: the probe goes to the path the processing server binds
    /// calls to, whatever the backend's signed resource path is, and carries
    /// no query, authority or delegated credential.
    #[test]
    fn the_probe_is_posted_to_the_signed_resource_path()
    -> Result<(), tatarus_crypto::random::RandomError> {
        for (resource, path) in [
            ("https://records.internal/mcp", "/mcp"),
            ("https://records.internal/v2/tools", "/v2/tools"),
            (
                "https://records.internal:8443/tenants/finance/mcp",
                "/tenants/finance/mcp",
            ),
            ("https://records.internal", "/"),
        ] {
            let resource = ResourceUri::parse(resource).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(resource.path(), path);
            let id = u128::from_be_bytes(random_array()?).to_string();
            let request = list_request(&id, &resource)
                .unwrap_or_else(|| panic!("probe for {resource} was not built"));
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), path);
            assert_eq!(request.uri().to_string(), path);
            assert!(request.uri().query().is_none());
            assert!(request.uri().authority().is_none());
            assert!(!request.headers().contains_key(http::header::AUTHORIZATION));
            assert_eq!(
                request
                    .headers()
                    .get("mcp-method")
                    .map(http::HeaderValue::as_bytes),
                Some(b"tools/list".as_slice())
            );
        }
        Ok(())
    }

    /// The probe trusts [`ResourceUri`] for one spelling of the path. A
    /// query, fragment, trailing slash, dot segment or percent-encoding,
    /// which would let the probe and the call disagree on the endpoint,
    /// cannot be a signed resource at all.
    #[test]
    fn a_resource_path_the_call_gate_would_refuse_is_not_a_resource() {
        for spelling in [
            "https://records.internal/mcp?probe=1",
            "https://records.internal/mcp#tools",
            "https://records.internal/mcp/",
            "https://records.internal/v2/../mcp",
            "https://records.internal/v2//mcp",
            "https://records.internal/%6dcp",
            "https://records.internal/mcp tools",
        ] {
            assert!(
                ResourceUri::parse(spelling).is_err(),
                "{spelling} must not be a signed resource"
            );
        }
    }
}
