//! A per-call, sessionless inventory probe for the read pilot.
//!
//! No delegated authority, caller headers, cursor or call arguments go to
//! the backend. Only a complete response from the signed destination can
//! establish that a pin is current. All policy remains in the Registry.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Request, StatusCode};
use http_body_util::Full;
use tatarus_canon::Value;
use tatarus_core::limits::size::MCP_RESPONSE_MAX;
use tatarus_core::{ResourceUri, SpiffeId};
use tatarus_crypto::random::random_array;
use tatarus_mcp::{JsonRpcResponse, RequestId, ResponseLimits, parse_response};
use tatarus_net::{Address, Client, Destination, ExpectedServer, read_limited_within};
use tatarus_registry::BackendEntry;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::time::Instant;

/// Maximum distinct backend endpoints tracked concurrently in the singleflight
/// table and optional positive TTL cache.
const MAX_TRACKED_BACKENDS: usize = 256;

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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BackendKey {
    address: String,
    spiffe_id: SpiffeId,
    resource: ResourceUri,
}

#[derive(Clone)]
struct CachedTools {
    tools: Vec<Value>,
    expires_at: Instant,
}

#[derive(Default)]
struct ProbeState {
    in_flight: BTreeMap<BackendKey, watch::Receiver<Option<Option<Vec<Value>>>>>,
    cache: BTreeMap<BackendKey, CachedTools>,
}

struct ProbeCoordinator {
    cache_ttl: Duration,
    state: Mutex<ProbeState>,
}

struct InFlightCleanup<'a> {
    coordinator: &'a ProbeCoordinator,
    key: Option<BackendKey>,
}

impl Drop for InFlightCleanup<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take()
            && let Ok(mut state) = self.coordinator.state.lock()
        {
            state.in_flight.remove(&key);
        }
    }
}

enum ProbeRole {
    Follower(watch::Receiver<Option<Option<Vec<Value>>>>),
    Leader(watch::Sender<Option<Option<Vec<Value>>>>),
    Uncoalesced,
}

impl ProbeCoordinator {
    fn new(cache_ttl: Duration) -> Self {
        Self {
            cache_ttl,
            state: Mutex::new(ProbeState::default()),
        }
    }

    async fn resolve<F, Fut>(
        &self,
        key: BackendKey,
        timeout: Duration,
        probe: F,
    ) -> Option<Vec<Value>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<Vec<Value>>>,
    {
        let now = Instant::now();
        let deadline = now.checked_add(timeout)?;
        let role = {
            let Ok(mut state) = self.state.lock() else {
                return None;
            };
            if !self.cache_ttl.is_zero() {
                state.cache.retain(|_, entry| entry.expires_at > now);
                if let Some(hit) = state.cache.get(&key) {
                    return Some(hit.tools.clone());
                }
            }
            if let Some(rx) = state.in_flight.get(&key) {
                ProbeRole::Follower(rx.clone())
            } else if state.in_flight.len() >= MAX_TRACKED_BACKENDS {
                ProbeRole::Uncoalesced
            } else {
                let (tx, rx) = watch::channel(None);
                state.in_flight.insert(key.clone(), rx);
                ProbeRole::Leader(tx)
            }
        };

        match role {
            ProbeRole::Uncoalesced => probe().await,
            ProbeRole::Follower(mut rx) => loop {
                let ready = rx.borrow_and_update().clone();
                if let Some(outcome) = ready {
                    return outcome;
                }
                match tokio::time::timeout_at(deadline, rx.changed()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => return None,
                }
            },
            ProbeRole::Leader(tx) => {
                let mut cleanup = InFlightCleanup {
                    coordinator: self,
                    key: Some(key.clone()),
                };
                let outcome = probe().await;
                if let Ok(mut state) = self.state.lock() {
                    state.in_flight.remove(&key);
                    cleanup.key = None;
                    if let Some(tools) = &outcome
                        && !self.cache_ttl.is_zero()
                    {
                        let finished = Instant::now();
                        if let Some(expires_at) = finished.checked_add(self.cache_ttl) {
                            state.cache.retain(|_, entry| entry.expires_at > finished);
                            if !state.cache.contains_key(&key)
                                && state.cache.len() >= MAX_TRACKED_BACKENDS
                                && let Some(oldest_key) = state
                                    .cache
                                    .iter()
                                    .min_by_key(|(_, entry)| entry.expires_at)
                                    .map(|(k, _)| k.clone())
                            {
                                state.cache.remove(&oldest_key);
                            }
                            state.cache.insert(
                                key,
                                CachedTools {
                                    tools: tools.clone(),
                                    expires_at,
                                },
                            );
                        }
                    }
                }
                drop(tx.send(Some(outcome.clone())));
                outcome
            }
        }
    }
}

/// The outbound workload identity and connection pool of the gateway.
///
/// Concurrent in-flight `tools/list` probes to the same registered backend
/// share a single network round-trip (singleflight coalescing). By default
/// (`cache_ttl == Duration::ZERO`), completed probes are not retained across
/// sequential calls so mid-session tool-definition mutations are detected
/// immediately; deployments may opt into a bounded positive TTL via
/// [`Self::with_cache_ttl`].
pub struct MtlsInventory {
    client: Client,
    runtime: Handle,
    timeout: Duration,
    coordinator: ProbeCoordinator,
}

impl MtlsInventory {
    /// The timeout covers connection setup, headers and the entire response.
    #[must_use]
    pub fn new(client: Client, runtime: Handle, timeout: Duration) -> Self {
        Self {
            client,
            runtime,
            timeout,
            coordinator: ProbeCoordinator::new(Duration::ZERO),
        }
    }

    /// Configures an optional positive cache TTL for verified `tools/list`
    /// responses. Failed probes are never cached.
    #[must_use]
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.coordinator = ProbeCoordinator::new(ttl);
        self
    }

    /// Returns the configured positive cache TTL (`Duration::ZERO` by default).
    #[must_use]
    pub const fn cache_ttl(&self) -> Duration {
        self.coordinator.cache_ttl
    }

    async fn fetch(&self, backend: &BackendEntry) -> Option<Vec<Value>> {
        let key = BackendKey {
            address: backend.address.clone(),
            spiffe_id: backend.spiffe_id.clone(),
            resource: backend.resource.clone(),
        };
        self.coordinator
            .resolve(key, self.timeout, || self.fetch_direct(backend))
            .await
    }

    async fn fetch_direct(&self, backend: &BackendEntry) -> Option<Vec<Value>> {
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

    #[tokio::test]
    async fn probe_coordinator_coalesces_concurrent_flights_and_respects_ttl() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Barrier;

        let Ok(spiffe_id) = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/records") else {
            return;
        };
        let Ok(resource) = ResourceUri::parse("https://records.internal/mcp") else {
            return;
        };
        let key = BackendKey {
            address: "records.internal:8443".to_owned(),
            spiffe_id,
            resource,
        };

        // 1. Default zero-TTL mode coalesces 8 concurrent flights into 1 probe,
        //    then re-probes immediately on the next sequential call (0ms staleness).
        let zero_ttl = Arc::new(ProbeCoordinator::new(Duration::ZERO));
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Barrier::new(2));
        let entered = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let coord = Arc::clone(&zero_ttl);
            let k = key.clone();
            let calls_ref = Arc::clone(&calls);
            let release_ref = Arc::clone(&release);
            let entered_ref = Arc::clone(&entered);
            handles.push(tokio::spawn(async move {
                coord
                    .resolve(k, Duration::from_secs(5), || async move {
                        calls_ref.fetch_add(1, Ordering::SeqCst);
                        entered_ref.notify_one();
                        release_ref.wait().await;
                        Some(vec![Value::from("v1")])
                    })
                    .await
            }));
        }

        entered.notified().await;
        // Let followers join the in-flight leader before releasing it.
        tokio::time::sleep(Duration::from_millis(25)).await;
        release.wait().await;

        for handle in handles {
            let Ok(out) = handle.await else {
                continue;
            };
            assert_eq!(out, Some(vec![Value::from("v1")]));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Sequential follow-up with zero TTL must re-probe immediately (detecting rug-pulls).
        let second = zero_ttl
            .resolve(key.clone(), Duration::from_secs(5), || {
                let calls_ref = Arc::clone(&calls);
                async move {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    Some(vec![Value::from("v2")])
                }
            })
            .await;
        assert_eq!(second, Some(vec![Value::from("v2")]));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 2. Positive-TTL mode serves cached successes within TTL and never caches failures.
        let cached = ProbeCoordinator::new(Duration::from_secs(30));
        let ttl_calls = AtomicUsize::new(0);
        let failed = cached
            .resolve(key.clone(), Duration::from_secs(5), || async {
                ttl_calls.fetch_add(1, Ordering::SeqCst);
                None
            })
            .await;
        assert_eq!(failed, None);
        assert_eq!(ttl_calls.load(Ordering::SeqCst), 1);

        let populated = cached
            .resolve(key.clone(), Duration::from_secs(5), || async {
                ttl_calls.fetch_add(1, Ordering::SeqCst);
                Some(vec![Value::from("cached-v1")])
            })
            .await;
        assert_eq!(populated, Some(vec![Value::from("cached-v1")]));
        assert_eq!(ttl_calls.load(Ordering::SeqCst), 2);

        let hit = cached
            .resolve(key, Duration::from_secs(5), || async {
                ttl_calls.fetch_add(1, Ordering::SeqCst);
                Some(vec![Value::from("unreachable")])
            })
            .await;
        assert_eq!(hit, Some(vec![Value::from("cached-v1")]));
        assert_eq!(ttl_calls.load(Ordering::SeqCst), 2);
    }
}
